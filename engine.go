package alertrule

import (
	"errors"
	"log/slog"
	"os"
	"sort"
	"sync"
)

// Metrics is the engine's observable counters and gauges. All fields are
// updated under the engine lock; read them with Engine.Metrics.
type Metrics struct {
	// Evaluations counts completed rule evaluations.
	Evaluations int64
	// StorageErrors counts evaluation cycles where Storage.List failed.
	StorageErrors int64
	// StateTransitions counts state changes (pending entered, firing
	// entered, cleared).
	StateTransitions int64
	// NotificationsSent counts notifications emitted across groups.
	NotificationsSent int64
	// StateLoadCorrupt counts corrupt state files that were ignored.
	StateLoadCorrupt int64
	// StateLoadVersionRejected counts state files rejected for a newer
	// version.
	StateLoadVersionRejected int64
}

// Engine evaluates rules against a Storage on a caller-driven clock. It is
// safe for concurrent use; the zero value is not usable, use NewEngine.
type Engine struct {
	storage Storage
	logger  *slog.Logger

	mu      sync.Mutex
	rules   []*compiledRule
	ruleIdx map[string]*compiledRule
	inh     []*compiledInhibitRule

	// state holds per-rule alert instances keyed by canonical label set.
	state map[string]map[string]*instance
	// lastNotified holds, per notification group key, the state of the
	// group as of its most recent notification, so recovery notifications
	// can be attributed even after every alert has gone away.
	lastNotified map[string]*sentGroup

	lastEval map[string]int64

	// restoredPending is set by LoadState so the first Evaluate can apply
	// the restart-grace rule (reset pending windows after a long outage)
	// using the actual first evaluation instant.
	restoredPending bool

	metrics Metrics
}

// instance is the per-alert lifecycle state.
type instance struct {
	rule         *compiledRule
	seriesLabels map[string]string // labels from the expression result
	labels       map[string]string // merged alert labels (identity)
	state        AlertState
	activeAt     int64
	value        float64
}

// EngineOption configures an Engine.
type EngineOption func(*Engine)

// WithLogger sets the slog logger. A nil logger disables logging.
func WithLogger(l *slog.Logger) EngineOption {
	return func(e *Engine) { e.logger = l }
}

// NewEngine builds an engine from a config and a storage. Rule expressions
// are parsed here. Rules that fail to parse are reported via a RuleErrors
// error while the remaining valid rules are still loaded; the returned
// engine is usable and the error should be inspected (with errors.As) to
// learn which rules were rejected. If every rule has a fatal error that is
// not rule-scoped (e.g. a broken inhibition rule), the engine is still
// returned with the valid rules loaded.
func NewEngine(cfg Config, storage Storage, opts ...EngineOption) (*Engine, error) {
	cc, err := compileConfig(cfg)
	e := &Engine{
		storage:      storage,
		logger:       slog.New(slog.NewTextHandler(os.Stderr, nil)),
		rules:        cc.rules,
		ruleIdx:      map[string]*compiledRule{},
		inh:          cc.inhibits,
		state:        map[string]map[string]*instance{},
		lastNotified: map[string]*sentGroup{},
		lastEval:     map[string]int64{},
	}
	for _, r := range cc.rules {
		e.ruleIdx[r.name] = r
		e.state[r.name] = map[string]*instance{}
	}
	for _, o := range opts {
		o(e)
	}
	return e, err
}

func (e *Engine) log(level slog.Level, msg string, args ...any) {
	if e.logger == nil {
		return
	}
	e.logger.Log(nil, level, msg, args...)
}

// Metrics returns a snapshot of the counters.
func (e *Engine) Metrics() Metrics {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.metrics
}

// Alerts returns fired and pending alerts currently tracked for the given
// rule. Passing an empty rule name returns all rules. The result is ordered
// by rule name then label key.
func (e *Engine) Alerts(ruleName string) []Alert {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []Alert
	add := func(r *compiledRule, insts map[string]*instance) {
		for _, in := range insts {
			out = append(out, in.snapshot())
		}
	}
	if ruleName == "" {
		names := make([]string, 0, len(e.rules))
		for _, r := range e.rules {
			names = append(names, r.name)
		}
		sort.Strings(names)
		for _, n := range names {
			add(e.ruleIdx[n], e.state[n])
		}
	} else {
		if r, ok := e.ruleIdx[ruleName]; ok {
			add(r, e.state[ruleName])
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Rule != out[j].Rule {
			return out[i].Rule < out[j].Rule
		}
		return labelKey(out[i].Labels) < labelKey(out[j].Labels)
	})
	return out
}

func (in *instance) snapshot() Alert {
	return Alert{
		Rule:     in.rule.name,
		Labels:   cloneLabels(in.labels),
		State:    in.state,
		ActiveAt: in.activeAt,
		Value:    in.value,
	}
}

// sentGroup is the persisted in-memory record of a group's last notification.
type sentGroup struct {
	name   string
	labels map[string]string
	alerts map[string]Alert // identity -> alert snapshot that was a trigger
}

// buildAlertLabels merges the series labels, the rule's static labels and the
// alert name. Rule labels win over series labels; the alert name is derived
// from the rule name unless the rule labels supply alertname explicitly.
func (r *compiledRule) buildAlertLabels(seriesLabels map[string]string) map[string]string {
	out := cloneLabels(seriesLabels)
	for k, v := range r.labels {
		out[k] = v
	}
	if _, ok := out[AlertNameLabel]; !ok {
		out[AlertNameLabel] = r.name
	}
	return out
}

// ErrCorruptState indicates the state file could not be parsed. LoadState
// treats this as empty state and records a metric rather than failing.
var ErrCorruptState = errors.New("corrupt state file")

// CycleResult reports what a single Evaluate call produced.
type CycleResult struct {
	// At is the evaluation instant in Unix seconds.
	At int64
	// Firing maps rule name to the number of firing alerts.
	Firing map[string]int
	// Pending maps rule name to the number of pending alerts.
	Pending map[string]int
	// Notifications are the per-group notifications emitted this cycle.
	Notifications []Notification
	// Suppressed counts firing alerts hidden by inhibition this cycle.
	Suppressed int
	// StorageErrorCount is how many rules' storage queries failed this
	// cycle.
	StorageErrorCount int
}

// StorageErrors returns the number of rule storage queries that failed in
// this cycle.
func (r CycleResult) StorageErrors() int { return r.StorageErrorCount }

// recordTransition records a state change for metrics and logging. It never
// logs label values.
func (e *Engine) recordTransition(rule, from, to string) {
	e.metrics.StateTransitions++
	e.log(slog.LevelInfo, "alert state transition",
		"rule", rule, "from", from, "to", to)
}
