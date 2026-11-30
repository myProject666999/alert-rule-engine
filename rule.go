package alertrule

import (
	"fmt"
	"strings"
	"time"
)

// DefaultEvaluationInterval is the evaluation cadence the engine assumes for
// each rule when the caller does not advance the clock explicitly. Callers
// drive time; the engine never sleeps and starts no background goroutine.
const DefaultEvaluationInterval = 15 * time.Second

// RestartGrace is how long after the last persisted evaluation, across a
// restart, a firing-window's activeAt may be preserved. If more than this
// much wall-clock time passes with no evaluation, the pending window is
// reset to the first post-restart evaluation because no data proves the
// condition held while the engine was down.
const RestartGrace = 300 * time.Second

// Rule is a configured alerting rule as supplied by the caller.
type Rule struct {
	// Name is the alert/rule name. It must be non-empty and unique.
	Name string
	// Expr is the rule expression source, e.g.
	// `avg by (job) (queue_depth{env=~"prod|stage"}) > 100`.
	Expr string
	// Duration is how long the expression must continuously hold before
	// the alert becomes firing. Zero means "fire immediately".
	Duration time.Duration
	// Labels are static labels merged onto every alert produced by this
	// rule. They take precedence over labels coming from the series and
	// over the generated alertname label.
	Labels map[string]string
	// GroupBy lists the labels used to partition the triggered set into
	// notification groups. Alerts that share the same values for these
	// labels (missing labels count as empty) belong to the same group. An
	// empty GroupBy puts every alert of the rule in one group.
	GroupBy []string
}

// InhibitRule describes an inhibition relationship: a firing alert that
// matches Source suppresses firing alerts that match Target, provided the
// values of Equal labels are equal on both sides.
type InhibitRule struct {
	// Source matches the alert(s) that do the suppressing. Only firing
	// alerts qualify.
	Source []Matcher
	// Target matches the alert(s) that may be suppressed.
	Target []Matcher
	// Equal lists label names that must have equal values on source and
	// target. A label missing on both sides counts as equal; missing on
	// only one side is not equal.
	Equal []string
}

// Config is the fully parsed engine configuration.
type Config struct {
	Rules       []Rule
	Inhibitions []InhibitRule
}

// RuleError is a per-rule load failure. It carries the rule name and the
// underlying error (whose message includes the position for expression
// errors). Loading a config with a mix of valid and invalid rules keeps the
// valid ones and reports the invalid ones as RuleErrors, so a broken rule
// never blocks its siblings.
type RuleError struct {
	Rule string
	Err  error
}

func (e *RuleError) Error() string {
	if e.Rule == "" {
		return e.Err.Error()
	}
	return fmt.Sprintf("rule %q: %v", e.Rule, e.Err)
}
func (e *RuleError) Unwrap() error { return e.Err }

// RuleErrors is the aggregate error returned when one or more rules fail to
// load. Use errors.As to obtain it and inspect the individual failures.
type RuleErrors []*RuleError

func (e RuleErrors) Error() string {
	if len(e) == 1 {
		return e[0].Error()
	}
	msgs := make([]string, len(e))
	for i, re := range e {
		msgs[i] = re.Error()
	}
	return fmt.Sprintf("%d rules failed to load: %s", len(e), strings.Join(msgs, "; "))
}

// LoadConfig validates and parses a configuration without constructing an
// engine. Rules that fail to load are reported as a RuleErrors error; the
// returned *Config still contains only rules that were accepted. This lets a
// caller inspect which rules were rejected.
func LoadConfig(cfg Config) (*Config, error) {
	cc, err := compileConfig(cfg)
	valid := map[string]bool{}
	for _, r := range cc.rules {
		valid[r.name] = true
	}
	out := &Config{}
	for _, r := range cfg.Rules {
		if valid[r.Name] {
			out.Rules = append(out.Rules, r)
		}
	}
	out.Inhibitions = append(out.Inhibitions, cfg.Inhibitions...)
	return out, err
}

// compileConfig turns a Config into the engine's internal compiled form.
// Valid rules are always compiled; invalid rules are collected into a
// RuleErrors. If any rule failed, the compiled config still contains all the
// valid rules and the returned error is non-nil, so callers can choose to
// run with the valid subset. Inhibition-rule errors are not per-rule and
// abort the whole compile only when no valid rules could be read; they are
// otherwise appended to the returned error with the valid rules dropped.
func compileConfig(cfg Config) (*compiledConfig, error) {
	cc := &compiledConfig{}
	seen := map[string]bool{}
	var ruleErrs RuleErrors

	for _, r := range cfg.Rules {
		if r.Name == "" {
			ruleErrs = append(ruleErrs, &RuleError{Rule: "", Err: fmt.Errorf("rule with empty name")})
			continue
		}
		if seen[r.Name] {
			ruleErrs = append(ruleErrs, &RuleError{Rule: r.Name, Err: fmt.Errorf("duplicate rule name")})
			continue
		}
		seen[r.Name] = true
		if r.Duration < 0 {
			ruleErrs = append(ruleErrs, &RuleError{Rule: r.Name, Err: fmt.Errorf("negative duration")})
			continue
		}
		if _, ok := r.Labels[MetricNameLabel]; ok {
			ruleErrs = append(ruleErrs, &RuleError{Rule: r.Name, Err: fmt.Errorf("label %q is reserved", MetricNameLabel)})
			continue
		}
		expr, err := parseExpr(r.Expr)
		if err != nil {
			ruleErrs = append(ruleErrs, &RuleError{Rule: r.Name, Err: err})
			continue
		}
		groupBy := append([]string(nil), r.GroupBy...)
		labels := cloneLabels(r.Labels)
		cc.rules = append(cc.rules, &compiledRule{
			name:     r.Name,
			exprSrc:  r.Expr,
			expr:     expr,
			duration: r.Duration,
			labels:   labels,
			groupBy:  groupBy,
		})
	}

	var inhErr error
	for i, ir := range cfg.Inhibitions {
		src, err := compileMatchers(ir.Source)
		if err != nil {
			inhErr = fmt.Errorf("inhibition rule %d: source: %v", i, err)
			break
		}
		tgt, err := compileMatchers(ir.Target)
		if err != nil {
			inhErr = fmt.Errorf("inhibition rule %d: target: %v", i, err)
			break
		}
		bad := false
		for _, name := range ir.Equal {
			if name == "" {
				inhErr = fmt.Errorf("inhibition rule %d: empty equal label name", i)
				bad = true
				break
			}
		}
		if bad {
			break
		}
		cc.inhibits = append(cc.inhibits, &compiledInhibitRule{
			source: src,
			target: tgt,
			equal:  append([]string(nil), ir.Equal...),
		})
	}

	switch {
	case len(ruleErrs) > 0 && inhErr != nil:
		ruleErrs = append(ruleErrs, &RuleError{Rule: "", Err: inhErr})
		return cc, ruleErrs
	case len(ruleErrs) > 0:
		return cc, ruleErrs
	case inhErr != nil:
		return cc, inhErr
	}
	return cc, nil
}

func compileMatchers(in []Matcher) ([]Matcher, error) {
	out := make([]Matcher, 0, len(in))
	for _, m := range in {
		if m.Name == "" {
			return nil, fmt.Errorf("matcher with empty label name")
		}
		cm := Matcher{Name: m.Name, Op: m.Op, Value: m.Value}
		if m.Op == MatchRegexp || m.Op == MatchNotRegexp {
			re, err := compileAnchored(m.Value)
			if err != nil {
				return nil, fmt.Errorf("invalid regex %q for label %q: %v", m.Value, m.Name, err)
			}
			cm.re = re
		}
		out = append(out, cm)
	}
	return out, nil
}

// compiledConfig is the engine-internal compiled configuration.
type compiledConfig struct {
	rules    []*compiledRule
	inhibits []*compiledInhibitRule
}

type compiledRule struct {
	name     string
	exprSrc  string
	expr     *Expr
	duration time.Duration
	labels   map[string]string
	groupBy  []string
}

// seriesLabelsFromAlert reverses buildAlertLabels: given a persisted alert
// label set, it verifies that the alert belongs to this rule (every static
// rule label is present with the expected value and alertname resolves to
// the rule's name) and returns the originating series labels. The returned
// map contains every label that is not a static rule label or the rule's
// own alertname.
func (r *compiledRule) seriesLabelsFromAlert(alertLabels map[string]string) (map[string]string, bool) {
	wantName := r.name
	if n, ok := r.labels[AlertNameLabel]; ok {
		wantName = n
	}
	name, ok := alertLabels[AlertNameLabel]
	if !ok || name != wantName {
		return nil, false
	}
	for k, v := range r.labels {
		if got, ok := alertLabels[k]; !ok || got != v {
			return nil, false
		}
	}
	series := make(map[string]string, len(alertLabels))
	for k, v := range alertLabels {
		if k == AlertNameLabel {
			continue
		}
		if _, isRule := r.labels[k]; isRule {
			continue // belonging to the rule, not the series
		}
		series[k] = v
	}
	return series, true
}

type compiledInhibitRule struct {
	source []Matcher
	target []Matcher
	equal  []string
}

// NewMatcher builds a matcher, compiling anchored regexes. Use this when
// constructing inhibition rules programmatically from untrusted patterns.
func NewMatcher(name string, op MatchOp, value string) (Matcher, error) {
	cm, err := compileMatchers([]Matcher{{Name: name, Op: op, Value: value}})
	if err != nil {
		return Matcher{}, err
	}
	return cm[0], nil
}

// MustRegexMatcher builds an anchored-regex matcher and panics on an invalid
// pattern.
func MustRegexMatcher(name, pattern string) Matcher {
	m, err := NewMatcher(name, MatchRegexp, pattern)
	if err != nil {
		panic(err)
	}
	return m
}
