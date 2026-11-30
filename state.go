package alertrule

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// StateVersion is the current on-disk state file version. A file whose
// version is greater than this is rejected (never silently downgraded).
const StateVersion = 1

// StateFile is the serialized form of the engine's per-alert state.
type StateFile struct {
	Version int         `json:"version"`
	Rules   []RuleState `json:"rules"`
}

// RuleState is the persisted state for one rule.
type RuleState struct {
	Rule     string          `json:"rule"`
	LastEval int64           `json:"last_eval"`
	Alerts   []AlertStateRec `json:"alerts"`
}

// AlertStateRec is the persisted state for one alert instance. Only
// pending/firing-window data is persisted; a firing alert's activeAt is
// retained so a restart can decide whether the window survived.
type AlertStateRec struct {
	Labels   map[string]string `json:"labels"`
	ActiveAt int64             `json:"active_at"`
	State    string            `json:"state"`
}

// MarshalState builds the on-disk state representation of the engine.
func (e *Engine) MarshalState() StateFile {
	e.mu.Lock()
	defer e.mu.Unlock()
	sf := StateFile{Version: StateVersion}
	for _, r := range e.rules {
		insts := e.state[r.name]
		if len(insts) == 0 {
			continue
		}
		rs := RuleState{Rule: r.name, LastEval: e.lastEval[r.name]}
		for _, in := range insts {
			rs.Alerts = append(rs.Alerts, AlertStateRec{
				Labels:   cloneLabels(in.labels),
				ActiveAt: in.activeAt,
				State:    in.state.String(),
			})
		}
		sf.Rules = append(sf.Rules, rs)
	}
	return sf
}

// SaveState writes the engine state to path atomically (write temp, rename).
// The written file carries StateVersion.
func (e *Engine) SaveState(path string) error {
	sf := e.MarshalState()
	data, err := json.MarshalIndent(sf, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".alertstate-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

// ErrStateVersion reports a state file written by a newer engine. It is
// returned from LoadState and the newer file is left untouched.
type ErrStateVersion struct {
	FileVersion      int
	SupportedVersion int
	Path             string
}

func (e *ErrStateVersion) Error() string {
	return fmt.Sprintf("state file %q has version %d, newer than supported version %d",
		e.Path, e.FileVersion, e.SupportedVersion)
}

// LoadState reads a state file into the engine. Restored pending windows are
// reconciled against the restart-grace rule at the first Evaluate call (see
// applyRestartGrace), using the actual first evaluation instant:
//
//   - if firstEval - lastEval <= RestartGrace, the stored activeAt is kept;
//   - otherwise every still-pending window is re-armed (activeAt =
//     firstEval); alerts that were already firing keep their state.
//
// A file with a version greater than StateVersion is rejected with an
// *ErrStateVersion and the file is not modified. Any other read or parse
// failure starts from empty state and increments the corrupt-state metric.
// Rules present in the file but not in the current config are ignored;
// alerts whose labels no longer match the rule are ignored.
func (e *Engine) LoadState(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		e.mu.Lock()
		e.metrics.StateLoadCorrupt++
		e.mu.Unlock()
		return nil
	}

	var sf StateFile
	if err := json.Unmarshal(data, &sf); err != nil {
		e.mu.Lock()
		e.metrics.StateLoadCorrupt++
		e.mu.Unlock()
		return nil
	}
	if sf.Version > StateVersion {
		e.mu.Lock()
		e.metrics.StateLoadVersionRejected++
		e.mu.Unlock()
		return &ErrStateVersion{FileVersion: sf.Version, SupportedVersion: StateVersion, Path: path}
	}
	if sf.Version <= 0 {
		e.mu.Lock()
		e.metrics.StateLoadCorrupt++
		e.mu.Unlock()
		return nil
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	for _, rs := range sf.Rules {
		r := e.ruleIdx[rs.Rule]
		if r == nil {
			continue // rule no longer configured
		}
		if len(rs.Alerts) == 0 {
			continue
		}
		insts := e.state[r.name]
		if insts == nil {
			insts = map[string]*instance{}
			e.state[r.name] = insts
		}
		for _, ar := range rs.Alerts {
			labels := cloneLabels(ar.Labels)
			seriesLabels, ok := r.seriesLabelsFromAlert(labels)
			if !ok {
				continue // identity does not belong to this rule's space
			}
			st := StatePending
			if ar.State == StateFiring.String() {
				st = StateFiring
			}
			key := instanceKey(labels)
			insts[key] = &instance{
				rule:         r,
				seriesLabels: seriesLabels,
				labels:       labels,
				state:        st,
				activeAt:     ar.ActiveAt,
				// Value is not persisted; it is refreshed on the next
				// successful evaluation.
			}
		}
		e.lastEval[r.name] = rs.LastEval
	}
	e.restoredPending = true
	return nil
}

// applyRestartGrace applies the restart-grace rule at the first evaluation
// after LoadState. For each rule it compares the first evaluation instant
// with the last persisted evaluation time:
//
//   - if the gap is within RestartGrace, stored activeAt values are kept;
//   - otherwise every still-pending window is re-armed (activeAt = at).
//     Alerts that were already firing keep their state, since they satisfied
//     their duration before the outage.
func (e *Engine) applyRestartGrace(at int64) {
	for _, r := range e.rules {
		insts := e.state[r.name]
		if len(insts) == 0 {
			continue
		}
		last, ok := e.lastEval[r.name]
		if !ok {
			continue
		}
		if at-last <= int64(RestartGrace.Seconds()) {
			continue
		}
		for _, in := range insts {
			if in.state == StatePending {
				in.activeAt = at
			}
		}
	}
}

// ReloadRules replaces the rule set at runtime. Rules whose expression
// source and duration are unchanged keep their alert state; a rule whose
// expression changed has its state cleared; removed rules lose their state.
// Parse errors leave the current rule set entirely in place and return the
// error (with rule name and position).
func (e *Engine) ReloadRules(cfg Config) error {
	cc, err := compileConfig(cfg)
	if err != nil {
		// A reload is all-or-nothing: keep the running rule set untouched.
		return err
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	oldIdx := e.ruleIdx
	newState := map[string]map[string]*instance{}
	for _, r := range cc.rules {
		if old, ok := oldIdx[r.name]; ok && old.exprSrc == r.exprSrc && old.duration == r.duration {
			newState[r.name] = e.state[r.name]
		} else {
			newState[r.name] = map[string]*instance{}
		}
	}

	e.rules = cc.rules
	e.inh = cc.inhibits
	e.ruleIdx = map[string]*compiledRule{}
	for _, r := range cc.rules {
		e.ruleIdx[r.name] = r
	}
	e.state = newState
	// Keep only notification baselines whose group belongs to a rule that
	// survived unchanged; a changed rule's alerts and any removed rule's
	// groups must not be treated as previously reported.
	kept := map[string]*sentGroup{}
	for gk, sg := range e.lastNotified {
		if sg == nil || sg.name == "" {
			continue
		}
		if _, ok := newState[sg.name]; ok {
			if old, ok := oldIdx[sg.name]; ok && old.exprSrc == e.ruleIdx[sg.name].exprSrc {
				kept[gk] = sg
			}
		}
	}
	e.lastNotified = kept
	return nil
}
