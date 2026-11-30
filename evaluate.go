package alertrule

import (
	"log/slog"
)

// Evaluate runs one evaluation cycle at the given instant (Unix seconds).
//
// Every rule is evaluated against Storage.List(at). For each rule whose
// storage query succeeds, the expression result is diffed against the
// rule's tracked instances:
//
//   - a series present in the result but untracked becomes pending with
//     activeAt = at;
//   - a tracked pending alert whose duration has elapsed
//     (at - activeAt >= duration) becomes firing;
//   - a series absent from the result (because its value no longer
//     satisfies the comparison or its data vanished) is cleared immediately,
//     including its activeAt, so a reappearance restarts the timer;
//   - if the storage query fails, the rule's state is left completely
//     untouched for the cycle and the storage-error counter is incremented.
//
// After all rules are evaluated, inhibition is applied to the firing set and
// per-group notifications are emitted. A rule whose series results are
// unchanged still updates values on tracked alerts; only state transitions
// and notification-set changes are observable.
func (e *Engine) Evaluate(at int64) CycleResult {
	e.mu.Lock()
	defer e.mu.Unlock()

	// If state was restored from disk, apply the restart-grace rule at the
	// first evaluation: a pending window whose gap from the last persisted
	// evaluation exceeds RestartGrace restarts because no data proves the
	// condition held while the engine was down.
	if e.restoredPending {
		e.applyRestartGrace(at)
		e.restoredPending = false
	}

	res := CycleResult{
		At:      at,
		Firing:  map[string]int{},
		Pending: map[string]int{},
	}

	// 1. Evaluate each rule and update per-rule instances.
	for _, r := range e.rules {
		if !e.evaluateRule(r, at) {
			res.StorageErrorCount++
		}
	}

	// 2. Gather the currently firing alerts for inhibition and notification.
	firing := e.collectFiring()

	// 3. Apply inhibition to the firing set.
	suppressed := e.applyInhibition(firing)
	res.Suppressed = len(suppressed)

	// 4. Count resulting states for the CycleResult.
	for _, a := range firing {
		if _, sup := suppressed[alertIdentity(a.Rule, a.Labels)]; sup {
			continue
		}
		res.Firing[a.Rule]++
	}
	for _, r := range e.rules {
		for _, in := range e.state[r.name] {
			if in.state == StatePending {
				res.Pending[r.name]++
			}
		}
	}

	// 5. Emit notifications per group.
	res.Notifications = e.emitNotifications(firing, suppressed)
	e.metrics.NotificationsSent += int64(len(res.Notifications))
	for _, n := range res.Notifications {
		// Log only the group and counts, never label values.
		e.log(slog.LevelInfo, "notification group",
			"group", n.Group,
			"triggers", len(n.Triggers),
			"recoveries", len(n.Recoveries))
	}

	return res
}

// evaluateRule evaluates a single rule and mutates its instances. It
// reports false if the storage query failed, in which case the rule's state
// was left untouched.
func (e *Engine) evaluateRule(r *compiledRule, at int64) bool {
	raw, err := e.storage.List(at)
	if err != nil {
		e.metrics.StorageErrors++
		e.log(slog.LevelWarn, "storage error; rule state preserved",
			"rule", r.name, "at", at, "error", err)
		return false
	}

	e.metrics.Evaluations++
	e.lastEval[r.name] = at

	results := evalExpr(r.expr, raw)
	// present is keyed by the merged alert labels (series labels + rule
	// labels + alertname), which is the alert's identity within the rule.
	present := make(map[string]*resultSeries, len(results))
	for i := range results {
		rs := &results[i]
		key := instanceKey(r.buildAlertLabels(rs.Labels))
		if _, dup := present[key]; dup {
			continue
		}
		present[key] = &resultSeries{Labels: rs.Labels, Value: rs.Value}
	}

	insts := e.state[r.name]
	if insts == nil {
		insts = map[string]*instance{}
		e.state[r.name] = insts
	}

	// Clear instances that disappeared from the result. State and activeAt
	// are dropped immediately, so reappearance restarts the window.
	for key, in := range insts {
		if _, ok := present[key]; !ok {
			e.recordTransition(r.name, in.state.String(), "cleared")
			delete(insts, key)
		}
	}

	// Advance present instances, creating new pending ones.
	for key, rs := range present {
		in, ok := insts[key]
		if !ok {
			in = &instance{
				rule:         r,
				seriesLabels: rs.Labels,
				labels:       r.buildAlertLabels(rs.Labels),
				state:        StatePending,
				activeAt:     at,
				value:        rs.Value,
			}
			insts[key] = in
			e.recordTransition(r.name, "none", StatePending.String())
			// duration 0 fires at once, since at-activeAt is 0.
		} else {
			in.value = rs.Value
		}
		if in.state == StatePending && at-in.activeAt >= int64(r.duration.Seconds()) {
			e.recordTransition(r.name, StatePending.String(), StateFiring.String())
			in.state = StateFiring
		}
	}
	return true
}

// collectFiring returns all firing instances as Alert snapshots.
func (e *Engine) collectFiring() []Alert {
	var out []Alert
	for _, r := range e.rules {
		for _, in := range e.state[r.name] {
			if in.state == StateFiring {
				out = append(out, in.snapshot())
			}
		}
	}
	return out
}

// applyInhibition returns the set of alert identities (rule+"\x00"+labelKey)
// that are suppressed. A firing alert suppresses another when it matches a
// rule's Source, the other matches Target, and every Equal label has the
// same value on both (missing on both counts equal). An alert never
// suppresses itself even if it matches both sides.
func (e *Engine) applyInhibition(firing []Alert) map[string]struct{} {
	suppressed := map[string]struct{}{}
	if len(e.inh) == 0 || len(firing) == 0 {
		return suppressed
	}
	ids := make([]string, len(firing))
	for i := range firing {
		ids[i] = alertIdentity(firing[i].Rule, firing[i].Labels)
	}

	for _, rule := range e.inh {
		var sources []int
		for i, a := range firing {
			if MatchAll(rule.source, a.Labels) {
				sources = append(sources, i)
			}
		}
		if len(sources) == 0 {
			continue
		}
		for ti, target := range firing {
			if !MatchAll(rule.target, target.Labels) {
				continue
			}
			for _, si := range sources {
				if ids[si] == ids[ti] {
					continue // never self-suppress
				}
				if equalLabelsMatch(rule.equal, firing[si].Labels, target.Labels) {
					suppressed[ids[ti]] = struct{}{}
					break
				}
			}
		}
	}
	return suppressed
}

// equalLabelsMatch checks that every named label has equal values on a and b.
// Missing on both sides is equal; missing on exactly one side is not.
func equalLabelsMatch(names []string, a, b map[string]string) bool {
	for _, name := range names {
		av, aok := a[name]
		bv, bok := b[name]
		if aok != bok {
			return false
		}
		if av != bv {
			return false
		}
	}
	return true
}
