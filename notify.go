package alertrule

import "sort"

// Recovery describes an alert that was reported as a trigger in a group's
// previous notification but is no longer a visible trigger.
type Recovery struct {
	// Alert is the alert as it was last seen firing (labels and value
	// preserved from the previous notification).
	Alert Alert
	// Reason is "resolved" when the condition stopped holding or the data
	// vanished, or "inhibited" when the alert is still firing but is
	// suppressed by an inhibition rule.
	Reason string
}

const (
	// ReasonResolved marks a recovery caused by the condition clearing or
	// the series disappearing.
	ReasonResolved = "resolved"
	// ReasonInhibited marks a recovery caused by inhibition.
	ReasonInhibited = "inhibited"
)

// Notification is one group's notification for an evaluation cycle. At most
// one is produced per group per cycle, and only when the group's visible
// (uninhibited) firing set differs from the set reported in its previous
// notification (or when there are recoveries to report).
type Notification struct {
	// GroupKey identifies the group internally.
	GroupKey string
	// Group is the configured group name (or the rule name if unset).
	Group string
	// GroupLabels are the group-by label values that define the group.
	GroupLabels map[string]string
	// Triggers is the full set of alerts currently firing and not
	// inhibited in this group.
	Triggers []Alert
	// Recoveries are alerts that were triggers in the previous
	// notification for this group and are no longer triggers now.
	Recoveries []Recovery
}

// alertIdentity is the unique identity of an alert instance: the rule name
// plus the canonical label set.
func alertIdentity(rule string, labels map[string]string) string {
	return rule + "\x00" + labelKey(labels)
}

// groupData is the per-group assembly state for one cycle.
type groupData struct {
	key        string
	name       string // the rule that owns the group
	labels     map[string]string
	visible    map[string]Alert // uninhibited firing alerts, by identity
	suppressed map[string]Alert // inhibited firing alerts, by identity
}

// groupOf computes an alert's notification group. Grouping is by the rule's
// GroupBy label values; each rule forms its own grouping space, so groups
// from different rules are never merged even if their label values coincide.
func groupOf(r *compiledRule, labels map[string]string) (key string, gl map[string]string, name string) {
	gl = make(map[string]string, len(r.groupBy))
	for _, n := range r.groupBy {
		if v, ok := labels[n]; ok {
			gl[n] = v
		}
	}
	return r.name + "\x00" + labelKey(gl), gl, r.name
}

func sortAlerts(in []Alert) {
	sort.Slice(in, func(i, j int) bool {
		if in[i].Rule != in[j].Rule {
			return in[i].Rule < in[j].Rule
		}
		return labelKey(in[i].Labels) < labelKey(in[j].Labels)
	})
}

func sortRecoveries(in []Recovery) {
	sort.Slice(in, func(i, j int) bool {
		if in[i].Alert.Rule != in[j].Alert.Rule {
			return in[i].Alert.Rule < in[j].Alert.Rule
		}
		return labelKey(in[i].Alert.Labels) < labelKey(in[j].Alert.Labels)
	})
}

// emitNotifications computes this cycle's per-group notifications and records
// the trigger sets that were reported.
//
// A notification is produced for a group only when its visible (uninhibited)
// firing set differs from the set that group last reported, or when a
// previously reported trigger has become a recovery. Both effects of
// inhibition are handled here:
//
//   - a new firing alert that is inhibited is absent from Triggers, so it
//     never appears as a trigger;
//   - an alert that was reported as a trigger and is now inhibited appears
//     in Recoveries with reason "inhibited" and is dropped from the group's
//     reported set, so that if inhibition later lifts while it still fires
//     it re-enters as a fresh trigger.
func (e *Engine) emitNotifications(firing []Alert, suppressed map[string]struct{}) []Notification {
	groups := map[string]*groupData{}
	for _, a := range firing {
		r := e.ruleIdx[a.Rule]
		if r == nil {
			continue
		}
		gk, gl, gname := groupOf(r, a.Labels)
		g := groups[gk]
		if g == nil {
			g = &groupData{
				key:        gk,
				name:       gname,
				labels:     gl,
				visible:    map[string]Alert{},
				suppressed: map[string]Alert{},
			}
			groups[gk] = g
		}
		id := alertIdentity(a.Rule, a.Labels)
		if _, sup := suppressed[id]; sup {
			a.Reason = ReasonInhibited
			g.suppressed[id] = a
			continue
		}
		g.visible[id] = a
	}
	// Groups that were notified before but have no firing alert now still
	// need processing so their recoveries can be emitted. Reconstruct their
	// name and labels from the stored record.
	for gk, prev := range e.lastNotified {
		if _, ok := groups[gk]; !ok {
			groups[gk] = &groupData{
				key:        gk,
				name:       prev.name,
				labels:     cloneLabels(prev.labels),
				visible:    map[string]Alert{},
				suppressed: map[string]Alert{},
			}
		}
	}

	keys := make([]string, 0, len(groups))
	for gk := range groups {
		keys = append(keys, gk)
	}
	sort.Strings(keys)

	newLast := map[string]*sentGroup{}
	var out []Notification

	for _, gk := range keys {
		g := groups[gk]
		var prevAlerts map[string]Alert
		var prevName string
		var prevLabels map[string]string
		if sg := e.lastNotified[gk]; sg != nil {
			prevAlerts = sg.alerts
			prevName = sg.name
			prevLabels = sg.labels
		}

		triggers := make([]Alert, 0, len(g.visible))
		current := make(map[string]Alert, len(g.visible))
		for id, a := range g.visible {
			triggers = append(triggers, a)
			current[id] = a
		}
		sortAlerts(triggers)

		var recoveries []Recovery
		for id, prevAlert := range prevAlerts {
			if _, still := current[id]; still {
				continue
			}
			if sup, ok := g.suppressed[id]; ok {
				recoveries = append(recoveries, Recovery{Alert: sup, Reason: ReasonInhibited})
			} else {
				recoveries = append(recoveries, Recovery{Alert: prevAlert, Reason: ReasonResolved})
			}
		}
		sortRecoveries(recoveries)

		changed := !sameAlertSet(prevAlerts, current)
		if changed || len(recoveries) > 0 {
			groupName := g.name
			groupLabels := g.labels
			if groupName == "" {
				groupName = prevName
			}
			if groupLabels == nil {
				groupLabels = prevLabels
			}
			out = append(out, Notification{
				GroupKey:    gk,
				Group:       groupName,
				GroupLabels: groupLabels,
				Triggers:    triggers,
				Recoveries:  recoveries,
			})
		}
		newLast[gk] = &sentGroup{name: g.name, labels: g.labels, alerts: current}
		if len(current) == 0 {
			// Nothing is firing in this group any more; drop the baseline so
			// it cannot grow without bound and so a later firing alert is
			// treated as a fresh trigger.
			delete(newLast, gk)
		}
	}

	e.lastNotified = newLast
	return out
}

func sameAlertSet(a, b map[string]Alert) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if _, ok := b[k]; !ok {
			return false
		}
	}
	return true
}
