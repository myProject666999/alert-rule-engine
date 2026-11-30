package alertrule

import (
	"testing"
	"time"
)

// mkSeries builds a queue_depth series.
func qd(labels map[string]string, v float64) Series {
	l := map[string]string{"__name__": "queue_depth"}
	for k, val := range labels {
		l[k] = val
	}
	return Series{Labels: l, Value: v}
}

func TestGroupingOneNotificationPerGroup(t *testing.T) {
	store := NewInMemoryStore()
	cfg := Config{Rules: []Rule{{
		Name:     "Backlog",
		Expr:     `queue_depth > 100`,
		Duration: 0,
		GroupBy:  []string{"job"},
	}}}
	e := mustEngine(t, cfg, store)

	store.Set([]Series{
		qd(map[string]string{"job": "a"}, 150),
		qd(map[string]string{"job": "b"}, 200),
	})
	res := e.Evaluate(0)
	// Two groups, one notification each, each with one trigger.
	if len(res.Notifications) != 2 {
		t.Fatalf("want 2 notifications, got %d: %+v", len(res.Notifications), res.Notifications)
	}
	for _, n := range res.Notifications {
		if len(n.Triggers) != 1 || len(n.Recoveries) != 0 {
			t.Fatalf("each group should have 1 trigger, 0 recovery: %+v", n)
		}
	}

	// No change -> no notification.
	res = e.Evaluate(15)
	if len(res.Notifications) != 0 {
		t.Fatalf("unchanged groups must not notify, got %+v", res.Notifications)
	}

	// job=a resolves; only group a notifies, with a recovery.
	store.Set([]Series{qd(map[string]string{"job": "b"}, 200)})
	res = e.Evaluate(30)
	if len(res.Notifications) != 1 {
		t.Fatalf("want 1 notification, got %+v", res.Notifications)
	}
	n := res.Notifications[0]
	if len(n.Triggers) != 0 || len(n.Recoveries) != 1 {
		t.Fatalf("want 0 triggers / 1 recovery, got %+v", n)
	}
	if n.Recoveries[0].Alert.Labels["job"] != "a" || n.Recoveries[0].Reason != ReasonResolved {
		t.Fatalf("wrong recovery: %+v", n.Recoveries[0])
	}
}

func TestGroupSetChangeTriggersNotification(t *testing.T) {
	store := NewInMemoryStore()
	cfg := Config{Rules: []Rule{{
		Name: "Backlog", Expr: `queue_depth > 100`, Duration: 0, GroupBy: []string{"job"},
	}}}
	e := mustEngine(t, cfg, store)

	store.Set([]Series{qd(map[string]string{"job": "a"}, 150)})
	e.Evaluate(0)

	// Add a second series to the same job group: trigger set changes.
	store.Set([]Series{
		qd(map[string]string{"job": "a", "instance": "i1"}, 150),
		qd(map[string]string{"job": "a", "instance": "i2"}, 150),
	})
	res := e.Evaluate(15)
	if len(res.Notifications) != 1 || len(res.Notifications[0].Triggers) != 2 {
		t.Fatalf("want 1 notification with 2 triggers, got %+v", res.Notifications)
	}
}

func TestInhibitionScenario(t *testing.T) {
	// NodeDown (node=n1, severity=critical) suppresses PodNotReady with
	// severity=warning on the same node; n2's PodNotReady is unaffected.
	store := NewInMemoryStore()
	cfg := Config{
		Rules: []Rule{
			{Name: "NodeDown", Expr: `node_down > 0`, Duration: 0},
			{Name: "PodNotReady", Expr: `pod_not_ready > 0`, Duration: 0},
		},
		Inhibitions: []InhibitRule{{
			Source: []Matcher{{Name: AlertNameLabel, Op: MatchEqual, Value: "NodeDown"}},
			Target: []Matcher{{Name: "severity", Op: MatchEqual, Value: "warning"}},
			Equal:  []string{"node"},
		}},
	}
	e := mustEngine(t, cfg, store)

	// PodNotReady alerts carry their own static labels for severity.
	// We encode severity/node via series labels.
	store.Set([]Series{
		{Labels: map[string]string{"__name__": "node_down", "node": "n1"}, Value: 1},
		{Labels: map[string]string{"__name__": "pod_not_ready", "node": "n1", "severity": "warning"}, Value: 1},
		{Labels: map[string]string{"__name__": "pod_not_ready", "node": "n2", "severity": "warning"}, Value: 1},
	})
	res := e.Evaluate(0)

	// Firing counts exclude the inhibited alert.
	if res.Firing["NodeDown"] != 1 {
		t.Fatalf("NodeDown should fire: %+v", res.Firing)
	}
	if res.Firing["PodNotReady"] != 1 {
		t.Fatalf("only n2 PodNotReady should be visible, got %+v", res.Firing)
	}
	if res.Suppressed != 1 {
		t.Fatalf("want 1 suppressed, got %d", res.Suppressed)
	}
	// Find the PodNotReady trigger that should remain.
	var triggeringNodes []string
	for _, n := range res.Notifications {
		for _, tr := range n.Triggers {
			if tr.Labels[AlertNameLabel] == "PodNotReady" {
				triggeringNodes = append(triggeringNodes, tr.Labels["node"])
			}
		}
	}
	if len(triggeringNodes) != 1 || triggeringNodes[0] != "n2" {
		t.Fatalf("want only n2 PodNotReady triggering, got %v", triggeringNodes)
	}
}

func TestInhibitionAbsoluteThenRecoveryAndRetrigger(t *testing.T) {
	store := NewInMemoryStore()
	cfg := Config{
		Rules: []Rule{
			{Name: "NodeDown", Expr: `node_down > 0`, Duration: 0},
			{Name: "PodNotReady", Expr: `pod_not_ready > 0`, Duration: 0},
		},
		Inhibitions: []InhibitRule{{
			Source: []Matcher{{Name: AlertNameLabel, Op: MatchEqual, Value: "NodeDown"}},
			Target: []Matcher{{Name: "severity", Op: MatchEqual, Value: "warning"}},
			Equal:  []string{"node"},
		}},
	}
	e := mustEngine(t, cfg, store)

	pod := Series{Labels: map[string]string{"__name__": "pod_not_ready", "node": "n1", "severity": "warning"}, Value: 1}
	node := Series{Labels: map[string]string{"__name__": "node_down", "node": "n1"}, Value: 1}

	// Cycle 1: only pod fires as trigger.
	store.Set([]Series{pod})
	e.Evaluate(0)

	// Cycle 2: node appears -> pod becomes inhibited => recovery with reason inhibited.
	store.Set([]Series{pod, node})
	res := e.Evaluate(15)
	foundInhibited := false
	for _, n := range res.Notifications {
		for _, r := range n.Recoveries {
			if r.Alert.Labels[AlertNameLabel] == "PodNotReady" && r.Reason == ReasonInhibited {
				foundInhibited = true
			}
		}
	}
	if !foundInhibited {
		t.Fatalf("pod should recover with reason inhibited, got %+v", res.Notifications)
	}

	// Cycle 3: node recovers, pod still firing -> pod re-enters as a fresh trigger.
	store.Set([]Series{pod})
	res = e.Evaluate(30)
	foundTrigger := false
	for _, n := range res.Notifications {
		for _, tr := range n.Triggers {
			if tr.Labels[AlertNameLabel] == "PodNotReady" {
				foundTrigger = true
			}
		}
	}
	if !foundTrigger {
		t.Fatalf("pod should re-trigger once inhibition lifts, got %+v", res.Notifications)
	}
}

func TestSelfInhibitionNeverSuppresses(t *testing.T) {
	store := NewInMemoryStore()
	cfg := Config{
		Rules: []Rule{{Name: "A", Expr: `x > 0`, Duration: 0}},
		Inhibitions: []InhibitRule{{
			// Both match the same alert -> it must not suppress itself.
			Source: []Matcher{{Name: AlertNameLabel, Op: MatchEqual, Value: "A"}},
			Target: []Matcher{{Name: AlertNameLabel, Op: MatchEqual, Value: "A"}},
			Equal:  []string{"node"},
		}},
	}
	e := mustEngine(t, cfg, store)
	store.Set([]Series{{Labels: map[string]string{"__name__": "x", "node": "n1"}, Value: 1}})
	res := e.Evaluate(0)
	if res.Firing["A"] != 1 || res.Suppressed != 0 {
		t.Fatalf("self must not inhibit: %+v", res)
	}
}

func TestEqualLabelMissingOnBothSides(t *testing.T) {
	// Missing on both = equal; missing on one side = not equal.
	if !equalLabelsMatch([]string{"node"}, map[string]string{}, map[string]string{}) {
		t.Fatal("missing on both should be equal")
	}
	if equalLabelsMatch([]string{"node"}, map[string]string{"node": "n1"}, map[string]string{}) {
		t.Fatal("missing on one side should not be equal")
	}
	if !equalLabelsMatch([]string{"node"}, map[string]string{"node": "n1"}, map[string]string{"node": "n1"}) {
		t.Fatal("equal values should match")
	}
}

func TestPendingCannotInhibit(t *testing.T) {
	store := NewInMemoryStore()
	cfg := Config{
		Rules: []Rule{
			{Name: "NodeDown", Expr: `node_down > 0`, Duration: 60 * time.Second},
			{Name: "PodNotReady", Expr: `pod_not_ready > 0`, Duration: 0},
		},
		Inhibitions: []InhibitRule{{
			Source: []Matcher{{Name: AlertNameLabel, Op: MatchEqual, Value: "NodeDown"}},
			Target: []Matcher{{Name: AlertNameLabel, Op: MatchEqual, Value: "PodNotReady"}},
			Equal:  []string{"node"},
		}},
	}
	e := mustEngine(t, cfg, store)
	store.Set([]Series{
		{Labels: map[string]string{"__name__": "node_down", "node": "n1"}, Value: 1},
		{Labels: map[string]string{"__name__": "pod_not_ready", "node": "n1"}, Value: 1},
	})
	res := e.Evaluate(0)
	// NodeDown is pending, so it cannot inhibit PodNotReady.
	if res.Suppressed != 0 {
		t.Fatalf("pending source must not inhibit, suppressed=%d", res.Suppressed)
	}
	if res.Firing["PodNotReady"] != 1 {
		t.Fatalf("PodNotReady should fire, got %+v", res.Firing)
	}
}
