package alertrule

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// helper: build a rule that matches queue_depth with an optional aggregation.
func mustEngine(t *testing.T, cfg Config, st Storage) *Engine {
	t.Helper()
	e, err := NewEngine(cfg, st, WithLogger(nil))
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	return e
}

// specSeries drives the exact ramp described in the task:
// 0,15,30,45,60,75,90,105,120 seconds -> 120,130,140,90,110,nil,130,140,150
// with a threshold > 100 and Duration 30s. Expected:
// 30s fire, 45s resolve, 60s pending, 75s cleared (no data), 90s pending,
// 120s fire.
func TestSpecTimeline30sDuration(t *testing.T) {
	steps := []struct {
		sec int64
		val float64
		ok  bool
	}{
		{0, 120, true},
		{15, 130, true},
		{30, 140, true},
		{45, 90, true},
		{60, 110, true},
		{75, 0, false}, // no data
		{90, 130, true},
		{105, 140, true},
		{120, 150, true},
	}

	store := NewInMemoryStore()
	cfg := Config{Rules: []Rule{{
		Name:     "QueueBacklog",
		Expr:     `queue_depth{} > 100`,
		Duration: 30 * time.Second,
	}}}
	e := mustEngine(t, cfg, store)

	wantState := map[int64]AlertState{
		0:   StatePending,
		15:  StatePending,
		30:  StateFiring,
		45:  0, // cleared
		60:  StatePending,
		75:  0, // cleared due to no data
		90:  StatePending,
		105: StatePending,
		120: StateFiring,
	}

	for _, s := range steps {
		if s.ok {
			store.Set([]Series{{Labels: map[string]string{"__name__": "queue_depth"}, Value: s.val}})
		} else {
			store.Set(nil)
		}
		e.Evaluate(s.sec)
		alerts := e.Alerts("QueueBacklog")
		want := wantState[s.sec]
		if want == 0 {
			if len(alerts) != 0 {
				t.Fatalf("at %ds: want no alert, got %+v", s.sec, alerts)
			}
			continue
		}
		if len(alerts) != 1 {
			t.Fatalf("at %ds: want 1 alert, got %d", s.sec, len(alerts))
		}
		if alerts[0].State != want {
			t.Fatalf("at %ds: want state %v, got %v", s.sec, want, alerts[0].State)
		}
	}
}

// TestDurationZeroFiresImmediately covers the boundary at-first-appearance.
func TestDurationZeroFiresImmediately(t *testing.T) {
	store := NewInMemoryStore()
	store.Set([]Series{{Labels: map[string]string{"__name__": "x"}, Value: 5}})
	e := mustEngine(t, Config{Rules: []Rule{{Name: "R", Expr: `x > 1`, Duration: 0}}}, store)
	res := e.Evaluate(0)
	if res.Firing["R"] != 1 {
		t.Fatalf("want immediate firing, got %+v", res)
	}
}

// TestActiveAtZeroFiresAt30 verifies the exact "difference decided" case:
// activeAt=0 fires at the 30s evaluation, not 15 or 45.
func TestActiveAtZeroFiresAt30(t *testing.T) {
	store := NewInMemoryStore()
	store.Set([]Series{{Labels: map[string]string{"__name__": "x"}, Value: 5}})
	e := mustEngine(t, Config{Rules: []Rule{{Name: "R", Expr: `x > 1`, Duration: 30 * time.Second}}}, store)

	e.Evaluate(0) // pending, activeAt=0
	if got := e.Alerts("R"); len(got) != 1 || got[0].State != StatePending || got[0].ActiveAt != 0 {
		t.Fatalf("after 0s: %+v", got)
	}
	e.Evaluate(15) // still pending: 15-0 < 30
	if got := e.Alerts("R"); got[0].State != StatePending {
		t.Fatalf("at 15s should be pending, got %v", got[0].State)
	}
	e.Evaluate(30) // 30-0 >= 30 -> firing
	if got := e.Alerts("R"); got[0].State != StateFiring {
		t.Fatalf("at 30s should fire, got %v", got[0].State)
	}
}

// TestReappearanceRestartsTimer: a series that drops out and comes back
// restarts its window even if the total elapsed time would have exceeded the
// duration.
func TestReappearanceRestartsTimer(t *testing.T) {
	store := NewInMemoryStore()
	cfg := Config{Rules: []Rule{{Name: "R", Expr: `x > 1`, Duration: 30 * time.Second}}}
	e := mustEngine(t, cfg, store)
	on := []Series{{Labels: map[string]string{"__name__": "x"}, Value: 5}}

	store.Set(on)
	e.Evaluate(0) // pending, activeAt 0
	store.Set(nil)
	e.Evaluate(15) // gone -> cleared
	store.Set(on)
	e.Evaluate(30) // reappears -> pending activeAt 30
	if got := e.Alerts("R"); len(got) != 1 || got[0].ActiveAt != 30 || got[0].State != StatePending {
		t.Fatalf("reappearance should restart at 30: %+v", got)
	}
	e.Evaluate(45)
	if got := e.Alerts("R"); got[0].State != StatePending {
		t.Fatalf("must not fire at 45 (only 15s since reappearance): %+v", got)
	}
	e.Evaluate(60)
	if got := e.Alerts("R"); got[0].State != StateFiring {
		t.Fatalf("should fire at 60: %+v", got)
	}
}

// TestLabelMergePrecedence: alert labels are series labels + rule labels +
// alertname, with rule labels winning on conflict and alertname defaulting
// to the rule name.
func TestLabelMergePrecedence(t *testing.T) {
	store := NewInMemoryStore()
	cfg := Config{Rules: []Rule{{
		Name: "R",
		Expr: `x > 0`,
		Labels: map[string]string{
			"severity":  "critical",   // overrides series value
			"team":      "infra",      // added
			"alertname": "CustomName", // overrides the default alert name
		},
	}}}
	e := mustEngine(t, cfg, store)
	store.Set([]Series{{Labels: map[string]string{"__name__": "x", "severity": "warning", "node": "n1"}, Value: 1}})
	e.Evaluate(0)
	got := e.Alerts("R")
	if len(got) != 1 {
		t.Fatal("expected one alert")
	}
	l := got[0].Labels
	if l["severity"] != "critical" {
		t.Errorf("rule label should win over series: %v", l)
	}
	if l["team"] != "infra" || l["node"] != "n1" {
		t.Errorf("merged labels wrong: %v", l)
	}
	if l[AlertNameLabel] != "CustomName" {
		t.Errorf("alertname should come from rule labels: %v", l)
	}
}

// TestPartialRuleLoad: one broken rule is reported but valid siblings still
// load and evaluate. The error carries the broken rule's name and position.
func TestPartialRuleLoad(t *testing.T) {
	store := NewInMemoryStore()
	cfg := Config{Rules: []Rule{
		{Name: "Good", Expr: `x > 1`, Duration: 0},
		{Name: "Bad", Expr: `y{env=~"["} > 1`, Duration: 0},
		{Name: "AlsoGood", Expr: `z > 1`, Duration: 0},
	}}
	e, err := NewEngine(cfg, store, WithLogger(nil))
	if err == nil {
		t.Fatal("expected an error for the bad rule")
	}
	if !strings.Contains(err.Error(), "Bad") || !strings.Contains(err.Error(), "position") {
		t.Fatalf("error should name Bad and a position: %v", err)
	}
	var rerrs RuleErrors
	if !errors.As(err, &rerrs) || len(rerrs) != 1 {
		t.Fatalf("want RuleErrors with 1 entry, got %T %v", err, err)
	}

	store.Set([]Series{
		{Labels: map[string]string{"__name__": "x"}, Value: 5},
		{Labels: map[string]string{"__name__": "z"}, Value: 5},
	})
	e.Evaluate(0)
	if len(e.Alerts("Good")) != 1 || len(e.Alerts("AlsoGood")) != 1 {
		t.Fatalf("valid rules should load and evaluate: %v", e.Alerts(""))
	}
	if len(e.Alerts("Bad")) != 0 {
		t.Fatal("bad rule must not be loaded")
	}
}
