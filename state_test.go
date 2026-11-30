package alertrule

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeState(t *testing.T, path string, sf StateFile) {
	t.Helper()
	data, err := json.MarshalIndent(sf, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func basicCfg() Config {
	return Config{Rules: []Rule{{
		Name: "R", Expr: `queue_depth > 100`, Duration: 30 * time.Second,
	}}}
}

// buildStateAt constructs a state with one pending alert activeAt=90,
// lastEval=105, lasting 30s.
func buildStateAt() StateFile {
	return StateFile{Version: StateVersion, Rules: []RuleState{{
		Rule:     "R",
		LastEval: 105,
		Alerts: []AlertStateRec{{
			Labels:   map[string]string{"__name__": "queue_depth", "alertname": "R"},
			ActiveAt: 90,
			State:    "pending",
		}},
	}}}
}

// TestRestartGraceWithinWindowFiresImmediately: lastEval=105, activeAt=90,
// resume at 120 (<300s), still holding -> fires immediately.
func TestRestartGraceWithinWindowFiresImmediately(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	writeState(t, path, buildStateAt())

	store := NewInMemoryStore()
	e := mustEngine(t, basicCfg(), store)
	if err := e.LoadState(path); err != nil {
		t.Fatal(err)
	}
	store.Set([]Series{qd(map[string]string{}, 150)})
	e.Evaluate(120)
	got := e.Alerts("R")
	if len(got) != 1 || got[0].State != StateFiring {
		t.Fatalf("within grace, activeAt=90 should fire at 120: %+v", got)
	}
	if got[0].ActiveAt != 90 {
		t.Fatalf("activeAt should be preserved (90), got %d", got[0].ActiveAt)
	}
}

// TestRestartGraceExpiredResetsPending: resume at 500 (>300s) -> activeAt
// reset to 500, fires at 530.
func TestRestartGraceExpiredResetsPending(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	writeState(t, path, buildStateAt())

	store := NewInMemoryStore()
	e := mustEngine(t, basicCfg(), store)
	if err := e.LoadState(path); err != nil {
		t.Fatal(err)
	}
	store.Set([]Series{qd(map[string]string{}, 150)})
	e.Evaluate(500) // re-armed at 500, still pending
	if got := e.Alerts("R"); len(got) != 1 || got[0].State != StatePending || got[0].ActiveAt != 500 {
		t.Fatalf("grace expiry should reset activeAt to 500 pending: %+v", got)
	}
	e.Evaluate(515)
	if got := e.Alerts("R"); got[0].State != StatePending {
		t.Fatalf("should still be pending at 515: %+v", got)
	}
	e.Evaluate(530)
	if got := e.Alerts("R"); got[0].State != StateFiring {
		t.Fatalf("should fire at 530: %+v", got)
	}
}

func TestSaveLoadRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")

	store := NewInMemoryStore()
	e := mustEngine(t, basicCfg(), store)
	store.Set([]Series{qd(map[string]string{}, 150)})
	e.Evaluate(0) // pending activeAt=0
	if err := e.SaveState(path); err != nil {
		t.Fatal(err)
	}

	store2 := NewInMemoryStore()
	e2 := mustEngine(t, basicCfg(), store2)
	if err := e2.LoadState(path); err != nil {
		t.Fatal(err)
	}
	store2.Set([]Series{qd(map[string]string{}, 150)})
	e2.Evaluate(15)
	if got := e2.Alerts("R"); len(got) != 1 || got[0].ActiveAt != 0 {
		t.Fatalf("round trip should preserve activeAt=0: %+v", got)
	}
}

func TestNewerVersionRejectedNotOverwritten(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	sf := buildStateAt()
	sf.Version = StateVersion + 1
	writeState(t, path, sf)
	before, _ := os.ReadFile(path)

	e := mustEngine(t, basicCfg(), NewInMemoryStore())
	err := e.LoadState(path)
	var verr *ErrStateVersion
	if !errors.As(err, &verr) {
		t.Fatalf("want *ErrStateVersion, got %v", err)
	}
	after, _ := os.ReadFile(path)
	if string(before) != string(after) {
		t.Fatal("newer state file must not be overwritten")
	}
	if e.Metrics().StateLoadVersionRejected != 1 {
		t.Fatal("version-rejected metric not incremented")
	}
}

func TestCorruptStateStartsEmptyAndCounts(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	if err := os.WriteFile(path, []byte("{not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	e := mustEngine(t, basicCfg(), NewInMemoryStore())
	if err := e.LoadState(path); err != nil {
		t.Fatalf("corrupt state should not error, got %v", err)
	}
	if e.Metrics().StateLoadCorrupt != 1 {
		t.Fatal("corrupt-state metric not incremented")
	}
	if len(e.Alerts("")) != 0 {
		t.Fatal("corrupt state should start empty")
	}
}

func TestReloadKeepsUnchangedClearsChanged(t *testing.T) {
	store := NewInMemoryStore()
	cfg := Config{Rules: []Rule{
		{Name: "Keep", Expr: `x > 1`, Duration: 30 * time.Second},
		{Name: "Change", Expr: `y > 1`, Duration: 30 * time.Second},
	}}
	e := mustEngine(t, cfg, store)
	store.Set([]Series{
		{Labels: map[string]string{"__name__": "x"}, Value: 5},
		{Labels: map[string]string{"__name__": "y"}, Value: 5},
	})
	e.Evaluate(0)
	if len(e.Alerts("Keep")) != 1 || len(e.Alerts("Change")) != 1 {
		t.Fatal("setup: both should be tracked")
	}

	newCfg := Config{Rules: []Rule{
		{Name: "Keep", Expr: `x > 1`, Duration: 30 * time.Second},   // unchanged
		{Name: "Change", Expr: `y > 2`, Duration: 30 * time.Second}, // expr changed
	}}
	if err := e.ReloadRules(newCfg); err != nil {
		t.Fatal(err)
	}
	if len(e.Alerts("Keep")) != 1 {
		t.Fatal("unchanged rule should keep state")
	}
	if len(e.Alerts("Change")) != 0 {
		t.Fatal("changed-expression rule should clear state")
	}
}

func TestReloadBadConfigLeavesRulesIntact(t *testing.T) {
	store := NewInMemoryStore()
	cfg := Config{Rules: []Rule{{Name: "A", Expr: `x > 1`, Duration: 0}}}
	e := mustEngine(t, cfg, store)
	store.Set([]Series{{Labels: map[string]string{"__name__": "x"}, Value: 5}})
	e.Evaluate(0)

	bad := Config{Rules: []Rule{{Name: "A", Expr: `x > `, Duration: 0}}}
	if err := e.ReloadRules(bad); err == nil {
		t.Fatal("expected parse error")
	}
	if len(e.Alerts("A")) != 1 {
		t.Fatal("failed reload must leave existing rules intact")
	}
}

type errStore struct{ err error }

func (s errStore) List(int64) ([]Series, error) { return nil, s.err }

func TestStorageErrorPreservesStateAndCounts(t *testing.T) {
	store := NewInMemoryStore()
	cfg := Config{Rules: []Rule{
		{Name: "A", Expr: `x > 1`, Duration: 30 * time.Second},
		{Name: "B", Expr: `y > 1`, Duration: 0},
	}}
	es := &toggleStore{inner: store}
	e := mustEngine(t, cfg, es)

	store.Set([]Series{
		{Labels: map[string]string{"__name__": "x"}, Value: 5},
		{Labels: map[string]string{"__name__": "y"}, Value: 5},
	})
	e.Evaluate(0) // A pending at 0, B firing
	if got := e.Alerts("A"); len(got) != 1 || got[0].ActiveAt != 0 {
		t.Fatalf("setup A pending: %+v", got)
	}

	// Storage fails this cycle: A's pending activeAt must remain 0, not
	// be reset, and B must keep firing.
	es.err = errors.New("boom")
	res := e.Evaluate(30)
	if res.StorageErrors() != 2 {
		t.Fatalf("want 2 storage errors (both rules), got %d", res.StorageErrors())
	}
	if e.Metrics().StorageErrors != 2 {
		t.Fatalf("metric should be 2, got %d", e.Metrics().StorageErrors)
	}
	if got := e.Alerts("A"); len(got) != 1 || got[0].ActiveAt != 0 || got[0].State != StatePending {
		t.Fatalf("storage error must preserve A's state: %+v", got)
	}

	// Recover storage: A should now advance to firing at 45 because 45-0>=30.
	es.err = nil
	e.Evaluate(45)
	if got := e.Alerts("A"); got[0].State != StateFiring {
		t.Fatalf("A should fire after storage recovers: %+v", got)
	}
}

// toggleStore is an InMemoryStore whose List can be made to fail.
type toggleStore struct {
	inner *InMemoryStore
	err   error
}

func (s *toggleStore) List(at int64) ([]Series, error) {
	if s.err != nil {
		return nil, s.err
	}
	return s.inner.List(at)
}
