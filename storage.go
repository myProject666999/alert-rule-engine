package alertrule

import "sync"

// Storage supplies the engine with the current series at an evaluation
// instant. The engine queries it once per rule per cycle; if a query returns
// an error that rule's state is left untouched for the cycle.
//
// The engine never caches or mutates Storage state, never sleeps, and never
// starts goroutines. Time is whatever the caller passes to Evaluate.
type Storage interface {
	// List returns all series visible at the given time (Unix seconds) along
	// with their current value. A returned error is treated as "no data for
	// this rule this cycle" and increments the storage-error counter.
	List(at int64) ([]Series, error)
}

// InMemoryStore is a trivial Storage backed by a caller-supplied slice. It is
// intended for examples and tests; production code supplies its own Storage.
type InMemoryStore struct {
	mu     sync.Mutex
	series []Series
	err    error
}

// NewInMemoryStore returns an empty store.
func NewInMemoryStore() *InMemoryStore { return &InMemoryStore{} }

// Set replaces the current series. The slice is copied.
func (s *InMemoryStore) Set(series []Series) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.series = append([]Series(nil), series...)
}

// SetError makes every subsequent List return err until cleared with SetError(nil).
func (s *InMemoryStore) SetError(err error) {
	s.mu.Lock()
	s.err = err
	s.mu.Unlock()
}

// List implements Storage.
func (s *InMemoryStore) List(int64) ([]Series, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return nil, s.err
	}
	return append([]Series(nil), s.series...), nil
}
