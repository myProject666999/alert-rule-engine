package alertrule

// AlertState is the lifecycle state of a single alert instance.
type AlertState int

const (
	// StatePending means the expression currently holds but the duration
	// has not yet elapsed since activeAt.
	StatePending AlertState = iota + 1
	// StateFiring means the expression has continuously held for at least
	// the rule duration.
	StateFiring
)

func (s AlertState) String() string {
	switch s {
	case StatePending:
		return "pending"
	case StateFiring:
		return "firing"
	}
	return "unknown"
}

// Alert is a snapshot of one alert instance produced by the engine.
type Alert struct {
	// Rule is the name of the rule that produced the alert.
	Rule string
	// Labels is the alert's full label set, including alertname, the
	// alert's identity per rule.
	Labels map[string]string
	// State is pending or firing.
	State AlertState
	// ActiveAt is the evaluation time at which the series first appeared
	// in the result for the current run.
	ActiveAt int64
	// Value is the last aggregated value observed for this alert.
	Value float64
	// Reason explains a non-obvious state, e.g. "inhibited" for a firing
	// alert that has been suppressed. Empty otherwise.
	Reason string
}

// instanceKey identifies an alert instance within a rule by label set.
// Conceptually the key is (rule name, canonical label set), but callers
// always look instances up within a single rule's map.
func instanceKey(labels map[string]string) string { return labelKey(labels) }
