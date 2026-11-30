package alertrule_test

import (
	"fmt"
	"time"

	alertrule "alert-rule-engine"
)

// Example shows the timeline from the README: a series that holds above the
// threshold for 30s fires at the 30s evaluation, not 45s.
func Example() {
	store := alertrule.NewInMemoryStore()
	e, err := alertrule.NewEngine(alertrule.Config{
		Rules: []alertrule.Rule{{
			Name:     "QueueBacklog",
			Expr:     `avg by (job) (queue_depth{env=~"prod|stage"}) > 100`,
			Duration: 30 * time.Second,
			GroupBy:  []string{"job"},
		}},
	}, store, alertrule.WithLogger(nil))
	if err != nil {
		fmt.Println("error:", err)
		return
	}

	store.Set([]alertrule.Series{{
		Labels: map[string]string{
			"__name__": "queue_depth", "job": "api", "env": "prod",
		},
		Value: 150,
	}})

	e.Evaluate(0)
	fmt.Println("t=0 :", stateOf(e, "QueueBacklog"))
	e.Evaluate(15)
	fmt.Println("t=15:", stateOf(e, "QueueBacklog"))
	e.Evaluate(30)
	fmt.Println("t=30:", stateOf(e, "QueueBacklog"))

	// Output:
	// t=0 : pending
	// t=15: pending
	// t=30: firing
}

func stateOf(e *alertrule.Engine, rule string) string {
	alerts := e.Alerts(rule)
	if len(alerts) == 0 {
		return "none"
	}
	return alerts[0].State.String()
}
