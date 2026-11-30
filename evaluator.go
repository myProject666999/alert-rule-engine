package alertrule

import "math"

// Series is a single time series as seen by the engine at one evaluation
// instant. Storage implementations return their series with their labels and
// current value. A series whose value is NaN is treated as having no data
// and is ignored by evaluation.
type Series struct {
	Labels map[string]string
	Value  float64
}

// resultSeries is an expression result: a label set and the aggregated or
// raw value that satisfied the comparison.
type resultSeries struct {
	Labels map[string]string
	Value  float64
}

// evalExpr evaluates the parsed expression against the given series and
// returns only the series whose value satisfies the comparison. The
// comparison filters; rows that do not satisfy it are dropped.
func evalExpr(expr *Expr, in []Series) []resultSeries {
	agg := expr.Agg
	if agg == nil {
		return nil
	}

	groups := map[string]*groupState{}
	var order []string

	if agg.Op == "" {
		// Bare selector: each selected series is its own row.
		for _, s := range in {
			if math.IsNaN(s.Value) {
				continue
			}
			if !MatchAll(agg.Selector.Matchers, s.Labels) {
				continue
			}
			lbls := cloneLabels(s.Labels)
			key := labelKey(lbls)
			if g, ok := groups[key]; ok {
				// Duplicate label sets are indistinguishable to the rule;
				// keep the first to preserve stable identity.
				_ = g
				continue
			}
			groups[key] = &groupState{labels: lbls, count: 1, sum: s.Value, min: s.Value, max: s.Value, has: true}
			order = append(order, key)
		}
	} else {
		for _, s := range in {
			if math.IsNaN(s.Value) {
				continue
			}
			if !MatchAll(agg.Selector.Matchers, s.Labels) {
				continue
			}
			gl := make(map[string]string, len(agg.By))
			for _, name := range agg.By {
				gl[name] = s.Labels[name]
			}
			key := labelKey(gl)
			g, ok := groups[key]
			if !ok {
				g = &groupState{labels: gl, min: s.Value, max: s.Value}
				groups[key] = g
				order = append(order, key)
			}
			g.count++
			g.sum += s.Value
			if s.Value < g.min {
				g.min = s.Value
			}
			if s.Value > g.max {
				g.max = s.Value
			}
			g.has = true
		}
	}

	out := make([]resultSeries, 0, len(order))
	for _, key := range order {
		g := groups[key]
		if !g.has {
			continue
		}
		var v float64
		switch agg.Op {
		case AggSum:
			v = g.sum
		case AggAvg:
			v = g.sum / float64(g.count)
		case AggMax:
			v = g.max
		case AggMin:
			v = g.min
		case AggCount:
			v = float64(g.count)
		case "": // bare selector
			v = g.sum
		default:
			continue
		}
		if math.IsNaN(v) || math.IsInf(v, 0) {
			continue
		}
		if !expr.Compare.compare(v, expr.Threshold) {
			continue
		}
		out = append(out, resultSeries{Labels: g.labels, Value: v})
	}
	return out
}

type groupState struct {
	labels map[string]string
	count  int
	sum    float64
	min    float64
	max    float64
	has    bool
}
