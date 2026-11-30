package alertrule

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

func evalOne(t *testing.T, expr string, series []Series) []resultSeries {
	t.Helper()
	e, err := parseExpr(expr)
	if err != nil {
		t.Fatalf("parse %q: %v", expr, err)
	}
	return evalExpr(e, series)
}

func mk(labels map[string]string, v float64) Series {
	l := map[string]string{"__name__": "queue_depth"}
	for k, val := range labels {
		l[k] = val
	}
	return Series{Labels: l, Value: v}
}

// TestAnchoredRegexFullString: env=~"prod" must not match preprod; the
// alternation must be grouped before anchoring.
func TestAnchoredRegexFullString(t *testing.T) {
	re, err := compileAnchored("prod")
	if err != nil {
		t.Fatal(err)
	}
	if re.MatchString("preprod") {
		t.Fatal("prod must not match preprod")
	}
	if !re.MatchString("prod") {
		t.Fatal("prod must match prod")
	}
	re2, _ := compileAnchored("prod|stage")
	if !re2.MatchString("prod") || !re2.MatchString("stage") {
		t.Fatal("prod|stage must match prod and stage")
	}
	if re2.MatchString("production") {
		t.Fatal("prod|stage must not match production")
	}
}

func TestRegexAlternationAndAggregation(t *testing.T) {
	series := []Series{
		mk(map[string]string{"job": "api", "env": "prod"}, 120),
		mk(map[string]string{"job": "api", "env": "stage"}, 140),
		mk(map[string]string{"job": "api", "env": "preprod"}, 9999),
	}
	got := evalOne(t, `avg by (job) (queue_depth{env=~"prod|stage"}) > 100`, series)
	if len(got) != 1 {
		t.Fatalf("want 1 result, got %d: %+v", len(got), got)
	}
	if got[0].Value != 130 { // (120+140)/2, preprod excluded
		t.Fatalf("want 130, got %v", got[0].Value)
	}
	if got[0].Labels["job"] != "api" {
		t.Fatalf("want job=api, got %+v", got[0].Labels)
	}
}

func TestMissingLabelsAreEmpty(t *testing.T) {
	// env!="prod" matches a series with no env; env="" matches it too.
	series := []Series{
		{Labels: map[string]string{"__name__": "queue_depth"}, Value: 1},
		mk(map[string]string{"env": "prod"}, 1),
	}
	got := evalOne(t, `count(queue_depth{env!="prod"}) > 0`, series)
	if len(got) != 1 || got[0].Value != 1 {
		t.Fatalf("env!=prod should match the label-less series: %+v", got)
	}
	got = evalOne(t, `count(queue_depth{env=""}) > 0`, series)
	if len(got) != 1 || got[0].Value != 1 {
		t.Fatalf(`env="" should match the label-less series: %+v`, got)
	}
}

func TestAggregationWithoutByYieldsEmptyLabelSet(t *testing.T) {
	series := []Series{mk(map[string]string{"job": "a"}, 50), mk(map[string]string{"job": "b"}, 70)}
	got := evalOne(t, `sum(queue_depth) > 100`, series)
	if len(got) != 1 {
		t.Fatalf("want 1, got %d", len(got))
	}
	if len(got[0].Labels) != 0 {
		t.Fatalf("aggregation without by must have empty labels, got %+v", got[0].Labels)
	}
	if got[0].Value != 120 {
		t.Fatalf("want sum 120, got %v", got[0].Value)
	}
}

func TestEmptyInputProducesNoSeries(t *testing.T) {
	// count over an empty set must NOT produce 0.
	got := evalOne(t, `count(queue_depth) > -1`, nil)
	if len(got) != 0 {
		t.Fatalf("empty input must produce no series, got %+v", got)
	}
	got = evalOne(t, `sum by (job) (queue_depth) > -1`, []Series{mk(map[string]string{"job": "x"}, 1)})
	if len(got) != 1 {
		t.Fatalf("want 1, got %+v", got)
	}
}

func TestComparisonFilters(t *testing.T) {
	series := []Series{
		mk(map[string]string{"job": "a"}, 50),
		mk(map[string]string{"job": "b"}, 150),
	}
	got := evalOne(t, `queue_depth > 100`, series)
	if len(got) != 1 || got[0].Labels["job"] != "b" {
		t.Fatalf("only job=b should pass, got %+v", got)
	}
}

func TestAggregationOps(t *testing.T) {
	series := []Series{
		mk(map[string]string{"job": "a"}, 10),
		mk(map[string]string{"job": "a"}, 20),
		mk(map[string]string{"job": "a"}, 30),
	}
	cases := []struct {
		expr string
		want float64
	}{
		{`sum(queue_depth) > -1`, 60},
		{`avg(queue_depth) > -1`, 20},
		{`max(queue_depth) > -1`, 30},
		{`min(queue_depth) > -1`, 10},
		{`count(queue_depth) > -1`, 3},
	}
	for _, c := range cases {
		got := evalOne(t, c.expr, series)
		if len(got) != 1 || got[0].Value != c.want {
			t.Errorf("%s: want %v, got %+v", c.expr, c.want, got)
		}
	}
}

func TestParseErrorsCarryRuleNameAndPosition(t *testing.T) {
	cases := []string{
		`sum(queue_depth > 1`,       // unclosed paren
		`queue_depth{env=~"["} > 1`, // bad regex
		`queue_depth{env} > 1`,      // missing operator
		`median(queue_depth) > 1`,   // unknown agg
		`queue_depth > abc`,         // non-numeric threshold
		`queue_depth`,               // missing comparison
	}
	for _, expr := range cases {
		_, err := NewEngine(Config{Rules: []Rule{{Name: "BadRule", Expr: expr}}}, NewInMemoryStore())
		if err == nil {
			t.Errorf("%q: expected error", expr)
			continue
		}
		if !strings.Contains(err.Error(), "BadRule") || !strings.Contains(err.Error(), "position") {
			t.Errorf("%q: error missing rule name or position: %v", expr, err)
		}
	}
}

func TestMultipleMatchersAndOperators(t *testing.T) {
	series := []Series{
		mk(map[string]string{"job": "a", "env": "prod", "region": "us"}, 500),
		mk(map[string]string{"job": "a", "env": "prod", "region": "eu"}, 500),
		mk(map[string]string{"job": "a", "env": "dev", "region": "us"}, 500),
	}
	got := evalOne(t, `queue_depth{env="prod", region!="eu"} > 100`, series)
	if len(got) != 1 || got[0].Labels["region"] != "us" {
		t.Fatalf("want only us/prod, got %+v", got)
	}
	got = evalOne(t, `queue_depth{env!~"prod|stage"} > 100`, series)
	if len(got) != 1 || got[0].Labels["env"] != "dev" {
		t.Fatalf("want only dev, got %+v", got)
	}
}

var _ = reflect.DeepEqual
var _ = time.Second
