package alertrule

import "regexp"

// compileAnchored compiles a matcher regular expression with whole-string
// semantics: it is equivalent to anchoring the pattern to the start and end
// of the input. Both anchors are applied and the pattern is wrapped in a
// single non-capturing group so that a top-level alternation such as
// `prod|stage` matches only the whole string ("prod" or "stage"), never a
// prefix of "preprod".
//
// An invalid pattern yields an error that carries neither the rule name nor
// a position; callers wrap it with the surrounding context.
func compileAnchored(pattern string) (*regexp.Regexp, error) {
	return regexp.Compile(`^(?:` + pattern + `)$`)
}

// Matcher describes a single label predicate. An empty Name makes the
// predicate match vacuously, which is useful for a synthetic matcher such as
// an inhibition rule's "must be firing" predicate.
type Matcher struct {
	Name  string
	Op    MatchOp
	Value string
	re    *regexp.Regexp
}

// MatchOp is a matcher operator. It supports the four required by the rule
// language: equality, inequality, anchored regex match and anchored regex
// non-match.
type MatchOp int

const (
	// MatchEqual is the `=` operator.
	MatchEqual MatchOp = iota + 1
	// MatchNotEqual is the `!=` operator.
	MatchNotEqual
	// MatchRegexp is the `=~` operator (whole string, anchored).
	MatchRegexp
	// MatchNotRegexp is the `!~` operator (whole string, anchored).
	MatchNotRegexp
)

func (op MatchOp) String() string {
	switch op {
	case MatchEqual:
		return "="
	case MatchNotEqual:
		return "!="
	case MatchRegexp:
		return "=~"
	case MatchNotRegexp:
		return "!~"
	}
	return "?"
}

// Match reports whether the label set satisfies the predicate. A missing
// label is treated as the empty string, so `env!="prod"` and `env=""` both
// match a series that carries no env label.
func (m Matcher) Match(labels map[string]string) bool {
	if m.Name == "" {
		return true
	}
	v := labels[m.Name]
	switch m.Op {
	case MatchEqual:
		return v == m.Value
	case MatchNotEqual:
		return v != m.Value
	case MatchRegexp:
		return m.re != nil && m.re.MatchString(v)
	case MatchNotRegexp:
		return m.re == nil || !m.re.MatchString(v)
	}
	return false
}

// MatchAll reports whether every matcher matches the label set.
func MatchAll(matchers []Matcher, labels map[string]string) bool {
	for _, m := range matchers {
		if !m.Match(labels) {
			return false
		}
	}
	return true
}
