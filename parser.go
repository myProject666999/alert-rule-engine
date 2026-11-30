package alertrule

import (
	"fmt"
	"math"
	"strconv"
)

// AggOp identifies an aggregation function.
type AggOp string

const (
	AggSum   AggOp = "sum"
	AggAvg   AggOp = "avg"
	AggMax   AggOp = "max"
	AggMin   AggOp = "min"
	AggCount AggOp = "count"
)

func parseAggOp(s string) (AggOp, bool) {
	switch AggOp(s) {
	case AggSum, AggAvg, AggMax, AggMin, AggCount:
		return AggOp(s), true
	}
	return "", false
}

// CompareOp is a scalar comparison operator.
type CompareOp int

const (
	CmpGT CompareOp = iota + 1
	CmpGTE
	CmpLT
	CmpLTE
)

func (op CompareOp) String() string {
	switch op {
	case CmpGT:
		return ">"
	case CmpGTE:
		return ">="
	case CmpLT:
		return "<"
	case CmpLTE:
		return "<="
	}
	return "?"
}

func (op CompareOp) compare(v, threshold float64) bool {
	switch op {
	case CmpGT:
		return v > threshold
	case CmpGTE:
		return v >= threshold
	case CmpLT:
		return v < threshold
	case CmpLTE:
		return v <= threshold
	}
	return false
}

// selectorExpr is a bare matcher selection such as queue_depth{env=~"prod"}.
type selectorExpr struct {
	Matchers []Matcher
}

// aggExpr is an optional aggregation wrapping a selector. With an empty By
// it produces a single label-less series; with non-empty By it partitions
// the input by the listed labels.
type aggExpr struct {
	Op       AggOp
	By       []string
	Selector *selectorExpr
}

// Expr is the parsed form of a rule expression: an optional aggregation
// over a selector, compared against a numeric threshold. The comparison
// filters: only series whose aggregated value satisfies it appear in the
// result.
type Expr struct {
	Agg       *aggExpr
	Compare   CompareOp
	Threshold float64
}

type parser struct {
	lex  *lexer
	tok  token
	peek token
}

func (p *parser) advance() error {
	p.tok = p.peek
	next, err := p.lex.next()
	if err != nil {
		return err
	}
	p.peek = next
	return nil
}

func (p *parser) expect(k tokenKind, what string) error {
	if p.tok.kind != k {
		return fmt.Errorf("at position %d: expected %s, found %s", p.tok.pos, what, p.tok.describe())
	}
	return p.advance()
}

func (p *parser) errorf(format string, args ...any) error {
	msg := fmt.Sprintf(format, args...)
	return fmt.Errorf("at position %d: %s", p.tok.pos, msg)
}

// parseExpr parses a complete rule expression. On error the rule name is
// attached by the caller (loadRules) so that the surfaced message carries
// both the rule name and the offending position.
func parseExpr(src string) (*Expr, error) {
	l := &lexer{src: src}
	p := &parser{lex: l}
	first, err := l.next()
	if err != nil {
		return nil, err
	}
	p.peek = first
	if err := p.advance(); err != nil {
		return nil, err
	}

	e := &Expr{}

	// Optional aggregation: an identifier naming an aggregation op that is
	// followed by '(' (or by a "by(...)" clause) begins an aggregation. An
	// identifier followed by '(' but not naming a known op is an unknown
	// aggregation (a bare metric selector never has '(' after it). Any other
	// leading identifier is a bare selector metric name.
	if p.tok.kind == tokIdent && p.peek.kind == tokLParen {
		op, ok := parseAggOp(p.tok.text)
		if !ok {
			return nil, p.errorf("unknown aggregation %q (want sum, avg, max, min or count)", p.tok.text)
		}
		agg, err := p.parseAggregation(op)
		if err != nil {
			return nil, err
		}
		e.Agg = agg
	} else if p.tok.kind == tokIdent && p.peek.kind == tokIdent && p.peek.text == "by" {
		op, ok := parseAggOp(p.tok.text)
		if !ok {
			return nil, p.errorf("unknown aggregation %q (want sum, avg, max, min or count)", p.tok.text)
		}
		agg, err := p.parseAggregation(op)
		if err != nil {
			return nil, err
		}
		e.Agg = agg
	} else {
		sel, err := p.parseSelector()
		if err != nil {
			return nil, err
		}
		e.Agg = &aggExpr{Selector: sel}
	}

	// Comparison.
	switch p.tok.kind {
	case tokGT:
		e.Compare = CmpGT
	case tokGTE:
		e.Compare = CmpGTE
	case tokLT:
		e.Compare = CmpLT
	case tokLTE:
		e.Compare = CmpLTE
	default:
		return nil, p.errorf("expected comparison operator (> >= < <=), found %s", p.tok.describe())
	}
	if err := p.advance(); err != nil {
		return nil, err
	}

	if p.tok.kind != tokNumber {
		return nil, p.errorf("expected numeric threshold, found %s", p.tok.describe())
	}
	th, err := strconv.ParseFloat(p.tok.text, 64)
	if err != nil || math.IsNaN(th) || math.IsInf(th, 0) {
		return nil, fmt.Errorf("at position %d: invalid threshold %q", p.tok.pos, p.tok.text)
	}
	e.Threshold = th
	if err := p.advance(); err != nil {
		return nil, err
	}

	if p.tok.kind != tokEOF {
		return nil, p.errorf("unexpected %s after expression", p.tok.describe())
	}
	return e, nil
}

func (p *parser) parseAggregation(op AggOp) (*aggExpr, error) {
	// current token is the aggregation name; next may be '(' or "by".
	if err := p.advance(); err != nil { // move past name
		return nil, err
	}
	agg := &aggExpr{Op: op}

	if p.tok.kind == tokIdent && p.tok.text == "by" {
		if err := p.advance(); err != nil {
			return nil, err
		}
		if err := p.expect(tokLParen, "'(' after 'by'"); err != nil {
			return nil, err
		}
		if p.tok.kind != tokIdent {
			return nil, p.errorf("expected label name in by-clause, found %s", p.tok.describe())
		}
		seen := map[string]bool{}
		for {
			if p.tok.kind != tokIdent {
				return nil, p.errorf("expected label name, found %s", p.tok.describe())
			}
			name := p.tok.text
			if seen[name] {
				return nil, p.errorf("duplicate label %q in by-clause", name)
			}
			seen[name] = true
			agg.By = append(agg.By, name)
			if err := p.advance(); err != nil {
				return nil, err
			}
			if p.tok.kind == tokComma {
				if err := p.advance(); err != nil {
					return nil, err
				}
				continue
			}
			break
		}
		if err := p.expect(tokRParen, "')' after by-clause"); err != nil {
			return nil, err
		}
	}

	if err := p.expect(tokLParen, "'(' after aggregation"); err != nil {
		return nil, err
	}

	sel, err := p.parseSelector()
	if err != nil {
		return nil, err
	}
	agg.Selector = sel

	if err := p.expect(tokRParen, "')' closing aggregation"); err != nil {
		return nil, err
	}
	return agg, nil
}

func (p *parser) parseSelector() (*selectorExpr, error) {
	sel := &selectorExpr{}

	if p.tok.kind == tokIdent {
		// Bare metric name is shorthand for a __name__ equality matcher.
		sel.Matchers = append(sel.Matchers, Matcher{
			Name: MetricNameLabel, Op: MatchEqual, Value: p.tok.text,
		})
		if err := p.advance(); err != nil {
			return nil, err
		}
	}

	if p.tok.kind != tokLBrace {
		if len(sel.Matchers) == 0 {
			return nil, p.errorf("expected selector, found %s", p.tok.describe())
		}
		return sel, nil
	}

	if err := p.advance(); err != nil { // consume '{'
		return nil, err
	}
	if p.tok.kind == tokRBrace {
		if err := p.advance(); err != nil {
			return nil, err
		}
		return sel, nil
	}
	for {
		if p.tok.kind != tokIdent {
			return nil, p.errorf("expected label name in selector, found %s", p.tok.describe())
		}
		name := p.tok.text
		if err := p.advance(); err != nil {
			return nil, err
		}
		var op MatchOp
		switch p.tok.kind {
		case tokEq:
			op = MatchEqual
		case tokNeq:
			op = MatchNotEqual
		case tokRegex:
			op = MatchRegexp
		case tokNotRe:
			op = MatchNotRegexp
		default:
			return nil, p.errorf("expected matcher operator (= != =~ !~) after label %q, found %s", name, p.tok.describe())
		}
		if err := p.advance(); err != nil {
			return nil, err
		}
		if p.tok.kind != tokString {
			return nil, p.errorf("expected string value for label %q, found %s", name, p.tok.describe())
		}
		val := p.tok.text
		pos := p.tok.pos
		m := Matcher{Name: name, Op: op, Value: val}
		if op == MatchRegexp || op == MatchNotRegexp {
			re, err := compileAnchored(val)
			if err != nil {
				return nil, fmt.Errorf("at position %d: invalid regex %q for label %q: %v", pos, val, name, err)
			}
			m.re = re
		}
		sel.Matchers = append(sel.Matchers, m)
		if err := p.advance(); err != nil {
			return nil, err
		}
		if p.tok.kind == tokComma {
			if err := p.advance(); err != nil {
				return nil, err
			}
			continue
		}
		break
	}
	if err := p.expect(tokRBrace, "'}' closing selector"); err != nil {
		return nil, err
	}
	return sel, nil
}
