package alertrule

import (
	"fmt"
	"strings"
)

type tokenKind int

const (
	tokEOF tokenKind = iota
	tokIdent
	tokString
	tokNumber
	tokLParen
	tokRParen
	tokLBrace
	tokRBrace
	tokComma
	tokEq    // =
	tokNeq   // !=
	tokRegex // =~
	tokNotRe // !~
	tokGT    // >
	tokGTE   // >=
	tokLT    // <
	tokLTE   // <=
)

func (k tokenKind) String() string {
	switch k {
	case tokEOF:
		return "end of input"
	case tokIdent:
		return "identifier"
	case tokString:
		return "string"
	case tokNumber:
		return "number"
	case tokLParen:
		return "'('"
	case tokRParen:
		return "')'"
	case tokLBrace:
		return "'{'"
	case tokRBrace:
		return "'}'"
	case tokComma:
		return "','"
	case tokEq:
		return "'='"
	case tokNeq:
		return "'!='"
	case tokRegex:
		return "'=~'"
	case tokNotRe:
		return "'!~'"
	case tokGT:
		return "'>'"
	case tokGTE:
		return "'>='"
	case tokLT:
		return "'<'"
	case tokLTE:
		return "'<='"
	}
	return "?"
}

type token struct {
	kind tokenKind
	text string
	pos  int
}

func (t token) describe() string {
	switch t.kind {
	case tokIdent:
		return fmt.Sprintf("identifier %q", t.text)
	case tokString:
		return fmt.Sprintf("string %q", t.text)
	case tokNumber:
		return fmt.Sprintf("number %q", t.text)
	case tokEOF:
		return "end of input"
	}
	return t.kind.String()
}

type lexer struct {
	src string
	pos int
}

func isIdentStart(c byte) bool {
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isIdentPart(c byte) bool {
	return isIdentStart(c) || (c >= '0' && c <= '9')
}

func (l *lexer) next() (token, error) {
	// Skip whitespace.
	for l.pos < len(l.src) {
		switch l.src[l.pos] {
		case ' ', '\t', '\n', '\r':
			l.pos++
		default:
			goto lex
		}
	}
lex:
	start := l.pos
	if l.pos >= len(l.src) {
		return token{kind: tokEOF, pos: start}, nil
	}
	c := l.src[l.pos]

	switch {
	case isIdentStart(c):
		for l.pos < len(l.src) && isIdentPart(l.src[l.pos]) {
			l.pos++
		}
		text := l.src[start:l.pos]
		// A bare aggregation keyword such as sum/avg that is immediately
		// followed by a '(' is lexed normally as an identifier; the parser
		// disambiguates aggregation from a bare selector by that lookahead.
		return token{kind: tokIdent, text: text, pos: start}, nil

	case c == '"':
		l.pos++ // opening quote
		var b strings.Builder
		closed := false
		for l.pos < len(l.src) {
			ch := l.src[l.pos]
			if ch == '\\' {
				l.pos++
				if l.pos >= len(l.src) {
					break
				}
				esc := l.src[l.pos]
				l.pos++
				switch esc {
				case '\\', '"':
					b.WriteByte(esc)
				case 'n':
					b.WriteByte('\n')
				case 't':
					b.WriteByte('\t')
				default:
					return token{}, fmt.Errorf("at position %d: invalid escape \\%c in string", l.pos-2, esc)
				}
				continue
			}
			if ch == '"' {
				l.pos++
				closed = true
				break
			}
			b.WriteByte(ch)
			l.pos++
		}
		if !closed {
			return token{}, fmt.Errorf("at position %d: unterminated string", start)
		}
		return token{kind: tokString, text: b.String(), pos: start}, nil

	case c == '-' || (c >= '0' && c <= '9'):
		if c == '-' {
			l.pos++
		}
		digits := 0
		for l.pos < len(l.src) && l.src[l.pos] >= '0' && l.src[l.pos] <= '9' {
			l.pos++
			digits++
		}
		if l.pos < len(l.src) && l.src[l.pos] == '.' {
			l.pos++
			frac := 0
			for l.pos < len(l.src) && l.src[l.pos] >= '0' && l.src[l.pos] <= '9' {
				l.pos++
				frac++
			}
			if frac == 0 {
				return token{}, fmt.Errorf("at position %d: malformed number", start)
			}
		}
		if digits == 0 && l.pos-start <= 1 {
			return token{}, fmt.Errorf("at position %d: malformed number", start)
		}
		// Reject exponent forms such as 1e5 rather than silently truncating.
		if l.pos < len(l.src) && isIdentStart(l.src[l.pos]) {
			return token{}, fmt.Errorf("at position %d: malformed number %q", start, l.src[start:l.pos+1])
		}
		return token{kind: tokNumber, text: l.src[start:l.pos], pos: start}, nil

	case c == '(':
		l.pos++
		return token{kind: tokLParen, pos: start}, nil
	case c == ')':
		l.pos++
		return token{kind: tokRParen, pos: start}, nil
	case c == '{':
		l.pos++
		return token{kind: tokLBrace, pos: start}, nil
	case c == '}':
		l.pos++
		return token{kind: tokRBrace, pos: start}, nil
	case c == ',':
		l.pos++
		return token{kind: tokComma, pos: start}, nil
	case c == '=':
		// Distinguish `=` from `=~`.
		if l.pos+1 < len(l.src) && l.src[l.pos+1] == '~' {
			l.pos += 2
			return token{kind: tokRegex, pos: start}, nil
		}
		l.pos++
		return token{kind: tokEq, pos: start}, nil
	case c == '!':
		if l.pos+1 >= len(l.src) {
			return token{}, fmt.Errorf("at position %d: unexpected '!'", start)
		}
		switch l.src[l.pos+1] {
		case '=':
			l.pos += 2
			return token{kind: tokNeq, pos: start}, nil
		case '~':
			l.pos += 2
			return token{kind: tokNotRe, pos: start}, nil
		}
		return token{}, fmt.Errorf("at position %d: unexpected character %q", start, string(c))
	case c == '>':
		if l.pos+1 < len(l.src) && l.src[l.pos+1] == '=' {
			l.pos += 2
			return token{kind: tokGTE, pos: start}, nil
		}
		l.pos++
		return token{kind: tokGT, pos: start}, nil
	case c == '<':
		if l.pos+1 < len(l.src) && l.src[l.pos+1] == '=' {
			l.pos += 2
			return token{kind: tokLTE, pos: start}, nil
		}
		l.pos++
		return token{kind: tokLT, pos: start}, nil
	}

	return token{}, fmt.Errorf("at position %d: unexpected character %q", start, string(c))
}
