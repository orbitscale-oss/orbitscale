// Package query implements Orbitscale's small, LLM-friendly search DSL.
//
// The grammar is deliberately boring:
//
//	expr   := and (OR and)*
//	and    := unary ((AND)? unary)*
//	unary  := (NOT | -) unary | "(" expr ")" | term
//	term   := FIELD ":" value | free-text
//
// Successful queries compile to parameterized SQL. Failed queries return a
// position and a "did you mean" hint instead of a database error.
package query

import (
	"fmt"
	"slices"
	"strings"
)

// TokenKind is the lexical category of a query token.
type TokenKind int

const (
	TokenEOF TokenKind = iota
	TokenWord
	TokenLParen
	TokenRParen
	TokenAnd
	TokenOr
	TokenNot
	TokenMinus
)

// Token is one lexed unit. Words may contain a field:value pair and may have
// contained a quoted segment (for example `http.title:"admin panel"`).
type Token struct {
	Kind   TokenKind
	Text   string
	Quoted bool
	Pos    int
}

// Lex turns a query into tokens. It never fails: malformed quoting is left for
// the parser to reject with a useful message.
func Lex(q string) ([]Token, error) {
	var out []Token
	i := 0
	for i < len(q) {
		c := q[i]
		if isSpace(c) {
			i++
			continue
		}
		switch c {
		case '(':
			out = append(out, Token{Kind: TokenLParen, Text: "(", Pos: i})
			i++
			continue
		case ')':
			out = append(out, Token{Kind: TokenRParen, Text: ")", Pos: i})
			i++
			continue
		case '-':
			out = append(out, Token{Kind: TokenMinus, Text: "-", Pos: i})
			i++
			continue
		}
		start := i
		var b strings.Builder
		quoted := false
		for i < len(q) {
			c = q[i]
			if isSpace(c) || c == '(' || c == ')' {
				break
			}
			if c == '\\' && i+1 < len(q) {
				b.WriteByte(q[i+1])
				i += 2
				continue
			}
			if c == '"' {
				quoted = true
				i++
				for i < len(q) {
					if q[i] == '\\' && i+1 < len(q) {
						b.WriteByte(q[i+1])
						i += 2
						continue
					}
					if q[i] == '"' {
						i++
						break
					}
					b.WriteByte(q[i])
					i++
				}
				continue
			}
			b.WriteByte(c)
			i++
		}
		text := b.String()
		kind := TokenWord
		if !quoted {
			switch strings.ToUpper(text) {
			case "AND":
				kind = TokenAnd
			case "OR":
				kind = TokenOr
			case "NOT":
				kind = TokenNot
			}
		}
		out = append(out, Token{Kind: kind, Text: text, Quoted: quoted, Pos: start})
	}
	out = append(out, Token{Kind: TokenEOF, Pos: len(q)})
	return out, nil
}

func isSpace(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\r' }

// Error is returned for any invalid query. Position is a byte offset in the
// original string. Hint is intended to be shown to a human or an agent.
type Error struct {
	Message  string `json:"message"`
	Position int    `json:"position"`
	Token    string `json:"token,omitempty"`
	Hint     string `json:"hint,omitempty"`
}

func (e *Error) Error() string {
	if e.Hint != "" {
		return fmt.Sprintf("%s (at byte %d): %s", e.Message, e.Position, e.Hint)
	}
	return fmt.Sprintf("%s (at byte %d)", e.Message, e.Position)
}

func errAt(pos int, token, msg, hint string) *Error {
	return &Error{Message: msg, Position: pos, Token: token, Hint: hint}
}

// Node is a parsed query expression.
type Node interface {
	node()
	Pos() int
}

// All matches every host.
type All struct{ P int }

// Free is a bare term searched over host and service text.
type Free struct {
	P      int
	Value  string
	Quoted bool
}

// Term is a field:value predicate.
type Term struct {
	P      int
	Field  *Field
	Raw    string // field name as written
	Op     string // "", ":", ">", ">=", "<", "<=", "!=", "="
	Value  string
	Quoted bool
}

// And is a conjunction.
type And struct {
	P           int
	Left, Right Node
}

// Or is a disjunction.
type Or struct {
	P           int
	Left, Right Node
}

// Not negates its child.
type Not struct {
	P     int
	Child Node
}

func (*All) node()  {}
func (*Free) node() {}
func (*Term) node() {}
func (*And) node()  {}
func (*Or) node()   {}
func (*Not) node()  {}

func (n *All) Pos() int  { return n.P }
func (n *Free) Pos() int { return n.P }
func (n *Term) Pos() int { return n.P }
func (n *And) Pos() int  { return n.P }
func (n *Or) Pos() int   { return n.P }
func (n *Not) Pos() int  { return n.P }

type parser struct {
	src    string
	tokens []Token
	pos    int
}

// Parse parses q. An empty or whitespace-only query matches all hosts.
func Parse(q string) (Node, error) {
	tokens, _ := Lex(q)
	p := &parser{src: q, tokens: tokens}
	if p.peek().Kind == TokenEOF {
		return &All{P: 0}, nil
	}
	n, err := p.parseOr()
	if err != nil {
		return nil, err
	}
	if tok := p.peek(); tok.Kind != TokenEOF {
		return nil, errAt(tok.Pos, tok.Text, "unexpected token", "expected AND, OR, or the end of the query")
	}
	return n, nil
}

func (p *parser) peek() Token { return p.tokens[p.pos] }

func (p *parser) next() Token {
	t := p.tokens[p.pos]
	if t.Kind != TokenEOF {
		p.pos++
	}
	return t
}

func (p *parser) parseOr() (Node, error) {
	left, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	for p.peek().Kind == TokenOr {
		tok := p.next()
		right, err := p.parseAnd()
		if err != nil {
			return nil, err
		}
		left = &Or{P: tok.Pos, Left: left, Right: right}
	}
	return left, nil
}

func (p *parser) parseAnd() (Node, error) {
	left, err := p.parseUnary()
	if err != nil {
		return nil, err
	}
	for {
		tok := p.peek()
		if tok.Kind == TokenAnd {
			p.next()
			right, err := p.parseUnary()
			if err != nil {
				return nil, err
			}
			left = &And{P: tok.Pos, Left: left, Right: right}
			continue
		}
		if canStart(tok.Kind) {
			right, err := p.parseUnary()
			if err != nil {
				return nil, err
			}
			left = &And{P: tok.Pos, Left: left, Right: right}
			continue
		}
		return left, nil
	}
}

func canStart(k TokenKind) bool {
	return k == TokenWord || k == TokenLParen || k == TokenNot || k == TokenMinus
}

func (p *parser) parseUnary() (Node, error) {
	tok := p.peek()
	if tok.Kind == TokenNot || tok.Kind == TokenMinus {
		p.next()
		child, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		return &Not{P: tok.Pos, Child: child}, nil
	}
	return p.parsePrimary()
}

func (p *parser) parsePrimary() (Node, error) {
	tok := p.next()
	switch tok.Kind {
	case TokenLParen:
		n, err := p.parseOr()
		if err != nil {
			return nil, err
		}
		if close := p.peek(); close.Kind != TokenRParen {
			return nil, errAt(close.Pos, close.Text, "missing closing parenthesis", "add ')' or remove the '('")
		}
		p.next()
		return n, nil
	case TokenWord:
		return p.parseWord(tok)
	case TokenEOF:
		return nil, errAt(tok.Pos, "", "unexpected end of query", "add a term after the operator")
	default:
		return nil, errAt(tok.Pos, tok.Text, "unexpected token", "expected a field:value term or a parenthesized expression")
	}
}

func (p *parser) parseWord(tok Token) (Node, error) {
	if tok.Quoted && !strings.Contains(tok.Text, ":") {
		return &Free{P: tok.Pos, Value: tok.Text, Quoted: true}, nil
	}
	idx := strings.IndexByte(tok.Text, ':')
	if idx < 0 {
		return &Free{P: tok.Pos, Value: tok.Text, Quoted: tok.Quoted}, nil
	}
	name := strings.TrimSpace(tok.Text[:idx])
	rawValue := strings.TrimSpace(tok.Text[idx+1:])
	if name == "" {
		return nil, errAt(tok.Pos, tok.Text, "missing field name", "use field:value, for example port:443")
	}
	f := Lookup(name)
	if f == nil {
		hint := "call schema to list fields"
		if s := Suggest(name); s != "" {
			hint = "did you mean " + s + "?"
		}
		return nil, errAt(tok.Pos, name, fmt.Sprintf("unknown field %q", name), hint)
	}
	if rawValue == "" {
		return nil, errAt(tok.Pos+idx+1, tok.Text, "missing value for "+f.Name, "for example "+f.Examples[0])
	}
	op := ":"
	v := rawValue
	switch {
	case strings.HasPrefix(v, ">="):
		op, v = ">=", strings.TrimSpace(v[2:])
	case strings.HasPrefix(v, "<="):
		op, v = "<=", strings.TrimSpace(v[2:])
	case strings.HasPrefix(v, "!="):
		op, v = "!=", strings.TrimSpace(v[2:])
	case strings.HasPrefix(v, ">"):
		op, v = ">", strings.TrimSpace(v[1:])
	case strings.HasPrefix(v, "<"):
		op, v = "<", strings.TrimSpace(v[1:])
	case strings.HasPrefix(v, "="):
		op, v = "=", strings.TrimSpace(v[1:])
	}
	if v == "" {
		return nil, errAt(tok.Pos, tok.Text, "missing value for "+f.Name, "for example "+f.Examples[0])
	}
	termOp := op
	if op == "!=" {
		termOp = "="
	}
	if f.Name == "port" && strings.Contains(v, ",") {
		var node Node
		for _, part := range strings.Split(v, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			t := &Term{P: tok.Pos, Field: f, Raw: name, Op: termOp, Value: part, Quoted: tok.Quoted}
			if node == nil {
				node = t
			} else {
				node = &Or{P: tok.Pos, Left: node, Right: t}
			}
		}
		if node == nil {
			return nil, errAt(tok.Pos, tok.Text, "invalid port list", "for example port:80,443")
		}
		if op == "!=" {
			return &Not{P: tok.Pos, Child: node}, nil
		}
		return node, nil
	}
	t := &Term{P: tok.Pos, Field: f, Raw: name, Op: termOp, Value: v, Quoted: tok.Quoted}
	if op == "!=" {
		return &Not{P: tok.Pos, Child: t}, nil
	}
	return t, nil
}

// Suggest returns the closest known field or alias for s, or "".
func Suggest(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	best, bestDist := "", 4
	for _, name := range AllNames() {
		d := levenshtein(s, name)
		if d < bestDist {
			best, bestDist = name, d
		}
	}
	return best
}

func levenshtein(a, b string) int {
	prev := make([]int, len(b)+1)
	cur := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = min3(cur[j-1]+1, prev[j]+1, prev[j-1]+cost)
		}
		prev, cur = cur, prev
	}
	return prev[len(b)]
}

func min3(a, b, c int) int {
	if a < b {
		if a < c {
			return a
		}
		return c
	}
	if b < c {
		return b
	}
	return c
}

// AllNames returns every field name and alias, sorted.
func AllNames() []string {
	set := map[string]struct{}{}
	for _, f := range Fields {
		set[f.Name] = struct{}{}
		for _, a := range f.Aliases {
			set[a] = struct{}{}
		}
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// cvePerFields are predicates that must be evaluated against one
// service_cves row. Grouping them keeps `cve:A cve.kev:true` from matching two
// different CVEs on the same service.
var cvePerFields = map[string]bool{
	"cve": true, "cve.severity": true, "cve.kev": true, "cve.epss": true,
	"cve.cvss": true, "cve.published": true, "cve.kev_due": true,
}

func isCVEOnly(n Node) bool {
	switch x := n.(type) {
	case *Term:
		return x.Field != nil && cvePerFields[x.Field.Name]
	case *And:
		return isCVEOnly(x.Left) && isCVEOnly(x.Right)
	case *Or:
		return isCVEOnly(x.Left) && isCVEOnly(x.Right)
	}
	return false
}

func flattenAnd(n Node, out *[]Node) {
	if a, ok := n.(*And); ok {
		flattenAnd(a.Left, out)
		flattenAnd(a.Right, out)
		return
	}
	*out = append(*out, n)
}

func rebuildAnd(nodes []Node) Node {
	if len(nodes) == 0 {
		return &All{}
	}
	n := nodes[0]
	for _, x := range nodes[1:] {
		n = &And{P: n.Pos(), Left: n, Right: x}
	}
	return n
}

// normalizeCVE groups positive CVE predicates inside an AND so they share one
// service_cves/cves row. It also recurses through NOT and OR.
func normalizeCVE(n Node) Node {
	switch x := n.(type) {
	case *And:
		x.Left = normalizeCVE(x.Left)
		x.Right = normalizeCVE(x.Right)
		var parts []Node
		flattenAnd(x, &parts)
		var cves, others []Node
		for _, p := range parts {
			if isCVEOnly(p) {
				cves = append(cves, p)
			} else {
				others = append(others, p)
			}
		}
		if len(cves) > 1 {
			others = append(others, rebuildAnd(cves))
			return rebuildAnd(others)
		}
		return rebuildAnd(parts)
	case *Or:
		x.Left = normalizeCVE(x.Left)
		x.Right = normalizeCVE(x.Right)
	case *Not:
		x.Child = normalizeCVE(x.Child)
	}
	return n
}
