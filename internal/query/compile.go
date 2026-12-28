package query

import (
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Compiled is a parameterized SQL predicate over the hosts table (alias h).
type Compiled struct {
	SQL              string
	Args             []any
	HasService       bool
	ServicePredicate bool
}

// CompileOptions configures query compilation.
type CompileOptions struct {
	Now   time.Time
	OrgID string
}

type compiler struct {
	args             []any
	now              time.Time
	orgID            string
	servicePredicate bool
}

func (c *compiler) arg(v any) string {
	c.args = append(c.args, v)
	return fmt.Sprintf("$%d", len(c.args))
}

// Compile parses and compiles q into a host-level SQL predicate. The returned
// SQL only references the `hosts h` alias (plus correlated service subqueries).
func Compile(q string, now time.Time) (*Compiled, error) {
	return CompileWithOptions(q, CompileOptions{Now: now})
}

// CompileWithOptions parses and compiles q with optional tenant scoping.
func CompileWithOptions(q string, opts CompileOptions) (*Compiled, error) {
	node, err := Parse(q)
	if err != nil {
		return nil, err
	}
	node = normalizeCVE(node)
	c := &compiler{now: opts.Now.UTC(), orgID: strings.TrimSpace(opts.OrgID)}
	host, _, _, err := c.node(node)
	if err != nil {
		return nil, err
	}
	hasSvc := strings.Contains(host, "FROM services")
	return &Compiled{SQL: host, Args: c.args, HasService: hasSvc, ServicePredicate: c.servicePredicate}, nil
}

// node compiles an expression and reports whether it can be evaluated entirely
// against one service row (pure), which lets AND/OR keep service terms on the
// same row. Negations are intentionally host-level: NOT port:22 means "has no
// open port 22", not "has an open port that is not 22".
func (c *compiler) node(n Node) (host, svc string, pure bool, err error) {
	if isCVEOnly(n) {
		cond, err := c.cveCond(n)
		if err != nil {
			return "", "", false, err
		}
		svc := c.cveExists(cond)
		return c.exists(svc), svc, true, nil
	}
	switch x := n.(type) {
	case *All:
		return "TRUE", "", false, nil
	case *Free:
		return c.free(x.Value), "", false, nil
	case *Term:
		if x.Field.Scope == ScopeHost {
			s, err := c.hostTerm(x)
			return s, "", false, err
		}
		c.servicePredicate = true
		s, err := c.serviceTerm(x)
		if err != nil {
			return "", "", false, err
		}
		return c.exists(s), s, true, nil
	case *Not:
		h, _, _, err := c.node(x.Child)
		if err != nil {
			return "", "", false, err
		}
		return "NOT (" + h + ")", "", false, nil
	case *And:
		lh, ls, lp, err := c.node(x.Left)
		if err != nil {
			return "", "", false, err
		}
		rh, rs, rp, err := c.node(x.Right)
		if err != nil {
			return "", "", false, err
		}
		if lp && rp {
			s := "(" + ls + " AND " + rs + ")"
			return c.exists(s), s, true, nil
		}
		return "(" + lh + " AND " + rh + ")", "", false, nil
	case *Or:
		lh, ls, lp, err := c.node(x.Left)
		if err != nil {
			return "", "", false, err
		}
		rh, rs, rp, err := c.node(x.Right)
		if err != nil {
			return "", "", false, err
		}
		if lp && rp {
			s := "(" + ls + " OR " + rs + ")"
			return c.exists(s), s, true, nil
		}
		return "(" + lh + " OR " + rh + ")", "", false, nil
	default:
		return "", "", false, fmt.Errorf("internal error: unknown query node %T", n)
	}
}

func (c *compiler) exists(svc string) string {
	return "EXISTS (SELECT 1 FROM services s WHERE s.host_id = h.id AND s.state = 'open' AND (" + svc + "))"
}

func (c *compiler) free(value string) string {
	ph := c.arg(value)
	return "(h.search_tsv @@ websearch_to_tsquery('simple', " + ph + ") OR " +
		"EXISTS (SELECT 1 FROM services s WHERE s.host_id = h.id AND s.state = 'open' AND " +
		"s.search_tsv @@ websearch_to_tsquery('simple', " + ph + ")))"
}

func (c *compiler) hostTerm(t *Term) (string, error) {
	if t.Field.Kind == KindSpecial {
		return c.specialHostTerm(t)
	}
	if t.Field.Name == "asset.criticality" && c.orgID != "" {
		orgPH := c.arg(c.orgID)
		expr := "lower(coalesce((SELECT oa.criticality FROM org_assets oa WHERE oa.host_id=h.id AND oa.org_id=" + orgPH + "::uuid AND oa.criticality <> '' ORDER BY oa.last_seen DESC LIMIT 1),''))"
		return c.predicate(t, expr)
	}
	expr := strings.ReplaceAll(t.Field.SQL, "{a}", "h")
	return c.predicate(t, expr)
}

func (c *compiler) serviceTerm(t *Term) (string, error) {
	if t.Field.Kind == KindHas {
		return c.hasPredicate(t)
	}
	if t.Field.Kind == KindSpecial {
		return c.specialServiceTerm(t)
	}
	expr := strings.ReplaceAll(t.Field.SQL, "{a}", "s")
	return c.predicate(t, expr)
}

func (c *compiler) specialServiceTerm(t *Term) (string, error) {
	op := normalizeOp(t.Op)
	switch t.Field.Name {
	case "cve", "cve.severity", "cve.kev", "cve.epss", "cve.cvss", "cve.published", "cve.kev_due":
		cond, err := c.cveTermCond(t)
		if err != nil {
			return "", err
		}
		return c.cveExists(cond), nil
	case "cve.has_kev":
		b, err := parseBool(t.Value)
		if err != nil {
			return "", errAt(t.P, t.Value, "invalid boolean", "use true or false")
		}
		sql := "s.cve_has_kev = " + c.arg(b)
		return c.applyNot(sql, op), nil
	case "cve.count":
		return c.intPredicate(t.P, "s.cve_count", op, t.Value)
	case "cve.max_cvss":
		return c.floatPredicate(t.P, "s.cve_max_cvss", op, t.Value)
	case "vuln":
		b, err := parseBool(t.Value)
		if err != nil {
			return "", errAt(t.P, t.Value, "invalid boolean", "use vuln:true or vuln:false")
		}
		if b {
			return "(s.cve_count > 0)", nil
		}
		return "(s.cve_count = 0)", nil
	default:
		return "", errAt(t.P, t.Value, "unsupported CVE predicate", "call schema to list CVE fields")
	}
}

func (c *compiler) cveExists(cond string) string {
	return "EXISTS (SELECT 1 FROM service_cves sc JOIN cves c ON c.id=sc.cve_id WHERE sc.service_id=s.id AND (" + cond + "))"
}

func (c *compiler) cveCond(n Node) (string, error) {
	switch x := n.(type) {
	case *Term:
		return c.cveTermCond(x)
	case *And:
		l, err := c.cveCond(x.Left)
		if err != nil {
			return "", err
		}
		r, err := c.cveCond(x.Right)
		if err != nil {
			return "", err
		}
		return "(" + l + " AND " + r + ")", nil
	case *Or:
		l, err := c.cveCond(x.Left)
		if err != nil {
			return "", err
		}
		r, err := c.cveCond(x.Right)
		if err != nil {
			return "", err
		}
		return "(" + l + " OR " + r + ")", nil
	case *Not:
		cond, err := c.cveCond(x.Child)
		if err != nil {
			return "", err
		}
		return "NOT (" + cond + ")", nil
	}
	return "", errAt(n.Pos(), "", "invalid CVE expression", "use CVE fields")
}

func (c *compiler) cveTermCond(t *Term) (string, error) {
	op := normalizeOp(t.Op)
	switch t.Field.Name {
	case "cve":
		if op != "=" && op != "<>" {
			return "", errAt(t.P, t.Value, "CVE ids only support equality, wildcard, or !=", "for example cve:CVE-2024-6387")
		}
		v := strings.ToUpper(strings.TrimSpace(t.Value))
		var cond string
		if strings.ContainsAny(v, "*?") {
			cond = "upper(sc.cve_id) LIKE " + c.arg(likePattern(v, false))
		} else {
			cond = "upper(sc.cve_id) = " + c.arg(v)
		}
		return c.applyNot(cond, op), nil
	case "cve.severity":
		if op != "=" && op != "<>" {
			return "", errAt(t.P, t.Value, "severity only supports exact values", "use critical, high, medium, or low")
		}
		cond := "lower(c.cvss_severity) = " + c.arg(strings.ToLower(strings.TrimSpace(t.Value)))
		return c.applyNot(cond, op), nil
	case "cve.kev":
		b, err := parseBool(t.Value)
		if err != nil {
			return "", errAt(t.P, t.Value, "invalid boolean", "use true or false")
		}
		return c.applyNot("c.kev = "+c.arg(b), op), nil
	case "cve.epss":
		return c.floatPredicate(t.P, "c.epss", op, t.Value)
	case "cve.cvss":
		return c.floatPredicate(t.P, "c.cvss_score", op, t.Value)
	case "cve.published":
		return c.timePredicate(t.P, "c.published", op, t.Value)
	case "cve.kev_due":
		return c.timePredicate(t.P, "c.kev_due::timestamptz", op, t.Value)
	}
	return "", errAt(t.P, t.Value, "unsupported CVE predicate", "call schema to list CVE fields")
}

func (c *compiler) applyNot(sql, op string) string {
	if op == "<>" {
		return "NOT (" + sql + ")"
	}
	return sql
}

func parseBool(v string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "true", "1", "yes", "on":
		return true, nil
	case "false", "0", "no", "off":
		return false, nil
	}
	return false, fmt.Errorf("invalid boolean")
}

func (c *compiler) floatPredicate(pos int, expr, op, value string) (string, error) {
	n, err := strconv.ParseFloat(strings.TrimSpace(value), 64)
	if err != nil {
		return "", errAt(pos, value, "invalid number", "use a decimal number, for example cve.epss:>0.5")
	}
	ph := c.arg(n)
	switch op {
	case "=", "<>", ">", ">=", "<", "<=":
		return "(" + expr + " " + op + " " + ph + ")", nil
	}
	return "", errAt(pos, value, "invalid comparison", "use >, <, >=, <=, or a value")
}

func (c *compiler) predicate(t *Term, expr string) (string, error) {
	op := normalizeOp(t.Op)
	switch t.Field.Kind {
	case KindIP:
		return c.ipPredicate(t.P, expr, op, t.Value)
	case KindInt:
		return c.intPredicate(t.P, expr, op, t.Value)
	case KindTime:
		return c.timePredicate(t.P, expr, op, t.Value)
	case KindBool:
		v := strings.ToLower(strings.TrimSpace(t.Value))
		if v != "true" && v != "false" && v != "1" && v != "0" && v != "yes" && v != "no" {
			return "", errAt(t.P, t.Value, "invalid boolean value", "use true or false")
		}
		b := v == "true" || v == "1" || v == "yes"
		ph := c.arg(b)
		switch op {
		case "=":
			return "(" + expr + " = " + ph + ")", nil
		case "<>":
			return "(" + expr + " <> " + ph + ")", nil
		default:
			return "", errAt(t.P, t.Value, "operator not supported for boolean fields", "use field:true or field:false")
		}
	case KindExact:
		return c.textPredicate(t.P, expr, op, t.Value, false)
	case KindText:
		return c.textPredicate(t.P, expr, op, t.Value, true)
	case KindHas:
		return "", errAt(t.P, t.Value, "has: predicates do not accept operators", "use has:http")
	default:
		return "", errAt(t.P, t.Value, "unsupported field type", "call schema for supported fields")
	}
}

func normalizeOp(op string) string {
	switch op {
	case "", ":":
		return "="
	case "!=":
		return "<>"
	case ">=", "<=", ">", "<", "=":
		return op
	default:
		return "="
	}
}

var durationRE = regexp.MustCompile(`^(\d+)(s|m|h|d|w)$`)

func parseWindow(v string) (time.Duration, bool) {
	m := durationRE.FindStringSubmatch(strings.ToLower(strings.TrimSpace(v)))
	if m == nil {
		return 0, false
	}
	n, _ := strconv.Atoi(m[1])
	d := time.Duration(n)
	switch m[2] {
	case "s":
		return d * time.Second, true
	case "m":
		return d * time.Minute, true
	case "h":
		return d * time.Hour, true
	case "d":
		return d * 24 * time.Hour, true
	case "w":
		return d * 7 * 24 * time.Hour, true
	}
	return 0, false
}

func (c *compiler) timePredicate(pos int, expr, op, value string) (string, error) {
	now := c.now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	lower := strings.ToLower(strings.TrimSpace(value))
	if lower == "today" {
		lower = "24h"
	} else if lower == "yesterday" {
		lower = "48h"
	}
	if d, ok := parseWindow(lower); ok {
		cutoff := now.Add(-d).Format(time.RFC3339Nano)
		ph := c.arg(cutoff)
		switch op {
		case ">", ">=", "=":
			return "(" + expr + " >= " + ph + "::timestamptz)", nil
		case "<":
			return "(" + expr + " < " + ph + "::timestamptz)", nil
		case "<=":
			return "(" + expr + " <= " + ph + "::timestamptz)", nil
		}
	}
	// A bare date means that whole UTC day.
	if len(lower) == 10 {
		if day, err := time.Parse("2006-01-02", lower); err == nil {
			start := day.UTC()
			end := start.Add(24 * time.Hour)
			switch op {
			case ">", ">=":
				return "(" + expr + " >= " + c.arg(end.Format(time.RFC3339Nano)) + "::timestamptz)", nil
			case "<", "<=":
				return "(" + expr + " < " + c.arg(start.Format(time.RFC3339Nano)) + "::timestamptz)", nil
			default:
				return "(" + expr + " >= " + c.arg(start.Format(time.RFC3339Nano)) + "::timestamptz AND " +
					expr + " < " + c.arg(end.Format(time.RFC3339Nano)) + "::timestamptz)", nil
			}
		}
	}
	ts, err := parseTimestamp(lower)
	if err != nil {
		return "", errAt(pos, value, "invalid time value", "use RFC3339, YYYY-MM-DD, or a duration such as 24h or 7d")
	}
	formatted := ts.UTC().Format(time.RFC3339Nano)
	ph := c.arg(formatted)
	switch op {
	case "=":
		return "(" + expr + " >= " + ph + "::timestamptz)", nil
	case ">", ">=":
		return "(" + expr + " >= " + ph + "::timestamptz)", nil
	case "<", "<=":
		return "(" + expr + " <= " + ph + "::timestamptz)", nil
	}
	return "", errAt(pos, value, "invalid time operator", "use >, <, >=, <=, or a bare value")
}

func parseTimestamp(v string) (time.Time, error) {
	layouts := []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05",
		"2006-01-02 15:04:05",
		"2006-01-02T15:04",
		"2006-01-02 15:04",
	}
	for _, l := range layouts {
		if t, err := time.Parse(l, v); err == nil {
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("invalid timestamp")
}

func (c *compiler) intPredicate(pos int, expr, op, value string) (string, error) {
	if strings.ContainsAny(value, "*?") {
		if op != "=" && op != "<>" {
			return "", errAt(pos, value, "wildcards cannot be combined with comparison operators", "use an integer or a range")
		}
		pat := likePattern(value, false)
		ph := c.arg(pat)
		sql := "((" + expr + ")::text LIKE " + ph + ")"
		if op == "<>" {
			sql = "NOT " + sql
		}
		return sql, nil
	}
	n, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
	if err != nil {
		return "", errAt(pos, value, "invalid number", "use an integer, for example port:443")
	}
	ph := c.arg(n)
	switch op {
	case "=", "<>":
		return "(" + expr + " " + op + " " + ph + ")", nil
	case ">", ">=", "<", "<=":
		return "(" + expr + " " + op + " " + ph + ")", nil
	}
	return "", errAt(pos, value, "invalid comparison", "use >, <, >=, <=, or a value")
}

func (c *compiler) ipPredicate(pos int, expr, op, value string) (string, error) {
	if op != "=" && op != "<>" {
		return "", errAt(pos, value, "IP fields only support exact, CIDR, wildcard, or !=", "for example ip:10.0.0.0/8")
	}
	if strings.ContainsAny(value, "*?") {
		pat := likePattern(value, false)
		ph := c.arg(pat)
		sql := "(host(" + expr + ") LIKE " + ph + ")"
		if op == "<>" {
			sql = "NOT " + sql
		}
		return sql, nil
	}
	if p, err := netip.ParsePrefix(value); err == nil {
		ph := c.arg(p.Masked().String())
		sql := "(" + expr + " <<= " + ph + "::inet)"
		if op == "<>" {
			sql = "NOT " + sql
		}
		return sql, nil
	}
	if a, err := netip.ParseAddr(value); err == nil {
		ph := c.arg(a.String())
		return "(" + expr + " = " + ph + "::inet)", nil
	}
	return "", errAt(pos, value, "invalid IP address or CIDR", "for example ip:192.0.2.10 or ip:192.0.2.0/24")
}

func (c *compiler) textPredicate(pos int, expr, op, value string, contains bool) (string, error) {
	if op != "=" && op != "<>" {
		return "", errAt(pos, value, "text fields only support equality, substring, wildcard, or !=", "for example product:nginx or product:nginx*")
	}
	pat := likePattern(strings.ToLower(value), contains)
	ph := c.arg(pat)
	sql := "(" + expr + " LIKE " + ph + ")"
	if op == "<>" {
		sql = "NOT " + sql
	}
	return sql, nil
}

// likePattern turns * and ? into SQL LIKE wildcards and escapes %, _, and \.
// When contains is true and the value has no wildcard, it is wrapped in %.
func likePattern(v string, contains bool) string {
	var b strings.Builder
	hasWildcard := strings.ContainsAny(v, "*?")
	for _, r := range v {
		switch r {
		case '*':
			b.WriteByte('%')
		case '?':
			b.WriteByte('_')
		case '%', '_', '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		default:
			b.WriteRune(r)
		}
	}
	out := b.String()
	if contains && !hasWildcard {
		out = "%" + out + "%"
	}
	return out
}

func (c *compiler) hasPredicate(t *Term) (string, error) {
	v := strings.ToLower(strings.TrimSpace(t.Value))
	var expr string
	switch v {
	case "http":
		expr = "s.http IS NOT NULL"
	case "tls", "ssl", "https":
		expr = "s.tls IS NOT NULL"
	case "cert", "certificate":
		expr = "s.tls IS NOT NULL AND coalesce(s.tls->>'sha256','') <> ''"
	case "banner":
		expr = "coalesce(s.banner,'') <> ''"
	case "favicon":
		expr = "s.favicon_hash IS NOT NULL"
	case "jarm":
		expr = "coalesce(s.jarm,'') <> ''"
	case "hassh":
		expr = "coalesce(s.hassh,'') <> ''"
	case "ssh":
		expr = "(s.ssh IS NOT NULL OR s.protocol = 'ssh')"
	case "ftp":
		expr = "s.protocol = 'ftp'"
	case "smtp":
		expr = "s.protocol = 'smtp'"
	case "mqtt":
		expr = "s.protocol = 'mqtt'"
	case "rdp":
		expr = "s.protocol = 'rdp'"
	case "script", "scripts":
		expr = "jsonb_array_length(coalesce(s.scripts,'[]'::jsonb)) > 0"
	case "product":
		expr = "coalesce(s.product,'') <> ''"
	case "title":
		expr = "coalesce(s.http->>'title','') <> ''"
	default:
		return "", errAt(t.P, t.Value, "unknown has: value", "use http, tls, cert, banner, favicon, jarm, hassh, ssh, ftp, smtp, mqtt, rdp, script, product, or title")
	}
	if normalizeOp(t.Op) == "<>" {
		return "NOT (" + expr + ")", nil
	}
	return "(" + expr + ")", nil
}
