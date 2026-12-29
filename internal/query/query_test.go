package query

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestParseUnknownFieldSuggests(t *testing.T) {
	_, err := Parse("prot:80")
	if err == nil {
		t.Fatal("expected error")
	}
	qe, ok := errors.AsType[*Error](err)
	if !ok {
		t.Fatalf("wrong error type %T", err)
	}
	if qe.Position != 0 || !strings.Contains(qe.Hint, "proto") {
		t.Fatalf("unexpected error: %+v", qe)
	}
}

func TestParsePrecedence(t *testing.T) {
	n, err := Parse("port:80 OR port:443 AND product:nginx")
	if err != nil {
		t.Fatal(err)
	}
	or, ok := n.(*Or)
	if !ok {
		t.Fatalf("root is %T, want Or", n)
	}
	if _, ok := or.Right.(*And); !ok {
		t.Fatalf("right is %T, want And", or.Right)
	}
}

func TestCompileParameterized(t *testing.T) {
	c, err := Compile(`product:"x' OR 1=1 --"`, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(c.SQL, "1=1") {
		t.Fatalf("value leaked into SQL: %s", c.SQL)
	}
	if len(c.Args) != 1 || !strings.Contains(c.Args[0].(string), "1=1") {
		t.Fatalf("value not parameterized: %#v", c.Args)
	}
}

func TestCompileServiceTermsShareOneService(t *testing.T) {
	c, err := Compile("port:80 product:nginx", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(c.SQL, "FROM services") != 1 {
		t.Fatalf("expected one EXISTS, got: %s", c.SQL)
	}
	if !strings.Contains(c.SQL, "s.port") || !strings.Contains(c.SQL, "s.product") {
		t.Fatalf("missing service predicates: %s", c.SQL)
	}
}

func TestCompileNotServiceMeansAbsence(t *testing.T) {
	c, err := Compile("NOT port:22", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(c.SQL, "NOT (EXISTS") {
		t.Fatalf("expected NOT EXISTS, got: %s", c.SQL)
	}
}

func TestCompileCIDRAndWildcard(t *testing.T) {
	c, err := Compile("ip:10.0.0.0/8", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(c.SQL, "<<=") || c.Args[0] != "10.0.0.0/8" {
		t.Fatalf("unexpected CIDR compile: %s %#v", c.SQL, c.Args)
	}
	c, err = Compile("product:nginx*", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if c.Args[0] != "nginx%" {
		t.Fatalf("unexpected glob: %#v", c.Args)
	}
}

func TestCompileTimeWindow(t *testing.T) {
	c, err := Compile("last_seen:>24h", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(c.SQL, "h.last_seen >=") {
		t.Fatalf("unexpected time SQL: %s", c.SQL)
	}
	ts, ok := c.Args[0].(string)
	if !ok || ts == "" {
		t.Fatalf("missing timestamp arg: %#v", c.Args)
	}
}

func TestCompileInvalidValues(t *testing.T) {
	cases := []string{"port:abc", "ip:999.1.1.1", "last_seen:nope", "tls.expired:maybe"}
	for _, q := range cases {
		if _, err := Compile(q, time.Now()); err == nil {
			t.Fatalf("expected error for %q", q)
		}
	}
}

func TestPortListAndNegation(t *testing.T) {
	c, err := Compile("port:80,443", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(c.SQL, " OR ") {
		t.Fatalf("expected OR: %s", c.SQL)
	}
	c, err = Compile("port:!=22", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(c.SQL, "NOT (EXISTS") {
		t.Fatalf("expected NOT EXISTS: %s", c.SQL)
	}
	if strings.Contains(c.SQL, "<>") {
		t.Fatalf("double negation detected in port:!=22: %s", c.SQL)
	}
	for _, q := range []string{"country:!=DE", "ip:!=192.0.2.0/24", "port:!=80,443"} {
		c, err = Compile(q, time.Now())
		if err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		if !strings.HasPrefix(c.SQL, "NOT (") || strings.Count(c.SQL, "NOT (") != 1 || strings.Contains(c.SQL, "<>") {
			t.Fatalf("%s produced double negation: %s", q, c.SQL)
		}
	}
	c, err = CompileWithOptions("asset.criticality:critical path.from:internet", CompileOptions{
		Now:   time.Now(),
		OrgID: "00000000-0000-0000-0000-000000000001",
	})
	if err != nil {
		t.Fatalf("org-scoped compile: %v", err)
	}
	if !strings.Contains(c.SQL, "oa.org_id=") || !strings.Contains(c.SQL, "n.org_id=") {
		t.Fatalf("missing org_id tenant filter: %s", c.SQL)
	}
	cost, err := Cost("path.from:internet path.to:critical")
	if err != nil {
		t.Fatalf("cost: %v", err)
	}
	if cost < 80 {
		t.Fatalf("expected graph path cost >= 80, got %d", cost)
	}
}

func TestHasValues(t *testing.T) {
	c, err := Compile("has:cert", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(c.SQL, "s.tls") {
		t.Fatalf("unexpected has SQL: %s", c.SQL)
	}
	if _, err := Compile("has:nonsense", time.Now()); err == nil {
		t.Fatal("expected error")
	}
}

func TestCompileCVE(t *testing.T) {
	cases := []struct{ q, want string }{
		{"cve:CVE-2024-6387", "service_cves"},
		{"cve:CVE-2024-*", "LIKE"},
		{"cve.severity:critical", "cvss_severity"},
		{"cve.kev:true", "c.kev"},
		{"cve.epss:>0.5", "c.epss"},
		{"cve.cvss:>=9", "c.cvss_score"},
		{"cve.published:>30d", "c.published"},
		{"vuln:true", "s.cve_count"},
		{"cve.count:>2", "s.cve_count"},
		{"NOT cve:CVE-2024-6387", "NOT (EXISTS"},
	}
	for _, tc := range cases {
		c, err := Compile(tc.q, time.Now())
		if err != nil {
			t.Fatalf("%q: %v", tc.q, err)
		}
		if !strings.Contains(c.SQL, tc.want) {
			t.Fatalf("%q: expected %q in %s", tc.q, tc.want, c.SQL)
		}
	}
}

func TestCVEConjunctionSharesOneRow(t *testing.T) {
	for _, q := range []string{
		"cve:CVE-2024-6387 cve.kev:true",
		"cve.kev:true cve.severity:critical cve.epss:>0.5",
		"port:22 cve:CVE-2024-6387 cve.kev:true",
	} {
		c, err := Compile(q, time.Now())
		if err != nil {
			t.Fatalf("%q: %v", q, err)
		}
		if strings.Count(c.SQL, "FROM service_cves") != 1 {
			t.Fatalf("%q should use one CVE row: %s", q, c.SQL)
		}
		if strings.Contains(q, "cve.kev:true") && !strings.Contains(c.SQL, "c.kev") {
			t.Fatalf("%q missing kev condition: %s", q, c.SQL)
		}
	}
}
