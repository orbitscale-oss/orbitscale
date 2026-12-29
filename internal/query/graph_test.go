package query

import (
	"strings"
	"testing"
	"time"
)

func TestCompileGraphPredicates(t *testing.T) {
	cases := []struct {
		query  string
		needle string
	}{
		{`path.from:internet exposure.unauth:true`, "WITH RECURSIVE"},
		{`path.to:critical path.risk:>=high`, "graph_edges"},
		{`path.auth:none path.verified:true`, "graph_nodes"},
		{`path.via:origin path.depth:<=3`, "gw.depth"},
		{`exposure.origin_bypass:true`, "origin_bypass"},
		{`exposure.agent_tool:true`, "agent_tool"},
		{`asset.criticality:critical`, "org_assets"},
	}
	for _, tc := range cases {
		compiled, err := Compile(tc.query, time.Now())
		if err != nil {
			t.Fatalf("%s: %v", tc.query, err)
		}
		if !strings.Contains(compiled.SQL, tc.needle) {
			t.Fatalf("%s: SQL missing %q: %s", tc.query, tc.needle, compiled.SQL)
		}
		if !strings.Contains(compiled.SQL, "org_assets") {
			t.Fatalf("%s: SQL is not tenant-isolated: %s", tc.query, compiled.SQL)
		}
	}
}

func TestCompileGraphPredicateRejectsBadBoolean(t *testing.T) {
	if _, err := Compile(`path.verified:maybe`, time.Now()); err == nil {
		t.Fatal("expected invalid boolean error")
	}
}
