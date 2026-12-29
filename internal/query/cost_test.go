package query

import "testing"

func TestCostOrdersComplexQueries(t *testing.T) {
	simple, err := Cost("port:443")
	if err != nil {
		t.Fatal(err)
	}
	complex, err := Cost("port:443 OR (product:nginx AND http.title:\"admin\") OR cve.kev:true")
	if err != nil {
		t.Fatal(err)
	}
	if simple <= 0 {
		t.Fatalf("simple cost=%d", simple)
	}
	if complex <= simple {
		t.Fatalf("complex cost=%d must exceed simple cost=%d", complex, simple)
	}
	free, err := Cost("admin panel")
	if err != nil {
		t.Fatal(err)
	}
	if free <= simple {
		t.Fatalf("free text cost=%d should exceed a single term", free)
	}
}

func TestCostPreservesParseErrors(t *testing.T) {
	if _, err := Cost("port:"); err == nil {
		t.Fatal("expected parse error")
	}
}
