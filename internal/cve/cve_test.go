package cve

import (
	"os"
	"testing"

	"github.com/orbitscale-oss/orbitscale/internal/model"
)

func TestParseNVD(t *testing.T) {
	f, err := os.Open("testdata/nvd_sample.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	recs, err := ParseNVD(f)
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 2 {
		t.Fatalf("records: %d", len(recs))
	}
	r := recs[0]
	if r.ID != "CVE-2024-6387" || r.Severity != "high" || r.CVSSScore != 8.1 || len(r.CWE) != 1 {
		t.Fatalf("record: %+v", r)
	}
	if len(r.Affected) != 1 {
		t.Fatalf("affected: %+v", r.Affected)
	}
	a := r.Affected[0]
	if a.Vendor != "openbsd" || a.Product != "openssh" || a.VersionStartIncluding != "8.5p1" || a.VersionEndExcluding != "9.8p1" {
		t.Fatalf("affected: %+v", a)
	}
}

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"9.6p1", "9.6", 1},
		{"9.6p1", "9.6p2", -1},
		{"1.2.3", "1.2.3", 0},
		{"1.2", "1.2.0", 0},
		{"1.0.0", "1.0.0-beta", 1},
		{"1.0.0-beta", "1.0.0", -1},
		{"2.4.58", "2.4.9", 1},
		{"8.5p1", "8.5", 1},
		{"10.0", "9.9", 1},
	}
	for _, c := range cases {
		got := CompareVersions(c.a, c.b)
		if (got < 0 && c.want >= 0) || (got > 0 && c.want <= 0) || (got == 0 && c.want != 0) {
			t.Fatalf("CompareVersions(%q,%q)=%d want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestMatchOpenSSH(t *testing.T) {
	f, _ := os.Open("testdata/nvd_sample.json")
	defer f.Close()
	recs, _ := ParseNVD(f)
	svc := model.Service{Product: "OpenSSH", Version: "9.6p1"}
	ok, conf, by := MatchesAny(svc, recs[0].Affected)
	if !ok || conf < 70 || by == "" {
		t.Fatalf("9.6p1: ok=%v conf=%d by=%s", ok, conf, by)
	}
	svc.Version = "9.8p1"
	if ok, _, _ := MatchesAny(svc, recs[0].Affected); ok {
		t.Fatal("9.8p1 must not match")
	}
	svc.Version = "8.4"
	if ok, _, _ := MatchesAny(svc, recs[0].Affected); ok {
		t.Fatal("8.4 must not match")
	}
	// Explicit CPE wins even if the product string is less canonical.
	cpeSvc := model.Service{Product: "unknown", Version: "9.6p1", CPE: "cpe:2.3:a:openbsd:openssh:9.6p1:*:*:*:*:*:*:*"}
	if ok, conf, by := MatchesAny(cpeSvc, recs[0].Affected); !ok || by != "cpe" || conf < 90 {
		t.Fatalf("cpe match: ok=%v conf=%d by=%s", ok, conf, by)
	}
}

func TestMatchLog4j(t *testing.T) {
	f, _ := os.Open("testdata/nvd_sample.json")
	defer f.Close()
	recs, _ := ParseNVD(f)
	if ok, _, _ := MatchesAny(model.Service{Product: "log4j", Version: "2.14.1"}, recs[1].Affected); !ok {
		t.Fatal("2.14.1 should match Log4Shell")
	}
	if ok, _, _ := MatchesAny(model.Service{Product: "log4j", Version: "2.15.0"}, recs[1].Affected); ok {
		t.Fatal("2.15.0 must not match")
	}
}

func TestParseKEVAndEPSS(t *testing.T) {
	f, _ := os.Open("testdata/kev_sample.json")
	defer f.Close()
	kev, err := ParseKEV(f)
	if err != nil || len(kev) != 2 || kev[0].CVEID != "CVE-2021-44228" || kev[0].DueDate == nil {
		t.Fatalf("kev: %+v %v", kev, err)
	}
	f2, _ := os.Open("testdata/epss_sample.csv")
	defer f2.Close()
	epss, err := ParseEPSS(f2)
	if err != nil || len(epss) != 2 || epss[0].CVEID != "CVE-2021-44228" || epss[0].Score < 0.9 {
		t.Fatalf("epss: %+v %v", epss, err)
	}
}
