package targets

import "testing"

func TestParseASN(t *testing.T) {
	body := []byte(`{"data":{"prefixes":[{"prefix":"1.1.1.0/24"},{"prefix":"2.2.2.0/24"}]}}`)
	ps, err := ParseASN(body, 13335)
	if err != nil || len(ps) != 2 || ps[0].ASN != 13335 {
		t.Fatalf("prefixes=%+v err=%v", ps, err)
	}
}

func TestParseCountry(t *testing.T) {
	body := []byte(`{"data":{"resources":{"ipv4":["5.9.0.0/16","46.4.0.0/16"]}}}`)
	ps, err := ParseCountry(body, "de")
	if err != nil || len(ps) != 2 || ps[0].Country != "DE" {
		t.Fatalf("prefixes=%+v err=%v", ps, err)
	}
}

func TestASNNumber(t *testing.T) {
	for _, v := range []string{"AS13335", "13335", " as13335 "} {
		n, err := ASNNumber(v)
		if err != nil || n != 13335 {
			t.Fatalf("%q: %d %v", v, n, err)
		}
	}
	if _, err := ASNNumber("nope"); err == nil {
		t.Fatal("expected error")
	}
}

func TestSplitForCrawl(t *testing.T) {
	in := []Prefix{{CIDR: "10.0.0.0/23", Country: "DE"}}
	out := SplitForCrawl(in, 24)
	if len(out) != 2 || out[0].Country != "DE" {
		t.Fatalf("out=%+v", out)
	}
}
