package scope

import (
	"net/netip"
	"slices"
	"testing"
)

func TestParsePorts(t *testing.T) {
	got, err := ParsePorts("1-5")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, []int{1, 2, 3, 4, 5}) {
		t.Fatalf("got %v", got)
	}
	web, err := ParsePorts("web,3389")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(web, 443) || !slices.Contains(web, 3389) {
		t.Fatalf("bad web preset: %v", web)
	}
	if _, err := ParsePorts("0"); err == nil {
		t.Fatal("expected port 0 error")
	}
	if _, err := ParsePorts("70000"); err == nil {
		t.Fatal("expected port range error")
	}
	if _, err := ParsePorts("nope"); err == nil {
		t.Fatal("expected preset error")
	}
}

func TestExpandPrivateAndLimits(t *testing.T) {
	ips, err := Expand(t.Context(), []string{"10.0.0.0/30"}, Config{MaxHosts: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(ips) != 4 {
		t.Fatalf("got %v", ips)
	}
	if _, err := Expand(t.Context(), []string{"10.0.0.0/24"}, Config{MaxHosts: 10}); err == nil {
		t.Fatal("expected max hosts error")
	}
}

func TestExpandPublicGate(t *testing.T) {
	if _, err := Expand(t.Context(), []string{"1.1.1.1"}, Config{}); err == nil {
		t.Fatal("expected public target rejection")
	}
	ips, err := Expand(t.Context(), []string{"1.1.1.1"}, Config{AllowPublic: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(ips) != 1 || ips[0] != "1.1.1.1" {
		t.Fatalf("got %v", ips)
	}
}

func TestExpandLocalhostHostname(t *testing.T) {
	ips, err := Expand(t.Context(), []string{"localhost"}, Config{})
	if err != nil {
		t.Fatal(err)
	}
	if len(ips) == 0 {
		t.Fatal("expected addresses")
	}
}

func TestExpandExclusions(t *testing.T) {
	ex, _ := netip.ParsePrefix("10.0.0.2/32")
	ips, err := Expand(t.Context(), []string{"10.0.0.0/30"}, Config{MaxHosts: 10, Exclusions: []netip.Prefix{ex}})
	if err != nil {
		t.Fatal(err)
	}
	if len(ips) != 3 {
		t.Fatalf("ips: %v", ips)
	}
	for _, ip := range ips {
		if ip == "10.0.0.2" {
			t.Fatal("excluded address present")
		}
	}
}

func TestReconFTWPortPresets(t *testing.T) {
	cases := map[string]int{
		"tls":                8443,
		"tls_ports":          443,
		"uncommon":           9200,
		"uncommon_ports_web": 8080,
		"web_admin":          5601,
		"top_web_admin":      9090,
		"web_min":            8443,
	}
	for spec, want := range cases {
		ports, err := ParsePorts(spec)
		if err != nil {
			t.Fatalf("%s: %v", spec, err)
		}
		if !slices.Contains(ports, want) {
			t.Fatalf("%s missing %d: %v", spec, want, ports)
		}
		if !slices.IsSorted(ports) || len(slices.Compact(slices.Clone(ports))) != len(ports) {
			t.Fatalf("%s not sorted/deduplicated: %v", spec, ports)
		}
	}
	if got := Preset("tls"); len(got) == 0 || !slices.Contains(got, 8443) {
		t.Fatalf("Preset(tls): %v", got)
	}
	if got := Preset("missing"); got != nil {
		t.Fatalf("missing preset should be nil: %v", got)
	}
}

func TestPresetReturnsIndependentCopy(t *testing.T) {
	first := Preset("web")
	first[0] = 1
	second := Preset("web")
	if second[0] == 1 {
		t.Fatal("mutating a preset copy changed the stored preset")
	}
}
