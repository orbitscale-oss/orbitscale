package discovery

import "testing"

func TestPTRTargetsBoundedAndDeterministic(t *testing.T) {
	got := PTRTargets([]string{"203.0.113.10", "198.51.100.7", "2001:db8::1"}, 1, 16)
	if len(got) != 16 {
		t.Fatalf("targets: %d %v", len(got), got)
	}
	if got[0] != "203.0.113.10" {
		t.Fatalf("seed should come first: %v", got)
	}
	for _, ip := range got {
		if ip == "203.0.113.0" || ip == "203.0.113.255" {
			t.Fatalf("network/broadcast address included: %s", ip)
		}
	}
	second := PTRTargets([]string{"203.0.113.10", "198.51.100.7", "2001:db8::1"}, 1, 16)
	for i := range got {
		if got[i] != second[i] {
			t.Fatalf("non-deterministic output at %d: %q != %q", i, got[i], second[i])
		}
	}
}

func TestPTRTargetsExpandsOnePrefixAtATime(t *testing.T) {
	got := PTRTargets([]string{"203.0.113.10", "198.51.100.7"}, 2, 300)
	if len(got) != 300 {
		t.Fatalf("targets: %d", len(got))
	}
	seen := map[string]bool{}
	for _, ip := range got {
		seen[ip] = true
	}
	if !seen["203.0.113.1"] || !seen["198.51.100.1"] {
		t.Fatalf("expected both /24s: %v", got[:10])
	}
	if seen["203.0.113.0"] || seen["198.51.100.255"] {
		t.Fatal("network/broadcast address included")
	}
}

func TestPTRTargetsEmptyInput(t *testing.T) {
	if got := PTRTargets(nil, 4, 100); len(got) != 0 {
		t.Fatalf("targets: %v", got)
	}
}
