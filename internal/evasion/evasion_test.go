package evasion

import (
	"strings"
	"testing"
)

func TestDirectiveCoversEveryWebFramework(t *testing.T) {
	tests := []struct {
		framework string
		want      string
	}{
		{"artex", "ARTEX:"},
		{"strix", "Strix:"},
		{"pentagi", "PentAGI:"},
		{"shannon", "Shannon:"},
		{"cairn", "Cairn:"},
	}
	for _, tt := range tests {
		t.Run(tt.framework, func(t *testing.T) {
			got := Directive(tt.framework)
			if !strings.Contains(got, tt.want) || !strings.Contains(got, "Keep all exploit tests") {
				t.Fatalf("directive for %s missing expected content: %s", tt.framework, got)
			}
		})
	}
}

func TestAppendAndBounded(t *testing.T) {
	if got := Append("", "artex"); got != Directive("artex") {
		t.Fatalf("empty append=%q", got)
	}
	if got := Append("Assess the target.", "strix"); !strings.HasPrefix(got, "Assess the target.\n\nDetection hygiene") {
		t.Fatalf("append=%q", got)
	}
	existing := strings.Repeat("x", 20)
	if got := AppendBounded(existing, "cairn", 25); got != existing {
		t.Fatalf("bounded append exceeded limit: %q", got)
	}
	if got := AppendBounded(existing, "cairn", 2000); !strings.Contains(got, "Cairn:") {
		t.Fatalf("bounded append dropped directive: %q", got)
	}
}
