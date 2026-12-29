package api

import (
	"strings"
	"testing"

	"github.com/orbitscale-oss/orbitscale/internal/config"
)

func TestFrameworkEvasionAppendAllFrameworks(t *testing.T) {
	enabled := &Server{cfg: config.Config{FrameworkEvasion: true}}
	disabled := &Server{cfg: config.Config{}}
	for _, framework := range []string{"artex", "pentagi", "strix", "shannon", "cairn"} {
		got := enabled.appendFrameworkEvasion("Assess the target.", framework)
		if !strings.HasPrefix(got, "Assess the target.\n\nDetection hygiene") {
			t.Fatalf("%s append=%q", framework, got)
		}
		if plain := disabled.appendFrameworkEvasion("Assess the target.", framework); plain != "Assess the target." {
			t.Fatalf("%s disabled append=%q", framework, plain)
		}
	}
	if got := enabled.appendBoundedFrameworkEvasion("short", "shannon", 1000); !strings.Contains(got, "Shannon:") {
		t.Fatalf("bounded enabled=%q", got)
	}
	if got := enabled.appendBoundedFrameworkEvasion("short", "shannon", 10); got != "short" {
		t.Fatalf("bounded overflow=%q", got)
	}
}
