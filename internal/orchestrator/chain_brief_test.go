package orchestrator

import (
	"strings"
	"testing"

	"github.com/orbitscale-oss/orbitscale/internal/scanpolicy"
)

func TestChainWorkspaceBriefNoiseFilterToggle(t *testing.T) {
	enabled := chainWorkspaceBrief("org-1", "run-1", "scope-1", nil, nil, nil, true)
	if !strings.Contains(enabled, scanpolicy.Header) {
		t.Fatalf("chainWorkspaceBrief missing noise exclusion header: %s", enabled)
	}
	disabled := chainWorkspaceBrief("org-1", "run-1", "scope-1", nil, nil, nil, false)
	if strings.Contains(disabled, scanpolicy.Header) {
		t.Fatalf("chainWorkspaceBrief should omit noise exclusion header when disabled: %s", disabled)
	}
}
