package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateCLIDryRun(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "plan.json")
	err := run([]string{
		"validate", "--scope", "acme.test",
		"--authorized-by", "security@acme.test",
		"--authorization-ref", "SOW-2026-1",
		"--target", "www.acme.test",
		"--json", "--out", out,
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		DryRun           bool `json:"dry_run"`
		ApprovalRequired bool `json:"approval_required"`
		Plan             struct {
			Framework string `json:"framework"`
			Digest    string `json:"request_digest"`
			Scope     struct {
				Targets []struct {
					Value string `json:"value"`
				} `json:"targets"`
			} `json:"scope"`
			Sandbox struct {
				Egress struct {
					Mode      string   `json:"mode"`
					Allowlist []string `json:"allowlist"`
				} `json:"egress"`
			} `json:"sandbox"`
		} `json:"plan"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if !doc.DryRun || !doc.ApprovalRequired {
		t.Fatalf("plan flags: %+v", doc)
	}
	if doc.Plan.Framework != "pentagi" || doc.Plan.Digest == "" {
		t.Fatalf("plan: %+v", doc.Plan)
	}
	if len(doc.Plan.Scope.Targets) != 1 || doc.Plan.Scope.Targets[0].Value != "www.acme.test" {
		t.Fatalf("targets: %+v", doc.Plan.Scope.Targets)
	}
	joined := strings.Join(doc.Plan.Sandbox.Egress.Allowlist, ",")
	if !strings.Contains(joined, "www.acme.test") {
		t.Fatalf("egress allowlist: %s", joined)
	}
}

func TestValidateCLIRejectsForeignTarget(t *testing.T) {
	err := run([]string{
		"validate", "--scope", "acme.test",
		"--authorized-by", "security@acme.test",
		"--authorization-ref", "SOW-2026-1",
		"--target", "evil.test",
	})
	if err == nil || !strings.Contains(err.Error(), "outside the authorized scope") {
		t.Fatalf("expected scope rejection, got %v", err)
	}
}

func TestValidateCLIRequiresAuthorization(t *testing.T) {
	err := run([]string{"validate", "--scope", "acme.test"})
	if err == nil || !strings.Contains(err.Error(), "--authorized-by is required") {
		t.Fatalf("expected authorization requirement, got %v", err)
	}
}
