package validation

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestManifestMarketplaceFields(t *testing.T) {
	m := testManifest()
	if err := m.Validate(); err != nil {
		t.Fatalf("valid manifest rejected: %v", err)
	}
	if !strings.HasPrefix(m.Checksum(), "sha256:") {
		t.Fatalf("checksum: %q", m.Checksum())
	}
	if m.Checksum() != testManifest().Checksum() {
		t.Fatal("manifest checksum is not deterministic")
	}
	changed := testManifest()
	changed.Version = "2"
	if changed.Checksum() == m.Checksum() {
		t.Fatal("manifest version change did not change the checksum")
	}

	cases := []struct {
		name string
		mut  func(*Manifest)
	}{
		{"missing vendor", func(m *Manifest) { m.Vendor = "" }},
		{"missing version", func(m *Manifest) { m.Version = "" }},
		{"missing name", func(m *Manifest) { m.Name = "" }},
		{"invalid safety tier", func(m *Manifest) { m.SafetyTier = "unbounded" }},
		{"missing playbooks", func(m *Manifest) { m.Playbooks = nil }},
		{"bad image digest", func(m *Manifest) { m.ImageDigest = "latest" }},
		{"duplicate playbook", func(m *Manifest) {
			m.Playbooks = append(m.Playbooks, m.Playbooks[0])
		}},
		{"playbook outside allowlist", func(m *Manifest) {
			m.Playbooks[0].AllowedTools = []string{"http.get", "mcp.tools_list"}
		}},
		{"playbook denied action", func(m *Manifest) {
			m.Playbooks[0].AllowedTools = []string{"shell_exec"}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := testManifest()
			tc.mut(&m)
			if err := m.Validate(); !errors.Is(err, ErrInvalidManifest) {
				t.Fatalf("expected invalid manifest, got %v", err)
			}
		})
	}
}

func TestInstallDigestValidation(t *testing.T) {
	m := testManifest()
	m.ImageDigest = "sha256:" + strings.Repeat("a", 64)
	if err := ValidateInstallDigest(m, m.ImageDigest); err != nil {
		t.Fatalf("matching digest rejected: %v", err)
	}
	other := "sha256:" + strings.Repeat("b", 64)
	if err := ValidateInstallDigest(m, other); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("expected digest mismatch, got %v", err)
	}
	if err := ValidateInstallDigest(m, "sha256:short"); !errors.Is(err, ErrInvalidManifest) {
		t.Fatalf("expected invalid digest, got %v", err)
	}
	if err := ValidatePinnedDigest("latest"); !errors.Is(err, ErrInvalidManifest) {
		t.Fatalf("mutable tag must be rejected, got %v", err)
	}
}

func TestCatalogShellManifests(t *testing.T) {
	pentagi := NewPentAGIAdapter(PentAGIConfig{Sandbox: NewDryRunSandbox()})
	artex := NewARTEXAdapter(ShellConfig{Sandbox: NewDryRunSandbox()})
	strix := NewStrixAdapter(ShellConfig{Sandbox: NewDryRunSandbox()})
	reg, err := NewRegistry(pentagi, artex, strix)
	if err != nil {
		t.Fatal(err)
	}
	manifests := reg.Manifests()
	if len(manifests) != 3 {
		t.Fatalf("registry: %+v", manifests)
	}
	want := map[string]string{
		"pentagi": SafetyTierGuarded,
		"artex":   SafetyTierRestricted,
		"strix":   SafetyTierGuarded,
	}
	for _, m := range manifests {
		if m.Vendor == "" || m.SafetyTier != want[m.ID] || len(m.Playbooks) == 0 {
			t.Fatalf("incomplete manifest: %+v", m)
		}
		if !m.RequiresApproval {
			t.Fatalf("%s must require approval", m.ID)
		}
	}
}

func TestShellAdapterDryRun(t *testing.T) {
	for _, a := range []*ShellAdapter{
		NewARTEXAdapter(ShellConfig{Sandbox: NewDryRunSandbox()}),
		NewStrixAdapter(ShellConfig{Sandbox: NewDryRunSandbox()}),
	} {
		res, err := a.Run(t.Context(), baseSpec(t).Scope, approvedRoE(), baseSpec(t).Objective)
		if err != nil {
			t.Fatal(err)
		}
		if !res.DryRun || len(res.Findings) != 0 {
			t.Fatalf("%s dry run: %+v", a.Manifest().ID, res)
		}
		if len(res.Evidence) != 1 || res.Evidence[0].Kind != "validation_plan" {
			t.Fatalf("%s plan evidence: %+v", a.Manifest().ID, res.Evidence)
		}
	}
}

func TestDockerSandboxHardening(t *testing.T) {
	var got []string
	sb := NewDockerSandbox("docker")
	sb.Runner = func(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, []byte, error) {
		got = append([]string{name}, args...)
		return []byte(`{"status":"completed"}`), nil, nil
	}
	spec := SandboxSpec{
		RunID: "run-hardened", Image: "test:latest", Command: []string{"work"},
		Limits: Limits{CPU: 1, MemoryMB: 512, PIDs: 128, DiskMB: 64, Timeout: time.Minute},
		Egress: EgressPolicy{Mode: EgressDenyAll}, Ephemeral: true,
		NoControlPlane: true, NoPersistentCredentials: true,
	}
	if _, err := sb.Run(t.Context(), spec); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(got, " ")
	for _, want := range []string{
		"--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
		"--user 65534:65534", "--ipc=none", "--network none",
		"--pids-limit=128", "--memory=512m", "--memory-swap=512m", "--cpus=1",
		"--ulimit nofile=256:256", "--ulimit nproc=128:128",
		"noexec", "nosuid", "nodev",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("hardened docker args missing %q: %s", want, joined)
		}
	}
	if strings.Contains(joined, "docker.sock") {
		t.Fatal("docker socket must never be mounted")
	}
}
