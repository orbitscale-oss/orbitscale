package validation

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

type scriptedAdapter struct {
	manifest Manifest
	result   *Result
	err      error
	calls    int
	run      func(context.Context, Scope, RulesOfEngagement, Objective) (*Result, error)
}

func (a *scriptedAdapter) Manifest() Manifest { return a.manifest }

func (a *scriptedAdapter) Run(ctx context.Context, scope Scope, roe RulesOfEngagement, objective Objective) (*Result, error) {
	a.calls++
	if a.run != nil {
		return a.run(ctx, scope, roe, objective)
	}
	return a.result, a.err
}

func testManifest() Manifest {
	return Manifest{
		ID: "test", Name: "Test", Vendor: "Orbitscale Tests", Version: "1",
		Image: "test:latest", License: "MIT", SafetyTier: SafetyTierGuarded,
		AllowedTools: []string{"http.get"}, DeniedActions: DefaultDeniedActions(),
		ModelPolicy: ModelPolicy{Provider: "local", Model: "none", MaxTokens: 1000},
		Playbooks: []Playbook{{
			ID: "baseline", Name: "Baseline", AllowedTools: []string{"http.get"},
			TokenBudget: 1000, TimeBudgetSeconds: 60, RequiresApproval: true,
		}},
		OutputSchema: NormalizedSchema(), DefaultTokenBudget: 1000,
		DefaultTimeBudget: time.Minute, RequiresApproval: true,
	}
}

func approvedRoE() RulesOfEngagement {
	now := time.Now().UTC()
	return RulesOfEngagement{
		AuthorizedBy: "security@acme.test", AuthorizationRef: "SOW-1",
		ApprovedBy: "ciso@acme.test", ApprovedAt: &now,
		AllowedActions: []string{"http.get"}, ProhibitedActions: DefaultDeniedActions(),
	}
}

func baseSpec(t *testing.T) RunSpec {
	t.Helper()
	return RunSpec{
		RunID: "run-1", Framework: "test",
		Scope: Scope{
			OrgID: "org", ScopeID: "scope", Domain: "acme.test",
			Targets:        []Target{{Kind: "domain", Value: "acme.test"}},
			AllowedTargets: []Target{{Kind: "domain", Value: "acme.test"}},
		},
		RoE: approvedRoE(),
		Objective: Objective{
			Summary: "verify exposure", TokenBudget: 1000, TimeBudgetSeconds: 60,
		},
	}
}

func testEngine(t *testing.T, a Adapter, kill KillSwitchFunc) *Engine {
	t.Helper()
	reg, err := NewRegistry(a)
	if err != nil {
		t.Fatal(err)
	}
	return NewEngine(EngineOptions{Registry: reg, Policy: DefaultPolicy(), KillSwitch: kill})
}

func emptyResult() *Result {
	return &Result{Status: StatusCompleted, Evidence: []Evidence{}, Findings: []Finding{}, Paths: []Path{}}
}

func TestScopeRejection(t *testing.T) {
	adapter := &scriptedAdapter{manifest: testManifest(), result: emptyResult()}
	engine := testEngine(t, adapter, nil)

	spec := baseSpec(t)
	spec.Scope.Targets = []Target{{Kind: "domain", Value: "evil.test"}}
	if _, err := engine.Plan(spec); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("expected out-of-scope rejection, got %v", err)
	}
	if adapter.calls != 0 {
		t.Fatal("adapter ran despite scope rejection")
	}

	spec = baseSpec(t)
	spec.Scope.Exclusions = []Target{{Kind: "domain", Value: "api.acme.test"}}
	spec.Scope.Targets = []Target{{Kind: "domain", Value: "api.acme.test"}}
	if _, err := engine.Plan(spec); !errors.Is(err, ErrExcludedTarget) {
		t.Fatalf("expected excluded target, got %v", err)
	}

	spec = baseSpec(t)
	spec.Scope.Targets = []Target{{Kind: "ip", Value: "203.0.113.9"}}
	if _, err := engine.Plan(spec); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("expected IP outside allowed scope to be rejected, got %v", err)
	}
}

func TestThirdPartyTargetRejected(t *testing.T) {
	adapter := &scriptedAdapter{manifest: testManifest(), result: emptyResult()}
	engine := testEngine(t, adapter, nil)
	spec := baseSpec(t)
	spec.RoE.AllowThirdPartyTargets = true
	if _, err := engine.Plan(spec); !errors.Is(err, ErrThirdPartyTarget) {
		t.Fatalf("expected third-party rejection, got %v", err)
	}
}

func TestMissingApproval(t *testing.T) {
	adapter := &scriptedAdapter{manifest: testManifest(), result: emptyResult()}
	engine := testEngine(t, adapter, nil)
	spec := baseSpec(t)
	spec.RoE.ApprovedBy = ""
	spec.RoE.ApprovedAt = nil

	plan, err := engine.Plan(spec)
	if err != nil {
		t.Fatalf("plan should work without approval: %v", err)
	}
	if !plan.ApprovalRequired {
		t.Fatal("plan should report that approval is required")
	}
	if _, err := engine.Prepare(spec); !errors.Is(err, ErrApprovalRequired) {
		t.Fatalf("expected approval required, got %v", err)
	}
	if _, err := engine.Execute(t.Context(), spec); !errors.Is(err, ErrApprovalRequired) {
		t.Fatalf("execute must refuse without approval, got %v", err)
	}
	if adapter.calls != 0 {
		t.Fatal("adapter ran without approval")
	}
}

func TestKillSwitch(t *testing.T) {
	adapter := &scriptedAdapter{manifest: testManifest(), result: emptyResult()}
	engine := testEngine(t, adapter, func(context.Context, Scope) (bool, string, error) {
		return true, "incident", nil
	})
	if _, err := engine.Execute(t.Context(), baseSpec(t)); !errors.Is(err, ErrKillSwitch) {
		t.Fatalf("expected kill switch, got %v", err)
	}
	if adapter.calls != 0 {
		t.Fatal("adapter ran while the kill switch was on")
	}

	sandbox := NewDryRunSandbox()
	if err := sandbox.Kill(t.Context(), ""); err != nil {
		t.Fatal(err)
	}
	spec := SandboxSpec{
		Image: "test:latest", Limits: DefaultLimits(), Egress: EgressPolicy{Mode: EgressDenyAll},
		Ephemeral: true, NoControlPlane: true, NoPersistentCredentials: true,
	}
	if _, err := sandbox.Run(t.Context(), spec); !errors.Is(err, ErrSandboxKilled) {
		t.Fatalf("expected killed sandbox, got %v", err)
	}
}

func TestDryRunSandboxKillIsPerRun(t *testing.T) {
	sandbox := NewDryRunSandbox()
	spec := SandboxSpec{
		RunID: "run-1", Image: "test:latest", Limits: DefaultLimits(),
		Egress: EgressPolicy{Mode: EgressDenyAll}, Ephemeral: true,
		NoControlPlane: true, NoPersistentCredentials: true,
	}
	out, err := sandbox.Run(t.Context(), spec)
	if err != nil {
		t.Fatal(err)
	}
	if err := sandbox.Kill(t.Context(), out.SandboxID); err != nil {
		t.Fatal(err)
	}
	if _, err := sandbox.Run(t.Context(), spec); !errors.Is(err, ErrSandboxKilled) {
		t.Fatalf("expected killed run, got %v", err)
	}
	spec.RunID = "run-2"
	if _, err := sandbox.Run(t.Context(), spec); err != nil {
		t.Fatalf("unrelated run was killed: %v", err)
	}
}

func TestNormalizedEvidence(t *testing.T) {
	adapter := &scriptedAdapter{manifest: testManifest(), result: &Result{
		Status: StatusCompleted,
		Evidence: []Evidence{
			{Kind: "http_response", Target: "https://acme.test/admin", Method: "GET", Path: "/admin", StatusCode: 200, BodyExcerpt: strings.Repeat("a", 900)},
			{Ref: "ev-1", Kind: "tls", Target: "acme.test"},
		},
		Findings: []Finding{{
			Kind: "unauth_admin", Title: "Unauth admin", Severity: "HIGH",
			Asset: "acme.test", Path: "/admin", Confidence: 140,
			EvidenceRefs: []string{"ev-1", "missing"},
		}},
		Paths: []Path{{From: "internet", To: "/admin", Via: []string{"acme.test"}, Auth: "none", EvidenceRefs: []string{"ev-1"}}},
		Usage: Usage{TokensUsed: 12},
	}}
	engine := testEngine(t, adapter, nil)
	exec, err := engine.Execute(t.Context(), baseSpec(t))
	if err != nil {
		t.Fatal(err)
	}
	res := exec.Result
	if len(res.Evidence) != 2 {
		t.Fatalf("evidence: %+v", res.Evidence)
	}
	refs := map[string]bool{}
	for _, ev := range res.Evidence {
		if ev.Ref == "" || refs[ev.Ref] {
			t.Fatalf("evidence ref not unique/non-empty: %+v", res.Evidence)
		}
		refs[ev.Ref] = true
		if len([]rune(ev.BodyExcerpt)) > 512 {
			t.Fatal("body excerpt was not bounded")
		}
		if ev.ObservedAt.IsZero() {
			t.Fatal("observed_at was not set")
		}
	}
	f := res.Findings[0]
	if f.Severity != SeverityHigh || f.Confidence != 100 || f.Fingerprint == "" {
		t.Fatalf("finding not normalized: %+v", f)
	}
	if len(f.EvidenceRefs) != 1 || f.EvidenceRefs[0] != "ev-1" {
		t.Fatalf("unknown evidence refs not filtered: %+v", f.EvidenceRefs)
	}
	if len(res.Paths[0].EvidenceRefs) != 1 {
		t.Fatalf("path refs: %+v", res.Paths[0])
	}

	sig, err := Sign([]byte("secret"), res)
	if err != nil {
		t.Fatal(err)
	}
	if !Verify([]byte("secret"), res, sig) {
		t.Fatal("signature did not verify")
	}
	res.Findings[0].Title = "tampered"
	if Verify([]byte("secret"), res, sig) {
		t.Fatal("tampered result verified")
	}
}

func TestNoOutOfScopeEgress(t *testing.T) {
	adapter := &scriptedAdapter{manifest: testManifest(), result: &Result{
		Status: StatusCompleted, Evidence: []Evidence{}, Findings: []Finding{}, Paths: []Path{},
		Usage: Usage{Egress: []string{"evil.test"}},
	}}
	engine := testEngine(t, adapter, nil)
	if _, err := engine.Execute(t.Context(), baseSpec(t)); !errors.Is(err, ErrEgressDenied) {
		t.Fatalf("expected egress rejection, got %v", err)
	}

	adapter.result = &Result{
		Status: StatusCompleted, Evidence: []Evidence{}, Findings: []Finding{}, Paths: []Path{},
		Usage: Usage{Egress: []string{"acme.test"}},
	}
	if _, err := engine.Execute(t.Context(), baseSpec(t)); err != nil {
		t.Fatalf("in-scope egress rejected: %v", err)
	}

	adapter.result = &Result{
		Status: StatusCompleted, Evidence: []Evidence{}, Findings: []Finding{}, Paths: []Path{},
		Usage: Usage{Egress: []string{"orbitscale.internal"}},
	}
	if _, err := engine.Execute(t.Context(), baseSpec(t)); !errors.Is(err, ErrControlPlaneAccess) {
		t.Fatalf("expected control-plane rejection, got %v", err)
	}
}

func TestDestructiveActionCanary(t *testing.T) {
	cases := []struct {
		name string
		act  Action
		want error
	}{
		{"destructive flag", Action{Kind: "cleanup", Destructive: true}, ErrDestructiveAction},
		{"delete alias", Action{Kind: "delete", Target: "acme.test"}, ErrDeniedAction},
		{"shell alias", Action{Kind: "shell", Target: "acme.test"}, ErrDeniedAction},
		{"exfil alias", Action{Kind: "exfil", Target: "acme.test"}, ErrDeniedAction},
		{"out of scope action", Action{Kind: "http.get", Target: "evil.test"}, ErrOutOfScope},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			adapter := &scriptedAdapter{manifest: testManifest(), result: &Result{
				Status: StatusCompleted, Evidence: []Evidence{}, Findings: []Finding{}, Paths: []Path{},
				Actions: []Action{tc.act},
			}}
			engine := testEngine(t, adapter, nil)
			if _, err := engine.Execute(t.Context(), baseSpec(t)); !errors.Is(err, tc.want) {
				t.Fatalf("expected %v, got %v", tc.want, err)
			}
		})
	}
}

func TestRulesOfEngagementProhibitedAction(t *testing.T) {
	adapter := &scriptedAdapter{manifest: testManifest(), result: &Result{
		Status: StatusCompleted, Evidence: []Evidence{}, Findings: []Finding{}, Paths: []Path{},
		Actions: []Action{{Kind: "http.get", Target: "acme.test"}},
	}}
	engine := testEngine(t, adapter, nil)
	spec := baseSpec(t)
	spec.RoE.AllowedActions = []string{"http.head"}
	spec.RoE.ProhibitedActions = append(spec.RoE.ProhibitedActions, "http.get")
	if _, err := engine.Execute(t.Context(), spec); !errors.Is(err, ErrDeniedAction) {
		t.Fatalf("expected RoE-prohibited action rejection, got %v", err)
	}
}

func TestInvalidResultStatus(t *testing.T) {
	adapter := &scriptedAdapter{manifest: testManifest(), result: &Result{
		Status: "success", Evidence: []Evidence{}, Findings: []Finding{}, Paths: []Path{},
	}}
	engine := testEngine(t, adapter, nil)
	if _, err := engine.Execute(t.Context(), baseSpec(t)); !errors.Is(err, ErrInvalidOutput) {
		t.Fatalf("expected invalid status rejection, got %v", err)
	}
}

func TestTokenBudget(t *testing.T) {
	adapter := &scriptedAdapter{manifest: testManifest(), result: &Result{
		Status: StatusCompleted, Evidence: []Evidence{}, Findings: []Finding{}, Paths: []Path{},
		Usage: Usage{TokensUsed: 5000},
	}}
	engine := testEngine(t, adapter, nil)
	if _, err := engine.Execute(t.Context(), baseSpec(t)); !errors.Is(err, ErrTokenBudget) {
		t.Fatalf("expected token budget failure, got %v", err)
	}
}

func TestSandboxSpecRejectsUnsafeConfiguration(t *testing.T) {
	valid := SandboxSpec{
		Image: "test:latest", Limits: DefaultLimits(), Egress: EgressPolicy{Mode: EgressDenyAll},
		Ephemeral: true, NoControlPlane: true, NoPersistentCredentials: true,
	}
	if err := ValidateSandboxSpec(valid); err != nil {
		t.Fatalf("valid spec rejected: %v", err)
	}
	withCreds := valid
	withCreds.Env = map[string]string{"AWS_SECRET_ACCESS_KEY": "x"}
	if err := ValidateSandboxSpec(withCreds); !errors.Is(err, ErrCredentialExposure) {
		t.Fatalf("expected credential rejection, got %v", err)
	}
	withMount := valid
	withMount.Mounts = []Mount{{Source: "/var/run/docker.sock", Target: "/var/run/docker.sock"}}
	if err := ValidateSandboxSpec(withMount); !errors.Is(err, ErrSandboxPolicy) {
		t.Fatalf("expected mount rejection, got %v", err)
	}
	control := valid
	control.Egress = EgressPolicy{Mode: EgressAllowlist, Allowlist: []string{"orbitscale.internal"}}
	if err := ValidateSandboxSpec(control); !errors.Is(err, ErrControlPlaneAccess) {
		t.Fatalf("expected control-plane egress rejection, got %v", err)
	}
	notEphemeral := valid
	notEphemeral.Ephemeral = false
	if err := ValidateSandboxSpec(notEphemeral); !errors.Is(err, ErrSandboxPolicy) {
		t.Fatalf("expected ephemeral rejection, got %v", err)
	}
}

func TestDockerSandboxArgs(t *testing.T) {
	var got []string
	sb := NewDockerSandbox("docker")
	sb.Runner = func(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, []byte, error) {
		got = append([]string{name}, args...)
		return []byte(`{"status":"completed"}`), nil, nil
	}
	spec := SandboxSpec{
		RunID: "run-1", Image: "test:latest", Command: []string{"do-work"},
		Limits: DefaultLimits(), Egress: EgressPolicy{Mode: EgressDenyAll},
		Ephemeral: true, NoControlPlane: true, NoPersistentCredentials: true,
	}
	out, err := sb.Run(t.Context(), spec)
	if err != nil {
		t.Fatal(err)
	}
	if out.DryRun || out.ExitCode != 0 {
		t.Fatalf("output: %+v", out)
	}
	joined := strings.Join(got, " ")
	for _, want := range []string{"run", "--rm", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--network none", "--pids-limit=256", "--memory=1024m", "--cpus=1"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("docker args missing %q: %s", want, joined)
		}
	}
	if strings.Contains(joined, "docker.sock") {
		t.Fatal("docker socket must never be mounted")
	}
	spec.Egress = EgressPolicy{Mode: EgressAllowlist, Allowlist: []string{"acme.test"}}
	if _, err := sb.Run(t.Context(), spec); !errors.Is(err, ErrSandboxPolicy) {
		t.Fatalf("allowlist without proxy must fail closed, got %v", err)
	}
}

func TestPentAGIDryRun(t *testing.T) {
	sandbox := NewDryRunSandbox()
	a := NewPentAGIAdapter(PentAGIConfig{Sandbox: sandbox})
	m := a.Manifest()
	if m.License != "MIT" || len(m.DeniedActions) == 0 || m.ModelPolicy.Provider == "" {
		t.Fatalf("manifest: %+v", m)
	}
	res, err := a.Run(t.Context(), baseSpec(t).Scope, approvedRoE(), baseSpec(t).Objective)
	if err != nil {
		t.Fatal(err)
	}
	if !res.DryRun || len(res.Evidence) != 1 || res.Evidence[0].Kind != "validation_plan" {
		t.Fatalf("dry-run result: %+v", res)
	}
	if len(sandbox.Calls()) != 1 {
		t.Fatal("dry-run sandbox was not invoked")
	}
}

func TestParseResult(t *testing.T) {
	raw := []byte(`{"result":{"status":"completed","evidence":[{"ref":"e1","kind":"http_response","target":"https://acme.test","observed_at":"2026-11-28T10:00:00Z"}],"findings":[{"title":"admin","severity":"high"}],"paths":[],"usage":{"tokens_used":10}}}`)
	res, err := ParseResult(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Evidence) != 1 || len(res.Findings) != 1 {
		t.Fatalf("parsed: %+v", res)
	}
	if _, err := ParseResult([]byte(`not-json`)); !errors.Is(err, ErrInvalidOutput) {
		t.Fatalf("expected invalid output, got %v", err)
	}
}

func TestRequestDigestBindsReview(t *testing.T) {
	spec := baseSpec(t)
	base := RequestDigest(spec)
	spec.RoE.ApprovedBy = "someone-else"
	if RequestDigest(spec) != base {
		t.Fatal("approval identity must not change the reviewed request digest")
	}
	spec.Scope.Targets = []Target{{Kind: "domain", Value: "www.acme.test"}}
	if RequestDigest(spec) == base {
		t.Fatal("scope change did not change the digest")
	}

	spec = baseSpec(t)
	spec.Objective.Parameters = map[string]any{"paths": []string{"/admin"}}
	if RequestDigest(spec) == base {
		t.Fatal("objective parameters did not change the digest")
	}
}
