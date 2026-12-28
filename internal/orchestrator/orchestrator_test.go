package orchestrator

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thebigbone/orbitscale/internal/store"
)

func TestBuildAliasesDedup(t *testing.T) {
	base := store.OrchestratorObservationInput{
		Title: "Unauthenticated access to admin data", Summary: "RSC payload leaks members",
		Asset: "alpha.example.test", URL: "https://alpha.example.test/admin/members", Route: "/admin/members",
		CWE: "CWE-862", VulnClass: "access_control", TaskID: "task-1", SourceFindingID: "f1",
	}
	a := base
	a.Framework = "strix"
	aliasesA, fpA := BuildAliasesAndFingerprint(&a)
	b := base
	b.Framework = "artex"
	b.Title = "Missing authorization on admin members endpoint"
	b.Summary = "Full member database exposed"
	b.SourceFindingID = "f2"
	aliasesB, fpB := BuildAliasesAndFingerprint(&b)
	shared := false
	for _, alias := range aliasesA {
		for _, other := range aliasesB {
			if alias == other {
				shared = true
			}
		}
	}
	if !shared {
		t.Fatalf("expected shared alias across frameworks: %v vs %v", aliasesA, aliasesB)
	}
	if fpA != fpB {
		t.Fatalf("expected same primary fingerprint for same web identity: %s != %s", fpA, fpB)
	}
	c := base
	c.Framework = "strix"
	c.Asset = "beta.example.test"
	c.URL = "https://beta.example.test/admin/members"
	_, fpC := BuildAliasesAndFingerprint(&c)
	if fpC == fpA {
		t.Fatal("different assets must not merge")
	}
	d := base
	d.Asset = ""
	d.URL = ""
	d.Route = ""
	d.CVEID = "CVE-2026-1234"
	d.Framework = "artex"
	d.SourceFindingID = "cve-1"
	_, fpD := BuildAliasesAndFingerprint(&d)
	e := d
	e.Asset = "other.example.test"
	e.Framework = "strix"
	e.SourceFindingID = "cve-2"
	_, fpE := BuildAliasesAndFingerprint(&e)
	if fpD == fpE {
		t.Fatal("same CVE on different assets must not merge")
	}
}

func sampleBundle(framework, taskID string) store.OrchestratorTraceBundle {
	finding := map[string]any{
		"id": "vuln-1", "name": "Unauthenticated admin data exposure", "severity": "high",
		"status": "reported", "vuln_class": "CWE-862", "external_id": "vuln-1",
		"summary":  "The admin page leaks all member records to unauthenticated GET /admin/members requests.",
		"evidence": "Captured unauthenticated response: HTTP 200 text/x-component with 426 member records. PoC: curl -H 'RSC: 1' https://alpha.example.test/admin/members",
		"data": map[string]any{
			"cwe": "CWE-862", "cvss": 7.5, "confidence": "high", "target": "https://alpha.example.test",
			"evidence":        "Full evidence body: unauthenticated GET /admin/members returned 200 with all records.",
			"poc_description": "curl https://alpha.example.test/admin/members",
		},
	}
	doc := map[string]any{
		"framework": framework, "task_id": taskID, "findings": []any{finding},
		"assets": []any{map[string]any{"type": "domain", "value": "alpha.example.test", "label": "alpha.example.test"}},
		"tokens": map[string]any{"input_tokens": 100, "output_tokens": 50, "total_tokens": 150, "cost_usd": 0.01},
		"raw":    map[string]any{"repository": "acme/web"},
	}
	trace, _ := json.Marshal(doc)
	return store.OrchestratorTraceBundle{
		ID: "trace-" + framework, Framework: framework, TaskID: taskID,
		TaskName: "web assessment", TaskStatus: "completed", ScopeID: "scope-1",
		ScopeDomain: "example.test", CollectedAt: time.Now().UTC(), SHA256: aliasHash(string(trace)),
		Trace: trace,
	}
}

func TestValidationReasoningMethodology(t *testing.T) {
	finding := &store.OrchestratorFinding{
		ID: "finding-reason", Fingerprint: "fp-reason", Title: "Unauthenticated admin data exposure",
		Summary:  "Anonymous GET /admin/members returns member records without authentication.",
		Severity: "high", Asset: "alpha.example.test", URL: "https://alpha.example.test/admin/members",
		Route: "/admin/members", VulnClass: "access_control", CWE: "CWE-862", ValidationState: "confirmed", Confidence: 85,
	}
	obs := []store.OrchestratorObservation{{
		ID: "obs-reason", SourceKey: "strix:t:1", Framework: "strix", TaskID: "t", SourceFindingID: "1",
		Title: finding.Title, Summary: finding.Summary, Asset: finding.Asset, URL: finding.URL,
		Evidence: map[string]any{"evidence_text": "Captured unauthenticated response HTTP 200 with member records."},
	}}
	checks := []map[string]any{{
		"url": finding.URL, "method": "GET", "status": 200, "bytes": 1200,
		"matched_markers": []any{"member", "email"},
	}}
	r := buildValidationReasoning(finding, obs, "confirmed", "http", "Reproduced live: HTTP 200 with member records", checks, map[string]any{}, map[string]any{})
	if survived, _ := r.Falsification["survived"].(bool); !survived || r.Falsification["status"] != "survived" {
		t.Fatalf("confirmed finding did not survive falsification: %+v", r.Falsification)
	}
	path, _ := r.AttackerFirst["attack_path"].([]map[string]any)
	if len(path) < 3 {
		t.Fatalf("missing attacker-first path: %+v", r.AttackerFirst)
	}
	if applicable, _ := r.Remediation["applicable"].(bool); !applicable {
		t.Fatalf("confirmed finding should have remediation: %+v", r.Remediation)
	}
	if caps, _ := r.Remediation["capabilities_gained"].([]string); len(caps) == 0 {
		t.Fatalf("missing capabilities gained: %+v", r.Remediation)
	}
	if changes, _ := r.Remediation["targeted_changes"].([]map[string]any); len(changes) == 0 {
		t.Fatalf("missing targeted changes: %+v", r.Remediation)
	}
	// Falsification must discard a claim contradicted by an auth control.
	checks[0]["status"] = 403
	discarded := buildValidationReasoning(finding, obs, "false_positive", "http", "Unauthenticated replay was rejected with HTTP 403", checks, map[string]any{}, map[string]any{})
	if survived, _ := discarded.Falsification["survived"].(bool); survived || discarded.Falsification["status"] != "discarded" {
		t.Fatalf("false positive was not discarded: %+v", discarded.Falsification)
	}
	if applicable, _ := discarded.Remediation["applicable"].(bool); applicable {
		t.Fatalf("discarded finding should not carry remediation: %+v", discarded.Remediation)
	}
	if flaws, _ := discarded.Falsification["blocking_controls"].([]string); len(flaws) == 0 {
		t.Fatalf("expected blocking control from HTTP 403: %+v", discarded.Falsification)
	}
}

func TestParseTraceFindings(t *testing.T) {
	bundle := sampleBundle("strix", "strix-task-1")
	normalized, err := ParseTraceFindings(bundle)
	if err != nil {
		t.Fatal(err)
	}
	if len(normalized) != 1 {
		t.Fatalf("findings=%d", len(normalized))
	}
	obs := normalized[0].Input
	if obs.Asset != "alpha.example.test" || obs.URL == "" || obs.Route != "/admin/members" {
		t.Fatalf("asset extraction failed: asset=%q url=%q route=%q", obs.Asset, obs.URL, obs.Route)
	}
	if obs.CWE != "CWE-862" || obs.Severity != "high" || obs.CVSS != 7.5 {
		t.Fatalf("normalization failed: %+v", obs)
	}
	if len(normalized[0].Aliases) == 0 || obs.Fingerprint == "" {
		t.Fatalf("missing identity: %+v", normalized[0])
	}
}

func TestValidateEvidenceVerdicts(t *testing.T) {
	finding := &store.OrchestratorFinding{
		ID: "finding-1", Fingerprint: "fp-1", Title: "Admin data exposure",
		Summary: "admin data leak", Severity: "high", Asset: "alpha.example.test",
		URL: "https://alpha.example.test/admin/members", CWE: "CWE-862",
		ValidationState: "candidate", Confidence: 65,
		Sources: []store.OrchestratorFindingSource{{Framework: "strix", TaskID: "t1", SourceFindingID: "f1"}},
	}
	obs := store.OrchestratorObservation{
		ID: "obs-1", SourceKey: "strix:t1:f1", Framework: "strix", TaskID: "t1",
		SourceFindingID: "f1", Asset: "alpha.example.test", URL: finding.URL,
		ValidationState: "candidate",
		Evidence:        map[string]any{"evidence_text": "HTTP 200 unauthenticated response with all member records"},
		RawRef:          map[string]any{"trace_id": "trace-1", "source_finding_id": "f1", "trace_sha256": "abc"},
		Raw:             map[string]any{"finding": map[string]any{"evidence": "long proof body text more than twenty chars"}},
	}
	result := ValidateEvidence(finding, []store.OrchestratorObservation{obs})
	if result.Verdict != "needs_review" {
		t.Fatalf("single-source verdict=%s summary=%s", result.Verdict, result.Summary)
	}
	if passed, _ := result.EvidenceCheck["passed"].(bool); !passed {
		t.Fatalf("evidence check should pass: %+v", result.EvidenceCheck)
	}
	if result.Plan["next_action"] != "active_validation" {
		t.Fatalf("plan=%v", result.Plan)
	}
	obs2 := obs
	obs2.ID = "obs-2"
	obs2.SourceKey = "artex:t2:f2"
	obs2.Framework = "artex"
	obs2.RawRef = map[string]any{"trace_id": "trace-2", "source_finding_id": "f2", "trace_sha256": "def"}
	obs2.Evidence = map[string]any{"evidence_text": "Independent reproduction: 426 member records returned by unauthenticated GET"}
	result = ValidateEvidence(finding, []store.OrchestratorObservation{obs, obs2})
	if result.Verdict != "confirmed" {
		t.Fatalf("cross-framework verdict=%s summary=%s", result.Verdict, result.Summary)
	}
	if result.Plan["next_action"] != "none" {
		t.Fatalf("confirmed plan=%v", result.Plan)
	}
	weak := obs
	weak.Evidence = map[string]any{}
	weak.RawRef = map[string]any{}
	weak.Raw = map[string]any{}
	result = ValidateEvidence(finding, []store.OrchestratorObservation{weak})
	if result.Verdict != "inconclusive" {
		t.Fatalf("missing evidence verdict=%s summary=%s", result.Verdict, result.Summary)
	}
}

func TestEngineIntegration(t *testing.T) {
	url := os.Getenv("ORBITSCALE_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("set ORBITSCALE_TEST_DATABASE_URL to run orchestrator integration tests")
	}
	ctx := t.Context()
	st, err := store.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("orch-%d", time.Now().UnixNano())
	org, err := st.CreateExposureOrg(ctx, name, name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, q := range []string{
			`DELETE FROM orchestrator_runs WHERE org_id=$1`, `DELETE FROM agent_traces WHERE org_id=$1`,
			`DELETE FROM exposure_findings WHERE org_id=$1`, `DELETE FROM scopes WHERE org_id=$1`, `DELETE FROM orgs WHERE id=$1`,
		} {
			_, _ = st.Pool.Exec(context.WithoutCancel(t.Context()), q, org.ID)
		}
	})
	now := time.Now().UTC()
	scope, err := st.CreateCheckupScope(ctx, store.CheckupScope{
		OrgID: org.ID, Domain: "example.test", Status: "verified", VerifiedAt: &now,
		Schedule: "weekly", Enabled: true, MaxAssets: 100, Ports: []int{80, 443},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Seed two framework traces that describe the same cross-framework issue.
	for _, framework := range []string{"strix", "artex"} {
		bundle := sampleBundle(framework, framework+"-task-1")
		trace := bundle.Trace
		if _, err := st.SaveAgentTrace(ctx, store.AgentTraceInput{
			OrgID: org.ID, Framework: framework, TaskID: bundle.TaskID,
			TaskName: bundle.TaskName, TaskStatus: "completed", ScopeID: scope.ID,
			SHA256: aliasHash(string(trace)), SizeBytes: int64(len(trace)),
			EventCount: 0, AssetCount: 1, FindingCount: 1,
			Metadata: map[string]any{"framework": framework}, Trace: trace, Events: []byte("[]"),
		}); err != nil {
			t.Fatal(err)
		}
	}
	run, err := st.CreateOrchestratorRun(ctx, store.OrchestratorRunInput{OrgID: org.ID, Mode: "analyze", RequestedBy: "test"})
	if err != nil {
		t.Fatal(err)
	}
	fakePi := filepath.Join(t.TempDir(), "fake-pi.py")
	fakeScript := `#!/usr/bin/env python3
import json, os, re, sys, glob
prompt = sys.argv[-1] if len(sys.argv) > 1 else ""
os.makedirs("workers", exist_ok=True)
def reply(text="ok", inp=10, out=5):
    print(json.dumps({"type":"message_end","message":{"role":"assistant","content":[{"type":"text","text":text}],"usage":{"input":inp,"output":out,"cacheRead":0,"cost":{"total":0.001}}}}))
if "You are the Chain Planner" in prompt:
    plan = {"workers":[{"id":"w1","name":"Credential chain worker","focus":"credentials","prompt":"Find credential chains","files":[]},{"id":"w2","name":"Access chain worker","focus":"access","prompt":"Find access chains","files":[]}]}
    open("plan.json","w").write(json.dumps(plan))
    reply("planned")
elif "You are Chain Worker" in prompt:
    m = re.search(r"Chain Worker (w[0-9]+)", prompt)
    wid = m.group(1) if m else "w1"
    findings = json.load(open("findings.json"))
    manifest = json.load(open("manifest.json"))
    fid = findings[0]["id"] if findings else "finding-1"
    tid = manifest["traces"][0]["trace_id"] if manifest.get("traces") else "trace-1"
    chain = {"title": "Fake agent chain " + wid, "thesis": "Worker " + wid + " found a chain.", "summary": "Evidence-backed fake chain for orchestration test.", "severity": "high", "impact_score": 80, "confidence": 74, "status": "partially_validated", "steps": [
        {"order": 1, "kind": "finding", "title": "Finding step", "summary": "Entry finding", "finding_ids": [fid], "trace_id": tid, "evidence_refs": [{"finding_id": fid, "trace_id": tid, "excerpt": "finding evidence"}], "state": "confirmed", "confidence": 85},
        {"order": 2, "kind": "finding", "title": "Impact step", "summary": "Downstream impact", "finding_ids": [fid], "trace_id": tid, "evidence_refs": [{"finding_id": fid, "trace_id": tid, "excerpt": "impact evidence"}], "state": "observed", "confidence": 70}
    ]}
    open("workers/worker-" + wid + ".json","w").write(json.dumps({"chains":[chain]}))
    reply("worker done")
elif "You are the Chain Evaluator" in prompt:
    files = sorted(glob.glob("workers/worker-*.json"))
    chains = []
    for f in files:
        try:
            chains.extend(json.load(open(f)).get("chains", []))
        except Exception:
            pass
    open("chains.json","w").write(json.dumps({"chains": chains[:1]}))
    reply("evaluated", inp=20, out=10)
else:
    reply("unexpected")
`
	if err := os.WriteFile(fakePi, []byte(fakeScript), 0o755); err != nil {
		t.Fatal(err)
	}
	engine := New(st, slog.New(slog.NewTextHandler(io.Discard, nil)))
	engine.EnableChainAgents(ChainAgentConfig{
		Binary: fakePi, WorkspaceRoot: t.TempDir(), BaseURL: "https://api.surplusintelligence.ai/v1",
		Model: "surplus/deepseek-v4.1-flash-1017", APIKey: "test-key", ThinkingLevel: "high",
		Workers: 2, Timeout: 30 * time.Second,
	})
	if err := engine.Run(ctx, org.ID, run.ID); err != nil {
		t.Fatal(err)
	}
	final, err := st.GetOrchestratorRunDetail(ctx, org.ID, run.ID)
	if err != nil {
		t.Fatal(err)
	}
	if final.Status != "completed" {
		t.Fatalf("status=%s error=%s summary=%v", final.Status, final.Error, final.Summary)
	}
	if len(final.Steps) != 2 || final.Steps[0].Stage != "validate" || final.Steps[1].Stage != "chains" {
		t.Fatalf("expected live-validation and chain steps, got %v", final.Steps)
	}
	for _, step := range final.Steps {
		if step.Status != "completed" {
			t.Fatalf("step %s status=%s error=%s", step.Stage, step.Status, step.Error)
		}
	}
	findings, total, err := st.ListOrchestratorFindings(ctx, store.OrchestratorFindingFilter{OrgID: org.ID, RunID: run.ID})
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 || len(findings) != 1 {
		t.Fatalf("expected 1 finding, got total=%d %+v", total, findings)
	}
	finding := findings[0]
	if finding.SourceCount != 2 {
		t.Fatalf("expected 2 sources on merged finding: %+v", finding.Sources)
	}
	if finding.ValidationState != "confirmed" {
		t.Fatalf("expected confirmed cross-framework verdict, got %s", finding.ValidationState)
	}
	vals, valTotal, err := st.ListOrchestratorValidations(ctx, store.OrchestratorValidationFilter{OrgID: org.ID, RunID: run.ID})
	if err != nil {
		t.Fatal(err)
	}
	if valTotal == 0 || vals[0].Verdict != "confirmed" || !strings.HasPrefix(vals[0].Signature, "hmac-sha256:") {
		t.Fatalf("validation=%+v", vals)
	}
	chains, chainTotal, err := st.ListOrchestratorChains(ctx, store.OrchestratorChainFilter{OrgID: org.ID, RunID: run.ID})
	if err != nil {
		t.Fatal(err)
	}
	if chainTotal != 1 || len(chains) != 1 || chains[0].Status != "partially_validated" ||
		!strings.Contains(chains[0].Title, "Fake agent chain") || len(chains[0].Steps) != 2 {
		t.Fatalf("agent chain not persisted: total=%d chains=%+v", chainTotal, chains)
	}
	if final.Summary["chain_agent"] == nil {
		t.Fatalf("chain agent metadata missing from run summary: %v", final.Summary)
	}
	ws := filepath.Join(engine.Chain.cfg.WorkspaceRoot, org.ID, run.ID)
	for _, rel := range []string{"plan.json", "workers/worker-w1.json", "workers/worker-w2.json", "chains.json"} {
		if _, err := os.Stat(filepath.Join(ws, rel)); err != nil {
			t.Fatalf("agent workspace missing %s: %v", rel, err)
		}
	}
	exposure, err := st.GetExposureFinding(ctx, org.ID, finding.ExposureFindingID)
	if err != nil {
		t.Fatal(err)
	}
	foundSource := false
	for _, source := range exposure.Sources {
		if source == "orchestrator" {
			foundSource = true
		}
	}
	if !foundSource {
		t.Fatalf("projected exposure missing orchestrator source: %+v", exposure.Sources)
	}
	// Every run revalidates findings live from top to bottom.
	run2, err := st.CreateOrchestratorRun(ctx, store.OrchestratorRunInput{OrgID: org.ID, Mode: "analyze", RequestedBy: "test"})
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.Run(ctx, org.ID, run2.ID); err != nil {
		t.Fatal(err)
	}
	findingVals, _, err := st.ListOrchestratorValidations(ctx, store.OrchestratorValidationFilter{OrgID: org.ID, FindingID: finding.ID, Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	if len(findingVals) != 2 {
		t.Fatalf("expected one fresh validation per run, got %d", len(findingVals))
	}
}

func TestParseCodeReviewFrameworkTraces(t *testing.T) {
	cases := []struct {
		framework string
		finding   map[string]any
		repo      string
		file      string
	}{
		{
			framework: "deepaudit",
			finding: map[string]any{
				"external_id": "da-1", "title": "IDOR in allocations route", "severity": "high",
				"status": "new", "file_path": "app/routes/allocations.js",
				"vulnerability_type": "Insecure Direct Object Reference", "summary": "attacker reads another user allocation data",
				"evidence": "GET /allocations/:userId uses req.params.userId without ownership check",
			},
			repo: "nodegoat", file: "app/routes/allocations.js",
		},
		{
			framework: "metis",
			finding: map[string]any{
				"external_id": "metis-1", "title": "Arbitrary code execution via eval", "severity": "critical",
				"status": "reported", "file_path": "app.py", "vuln_class": "CWE-95",
				"summary": "user input reaches eval", "evidence": "return eval(user_input)",
			},
			repo: "smoke", file: "app.py",
		},
	}
	for _, tc := range cases {
		doc := map[string]any{
			"framework": tc.framework, "findings": []any{tc.finding},
			"raw": map[string]any{"repository": tc.repo},
		}
		raw, _ := json.Marshal(doc)
		obs, err := ParseTraceFindings(store.OrchestratorTraceBundle{Framework: tc.framework, TaskID: "t1", Trace: raw})
		if err != nil || len(obs) != 1 {
			t.Fatalf("%s parse obs=%d err=%v", tc.framework, len(obs), err)
		}
		got := obs[0].Input
		if got.Repository != tc.repo || got.FilePath != tc.file {
			t.Fatalf("%s repo/file=%q/%q want %q/%q", tc.framework, got.Repository, got.FilePath, tc.repo, tc.file)
		}
		if got.Framework != tc.framework || got.SourceFindingID == "" || got.Evidence["evidence_text"] == "" {
			t.Fatalf("%s missing provenance/evidence: %+v", tc.framework, got)
		}
	}
}
