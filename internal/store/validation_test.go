package store

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func validationFixture(t *testing.T) (*Store, *ExposureOrg, *CheckupScope, context.Context) {
	t.Helper()
	st := testStore(t)
	ctx := t.Context()
	name := fmt.Sprintf("validation-%d", time.Now().UnixNano())
	org, err := st.CreateExposureOrg(ctx, name, name)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	scope, err := st.CreateCheckupScope(ctx, CheckupScope{
		OrgID: org.ID, Domain: name + ".test", Status: "verified", VerifiedAt: &now,
		Schedule: "weekly", MaxAssets: 100, Ports: []int{80, 443},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, q := range []string{
			`DELETE FROM validation_events WHERE org_id=$1`,
			`DELETE FROM validation_paths WHERE org_id=$1`,
			`DELETE FROM validation_findings WHERE org_id=$1`,
			`DELETE FROM validation_evidence WHERE org_id=$1`,
			`DELETE FROM validation_runs WHERE org_id=$1`,
			`DELETE FROM scopes WHERE org_id=$1`,
			`DELETE FROM orgs WHERE id=$1`,
		} {
			_, _ = st.Pool.Exec(context.WithoutCancel(t.Context()), q, org.ID)
		}
	})
	return st, org, scope, ctx
}

func newValidationInput(org *ExposureOrg, scope *CheckupScope, digest string) ValidationRunInput {
	return ValidationRunInput{
		OrgID: org.ID, ScopeID: scope.ID, Domain: scope.Domain,
		Framework: "pentagi", FrameworkVersion: "test",
		ObjectiveSummary: "verify exposure",
		Objective:        map[string]any{"summary": "verify exposure", "token_budget": 1000, "time_budget_seconds": 60},
		RulesOfEngagement: map[string]any{
			"authorized_by": "security@acme.test", "authorization_ref": "SOW-1",
		},
		Scope: map[string]any{
			"domain":  scope.Domain,
			"targets": []any{map[string]any{"kind": "domain", "value": scope.Domain}},
		},
		TokenBudget: 1000, TimeBudgetSeconds: 60, Manifest: map[string]any{"id": "pentagi"},
		Sandbox: map[string]any{"image": "pentagi:test"}, RequestDigest: digest,
		DryRun: true, RequestedBy: "requester",
	}
}

func TestValidationRunLifecycle(t *testing.T) {
	st, org, scope, ctx := validationFixture(t)
	digest := "sha256:abc"
	run, err := st.CreateValidationRun(ctx, newValidationInput(org, scope, digest))
	if err != nil {
		t.Fatal(err)
	}
	if run.Status != "pending_approval" || run.RequestDigest != digest || !run.DryRun {
		t.Fatalf("created run: %+v", run)
	}
	if run.Evidence == nil || run.Findings == nil || run.Paths == nil || run.Approvals == nil {
		t.Fatalf("arrays must be initialized: %+v", run)
	}
	if n, err := st.ActiveValidationCount(ctx, org.ID); err != nil || n != 1 {
		t.Fatalf("active count: %d %v", n, err)
	}
	if _, err := st.CreateValidationRun(ctx, newValidationInput(org, scope, digest)); !errors.Is(err, ErrValidationActive) {
		t.Fatalf("expected one active run per scope, got %v", err)
	}
	if _, err := st.ApproveValidationRun(ctx, org.ID, run.ID, "ciso@acme.test", "", "sha256:wrong"); !errors.Is(err, ErrValidationDigest) {
		t.Fatalf("expected digest rejection, got %v", err)
	}
	approved, err := st.ApproveValidationRun(ctx, org.ID, run.ID, "ciso@acme.test", "reviewed", digest)
	if err != nil {
		t.Fatal(err)
	}
	if approved.Status != "approved" || len(approved.Approvals) != 1 || approved.ApprovedBy != "ciso@acme.test" {
		t.Fatalf("approved run: %+v", approved)
	}
	started, err := st.StartValidationRun(ctx, org.ID, run.ID)
	if err != nil {
		t.Fatal(err)
	}
	if started.Status != "running" || started.StartedAt == nil {
		t.Fatalf("started run: %+v", started)
	}
	finding := ValidationFinding{
		Fingerprint: "fp-1", Kind: "unauth_admin", Title: "Unauthenticated admin",
		Severity: "critical", Asset: scope.Domain, Path: "/admin", Confidence: 95,
		EvidenceRefs: []string{"ev-1"}, Details: map[string]any{"auth": "none"},
	}
	evidence := ValidationEvidence{
		Ref: "ev-1", Kind: "http_response", Target: "https://" + scope.Domain, Method: "GET",
		Path: "/admin", StatusCode: 200, BodyHash: "sha256:abc", BodyExcerpt: "admin",
		ObservedAt: time.Now().UTC(), Metadata: map[string]any{"egress": scope.Domain},
	}
	path := ValidationPath{From: "internet", To: "/admin", Via: []string{scope.Domain}, Auth: "none", Verified: true}
	done, err := st.CompleteValidationRun(ctx, org.ID, run.ID, ValidationResultInput{
		Status: "completed", TokensUsed: 42, DurationMS: 1200,
		Summary: map[string]any{"dry_run": true}, Signature: "hmac-sha256:test",
		Evidence: []ValidationEvidence{evidence}, Findings: []ValidationFinding{finding},
		Paths: []ValidationPath{path}, DryRun: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if done.Status != "completed" || done.TokensUsed != 42 || done.DurationMS != 1200 || done.Signature == "" {
		t.Fatalf("completed run: %+v", done)
	}
	if len(done.Evidence) != 1 || len(done.Findings) != 1 || len(done.Paths) != 1 {
		t.Fatalf("normalized output missing: %+v", done)
	}
	if done.Findings[0].Domain != scope.Domain {
		t.Fatalf("finding domain not filled: %+v", done.Findings[0])
	}
	var evCount, findCount, pathCount int
	if err := st.Pool.QueryRow(ctx, `SELECT count(*) FROM validation_evidence WHERE run_id=$1`, run.ID).Scan(&evCount); err != nil {
		t.Fatal(err)
	}
	if err := st.Pool.QueryRow(ctx, `SELECT count(*) FROM validation_findings WHERE run_id=$1`, run.ID).Scan(&findCount); err != nil {
		t.Fatal(err)
	}
	if err := st.Pool.QueryRow(ctx, `SELECT count(*) FROM validation_paths WHERE run_id=$1`, run.ID).Scan(&pathCount); err != nil {
		t.Fatal(err)
	}
	if evCount != 1 || findCount != 1 || pathCount != 1 {
		t.Fatalf("child rows: ev=%d findings=%d paths=%d", evCount, findCount, pathCount)
	}
	events, err := st.ValidationEvents(ctx, org.ID, run.ID, 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) < 3 {
		t.Fatalf("expected approval/start/complete events, got %+v", events)
	}
	if _, err := st.CompleteValidationRun(ctx, org.ID, run.ID, ValidationResultInput{Status: "completed"}); err != nil {
		t.Fatalf("completion should be idempotent: %v", err)
	}
	if _, err := st.ApproveValidationRun(ctx, org.ID, run.ID, "ciso@acme.test", "", digest); !errors.Is(err, ErrValidationNotPending) {
		t.Fatalf("expected not-pending after completion, got %v", err)
	}
	if _, err := st.GetValidationRun(ctx, "00000000-0000-0000-0000-000000000000", run.ID); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("expected org isolation, got %v", err)
	}
	list, total, err := st.ListValidationRuns(ctx, ValidationRunFilter{OrgID: org.ID, Framework: "pentagi", Limit: 10})
	if err != nil || total != 1 || len(list) != 1 {
		t.Fatalf("list: %+v total=%d err=%v", list, total, err)
	}
}

func TestValidationCancel(t *testing.T) {
	st, org, scope, ctx := validationFixture(t)
	run, err := st.CreateValidationRun(ctx, newValidationInput(org, scope, "sha256:abc"))
	if err != nil {
		t.Fatal(err)
	}
	cancelled, err := st.CancelValidationRun(ctx, org.ID, run.ID, "operator", "abort")
	if err != nil {
		t.Fatal(err)
	}
	if cancelled.Status != "cancelled" || cancelled.CancelledAt == nil {
		t.Fatalf("cancelled: %+v", cancelled)
	}
	if _, err := st.CancelValidationRun(ctx, org.ID, run.ID, "operator", "again"); !errors.Is(err, ErrValidationTerminal) {
		t.Fatalf("expected terminal, got %v", err)
	}
	if _, err := st.CompleteValidationRun(ctx, org.ID, run.ID, ValidationResultInput{Status: "completed"}); !errors.Is(err, ErrValidationTerminal) {
		t.Fatalf("expected terminal completion, got %v", err)
	}
	if n, err := st.ActiveValidationCount(ctx, org.ID); err != nil || n != 0 {
		t.Fatalf("active after cancel: %d %v", n, err)
	}
}
