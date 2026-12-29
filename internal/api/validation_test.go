package api

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/orbitscale-oss/orbitscale/internal/store"
)

func cleanupValidationOrg(st *store.Store, orgID string) {
	ctx := context.Background()
	for _, q := range []string{
		`DELETE FROM validation_events WHERE org_id=$1`,
		`DELETE FROM validation_paths WHERE org_id=$1`,
		`DELETE FROM validation_findings WHERE org_id=$1`,
		`DELETE FROM validation_evidence WHERE org_id=$1`,
		`DELETE FROM validation_runs WHERE org_id=$1`,
	} {
		_, _ = st.Pool.Exec(ctx, q, orgID)
	}
}

func validationBody(scopeID, domain string, extra map[string]any) map[string]any {
	body := map[string]any{
		"scope_id":  scopeID,
		"domain":    domain,
		"framework": "pentagi",
		"objective": map[string]any{
			"summary":             "verify admin exposure without exploitation",
			"success_criteria":    "reachability evidence only",
			"token_budget":        2000,
			"time_budget_seconds": 60,
		},
		"rules_of_engagement": map[string]any{
			"authorized_by":     "security@acme.test",
			"authorization_ref": "SOW-2026-11",
		},
	}
	for k, v := range extra {
		body[k] = v
	}
	return body
}

func TestValidationAPIEndToEnd(t *testing.T) {
	ts, st, org, scope, tenantKey, _ := testExposureAPI(t)
	t.Cleanup(func() { cleanupValidationOrg(st, org.ID) })

	code, resp := doReq(t, ts, "POST", "/v1/validations", tenantKey, validationBody(scope.ID, scope.Domain, nil))
	if code != 202 {
		t.Fatalf("create: %d %+v", code, resp)
	}
	run := resp["data"].(map[string]any)
	id, _ := run["id"].(string)
	if id == "" || run["status"] != "pending_approval" {
		t.Fatalf("run: %+v", run)
	}
	digest, _ := run["request_digest"].(string)
	if digest == "" || run["dry_run"] != true {
		t.Fatalf("run digest/dry_run: %+v", run)
	}

	code, resp = doReq(t, ts, "GET", "/v1/validations", tenantKey, nil)
	if code != 200 {
		t.Fatalf("list: %d %+v", code, resp)
	}
	page := resp["page"].(map[string]any)
	if page["total"].(float64) != 1 {
		t.Fatalf("list total: %+v", page)
	}

	code, resp = doReq(t, ts, "GET", "/v1/validations/"+id, tenantKey, nil)
	if code != 200 || resp["signature_valid"] != false {
		t.Fatalf("detail before approval: %d %+v", code, resp)
	}

	code, resp = doReq(t, ts, "POST", "/v1/validations/"+id+"/approve", tenantKey, map[string]any{
		"note": "reviewed SOW-2026-11", "digest": digest,
	})
	if code != 200 {
		t.Fatalf("approve: %d %+v", code, resp)
	}
	done := resp["data"].(map[string]any)
	if done["status"] != "completed" || resp["signature_valid"] != true {
		t.Fatalf("approved run: %+v", resp)
	}
	ev, _ := done["evidence"].([]any)
	if len(ev) != 1 {
		t.Fatalf("normalized evidence: %+v", done["evidence"])
	}
	ev0 := ev[0].(map[string]any)
	if ev0["kind"] != "validation_plan" || ev0["ref"] == "" {
		t.Fatalf("plan evidence: %+v", ev0)
	}
	if done["signature"] == "" || done["dry_run"] != true {
		t.Fatalf("signature/dry-run: %+v", done)
	}

	code, resp = doReq(t, ts, "GET", "/v1/validations/"+id, tenantKey, nil)
	if code != 200 {
		t.Fatalf("detail after approval: %d %+v", code, resp)
	}
	if resp["signature_valid"] != true {
		t.Fatalf("signature did not verify after reload: %+v", resp)
	}
	events, _ := resp["events"].([]any)
	if len(events) < 2 {
		t.Fatalf("events: %+v", events)
	}

	code, resp = doReq(t, ts, "POST", "/v1/validations/"+id+"/approve", tenantKey, nil)
	if code != 409 {
		t.Fatalf("second approve should conflict: %d %+v", code, resp)
	}

	// A second run can be cancelled before approval.
	body := validationBody(scope.ID, scope.Domain, map[string]any{
		"objective": map[string]any{"summary": "second run", "token_budget": 1000, "time_budget_seconds": 30},
	})
	code, resp = doReq(t, ts, "POST", "/v1/validations", tenantKey, body)
	if code != 202 {
		t.Fatalf("create second: %d %+v", code, resp)
	}
	id2 := resp["data"].(map[string]any)["id"].(string)
	code, resp = doReq(t, ts, "POST", "/v1/validations/"+id2+"/cancel", tenantKey, map[string]any{"note": "operator abort"})
	if code != 200 || resp["data"].(map[string]any)["status"] != "cancelled" {
		t.Fatalf("cancel: %d %+v", code, resp)
	}
	code, resp = doReq(t, ts, "POST", "/v1/validations/"+id2+"/approve", tenantKey, nil)
	if code != 409 {
		t.Fatalf("approve cancelled should conflict: %d %+v", code, resp)
	}
}

func TestValidationAPIScopeAndApprovalSafety(t *testing.T) {
	ts, st, org, scope, tenantKey, _ := testExposureAPI(t)
	t.Cleanup(func() { cleanupValidationOrg(st, org.ID) })

	code, resp := doReq(t, ts, "POST", "/v1/validations", tenantKey, validationBody(scope.ID, scope.Domain, map[string]any{
		"targets": []string{"evil.example"},
	}))
	if code != 403 {
		t.Fatalf("foreign target: %d %+v", code, resp)
	}
	if env, _ := resp["error"].(map[string]any); env["code"] != "scope_rejected" {
		t.Fatalf("scope error: %+v", resp)
	}

	code, resp = doReq(t, ts, "POST", "/v1/validations", tenantKey, validationBody(scope.ID, scope.Domain, map[string]any{
		"rules_of_engagement": map[string]any{"authorized_by": "", "authorization_ref": ""},
	}))
	if code != 400 {
		t.Fatalf("missing authorization: %d %+v", code, resp)
	}

	// Missing human approval is tested at the engine layer; the API never
	// executes a pending run without POST /approve.
	code, resp = doReq(t, ts, "POST", "/v1/validations", tenantKey, validationBody(scope.ID, scope.Domain, nil))
	if code != 202 {
		t.Fatalf("create: %d %+v", code, resp)
	}
	id := resp["data"].(map[string]any)["id"].(string)
	if resp["data"].(map[string]any)["status"] != "pending_approval" {
		t.Fatalf("run should wait for approval: %+v", resp["data"])
	}
	if _, err := st.GetValidationRun(t.Context(), org.ID, id); err != nil {
		t.Fatalf("run not persisted: %v", err)
	}

	if _, err := st.SetExposureKillSwitch(t.Context(), true, "api test"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = st.SetExposureKillSwitch(context.WithoutCancel(t.Context()), false, "") })
	code, resp = doReq(t, ts, "POST", "/v1/validations", tenantKey, validationBody(scope.ID, scope.Domain, nil))
	if code != 423 {
		t.Fatalf("kill switch: %d %+v", code, resp)
	}
}

func TestValidationAPIDigestMismatch(t *testing.T) {
	ts, st, org, scope, tenantKey, _ := testExposureAPI(t)
	t.Cleanup(func() { cleanupValidationOrg(st, org.ID) })

	code, resp := doReq(t, ts, "POST", "/v1/validations", tenantKey, validationBody(scope.ID, scope.Domain, nil))
	if code != 202 {
		t.Fatalf("create: %d %+v", code, resp)
	}
	id := resp["data"].(map[string]any)["id"].(string)
	code, resp = doReq(t, ts, "POST", "/v1/validations/"+id+"/approve", tenantKey, map[string]any{"digest": "sha256:not-the-review"})
	if code != 409 {
		t.Fatalf("digest mismatch: %d %+v", code, resp)
	}
	// The run stays pending, so nothing was executed.
	run, err := st.GetValidationRun(t.Context(), org.ID, id)
	if err != nil {
		t.Fatal(err)
	}
	if run.Status != "pending_approval" || run.StartedAt != nil {
		t.Fatalf("run changed after rejected approval: %+v", run)
	}
}

func TestProofPolicyCheckupsWithoutProofAndValidationGate(t *testing.T) {
	ts, st, org, _, tenantKey, _ := testExposureAPI(t)
	t.Cleanup(func() { cleanupValidationOrg(st, org.ID) })
	ctx := t.Context()

	pendingDomain := fmt.Sprintf("pending-%d.test", time.Now().UnixNano())
	pending, err := st.CreateCheckupScope(ctx, store.CheckupScope{
		OrgID: org.ID, Domain: pendingDomain, Status: "pending",
		Schedule: "weekly", Enabled: true, MaxAssets: 50, Ports: []int{443},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Active validation is the only proof-gated path.
	code, resp := doReq(t, ts, "POST", "/v1/validations", tenantKey, validationBody(pending.ID, pending.Domain, nil))
	if code != 403 {
		t.Fatalf("validation on pending scope: %d %+v", code, resp)
	}
	if env, _ := resp["error"].(map[string]any); env["code"] != "proof_required" {
		t.Fatalf("expected proof_required, got %+v", resp)
	}

	// A verified proof past its window is expired for validation purposes.
	expiredDomain := fmt.Sprintf("expired-%d.test", time.Now().UnixNano())
	past := time.Now().UTC().Add(-time.Hour)
	expired, err := st.CreateCheckupScope(ctx, store.CheckupScope{
		OrgID: org.ID, Domain: expiredDomain, Status: "verified", VerifiedAt: &past,
		ExpiresAt: &past, Schedule: "weekly", Enabled: true, MaxAssets: 50, Ports: []int{443},
	})
	if err != nil {
		t.Fatal(err)
	}
	code, resp = doReq(t, ts, "POST", "/v1/validations", tenantKey, validationBody(expired.ID, expired.Domain, nil))
	if code != 403 {
		t.Fatalf("validation on expired proof: %d %+v", code, resp)
	}
	if env, _ := resp["error"].(map[string]any); env["code"] != "proof_required" {
		t.Fatalf("expected proof_required for expired proof, got %+v", resp)
	}

	// A disabled scope is stopped by the operator for both paths.
	disabledDomain := fmt.Sprintf("disabled-%d.test", time.Now().UnixNano())
	disabled, err := st.CreateCheckupScope(ctx, store.CheckupScope{
		OrgID: org.ID, Domain: disabledDomain, Status: "verified", VerifiedAt: &past,
		Schedule: "weekly", Enabled: true, MaxAssets: 50, Ports: []int{443},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.UpdateCheckupScopeSchedule(ctx, org.ID, disabled.ID, "weekly", false, 50, []int{443}, false); err != nil {
		t.Fatal(err)
	}
	code, resp = doReq(t, ts, "POST", "/v1/validations", tenantKey, validationBody(disabled.ID, disabled.Domain, nil))
	if code != 403 {
		t.Fatalf("validation on disabled scope: %d %+v", code, resp)
	}
	if env, _ := resp["error"].(map[string]any); env["code"] != "proof_required" {
		t.Fatalf("expected proof_required for disabled scope, got %+v", resp)
	}
}

func TestValidationApprovalRechecksLiveProof(t *testing.T) {
	ts, st, org, scope, tenantKey, _ := testExposureAPI(t)
	t.Cleanup(func() { cleanupValidationOrg(st, org.ID) })
	ctx := t.Context()

	code, resp := doReq(t, ts, "POST", "/v1/validations", tenantKey, validationBody(scope.ID, scope.Domain, nil))
	if code != 202 {
		t.Fatalf("create: %d %+v", code, resp)
	}
	id := resp["data"].(map[string]any)["id"].(string)

	// Proof expires after planning but before the human approval. Approval is
	// the execution gate and must refuse to run.
	if _, err := st.Pool.Exec(ctx,
		`UPDATE scopes SET expires_at=now() - interval '1 hour' WHERE id=$1`, scope.ID); err != nil {
		t.Fatal(err)
	}
	code, resp = doReq(t, ts, "POST", "/v1/validations/"+id+"/approve", tenantKey, nil)
	if code != 403 {
		t.Fatalf("approval after proof expiry: %d %+v", code, resp)
	}
	if env, _ := resp["error"].(map[string]any); env["code"] != "proof_required" {
		t.Fatalf("expected proof_required, got %+v", resp)
	}
	run, err := st.GetValidationRun(ctx, org.ID, id)
	if err != nil {
		t.Fatal(err)
	}
	if run.Status != "pending_approval" || run.StartedAt != nil {
		t.Fatalf("run executed despite expired proof: %+v", run)
	}
}

func TestValidationAPIRejectsForeignOrg(t *testing.T) {
	ts, st, org, scope, tenantKey, adminKey := testExposureAPI(t)
	t.Cleanup(func() { cleanupValidationOrg(st, org.ID) })
	other := fmt.Sprintf("other-validation-%d", time.Now().UnixNano())
	otherOrg, err := st.CreateExposureOrg(t.Context(), other, other)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanupValidationOrg(st, otherOrg.ID)
		_, _ = st.Pool.Exec(context.WithoutCancel(t.Context()), `DELETE FROM orgs WHERE id=$1`, otherOrg.ID)
	})
	code, resp := doReq(t, ts, "POST", "/v1/validations", tenantKey, validationBody(scope.ID, scope.Domain, map[string]any{
		"org_id": otherOrg.ID,
	}))
	if code != 403 {
		t.Fatalf("org override: %d %+v", code, resp)
	}
	_ = adminKey
}
