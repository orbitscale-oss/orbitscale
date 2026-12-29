package api

import (
	"context"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/orbitscale-oss/orbitscale/internal/store"
)

func TestExposureFindingsAPIAndOrgIsolation(t *testing.T) {
	ts, st, org, scope, key, _ := testExposureAPI(t)
	ctx := t.Context()
	canonical, _, err := st.UpsertExposureFinding(ctx, org.ID, store.ExposureFinding{
		ScopeID: scope.ID, Title: "Exposed admin", Summary: "admin route is public",
		Severity: "critical", CVSS: 9.4, CVEID: "CVE-2026-4242", CWE: "CWE-287",
		Kind: "auth_bypass", Asset: scope.Domain, Target: scope.Domain,
		URL: "https://" + scope.Domain + "/admin", Status: "open",
		ValidationState: "needs_review", Confidence: 70,
		Evidence: map[string]any{"status_code": 200},
		Native:   map[string]any{"source": "artex"},
		Sources:  []string{"artex", "checkup"}, FirstSeen: time.Now().UTC().Add(-time.Hour),
		LastSeen: time.Now().UTC(),
	})
	if err != nil {
		t.Fatal(err)
	}
	otherName := fmt.Sprintf("api-exposure-other-%d", time.Now().UnixNano())
	other, err := st.CreateExposureOrg(ctx, otherName, otherName)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = st.Pool.Exec(context.WithoutCancel(t.Context()),
			`DELETE FROM exposure_finding_events WHERE org_id=$1`, other.ID)
		_, _ = st.Pool.Exec(context.WithoutCancel(t.Context()),
			`DELETE FROM exposure_findings WHERE org_id=$1`, other.ID)
		_, _ = st.Pool.Exec(context.WithoutCancel(t.Context()), `DELETE FROM orgs WHERE id=$1`, other.ID)
	})
	otherFinding, _, err := st.UpsertExposureFinding(ctx, other.ID, store.ExposureFinding{
		Title: "Other tenant", Severity: "high", Kind: "other", Target: otherName + ".test",
		Status: "open", ValidationState: "candidate", Sources: []string{"strix"},
	})
	if err != nil {
		t.Fatal(err)
	}

	code, body := doReq(t, ts, "GET", "/v1/exposure-findings?source=artex", key, nil)
	if code != http.StatusOK {
		t.Fatalf("list exposure findings: %d %v", code, body)
	}
	page := body["page"].(map[string]any)
	if page["total"].(float64) != 1 {
		t.Fatalf("list leaked tenants or missed row: %v", body)
	}
	items := body["data"].([]any)
	if len(items) != 1 || items[0].(map[string]any)["id"] != canonical.ID {
		t.Fatalf("list items: %v", items)
	}

	code, body = doReq(t, ts, "GET", "/v1/exposure-findings/"+otherFinding.ID, key, nil)
	if code != http.StatusNotFound {
		t.Fatalf("cross-org get: %d %v", code, body)
	}
	code, body = doReq(t, ts, "PATCH", "/v1/exposure-findings/"+canonical.ID, key,
		map[string]any{"status": "acknowledged", "validation_state": "confirmed", "confidence": 91})
	if code != http.StatusOK {
		t.Fatalf("patch exposure finding: %d %v", code, body)
	}
	updated := body["data"].(map[string]any)
	if updated["status"] != "acknowledged" || updated["validation_state"] != "confirmed" ||
		updated["confidence"].(float64) != 91 {
		t.Fatalf("updated exposure finding: %v", updated)
	}
	code, body = doReq(t, ts, "GET", "/v1/exposure-findings/"+canonical.ID+"/events", key, nil)
	if code != http.StatusOK {
		t.Fatalf("events: %d %v", code, body)
	}
	events := body["data"].([]any)
	if len(events) < 2 {
		t.Fatalf("events: %v", events)
	}
	code, body = doReq(t, ts, "PATCH", "/v1/exposure-findings/"+canonical.ID, key,
		map[string]any{"status": "not-a-status"})
	if code != http.StatusBadRequest {
		t.Fatalf("invalid patch: %d %v", code, body)
	}
}
