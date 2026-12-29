package api

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/orbitscale-oss/orbitscale/internal/store"
)

func TestOrchestratorAPIEndToEnd(t *testing.T) {
	ts, st, org, scope, tenantKey, _, _ := testExposureAPIWithServer(t)
	ctx := t.Context()
	finding := map[string]any{
		"id": "vuln-api-1", "external_id": "vuln-api-1", "name": "Unauthenticated admin data exposure",
		"severity": "high", "status": "reported", "vuln_class": "CWE-862",
		"summary":  "The admin page leaks member records to unauthenticated GET /admin/members requests.",
		"evidence": "Captured unauthenticated response: HTTP 200 with 426 member records. curl https://alpha." + scope.Domain + "/admin/members",
		"data": map[string]any{
			"cwe": "CWE-862", "cvss": 7.5, "confidence": "high",
			"target":          "https://alpha." + scope.Domain,
			"evidence":        "Full evidence body: unauthenticated GET /admin/members returned 200 with all member records.",
			"poc_description": "curl https://alpha." + scope.Domain + "/admin/members",
		},
	}
	doc := map[string]any{
		"framework": "strix", "task_id": "strix-api-task", "findings": []any{finding},
		"assets": []any{map[string]any{"type": "domain", "value": "alpha." + scope.Domain}},
		"tokens": map[string]any{"input_tokens": 100, "output_tokens": 50, "total_tokens": 150, "cost_usd": 0.01},
		"raw":    map[string]any{"repository": "acme/api"},
	}
	trace, _ := json.Marshal(doc)
	events, _ := json.Marshal([]any{
		map[string]any{"seq": 1, "kind": "tool_output", "text": "GET https://alpha." + scope.Domain + "/admin/members returned HTTP 200"},
		map[string]any{"seq": 2, "kind": "log", "text": "api_key=verysecretvalue12345 in output"},
	})
	if _, err := st.SaveAgentTrace(ctx, store.AgentTraceInput{
		OrgID: org.ID, Framework: "strix", TaskID: "strix-api-task", TaskName: "API task",
		TaskStatus: "completed", ScopeID: scope.ID, SHA256: "sha-api",
		SizeBytes: int64(len(trace)), EventCount: 2, AssetCount: 1, FindingCount: 1,
		Metadata: map[string]any{}, Trace: trace, Events: events,
	}); err != nil {
		t.Fatal(err)
	}

	if code, _ := doReq(t, ts, "GET", "/v1/orchestrator/runs", "", nil); code != 401 {
		t.Fatalf("unauthenticated run list: %d", code)
	}
	code, body := doReq(t, ts, "POST", "/v1/orchestrator/runs", tenantKey, map[string]any{"mode": "analyze"})
	if code != 202 {
		t.Fatalf("create run: %d %v", code, body)
	}
	runID := body["data"].(map[string]any)["id"].(string)
	var run map[string]any
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		code, body = doReq(t, ts, "GET", "/v1/orchestrator/runs/"+runID, tenantKey, nil)
		if code != 200 {
			t.Fatalf("get run: %d %v", code, body)
		}
		run = body["data"].(map[string]any)
		if status, _ := run["status"].(string); status == "completed" || status == "failed" {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if run == nil || run["status"] != "completed" {
		t.Fatalf("run did not complete: %v", run)
	}
	if steps, _ := run["steps"].([]any); len(steps) != 2 || steps[0].(map[string]any)["stage"] != "validate" || steps[1].(map[string]any)["stage"] != "chains" {
		t.Fatalf("expected validate and chains steps, got %v", run["steps"])
	}

	code, body = doReq(t, ts, "GET", "/v1/orchestrator/findings?limit=10", tenantKey, nil)
	if code != 200 {
		t.Fatalf("list findings: %d %v", code, body)
	}
	items := body["data"].([]any)
	if len(items) != 1 {
		t.Fatalf("expected 1 canonical finding, got %d", len(items))
	}
	findingMap := items[0].(map[string]any)
	findingID := findingMap["id"].(string)
	if findingMap["validation_state"] != "needs_review" {
		t.Fatalf("single-source finding should need review: %v", findingMap["validation_state"])
	}
	if sources, _ := findingMap["sources"].([]any); len(sources) != 1 {
		t.Fatalf("sources: %v", findingMap["sources"])
	}

	code, body = doReq(t, ts, "GET", "/v1/orchestrator/findings/"+findingID, tenantKey, nil)
	if code != 200 {
		t.Fatalf("get finding detail: %d %v", code, body)
	}
	detail := body["data"].(map[string]any)
	if obs, _ := detail["observations"].([]any); len(obs) != 1 {
		t.Fatalf("observations: %v", detail["observations"])
	}
	if vals, _ := detail["validations"].([]any); len(vals) == 0 {
		t.Fatalf("expected validation: %v", detail["validations"])
	}
	firstValidation := detail["validations"].([]any)[0].(map[string]any)
	if signature, _ := firstValidation["signature"].(string); !strings.HasPrefix(signature, "hmac-sha256:") {
		t.Fatalf("validation not signed: %v", firstValidation["signature"])
	}
	validationResult, _ := firstValidation["result"].(map[string]any)
	for _, key := range []string{"attacker_first", "falsification", "remediation"} {
		block, _ := validationResult[key].(map[string]any)
		if len(block) == 0 {
			t.Fatalf("validation result missing %s: %v", key, validationResult)
		}
	}
	if falsification, _ := validationResult["falsification"].(map[string]any); falsification["attempted"] != true {
		t.Fatalf("falsification pass not attempted: %v", falsification)
	}

	// Manual validation is idempotent for unchanged evidence unless forced.
	code, body = doReq(t, ts, "POST", "/v1/orchestrator/findings/"+findingID+"/validate", tenantKey, map[string]any{"force": false})
	if code != 200 {
		t.Fatalf("validate finding: %d %v", code, body)
	}
	if v, _ := body["data"].(map[string]any)["verdict"].(string); v != "inconclusive" && v != "needs_review" {
		t.Fatalf("unexpected live-validation verdict for an unresolvable .test target: %q", v)
	}
	code, body = doReq(t, ts, "POST", "/v1/orchestrator/validations", tenantKey, map[string]any{"finding_id": findingID, "force": true})
	if code != 201 {
		t.Fatalf("create validation: %d %v", code, body)
	}

	for _, path := range []string{
		"/v1/orchestrator/overview",
		"/v1/orchestrator/validations",
		"/v1/orchestrator/runs",
		"/v1/orchestrator/runs/" + runID + "/steps",
		"/v1/orchestrator/runs/" + runID + "/events",
	} {
		code, body = doReq(t, ts, "GET", path, tenantKey, nil)
		if code != 200 {
			t.Fatalf("GET %s: %d %v", path, code, body)
		}
	}
	code, body = doReq(t, ts, "GET", "/v1/orchestrator/overview", tenantKey, nil)
	if code != 200 {
		t.Fatalf("overview: %d", code)
	}
	overview := body["data"].(map[string]any)
	if overview["findings"].(float64) != 1 || overview["validations"].(float64) < 1 {
		t.Fatalf("overview counts: %v", overview)
	}
	if code, _ := doReq(t, ts, "GET", "/v1/orchestrator/leads", tenantKey, nil); code != 404 {
		t.Fatalf("removed endpoint /v1/orchestrator/leads returned %d", code)
	}
	code, body = doReq(t, ts, "GET", "/v1/orchestrator/chains?run_id="+runID+"&limit=10", tenantKey, nil)
	if code != 200 {
		t.Fatalf("list chains: %d %v", code, body)
	}
	if chainItems, _ := body["data"].([]any); len(chainItems) > 0 {
		chainMap := chainItems[0].(map[string]any)
		if chainMap["status"] == "" || chainMap["title"] == "" {
			t.Fatalf("chain missing status/title: %v", chainMap)
		}
		chainID := chainMap["id"].(string)
		code, body = doReq(t, ts, "GET", "/v1/orchestrator/chains/"+chainID, tenantKey, nil)
		if code != 200 || body["data"].(map[string]any)["id"] != chainID {
			t.Fatalf("get chain: %d %v", code, body)
		}
	}
	// Standalone chain-only run skips validation but evaluates the same traces.
	code, body = doReq(t, ts, "POST", "/v1/orchestrator/runs", tenantKey, map[string]any{
		"mode": "analyze", "options": map[string]any{"chains_only": true},
	})
	if code != 202 {
		t.Fatalf("create chain-only run: %d %v", code, body)
	}
	chainRunID := body["data"].(map[string]any)["id"].(string)
	deadline = time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		code, body = doReq(t, ts, "GET", "/v1/orchestrator/runs/"+chainRunID, tenantKey, nil)
		if code != 200 {
			t.Fatalf("get chain-only run: %d %v", code, body)
		}
		r := body["data"].(map[string]any)
		if status, _ := r["status"].(string); status == "completed" || status == "failed" {
			if status != "completed" {
				t.Fatalf("chain-only run failed: %v", r)
			}
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	code, body = doReq(t, ts, "GET", "/v1/orchestrator/chains?run_id="+chainRunID, tenantKey, nil)
	if code != 200 {
		t.Fatalf("list chain-only chains: %d %v", code, body)
	}
	code, body = doReq(t, ts, "GET", "/v1/orchestrator/runs/"+runID+"/events?limit=1000", tenantKey, nil)
	if code != 200 || len(body["data"].([]any)) == 0 {
		t.Fatalf("run events: %d %v", code, body)
	}
	hasValidationEvent := false
	for _, item := range body["data"].([]any) {
		event := item.(map[string]any)
		if event["session"] == "validate" && event["kind"] == "result" {
			hasValidationEvent = true
			break
		}
	}
	if !hasValidationEvent {
		t.Fatalf("expected live validation result events, got %v", body["data"])
	}
	code, body = doReq(t, ts, "GET", "/v1/agent-traces?framework=orchestrator&task_id="+runID, tenantKey, nil)
	if code != 200 || len(body["data"].([]any)) == 0 {
		t.Fatalf("orchestrator trace not recorded: %d %v", code, body)
	}
	traceID := body["data"].([]any)[0].(map[string]any)["id"].(string)
	if code, _ := doReq(t, ts, "GET", "/v1/agent-traces/"+traceID+"/download", tenantKey, nil); code != 200 {
		t.Fatalf("orchestrator trace download: %d", code)
	}
	// Checkup exposure projection gained the orchestrator source.
	exposure, err := st.GetExposureFinding(ctx, org.ID, findingMap["exposure_finding_id"].(string))
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, source := range exposure.Sources {
		if source == "orchestrator" {
			found = true
		}
	}
	if !found {
		t.Fatalf("projection missing orchestrator source: %v", exposure.Sources)
	}
}

func TestCreateDomainDoesNotScheduleStaticChecks(t *testing.T) {
	ts, st, org, _, _, adminKey, _ := testExposureAPIWithServer(t)
	domain := fmt.Sprintf("no-static-%d.test", time.Now().UnixNano())
	code, body := doReq(t, ts, "POST", "/v1/scopes", adminKey, map[string]any{"org_id": org.ID, "domain": domain})
	if code != 201 {
		t.Fatalf("create domain: %d %v", code, body)
	}
	id := body["data"].(map[string]any)["id"].(string)
	var next *time.Time
	if err := st.Pool.QueryRow(t.Context(), `SELECT next_checkup_at FROM scopes WHERE org_id=$1::uuid AND id=$2::uuid`, org.ID, id).Scan(&next); err != nil {
		t.Fatal(err)
	}
	if next == nil || next.Before(time.Now().UTC().AddDate(10, 0, 0)) {
		t.Fatalf("new domain should defer automatic checks, next_checkup_at=%v", next)
	}
	var count int
	if err := st.Pool.QueryRow(t.Context(), `SELECT count(*) FROM checkups WHERE org_id=$1::uuid AND scope_id=$2::uuid`, org.ID, id).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("add domain created %d static checkup(s)", count)
	}
}
