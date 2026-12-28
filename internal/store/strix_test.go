package store

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/thebigbone/orbitscale/internal/strix"
)

func TestStrixJobsAssetsFindingsAndProjection(t *testing.T) {
	st := exposureTestStore(t)
	ctx := t.Context()
	org := makeTestOrg(t, st, "strix")
	scope := makeVerifiedScope(t, st, org.ID, "ext4.xyz", "")

	req := strix.CreateTaskRequest{
		Name: "ext4 test", Targets: []string{"https://ext4.xyz"},
		Instruction: "Map the target.", ScanMode: "quick", MaxTurns: 100, TimeoutSeconds: 600,
	}
	task := &strix.Task{ID: "strix-task-1", Status: "running", Targets: req.Targets}
	job, err := st.CreateStrixJob(ctx, org.ID, scope.ID, task, req)
	if err != nil {
		t.Fatal(err)
	}
	if job.TaskID != task.ID || job.ScopeID != scope.ID || len(job.Targets) != 1 {
		t.Fatalf("job=%+v", job)
	}

	port := 443
	assets := []strix.Asset{{
		ExternalID: "asset-1", Type: "service", Value: "https://ext4.xyz",
		Domain: "ext4.xyz", IP: "203.0.113.77", Port: &port, URL: "https://ext4.xyz",
		Service: "https", Data: map[string]any{"source": "test"},
	}}
	for range 2 {
		count, err := st.UpsertStrixAssets(ctx, org.ID, scope.ID, task.ID, assets)
		if err != nil {
			t.Fatal(err)
		}
		if count != 1 {
			t.Fatalf("asset upsert count=%d", count)
		}
	}
	list, total, err := st.ListStrixAssets(ctx, org.ID, StrixAssetFilter{TaskID: task.ID, Type: "service"})
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 || len(list) != 1 || list[0].IP != "203.0.113.77" {
		t.Fatalf("assets total=%d list=%+v", total, list)
	}
	services, err := st.ProjectStrixAssets(ctx, org.ID, scope.ID, assets)
	if err != nil {
		t.Fatal(err)
	}
	if services != 1 {
		t.Fatalf("projected services=%d", services)
	}
	var linked int
	if err := st.Pool.QueryRow(ctx, `SELECT count(*) FROM org_assets WHERE org_id=$1::uuid`, org.ID).Scan(&linked); err != nil {
		t.Fatal(err)
	}
	if linked != 1 {
		t.Fatalf("org_assets=%d", linked)
	}

	findings := []strix.Finding{{
		ExternalID: "vuln-0001", Name: "Reflected XSS", Severity: "high",
		Status: "reported", Summary: "Script execution", Evidence: "payload",
		Verification: "confirmed", Data: map[string]any{"id": "vuln-0001"},
	}}
	for range 2 {
		count, err := st.UpsertStrixFindings(ctx, org.ID, scope.ID, task.ID, findings)
		if err != nil {
			t.Fatal(err)
		}
		if count != 1 {
			t.Fatalf("finding upsert count=%d", count)
		}
	}
	findingsList, findingTotal, err := st.ListStrixFindings(ctx, org.ID, StrixFindingFilter{
		TaskID: task.ID, Severity: "high",
	})
	if err != nil {
		t.Fatal(err)
	}
	if findingTotal != 1 || len(findingsList) != 1 || findingsList[0].Name != "Reflected XSS" {
		t.Fatalf("findings total=%d list=%+v", findingTotal, findingsList)
	}
	jobs, err := st.ListStrixJobs(ctx, org.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(jobs) != 1 || jobs[0].FindingCounts["high"] != 1 || jobs[0].FindingCounts["total"] != 1 {
		t.Fatalf("job finding counts=%+v", jobs)
	}

	task.Status = "completed"
	task.RunName = "ext4-run"
	task.TimeoutSeconds = 900
	if err := st.UpdateStrixJob(ctx, org.ID, task.ID, task, "", true); err != nil {
		t.Fatal(err)
	}
	got, err := st.GetStrixJob(ctx, org.ID, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "completed" || got.RunName != "ext4-run" || got.TimeoutSeconds != 900 || got.LastSyncedAt == nil {
		t.Fatalf("updated job=%+v", got)
	}

	usage := strix.Usage{
		Model: "deepseek-v4.1-flash-1017", Provider: "surplusintelligence",
		Requests: 3, InputTokens: 1200, OutputTokens: 300,
		CacheRead: 500, CacheWrite: 30, ReasoningTokens: 50, TotalTokens: 1500,
		CostUSD: 0.02, Models: []strix.ModelUsage{{
			Model: "deepseek-v4.1-flash-1017", Requests: 3, InputTokens: 1200,
			OutputTokens: 300, TotalTokens: 1500,
		}},
	}
	if err := st.UpsertStrixUsage(ctx, "strix", org.ID, scope.ID, task.ID, task.RunName, usage); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertStrixUsage(ctx, "strix", org.ID, scope.ID, task.ID, task.RunName, usage); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertStrixUsage(ctx, "strix", org.ID, scope.ID, task.ID, task.RunName, strix.Usage{}); err != nil {
		t.Fatal(err)
	}
	usageRows, err := st.ListStrixUsage(ctx, "strix", org.ID, scope.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(usageRows) != 1 || usageRows[0].TotalTokens != 1500 || usageRows[0].Model != "deepseek-v4.1-flash-1017" {
		t.Fatalf("zero usage overwrite lost counters: %+v", usageRows)
	}
}

func TestStrixPaginationIsStableAndJobJSONOmitsRawRequest(t *testing.T) {
	st := exposureTestStore(t)
	ctx := t.Context()
	org := makeTestOrg(t, st, "strix-pagination")
	scope := makeVerifiedScope(t, st, org.ID, "pagination.example.test", "")
	req := strix.CreateTaskRequest{
		Name: "pagination", Targets: []string{"https://pagination.example.test"},
		Instruction: "request body marker", WorkspaceFiles: []strix.WorkspaceFile{{
			Path: "secret.txt", Content: "large or sensitive file body",
		}},
	}
	task := &strix.Task{ID: "strix-pagination", Status: "running", Targets: req.Targets}
	job, err := st.CreateStrixJob(ctx, org.ID, scope.ID, task, req)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(job)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), `"request"`) || strings.Contains(string(encoded), "sensitive file body") {
		t.Fatalf("job JSON exposed the raw stored request: %s", encoded)
	}

	_, err = st.UpsertStrixAssets(ctx, org.ID, scope.ID, task.ID, []strix.Asset{
		{ExternalID: "asset-a", Type: "domain", Value: "a.pagination.example.test", Domain: "a.pagination.example.test"},
		{ExternalID: "asset-b", Type: "domain", Value: "b.pagination.example.test", Domain: "b.pagination.example.test"},
	})
	if err != nil {
		t.Fatal(err)
	}
	first, total, err := st.ListStrixAssets(ctx, org.ID, StrixAssetFilter{TaskID: task.ID, Limit: 1, Offset: 0})
	if err != nil {
		t.Fatal(err)
	}
	second, secondTotal, err := st.ListStrixAssets(ctx, org.ID, StrixAssetFilter{TaskID: task.ID, Limit: 1, Offset: 1})
	if err != nil {
		t.Fatal(err)
	}
	if total != 2 || secondTotal != 2 || len(first) != 1 || len(second) != 1 {
		t.Fatalf("pagination total=%d/%d first=%+v second=%+v", total, secondTotal, first, second)
	}
	if first[0].ID == second[0].ID {
		t.Fatalf("pagination returned duplicate row %s", first[0].ID)
	}
}
