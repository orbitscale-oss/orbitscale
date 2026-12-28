package store

import (
	"strings"
	"testing"
)

func TestDeepauditJobsRepositoriesAssetsFindingsUsageAndArtifacts(t *testing.T) {
	st := exposureTestStore(t)
	ctx := t.Context()
	org := makeTestOrg(t, st, "deepaudit")
	scope := makeVerifiedScope(t, st, org.ID, "deepaudit.example.test", "")

	repo, err := st.UpsertDeepauditRepository(ctx, org.ID, scope.ID, DeepauditRepository{
		ProjectID: "proj-1", Name: "repo-one", SourceType: "repository",
		RepositoryURL: "https://git.example.test/repo-one", DefaultBranch: "main",
		Data: map[string]any{"owner": "test"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if repo.ProjectID != "proj-1" || repo.ScopeID != scope.ID {
		t.Fatalf("repo=%+v", repo)
	}
	fetchedRepo, err := st.GetDeepauditRepository(ctx, org.ID, "proj-1")
	if err != nil || fetchedRepo.Name != "repo-one" {
		t.Fatalf("get repo=%+v err=%v", fetchedRepo, err)
	}
	repos, err := st.ListDeepauditRepositories(ctx, org.ID, scope.ID)
	if err != nil || len(repos) != 1 {
		t.Fatalf("repos=%+v err=%v", repos, err)
	}

	payload := map[string]any{
		"project_id": "proj-1", "engine_mode": "deep_codeql",
		"max_concurrency": 64, "max_iterations": 999, "timeout_seconds": 0,
		"token_budget": int64(9999999999), "custom_option": "kept",
	}
	job, err := st.CreateDeepauditJob(ctx, org.ID, scope.ID, DeepauditJobInput{
		ProjectID: "proj-1", RepositoryID: "proj-1", Repository: "repo-one",
		TaskID: "task-1", Name: "full audit", Description: "description",
		Options: payload, Status: "pending",
	})
	if err != nil {
		t.Fatal(err)
	}
	if job.TaskID != "task-1" || job.Options["custom_option"] != "kept" || job.ScopeID != scope.ID {
		t.Fatalf("job=%+v", job)
	}
	if _, err := st.GetDeepauditJob(ctx, org.ID, "task-1"); err != nil {
		t.Fatal(err)
	}

	assets := []DeepauditAsset{{
		TaskID: "task-1", ProjectID: "proj-1", ExternalID: "file:app/main.py",
		Type: "file", Value: "app/main.py", Path: "app/main.py",
		Data: map[string]any{"size": 42},
	}}
	for range 2 {
		count, err := st.UpsertDeepauditAssets(ctx, org.ID, scope.ID, "task-1", "proj-1", assets)
		if err != nil || count != 1 {
			t.Fatalf("assets count=%d err=%v", count, err)
		}
	}
	assetList, assetTotal, err := st.ListDeepauditAssets(ctx, org.ID, DeepauditAssetFilter{
		TaskID: "task-1", Type: "file", Limit: 0,
	})
	if err != nil || assetTotal != 1 || len(assetList) != 1 || assetList[0].Path != "app/main.py" {
		t.Fatalf("assets total=%d list=%+v err=%v", assetTotal, assetList, err)
	}

	line := 10
	findings := []DeepauditFinding{{
		TaskID: "task-1", ProjectID: "proj-1", ExternalID: "finding-1",
		VulnerabilityType: "sql_injection", Title: "SQL injection", Severity: "high",
		Status: "new", FilePath: "app/main.py", LineStart: &line,
		Summary: "unsafe query", Evidence: "query", Suggestion: "parametrize",
		Data: map[string]any{"code_snippet": "SELECT * FROM users WHERE id=" + strings.Repeat("x", 64)},
	}}
	for range 2 {
		count, err := st.UpsertDeepauditFindings(ctx, org.ID, scope.ID, "task-1", "proj-1", findings)
		if err != nil || count != 1 {
			t.Fatalf("findings count=%d err=%v", count, err)
		}
	}
	findingList, findingTotal, err := st.ListDeepauditFindings(ctx, org.ID, DeepauditFindingFilter{
		TaskID: "task-1", Severity: "high", Limit: 0,
	})
	if err != nil || findingTotal != 1 || findingList[0].Title != "SQL injection" {
		t.Fatalf("findings total=%d list=%+v err=%v", findingTotal, findingList, err)
	}
	if err := st.UpdateDeepauditFindingStatus(ctx, org.ID, "task-1", "finding-1", "confirmed"); err != nil {
		t.Fatal(err)
	}
	gotFinding, err := st.GetDeepauditFinding(ctx, org.ID, "task-1", "finding-1")
	if err != nil || gotFinding.Status != "confirmed" {
		t.Fatalf("finding=%+v err=%v", gotFinding, err)
	}
	usage := DeepauditUsage{
		TaskID: "task-1", ProjectID: "proj-1", Provider: "surplusintelligence",
		Model: "deepseek-v4.1-flash-1017", Requests: 7, InputTokens: 1000,
		OutputTokens: 500, CacheReadTokens: 100, TotalTokens: 1500,
		CostUSD: 0.01, Data: map[string]any{"iterations": 3},
	}
	for range 2 {
		if err := st.UpsertDeepauditUsage(ctx, org.ID, scope.ID, "task-1", "proj-1", usage); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.UpsertDeepauditUsage(ctx, org.ID, scope.ID, "task-1", "proj-1", DeepauditUsage{TaskID: "task-1"}); err != nil {
		t.Fatal(err)
	}
	usageRows, err := st.ListDeepauditUsage(ctx, org.ID, scope.ID, 0)
	if err != nil || len(usageRows) != 1 || usageRows[0].TotalTokens != 1500 || usageRows[0].Model != "deepseek-v4.1-flash-1017" {
		t.Fatalf("usage=%+v err=%v", usageRows, err)
	}
	status := "completed"
	summary := map[string]any{"findings_count": 1}
	if err := st.UpdateDeepauditJob(ctx, org.ID, "task-1", DeepauditJobUpdate{
		Status: &status, Summary: summary, Synced: true,
	}); err != nil {
		t.Fatal(err)
	}
	updated, err := st.GetDeepauditJob(ctx, org.ID, "task-1")
	if err != nil || updated.Status != "completed" || updated.LastSyncedAt == nil || updated.FindingCounts["high"] != 1 {
		t.Fatalf("updated=%+v err=%v", updated, err)
	}
	jobs, total, err := st.ListDeepauditJobs(ctx, org.ID, DeepauditJobFilter{Limit: 0})
	if err != nil || total != 1 || len(jobs) != 1 {
		t.Fatalf("jobs total=%d jobs=%+v err=%v", total, jobs, err)
	}

	// Tenant isolation: another tenant cannot read or mutate any record.
	other := makeTestOrg(t, st, "deepaudit-other")
	if _, err := st.GetDeepauditJob(ctx, other.ID, "task-1"); err == nil {
		t.Fatal("cross-tenant job read succeeded")
	}
	if _, err := st.GetDeepauditRepository(ctx, other.ID, "proj-1"); err == nil {
		t.Fatal("cross-tenant repository read succeeded")
	}
	if list, total, err := st.ListDeepauditFindings(ctx, other.ID, DeepauditFindingFilter{TaskID: "task-1", Limit: 0}); err != nil || total != 0 || len(list) != 0 {
		t.Fatalf("cross-tenant findings total=%d err=%v", total, err)
	}
	if list, err := st.ListDeepauditUsage(ctx, other.ID, "", 0); err != nil || len(list) != 0 {
		t.Fatalf("cross-tenant usage=%+v err=%v", list, err)
	}

	if err := st.DeleteDeepauditJob(ctx, org.ID, "task-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetDeepauditJob(ctx, org.ID, "task-1"); err == nil {
		t.Fatal("job not deleted")
	}
	if list, total, err := st.ListDeepauditFindings(ctx, org.ID, DeepauditFindingFilter{TaskID: "task-1", Limit: 0}); err != nil || total != 0 || len(list) != 0 {
		t.Fatalf("deleted job findings total=%d err=%v", total, err)
	}
}
