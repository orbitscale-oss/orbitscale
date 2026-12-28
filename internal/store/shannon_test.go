package store

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/thebigbone/orbitscale/internal/shannon"
)

func shannonFixture(t *testing.T) (*Store, *ExposureOrg, *CheckupScope, context.Context) {
	t.Helper()
	st := testStore(t)
	ctx := t.Context()
	name := fmt.Sprintf("shannon-%d", time.Now().UnixNano())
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
			`DELETE FROM shannon_findings WHERE org_id=$1`,
			`DELETE FROM shannon_assets WHERE org_id=$1`,
			`DELETE FROM shannon_jobs WHERE org_id=$1`,
			`DELETE FROM org_assets WHERE org_id=$1`,
			`DELETE FROM scopes WHERE org_id=$1`,
			`DELETE FROM orgs WHERE id=$1`,
		} {
			_, _ = st.Pool.Exec(context.WithoutCancel(t.Context()), q, org.ID)
		}
	})
	return st, org, scope, ctx
}

func TestShannonStoreUpsertsAndProjects(t *testing.T) {
	st, org, scope, ctx := shannonFixture(t)
	task := shannon.Task{
		ID: "orbitscale-task-1", Workspace: "orbitscale-task-1", WorkflowID: "wf-1",
		TaskQueue: "q-1", ContainerID: "c-1", Name: "Task", TargetURL: "https://example.test",
		Repository: ".", Status: "running",
	}
	job, err := st.CreateShannonJob(ctx, org.ID, scope.ID, task, map[string]any{"mode": "exploit"})
	if err != nil {
		t.Fatal(err)
	}
	if job.TaskID != task.ID || job.ScopeID != scope.ID {
		t.Fatalf("job: %+v", job)
	}
	assets := []shannon.Asset{
		{ExternalID: "target:https://" + scope.Domain, Type: "web_target", Value: "https://" + scope.Domain,
			URL: "https://" + scope.Domain, Domain: scope.Domain, IP: "192.0.2.55", Port: 443},
	}
	findings := []shannon.Finding{
		{ExternalID: "INJ-01", Title: "Injection", Category: "Injection", Severity: "high",
			Status: "exploited", Summary: "Proof", Data: map[string]any{"finding_id": "INJ-01"}},
	}
	if n, err := st.UpsertShannonAssets(ctx, org.ID, scope.ID, task.ID, assets); err != nil || n != 1 {
		t.Fatalf("assets n=%d err=%v", n, err)
	}
	if n, err := st.UpsertShannonAssets(ctx, org.ID, scope.ID, task.ID, assets); err != nil || n != 1 {
		t.Fatalf("asset idempotency n=%d err=%v", n, err)
	}
	if n, err := st.UpsertShannonFindings(ctx, org.ID, scope.ID, task.ID, findings); err != nil || n != 1 {
		t.Fatalf("findings n=%d err=%v", n, err)
	}
	gotAssets, total, err := st.ListShannonAssets(ctx, org.ID, task.ID, "", 10, 0)
	if err != nil || total != 1 || len(gotAssets) != 1 {
		t.Fatalf("assets total=%d len=%d err=%v", total, len(gotAssets), err)
	}
	gotFindings, total, err := st.ListShannonFindings(ctx, org.ID, task.ID, "high", 10, 0)
	if err != nil || total != 1 || len(gotFindings) != 1 {
		t.Fatalf("findings total=%d len=%d err=%v", total, len(gotFindings), err)
	}
	if _, err := st.ProjectShannonAssets(ctx, org.ID, scope.ID, assets); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := st.Pool.QueryRow(ctx, `SELECT count(*) FROM org_assets WHERE org_id=$1::uuid`, org.ID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("expected projected org asset, got %d", count)
	}
	usage, err := st.UpsertShannonUsage(ctx, ShannonUsage{
		Framework: "shannon", OrgID: org.ID, ScopeID: scope.ID, TaskID: task.ID,
		ExternalTaskID: task.WorkflowID, Model: "surplus:deepseek-v4.1-flash-1017",
		InputTokens: 100, OutputTokens: 20, CacheReadTokens: 30, TotalTokens: 150,
		Turns: 4, CostUSD: 0.01,
	})
	if err != nil {
		t.Fatal(err)
	}
	if usage.TotalTokens != 150 || usage.Model != "surplus:deepseek-v4.1-flash-1017" {
		t.Fatalf("usage: %+v", usage)
	}
	usage, err = st.UpsertShannonUsage(ctx, ShannonUsage{
		Framework: "shannon", OrgID: org.ID, ScopeID: scope.ID, TaskID: task.ID,
		ExternalTaskID: task.WorkflowID, Model: "surplus:deepseek-v4.1-flash-1017",
		InputTokens: 200, OutputTokens: 50, CacheReadTokens: 40, TotalTokens: 290,
		Turns: 8, CostUSD: 0.02,
	})
	if err != nil || usage.TotalTokens != 290 {
		t.Fatalf("idempotent usage: %+v err=%v", usage, err)
	}
	usage, err = st.UpsertShannonUsage(ctx, ShannonUsage{
		Framework: "shannon", OrgID: org.ID, ScopeID: scope.ID, TaskID: task.ID,
		ExternalTaskID: task.WorkflowID, Model: "surplus:deepseek-v4.1-flash-1017",
	})
	if err != nil || usage.TotalTokens != 290 || usage.InputTokens != 200 || usage.Turns != 8 {
		t.Fatalf("zero usage snapshot erased totals: %+v err=%v", usage, err)
	}
	rows, err := st.ListShannonUsage(ctx, "shannon", org.ID, 10)
	if err != nil || len(rows) != 1 || rows[0].InputTokens != 200 {
		t.Fatalf("usage rows: %+v err=%v", rows, err)
	}
	totals, err := st.ShannonUsageTotals(ctx, "shannon", org.ID)
	if err != nil || totals.InputTokens != 200 || totals.OutputTokens != 50 ||
		totals.CacheReadTokens != 40 || totals.TotalTokens != 290 {
		t.Fatalf("usage totals: %+v err=%v", totals, err)
	}
}

func TestShannonStoreTenantIsolation(t *testing.T) {
	st, org, scope, ctx := shannonFixture(t)
	task := shannon.Task{
		ID: "orbitscale-isolated", Workspace: "orbitscale-isolated", WorkflowID: "wf",
		TargetURL: "https://isolated.test", Repository: ".", Status: "running",
	}
	if _, err := st.CreateShannonJob(ctx, org.ID, scope.ID, task, nil); err != nil {
		t.Fatal(err)
	}
	other, err := st.CreateExposureOrg(ctx, fmt.Sprintf("shannon-other-%d", time.Now().UnixNano()), "other")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = st.Pool.Exec(context.WithoutCancel(t.Context()), `DELETE FROM orgs WHERE id=$1`, other.ID)
	})
	if _, err := st.GetShannonJob(ctx, other.ID, task.ID); err == nil {
		t.Fatal("cross-tenant task access succeeded")
	}
}

func TestShannonProjectionStaysInsideAuthorizedScope(t *testing.T) {
	st, org, scope, ctx := shannonFixture(t)
	assets := []shannon.Asset{
		{ExternalID: "target:in", Type: "web_target", Value: "https://" + scope.Domain,
			URL: "https://" + scope.Domain, Domain: scope.Domain, IP: "192.0.2.70", Port: 443},
		{ExternalID: "target:out", Type: "web_target", Value: "https://outside.test",
			URL: "https://outside.test", Domain: "outside.test", IP: "192.0.2.71", Port: 443},
	}
	if _, err := st.ProjectShannonAssets(ctx, org.ID, scope.ID, assets); err != nil {
		t.Fatal(err)
	}
	var inScope, outOfScope int
	if err := st.Pool.QueryRow(ctx, `
		SELECT count(*) FILTER (WHERE h.ip = '192.0.2.70'::inet),
		       count(*) FILTER (WHERE h.ip = '192.0.2.71'::inet)
		FROM org_assets oa JOIN hosts h ON h.id=oa.host_id
		WHERE oa.org_id=$1::uuid`, org.ID).Scan(&inScope, &outOfScope); err != nil {
		t.Fatal(err)
	}
	if inScope != 1 || outOfScope != 0 {
		t.Fatalf("projected in=%d out=%d", inScope, outOfScope)
	}
}

func TestShannonSyncableJobsAreOrgScopedAndOptionsStayPrivate(t *testing.T) {
	st, org, scope, ctx := shannonFixture(t)
	other, err := st.CreateExposureOrg(ctx, fmt.Sprintf("shannon-other-list-%d", time.Now().UnixNano()), "other")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = st.Pool.Exec(context.WithoutCancel(t.Context()), `DELETE FROM orgs WHERE id=$1`, other.ID)
	})
	now := time.Now().UTC()
	otherScope, err := st.CreateCheckupScope(ctx, CheckupScope{
		OrgID: other.ID, Domain: fmt.Sprintf("other-%d.test", time.Now().UnixNano()),
		Status: "verified", VerifiedAt: &now, Schedule: "weekly", Enabled: true,
		MaxAssets: 100, Ports: []int{443},
	})
	if err != nil {
		t.Fatal(err)
	}
	task := shannon.Task{
		ID: "shared-sync-id", Workspace: "orbitscale-shared-sync", WorkflowID: "wf-1",
		TargetURL: "https://" + scope.Domain, Repository: "source", Status: "running",
	}
	job, err := st.CreateShannonJob(ctx, org.ID, scope.ID, task,
		map[string]any{"model": "surplus:deepseek-v4.1-flash-1017", "header": "Authorization: Bearer private"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateShannonJob(ctx, other.ID, otherScope.ID, task, nil); err != nil {
		t.Fatal(err)
	}
	list, err := st.ListSyncableShannonJobsForOrg(ctx, org.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].OrgID != org.ID {
		t.Fatalf("org-scoped sync list=%+v", list)
	}
	raw, err := json.Marshal(job)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "options") || strings.Contains(string(raw), "private") {
		t.Fatalf("job JSON exposed internal options: %s", raw)
	}
}

func TestShannonAssetAndFindingPaginationFilters(t *testing.T) {
	st, org, scope, ctx := shannonFixture(t)
	task := shannon.Task{
		ID: "page-task", Workspace: "orbitscale-page-task", WorkflowID: "page-workflow",
		TargetURL: "https://" + scope.Domain, Repository: "source", Status: "completed",
	}
	if _, err := st.CreateShannonJob(ctx, org.ID, scope.ID, task, nil); err != nil {
		t.Fatal(err)
	}
	assets := []shannon.Asset{
		{ExternalID: "a1", Type: "endpoint", Value: "https://" + scope.Domain + "/a", URL: "https://" + scope.Domain + "/a", Domain: scope.Domain, Port: 443},
		{ExternalID: "a2", Type: "endpoint", Value: "https://" + scope.Domain + "/b", URL: "https://" + scope.Domain + "/b", Domain: scope.Domain, Port: 443},
		{ExternalID: "a3", Type: "web_target", Value: "https://" + scope.Domain, URL: "https://" + scope.Domain, Domain: scope.Domain, Port: 443},
	}
	findings := []shannon.Finding{
		{ExternalID: "f1", Title: "High", Severity: "high", Status: "exploited"},
		{ExternalID: "f2", Title: "High two", Severity: "HIGH", Status: "confirmed"},
		{ExternalID: "f3", Title: "Low", Severity: "low", Status: "confirmed"},
	}
	if _, err := st.UpsertShannonAssets(ctx, org.ID, scope.ID, task.ID, assets); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UpsertShannonFindings(ctx, org.ID, scope.ID, task.ID, findings); err != nil {
		t.Fatal(err)
	}
	assetPage, total, err := st.ListShannonAssets(ctx, org.ID, task.ID, "endpoint", 1, 1)
	if err != nil || total != 2 || len(assetPage) != 1 {
		t.Fatalf("asset page total=%d len=%d err=%v", total, len(assetPage), err)
	}
	findingPage, total, err := st.ListShannonFindings(ctx, org.ID, task.ID, "high", 1, 1)
	if err != nil || total != 2 || len(findingPage) != 1 {
		t.Fatalf("finding page total=%d len=%d err=%v", total, len(findingPage), err)
	}
}
