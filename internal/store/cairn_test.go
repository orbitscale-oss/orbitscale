package store

import (
	"testing"

	"github.com/orbitscale-oss/orbitscale/internal/cairn"
)

func TestCairnStoreTenantIsolationAndFactImport(t *testing.T) {
	st := exposureTestStore(t)
	ctx := t.Context()
	orgA := makeTestOrg(t, st, "cairn-a")
	orgB := makeTestOrg(t, st, "cairn-b")
	scopeA := makeVerifiedScope(t, st, orgA.ID, "cairn-a.test", "weekly")

	detail := &cairn.ProjectDetail{
		Project: cairn.ProjectMeta{
			ID: "proj_001", Title: "Cairn A", Status: "active",
			BootstrapEnabled: true, CreatedAt: "2026-01-02T03:04:05Z",
		},
		Facts: []cairn.Fact{
			{ID: "origin", Description: "https://cairn-a.test"},
			{ID: "goal", Description: "find exposure"},
			{ID: "f001", Description: "Admin panel at https://cairn-a.test/admin on 203.0.113.50"},
		},
	}
	job, err := st.CreateCairnJob(ctx, orgA.ID, scopeA.ID, detail, cairn.CreateProjectRequest{
		Title: "Cairn A", Origin: "https://cairn-a.test", Goal: "find exposure",
	})
	if err != nil {
		t.Fatal(err)
	}
	if job.Status != "active" || (job.DispatchState != "waiting" && job.DispatchState != "bootstrapping") || job.FactCount != 3 {
		t.Fatalf("job=%+v", job)
	}
	if _, err := st.GetCairnJob(ctx, orgB.ID, job.TaskID); err == nil {
		t.Fatal("other tenant read the Cairn job")
	}
	if jobs, total, err := st.ListCairnJobs(ctx, orgB.ID, "", 10, 0); err != nil || total != 0 || len(jobs) != 0 {
		t.Fatalf("other tenant list=%+v total=%d err=%v", jobs, total, err)
	}

	assets := []cairn.Asset{
		{ExternalID: "endpoint-1", Type: "endpoint", Value: "https://cairn-a.test/admin", Domain: "cairn-a.test", URL: "https://cairn-a.test/admin"},
		{ExternalID: "ip-1", Type: "ip", Value: "203.0.113.50", Domain: "203.0.113.50", IP: "203.0.113.50"},
	}
	if _, err := st.UpsertCairnAssets(ctx, orgA.ID, scopeA.ID, job.TaskID, assets); err != nil {
		t.Fatal(err)
	}
	findings := []cairn.Finding{{
		ExternalID: "f001", Title: "Admin panel", Summary: detail.Facts[2].Description,
		Severity: "info", Status: "confirmed", Category: "fact",
		Verification: "cairn_fact", SourceFactID: "f001",
	}}
	if _, err := st.UpsertCairnFindings(ctx, orgA.ID, scopeA.ID, job.TaskID, findings); err != nil {
		t.Fatal(err)
	}
	if _, total, err := st.ListCairnAssets(ctx, orgB.ID, CairnAssetFilter{TaskID: job.TaskID}); err != nil || total != 0 {
		t.Fatalf("cross-tenant asset total=%d err=%v", total, err)
	}
	if _, total, err := st.ListCairnFindings(ctx, orgB.ID, CairnFindingFilter{TaskID: job.TaskID}); err != nil || total != 0 {
		t.Fatalf("cross-tenant finding total=%d err=%v", total, err)
	}
	if _, total, err := st.ListCairnAssets(ctx, orgA.ID, CairnAssetFilter{TaskID: job.TaskID}); err != nil || total != 2 {
		t.Fatalf("asset total=%d err=%v", total, err)
	}
	if _, total, err := st.ListCairnFindings(ctx, orgA.ID, CairnFindingFilter{TaskID: job.TaskID}); err != nil || total != 1 {
		t.Fatalf("finding total=%d err=%v", total, err)
	}
	if _, err := st.ProjectCairnAssets(ctx, orgA.ID, scopeA.ID, assets); err != nil {
		t.Fatal(err)
	}

	if err := st.UpsertCairnUsage(ctx, orgA.ID, scopeA.ID, job.TaskID, detail.Project.ID, cairn.Usage{
		Data: map[string]any{"usage_available": false, "facts": 3},
	}); err != nil {
		t.Fatal(err)
	}
	usage, err := st.GetCairnUsage(ctx, orgA.ID, job.TaskID)
	if err != nil || usage.TotalTokens != 0 || usage.Data["usage_available"] != false {
		t.Fatalf("usage=%+v err=%v", usage, err)
	}
	if _, err := st.GetCairnUsage(ctx, orgB.ID, job.TaskID); err == nil {
		t.Fatal("other tenant read Cairn usage")
	}
}
