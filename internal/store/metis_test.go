package store

import (
	"strings"
	"testing"
	"time"

	metisfw "github.com/orbitscale-oss/orbitscale/internal/metis"
)

func TestMetisStoreTenantIsolationCRUDAndImports(t *testing.T) {
	st := exposureTestStore(t)
	ctx := t.Context()
	orgA := makeTestOrg(t, st, "metis-a")
	orgB := makeTestOrg(t, st, "metis-b")
	scopeA := makeVerifiedScope(t, st, orgA.ID, "metis-a.test", "weekly")

	jobA, err := st.CreateMetisJob(ctx, orgA.ID, scopeA.ID, "task-a", "/tmp/ws-a", "Metis A", "repo-a", "review auth", "review_code", map[string]any{"model": "deepseek-v4.1-flash-1017"})
	if err != nil {
		t.Fatal(err)
	}
	if jobA.Status != "queued" || jobA.Command != "review_code" || jobA.Workspace != "/tmp/ws-a" {
		t.Fatalf("jobA=%+v", jobA)
	}
	if _, err := st.CreateMetisJob(ctx, orgB.ID, "", "task-b", "/tmp/ws-b", "Metis B", "repo-b", "", "review_file", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateMetisJob(ctx, orgA.ID, "", "task-c", "/tmp/ws-c", "Metis C", "repo-c", "", "index", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetMetisJob(ctx, orgB.ID, "task-a"); err == nil {
		t.Fatal("other tenant read Metis job")
	}
	jobs, total, err := st.ListMetisJobs(ctx, orgA.ID, "", 0, 0)
	if err != nil || total != 2 || len(jobs) != 2 {
		t.Fatalf("no-cap list total=%d rows=%d err=%v", total, len(jobs), err)
	}
	page, total, err := st.ListMetisJobs(ctx, orgA.ID, "", 1, 1)
	if err != nil || total != 2 || len(page) != 1 {
		t.Fatalf("paged list total=%d rows=%d err=%v", total, len(page), err)
	}
	if err := st.UpdateMetisJobStatus(ctx, orgA.ID, "task-a", "completed", "review_code", "", map[string]any{"findings": 2}); err != nil {
		t.Fatal(err)
	}
	updated, err := st.GetMetisJob(ctx, orgA.ID, "task-a")
	if err != nil || updated.Status != "completed" || updated.ResultSummary["findings"] != float64(2) || updated.LastSyncedAt == nil {
		t.Fatalf("updated=%+v err=%v", updated, err)
	}
	if err := st.UpdateMetisJobLaunch(ctx, orgA.ID, "task-a", "/tmp/ws-a", "Renamed", "repo-a", "new goal", "triage", map[string]any{"model": "m2"}); err != nil {
		t.Fatal(err)
	}

	hugeSummary := strings.Repeat("A", 120000)
	findings := []metisfw.Finding{
		{
			ID: "f1", ExternalID: "f1", Title: "XSS", VulnClass: "CWE-79", CWE: "CWE-79",
			Severity: "high", Status: "reported", Confidence: "0.9",
			Summary: hugeSummary, Evidence: "src/main.go:3", Recommendation: "escape",
			FilePath: "src/main.go", LineNumbers: []int{3}, Data: map[string]any{"source": "test"},
		},
		{ID: "f2", ExternalID: "f2", Title: "SQLi", Severity: "critical", Status: "reported", FilePath: "src/db.go"},
	}
	if n, err := st.UpsertMetisFindings(ctx, orgA.ID, scopeA.ID, "task-a", findings); err != nil || n != 2 {
		t.Fatalf("upsert findings n=%d err=%v", n, err)
	}
	// Re-upserting the same external id updates instead of duplicating and preserves larger payloads.
	findings[0].Status = "valid"
	if n, err := st.UpsertMetisFindings(ctx, orgA.ID, scopeA.ID, "task-a", findings[:1]); err != nil || n != 1 {
		t.Fatalf("re-upsert findings n=%d err=%v", n, err)
	}
	gotA, total, err := st.ListMetisFindings(ctx, orgA.ID, "task-a", "", 0, 0)
	if err != nil || total != 2 || len(gotA) != 2 {
		t.Fatalf("findings total=%d rows=%d err=%v", total, len(gotA), err)
	}
	var xss *MetisFinding
	for i := range gotA {
		if gotA[i].ExternalID == "f1" {
			xss = &gotA[i]
		}
	}
	if xss == nil || xss.Status != "valid" || len(xss.Summary) != len(hugeSummary) ||
		len(xss.LineNumbers) != 1 || xss.LineNumbers[0] != 3 || xss.Data["source"] != "test" {
		t.Fatalf("finding projection=%+v", xss)
	}
	if gotB, totalB, err := st.ListMetisFindings(ctx, orgB.ID, "", "", 0, 0); err != nil || totalB != 0 || len(gotB) != 0 {
		t.Fatalf("cross-tenant findings total=%d rows=%d err=%v", totalB, len(gotB), err)
	}
	high, total, err := st.ListMetisFindings(ctx, orgA.ID, "", "high", 0, 0)
	if err != nil || total != 1 || len(high) != 1 {
		t.Fatalf("severity filter total=%d rows=%d err=%v", total, len(high), err)
	}

	assets := []metisfw.Asset{
		{ExternalID: "file:src/main.go", Type: "source_file", Value: "src/main.go", Path: "src/main.go", Data: map[string]any{"bytes": 12}},
		{ExternalID: "file:src/db.go", Type: "source_file", Value: "src/db.go", Path: "src/db.go"},
	}
	if n, err := st.UpsertMetisAssets(ctx, orgA.ID, scopeA.ID, "task-a", assets); err != nil || n != 2 {
		t.Fatalf("upsert assets n=%d err=%v", n, err)
	}
	gotAssets, total, err := st.ListMetisAssets(ctx, orgA.ID, "task-a", "", 0, 0)
	if err != nil || total != 2 || len(gotAssets) != 2 {
		t.Fatalf("assets total=%d rows=%d err=%v", total, len(gotAssets), err)
	}
	if _, total, err := st.ListMetisAssets(ctx, orgB.ID, "", "", 0, 0); err != nil || total != 0 {
		t.Fatalf("cross-tenant assets=%d err=%v", total, err)
	}

	usage := metisfw.Usage{
		InputTokens: 100000, OutputTokens: 50000, TotalTokens: 150000,
		Requests: 7, Turns: 3, CostUSD: 1.25, FilesAnalyzed: 2, Candidates: 2,
		Models: map[string]any{"deepseek-v4.1-flash-1017": map[string]any{"total_tokens": 150000}},
	}
	if err := st.UpsertMetisUsage(ctx, orgA.ID, scopeA.ID, "task-a", "deepseek-v4.1-flash-1017", usage); err != nil {
		t.Fatal(err)
	}
	gotUsage, err := st.GetMetisUsage(ctx, orgA.ID, "task-a")
	if err != nil || gotUsage == nil || gotUsage.TotalTokens != 150000 || gotUsage.Model != "deepseek-v4.1-flash-1017" {
		t.Fatalf("usage=%+v err=%v", gotUsage, err)
	}
	if listUsage, totalUsage, err := st.ListMetisUsage(ctx, orgA.ID, "task-a", 0, 0); err != nil || totalUsage != 1 || len(listUsage) != 1 {
		t.Fatalf("list usage total=%d rows=%d err=%v", totalUsage, len(listUsage), err)
	}

	events := []metisfw.Event{
		{ID: "evt-1", Session: "run-1", Kind: "stage", Label: "Review", Message: "Review started", At: time.Now().UTC().Format(time.RFC3339Nano), Data: map[string]any{"stage": "review"}},
		{ID: "evt-2", Session: "run-1", Kind: "error", Label: "Error", Message: "boom", IsError: true, At: time.Now().UTC().Format(time.RFC3339Nano)},
	}
	if n, err := st.UpsertMetisEvents(ctx, orgA.ID, scopeA.ID, "task-a", events); err != nil || n != 2 {
		t.Fatalf("upsert events n=%d err=%v", n, err)
	}
	gotEvents, total, err := st.ListMetisEvents(ctx, orgA.ID, "task-a", 0, 0)
	if err != nil || total != 2 || len(gotEvents) != 2 {
		t.Fatalf("events total=%d rows=%d err=%v", total, len(gotEvents), err)
	}
	if _, total, err := st.ListMetisEvents(ctx, orgB.ID, "", 0, 0); err != nil || total != 0 {
		t.Fatalf("cross-tenant events=%d err=%v", total, err)
	}

	artifacts := []metisfw.Artifact{
		{Name: "review.json", Path: "artifacts/review.json", Kind: "report", ContentType: "application/json", Size: 1000, ModifiedAt: time.Now().UTC().Format(time.RFC3339Nano)},
		{Name: "run.log", Path: "logs/run-1.log", Kind: "console_log", ContentType: "text/plain", Size: 500},
	}
	if n, err := st.UpsertMetisArtifacts(ctx, orgA.ID, scopeA.ID, "task-a", artifacts); err != nil || n != 2 {
		t.Fatalf("upsert artifacts n=%d err=%v", n, err)
	}
	if listArtifacts, totalArtifacts, err := st.ListMetisArtifacts(ctx, orgA.ID, "task-a", "", 0, 0); err != nil || totalArtifacts != 2 || len(listArtifacts) != 2 {
		t.Fatalf("list artifacts total=%d rows=%d err=%v", totalArtifacts, len(listArtifacts), err)
	}

	if err := st.DeleteMetisJob(ctx, orgA.ID, "task-a"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetMetisJob(ctx, orgA.ID, "task-a"); err == nil {
		t.Fatal("deleted Metis job still readable")
	}
	for name, check := range map[string]func() (int, error){
		"findings": func() (int, error) {
			_, n, err := st.ListMetisFindings(ctx, orgA.ID, "task-a", "", 0, 0)
			return n, err
		},
		"assets": func() (int, error) { _, n, err := st.ListMetisAssets(ctx, orgA.ID, "task-a", "", 0, 0); return n, err },
		"events": func() (int, error) { _, n, err := st.ListMetisEvents(ctx, orgA.ID, "task-a", 0, 0); return n, err }} {
		if n, err := check(); err != nil || n != 0 {
			t.Fatalf("deleted task %s rows=%d err=%v", name, n, err)
		}
	}
}
