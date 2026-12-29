package store

import (
	"fmt"
	"testing"
	"time"

	"github.com/orbitscale-oss/orbitscale/internal/pentagi"
)

func TestPentagiStoreUpsertsAndProjects(t *testing.T) {
	st := exposureTestStore(t)
	org := makeTestOrg(t, st, "pentagi-store")
	scope := makeVerifiedScope(t, st, org.ID, "pentagi-store.test", "weekly")
	ctx := t.Context()
	deadline := time.Now().UTC().Add(time.Hour)
	job, err := st.CreatePentagiJob(ctx, PentagiJob{
		OrgID: org.ID, ScopeID: scope.ID, TaskID: "42", Name: "PentAGI test",
		Instruction: "map pentagi-store.test", FrameworkInput: "full input", Provider: "custom",
		Status: "running", DeadlineAt: &deadline, MaxToolCalls: 20,
		Options: map[string]any{"credential_labels": []string{"app"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if job.ID == "" || job.TaskID != "42" {
		t.Fatalf("job: %+v", job)
	}
	if _, err := st.ExtendPentagiJob(ctx, org.ID, job.TaskID, 900); err != nil {
		t.Fatal(err)
	}

	port := 443
	assets := []pentagi.Asset{{
		ExternalID: "asset-1", Type: "service", Value: "203.0.113.44:443",
		IP: "203.0.113.44", Domain: "pentagi-store.test", Port: &port, Service: "https",
		URL: "https://pentagi-store.test", Data: map[string]any{"evidence": "HTTP 200"},
	}}
	findings := []pentagi.Finding{{
		ExternalID: "finding-1", Name: "Exposed admin", Severity: "high",
		Status: "observed", Summary: "Admin login is public", Evidence: "HTTP 200",
		Data: map[string]any{"source": "task:1"},
	}}
	for range 2 {
		if count, err := st.UpsertPentagiAssets(ctx, org.ID, scope.ID, job.TaskID, assets, true); err != nil || count != 1 {
			t.Fatalf("upsert assets count=%d err=%v", count, err)
		}
		if count, err := st.UpsertPentagiFindings(ctx, org.ID, scope.ID, job.TaskID, findings, true); err != nil || count != 1 {
			t.Fatalf("upsert findings count=%d err=%v", count, err)
		}
	}
	gotAssets, total, err := st.ListPentagiAssets(ctx, org.ID, job.TaskID, "service", 50, 0)
	if err != nil || total != 1 || len(gotAssets) != 1 {
		t.Fatalf("assets: total=%d rows=%+v err=%v", total, gotAssets, err)
	}
	gotFindings, total, err := st.ListPentagiFindings(ctx, org.ID, job.TaskID, "high", 50, 0)
	if err != nil || total != 1 || len(gotFindings) != 1 {
		t.Fatalf("findings: total=%d rows=%+v err=%v", total, gotFindings, err)
	}
	if _, err := st.ProjectPentagiAssets(ctx, org.ID, scope.ID, assets); err != nil {
		t.Fatal(err)
	}
	var linked int
	if err := st.Pool.QueryRow(ctx, `
		SELECT count(*) FROM org_assets oa
		JOIN hosts h ON h.id=oa.host_id
		WHERE oa.org_id=$1 AND host(h.ip)='203.0.113.44'`, org.ID).Scan(&linked); err != nil {
		t.Fatal(err)
	}
	if linked != 1 {
		t.Fatalf("projected org_assets=%d", linked)
	}
	usage, err := st.UpsertFrameworkUsage(ctx, FrameworkUsage{
		OrgID: org.ID, ScopeID: scope.ID, Framework: "pentagi", TaskID: job.TaskID,
		InputTokens: 100, OutputTokens: 40, CacheReadTokens: 25, CacheWriteTokens: 5,
		TotalTokens: 140, InputCost: 0.01, OutputCost: 0.02,
		Data: map[string]any{"source": "test"},
	})
	if err != nil || usage.TotalTokens != 140 {
		t.Fatalf("usage: %+v err=%v", usage, err)
	}
	rows, aggregate, err := st.ListFrameworkUsage(ctx, org.ID, "pentagi", job.TaskID, 10)
	if err != nil || len(rows) != 1 || aggregate.TotalTokens != 140 || aggregate.CacheReadTokens != 25 {
		t.Fatalf("usage list: rows=%+v aggregate=%+v err=%v", rows, aggregate, err)
	}
	if _, err := st.UpsertPentagiAssets(ctx, org.ID, scope.ID, job.TaskID, nil, true); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UpsertPentagiFindings(ctx, org.ID, scope.ID, job.TaskID, nil, true); err != nil {
		t.Fatal(err)
	}
	if _, total, err := st.ListPentagiAssets(ctx, org.ID, job.TaskID, "", 50, 0); err != nil || total != 0 {
		t.Fatalf("stale assets were not removed: total=%d err=%v", total, err)
	}
	if _, total, err := st.ListPentagiFindings(ctx, org.ID, job.TaskID, "", 50, 0); err != nil || total != 0 {
		t.Fatalf("stale findings were not removed: total=%d err=%v", total, err)
	}
}

func TestPentagiPendingJobIsNotSyncable(t *testing.T) {
	st := exposureTestStore(t)
	org := makeTestOrg(t, st, "pentagi-pending")
	scope := makeVerifiedScope(t, st, org.ID, "pentagi-pending.test", "weekly")
	ctx := t.Context()
	if _, err := st.CreatePentagiJob(ctx, PentagiJob{
		OrgID: org.ID, ScopeID: scope.ID, TaskID: "pending-test",
		Instruction: "pending", Provider: "custom", Status: "pending_approval",
	}); err != nil {
		t.Fatal(err)
	}
	jobs, err := st.ListSyncablePentagiJobs(ctx, 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, job := range jobs {
		if job.OrgID == org.ID {
			t.Fatalf("pending job was syncable: %+v", job)
		}
	}
}

func TestPentagiApprovalClaimIsAtomic(t *testing.T) {
	st := exposureTestStore(t)
	org := makeTestOrg(t, st, "pentagi-claim")
	scope := makeVerifiedScope(t, st, org.ID, "pentagi-claim.test", "weekly")
	ctx := t.Context()
	job, err := st.CreatePentagiJob(ctx, PentagiJob{
		OrgID: org.ID, ScopeID: scope.ID, TaskID: "pending-claim",
		Instruction: "pending", Provider: "custom", Status: "pending_approval",
	})
	if err != nil {
		t.Fatal(err)
	}
	claimed, ok, err := st.ClaimPentagiJobForApproval(ctx, org.ID, job.TaskID)
	if err != nil || !ok || claimed.Status != "approving" {
		t.Fatalf("first claim: job=%+v ok=%v err=%v", claimed, ok, err)
	}
	if _, ok, err := st.ClaimPentagiJobForApproval(ctx, org.ID, job.TaskID); err != nil || ok {
		t.Fatalf("second claim should fail: ok=%v err=%v", ok, err)
	}
	if _, err := st.Pool.Exec(ctx, `UPDATE pentagi_jobs SET updated_at=now()-interval '3 minutes' WHERE id=$1`, job.ID); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := st.ClaimPentagiJobForApproval(ctx, org.ID, job.TaskID); err != nil || !ok {
		t.Fatalf("stale approval was not reclaimable: ok=%v err=%v", ok, err)
	}
	if denied, err := st.DenyPentagiJob(ctx, org.ID, job.TaskID, "approval denied"); err != nil || denied {
		t.Fatalf("deny raced the approval: denied=%v err=%v", denied, err)
	}
	deadline := time.Now().UTC().Add(time.Hour)
	activated, err := st.ActivatePentagiJob(ctx, org.ID, job.TaskID, "77", "created", &deadline)
	if err != nil {
		t.Fatal(err)
	}
	if activated.TaskID != "77" || activated.Status != "created" || activated.DeadlineAt == nil || activated.StartedAt == nil {
		t.Fatalf("activated job: %+v", activated)
	}
	if denied, err := st.DenyPentagiJob(ctx, org.ID, "pending-claim", "approval denied"); err != nil || denied {
		t.Fatalf("deny changed an activated task: denied=%v err=%v", denied, err)
	}
}

func TestPentagiJobsPaginateByTenant(t *testing.T) {
	st := exposureTestStore(t)
	org := makeTestOrg(t, st, "pentagi-pages")
	other := makeTestOrg(t, st, "pentagi-pages-other")
	ctx := t.Context()
	for index := range 3 {
		if _, err := st.CreatePentagiJob(ctx, PentagiJob{
			OrgID: org.ID, TaskID: fmt.Sprintf("%d", index+1),
			Instruction: "page", Provider: "custom", Status: "finished",
		}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := st.CreatePentagiJob(ctx, PentagiJob{
		OrgID: other.ID, TaskID: "other", Instruction: "other", Provider: "custom", Status: "finished",
	}); err != nil {
		t.Fatal(err)
	}
	rows, total, err := st.ListPentagiJobs(ctx, org.ID, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	if total != 3 || len(rows) != 1 {
		t.Fatalf("page total=%d rows=%+v", total, rows)
	}
}
