package pentagisync

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/orbitscale-oss/orbitscale/internal/pentagi"
	"github.com/orbitscale-oss/orbitscale/internal/store"
)

func TestSyncJobDoesNotFailCreatedFlowAfterPreparationWindow(t *testing.T) {
	st, org, scope := pentagiSyncTestStore(t)
	var finishCalls atomic.Int32
	upstream := http.NewServeMux()
	upstream.HandleFunc("GET /api/v1/flows/88", func(w http.ResponseWriter, r *http.Request) {
		writeSyncEnvelope(w, pentagiFlowForSync(88, "created"))
	})
	upstream.HandleFunc("PUT /api/v1/flows/88", func(w http.ResponseWriter, r *http.Request) {
		finishCalls.Add(1)
		writeSyncEnvelope(w, pentagiFlowForSync(88, "failed"))
	})
	ts := httptest.NewServer(upstream)
	t.Cleanup(ts.Close)

	ctx := context.WithoutCancel(t.Context())
	job, err := st.CreatePentagiJob(ctx, store.PentagiJob{
		OrgID: org.ID, ScopeID: scope.ID, TaskID: "88", Name: "preparing",
		Instruction: "assess", FrameworkInput: "assess", Provider: "custom",
		Status: "created",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Pool.Exec(ctx, `UPDATE pentagi_jobs SET created_at=now()-interval '3 hours' WHERE id=$1`, job.ID); err != nil {
		t.Fatal(err)
	}
	job, err = st.GetPentagiJob(ctx, org.ID, job.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	client := pentagi.New(pentagi.Config{BaseURL: ts.URL, Token: "sync-test-token", Timeout: 5 * time.Second})
	syncer := &Syncer{Client: client, Store: st, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if assets, findings, err := syncer.SyncJob(ctx, *job); err != nil || assets != 0 || findings != 0 {
		t.Fatalf("sync: assets=%d findings=%d err=%v", assets, findings, err)
	}
	updated, err := st.GetPentagiJob(ctx, org.ID, job.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Status != "created" {
		t.Fatalf("created flow should remain active without a 35-minute cutoff: %+v", updated)
	}
	if strings.Contains(updated.LastError, "35 minutes") {
		t.Fatalf("legacy preparation cutoff was applied: %+v", updated)
	}
	if finishCalls.Load() != 0 {
		t.Fatalf("finish was called %d times for a created flow", finishCalls.Load())
	}
}

func TestSyncJobDoesNotEnforcePolledToolCallCap(t *testing.T) {
	st, org, scope := pentagiSyncTestStore(t)
	var stopCalls atomic.Int32
	upstream := http.NewServeMux()
	upstream.HandleFunc("GET /api/v1/flows/87", func(w http.ResponseWriter, r *http.Request) {
		writeSyncEnvelope(w, pentagiFlowForSync(87, "running"))
	})
	upstream.HandleFunc("GET /api/v1/flows/87/graph", func(w http.ResponseWriter, r *http.Request) {
		writeSyncEnvelope(w, map[string]any{"id": 87, "tasks": []any{}})
	})
	for _, section := range []string{
		"termlogs", "agentlogs", "assistantlogs", "msglogs", "searchlogs",
		"vecstorelogs", "toolcalls", "containers", "files", "screenshots",
	} {
		key := section
		upstream.HandleFunc("GET /api/v1/flows/87/"+section+"/", func(w http.ResponseWriter, r *http.Request) {
			writeSyncEnvelope(w, map[string]any{key: []any{}, "total": 0})
		})
	}
	upstream.HandleFunc("GET /api/v1/flows/87/usage", func(w http.ResponseWriter, r *http.Request) {
		writeSyncEnvelope(w, map[string]any{
			"usage_stats_by_flow":     map[string]any{},
			"toolcalls_stats_by_flow": map[string]any{"total_count": 999},
		})
	})
	upstream.HandleFunc("PUT /api/v1/flows/87", func(w http.ResponseWriter, r *http.Request) {
		stopCalls.Add(1)
		writeSyncEnvelope(w, pentagiFlowForSync(87, "cancelled"))
	})
	ts := httptest.NewServer(upstream)
	t.Cleanup(ts.Close)

	ctx := context.WithoutCancel(t.Context())
	job, err := st.CreatePentagiJob(ctx, store.PentagiJob{
		OrgID: org.ID, ScopeID: scope.ID, TaskID: "87", Name: "tool cap ignored",
		Instruction: "assess", FrameworkInput: "assess", Provider: "custom",
		Status: "running", MaxToolCalls: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	client := pentagi.New(pentagi.Config{BaseURL: ts.URL, Token: "sync-test-token", Timeout: 5 * time.Second})
	syncer := &Syncer{Client: client, Store: st, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if _, _, err := syncer.SyncJob(ctx, *job); err != nil {
		t.Fatal(err)
	}
	updated, err := st.GetPentagiJob(ctx, org.ID, job.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Status == "budget_exceeded" || stopCalls.Load() != 0 {
		t.Fatalf("legacy polled tool-call cap was enforced: %+v stopCalls=%d", updated, stopCalls.Load())
	}
}

func TestSyncJobFinalizesTerminalTaskErrorLeftWaiting(t *testing.T) {
	st, org, scope := pentagiSyncTestStore(t)
	var finishCalls atomic.Int32
	upstream := http.NewServeMux()
	upstream.HandleFunc("GET /api/v1/flows/98", func(w http.ResponseWriter, r *http.Request) {
		writeSyncEnvelope(w, pentagiFlowForSync(98, "waiting"))
	})
	upstream.HandleFunc("GET /api/v1/flows/98/graph", func(w http.ResponseWriter, r *http.Request) {
		writeSyncEnvelope(w, map[string]any{
			"id": 98,
			"tasks": []any{map[string]any{
				"id": 1, "status": "waiting", "title": "Assess", "flow_id": 98, "input": "assess",
			}},
		})
	})
	for _, section := range []string{
		"termlogs", "agentlogs", "assistantlogs", "searchlogs", "vecstorelogs",
		"toolcalls", "containers", "files", "screenshots",
	} {
		key := section
		upstream.HandleFunc("GET /api/v1/flows/98/"+section+"/", func(w http.ResponseWriter, r *http.Request) {
			writeSyncEnvelope(w, map[string]any{key: []any{}, "total": 0})
		})
	}
	upstream.HandleFunc("GET /api/v1/flows/98/msglogs/", func(w http.ResponseWriter, r *http.Request) {
		writeSyncEnvelope(w, map[string]any{
			"msglogs": []any{map[string]any{
				"id": 490, "type": "report",
				"message": "The task stopped on an error: model retries exhausted",
			}},
			"total": 1,
		})
	})
	upstream.HandleFunc("GET /api/v1/flows/98/usage", func(w http.ResponseWriter, r *http.Request) {
		writeSyncEnvelope(w, map[string]any{
			"usage_stats_by_flow":     map[string]any{"total_usage_in": 200, "total_usage_out": 50},
			"toolcalls_stats_by_flow": map[string]any{"total_count": 10},
		})
	})
	upstream.HandleFunc("PUT /api/v1/flows/98", func(w http.ResponseWriter, r *http.Request) {
		finishCalls.Add(1)
		writeSyncEnvelope(w, pentagiFlowForSync(98, "failed"))
	})
	ts := httptest.NewServer(upstream)
	t.Cleanup(ts.Close)

	ctx := context.WithoutCancel(t.Context())
	deadline := time.Now().UTC().Add(72 * time.Hour)
	job, err := st.CreatePentagiJob(ctx, store.PentagiJob{
		OrgID: org.ID, ScopeID: scope.ID, TaskID: "98", Name: "terminal error",
		Instruction: "assess", FrameworkInput: "assess", Provider: "custom",
		Status: "waiting", DeadlineAt: &deadline,
	})
	if err != nil {
		t.Fatal(err)
	}
	client := pentagi.New(pentagi.Config{BaseURL: ts.URL, Token: "sync-test-token", Timeout: 5 * time.Second})
	syncer := &Syncer{Client: client, Store: st, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if _, _, err := syncer.SyncJob(ctx, *job); err != nil {
		t.Fatal(err)
	}
	updated, err := st.GetPentagiJob(ctx, org.ID, job.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Status != "failed" || !strings.Contains(updated.LastError, "model retries exhausted") {
		t.Fatalf("terminal flow remained active: %+v", updated)
	}
	if finishCalls.Load() != 1 || updated.LastSyncedAt == nil {
		t.Fatalf("finish calls=%d last_synced=%v", finishCalls.Load(), updated.LastSyncedAt)
	}
	usage, _, err := st.ListFrameworkUsage(ctx, org.ID, "pentagi", job.TaskID, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(usage) != 1 || usage[0].TotalTokens != 250 {
		t.Fatalf("terminal snapshot lost usage: %+v", usage)
	}
}

func TestSyncJobFinalizesExpiredBudgetWhenStopFails(t *testing.T) {
	st, org, scope := pentagiSyncTestStore(t)
	var stopCalls atomic.Int32
	upstream := http.NewServeMux()
	upstream.HandleFunc("GET /api/v1/flows/99", func(w http.ResponseWriter, r *http.Request) {
		writeSyncEnvelope(w, pentagiFlowForSync(99, "running"))
	})
	upstream.HandleFunc("GET /api/v1/flows/99/graph", func(w http.ResponseWriter, r *http.Request) {
		writeSyncEnvelope(w, map[string]any{"id": 99, "tasks": []any{}})
	})
	for _, section := range []string{
		"termlogs", "agentlogs", "assistantlogs", "msglogs", "searchlogs",
		"vecstorelogs", "toolcalls", "containers", "files", "screenshots",
	} {
		key := section
		upstream.HandleFunc("GET /api/v1/flows/99/"+section+"/", func(w http.ResponseWriter, r *http.Request) {
			writeSyncEnvelope(w, map[string]any{key: []any{}, "total": 0})
		})
	}
	upstream.HandleFunc("GET /api/v1/flows/99/usage", func(w http.ResponseWriter, r *http.Request) {
		writeSyncEnvelope(w, map[string]any{
			"usage_stats_by_flow":     map[string]any{},
			"toolcalls_stats_by_flow": map[string]any{},
		})
	})
	upstream.HandleFunc("PUT /api/v1/flows/99", func(w http.ResponseWriter, r *http.Request) {
		stopCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadGateway)
		_, _ = fmt.Fprintf(w, `{"status":"error","msg":"cannot reach %s with sync-test-token"}`, tsURL(r))
	})
	ts := httptest.NewServer(upstream)
	t.Cleanup(ts.Close)

	ctx := context.WithoutCancel(t.Context())
	past := time.Now().UTC().Add(-time.Minute)
	job, err := st.CreatePentagiJob(ctx, store.PentagiJob{
		OrgID: org.ID, ScopeID: scope.ID, TaskID: "99", Name: "expired",
		Instruction: "assess", FrameworkInput: "assess", Provider: "custom",
		Status: "running", DeadlineAt: &past,
	})
	if err != nil {
		t.Fatal(err)
	}
	client := pentagi.New(pentagi.Config{BaseURL: ts.URL, Token: "sync-test-token", Timeout: 5 * time.Second})
	syncer := &Syncer{Client: client, Store: st, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if _, _, err := syncer.SyncJob(ctx, *job); err != nil {
		t.Fatal(err)
	}
	updated, err := st.GetPentagiJob(ctx, org.ID, job.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Status != "budget_exceeded" || !strings.Contains(updated.LastError, "deadline reached") {
		t.Fatalf("expired job: %+v", updated)
	}
	if strings.Contains(updated.LastError, ts.URL) || strings.Contains(updated.LastError, "sync-test-token") {
		t.Fatalf("last error leaked connector details: %s", updated.LastError)
	}
	if stopCalls.Load() != 1 || updated.LastSyncedAt == nil {
		t.Fatalf("stop calls=%d last_synced=%v", stopCalls.Load(), updated.LastSyncedAt)
	}
}

func TestSyncJobPreservesUsageWhenAnalyticsSectionFails(t *testing.T) {
	st, org, scope := pentagiSyncTestStore(t)
	upstream := http.NewServeMux()
	upstream.HandleFunc("GET /api/v1/flows/100", func(w http.ResponseWriter, r *http.Request) {
		writeSyncEnvelope(w, pentagiFlowForSync(100, "finished"))
	})
	upstream.HandleFunc("GET /api/v1/flows/100/graph", func(w http.ResponseWriter, r *http.Request) {
		writeSyncEnvelope(w, map[string]any{"id": 100, "tasks": []any{}})
	})
	for _, section := range []string{
		"termlogs", "agentlogs", "assistantlogs", "msglogs", "searchlogs",
		"vecstorelogs", "toolcalls", "containers", "files", "screenshots",
	} {
		key := section
		upstream.HandleFunc("GET /api/v1/flows/100/"+section+"/", func(w http.ResponseWriter, r *http.Request) {
			writeSyncEnvelope(w, map[string]any{key: []any{}, "total": 0})
		})
	}
	upstream.HandleFunc("GET /api/v1/flows/100/usage", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte(`{"status":"error","msg":"analytics unavailable"}`))
	})
	ts := httptest.NewServer(upstream)
	t.Cleanup(ts.Close)

	ctx := context.WithoutCancel(t.Context())
	deadline := time.Now().UTC().Add(time.Hour)
	job, err := st.CreatePentagiJob(ctx, store.PentagiJob{
		OrgID: org.ID, ScopeID: scope.ID, TaskID: "100", Name: "usage",
		Instruction: "assess", FrameworkInput: "assess", Provider: "custom",
		Status: "running", DeadlineAt: &deadline,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Pool.Exec(ctx, `UPDATE pentagi_jobs SET last_synced_at=now() WHERE id=$1`, job.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UpsertFrameworkUsage(ctx, store.FrameworkUsage{
		OrgID: org.ID, ScopeID: scope.ID, Framework: "pentagi", TaskID: job.TaskID,
		InputTokens: 100, OutputTokens: 40, TotalTokens: 140,
	}); err != nil {
		t.Fatal(err)
	}
	client := pentagi.New(pentagi.Config{BaseURL: ts.URL, Token: "sync-test-token", Timeout: 5 * time.Second})
	syncer := &Syncer{Client: client, Store: st, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if _, _, err := syncer.SyncJob(ctx, *job); err != nil {
		t.Fatal(err)
	}
	rows, aggregate, err := st.ListFrameworkUsage(ctx, org.ID, "pentagi", job.TaskID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].TotalTokens != 140 || aggregate.TotalTokens != 140 {
		t.Fatalf("usage was overwritten: rows=%+v aggregate=%+v", rows, aggregate)
	}
	updated, err := st.GetPentagiJob(ctx, org.ID, job.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(updated.LastError, "usage unavailable") {
		t.Fatalf("usage failure was not recorded: %+v", updated)
	}
	if updated.Status != "finished" || updated.LastSyncedAt != nil {
		t.Fatalf("partial terminal sync was marked complete: %+v", updated)
	}
	syncable, err := st.ListSyncablePentagiJobs(ctx, 100)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, item := range syncable {
		if item.OrgID == org.ID && item.TaskID == job.TaskID {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("partial terminal flow was removed from the sync queue")
	}
}

func TestSyncJobFailsFlowMissingUpstream(t *testing.T) {
	st, org, scope := pentagiSyncTestStore(t)
	upstream := http.NewServeMux()
	upstream.HandleFunc("GET /api/v1/flows/101", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"status":"error","code":"not found"}`))
	})
	ts := httptest.NewServer(upstream)
	t.Cleanup(ts.Close)

	ctx := context.WithoutCancel(t.Context())
	deadline := time.Now().UTC().Add(time.Hour)
	job, err := st.CreatePentagiJob(ctx, store.PentagiJob{
		OrgID: org.ID, ScopeID: scope.ID, TaskID: "101", Name: "missing",
		Instruction: "assess", FrameworkInput: "assess", Provider: "custom",
		Status: "running", DeadlineAt: &deadline,
	})
	if err != nil {
		t.Fatal(err)
	}
	client := pentagi.New(pentagi.Config{BaseURL: ts.URL, Token: "sync-test-token", Timeout: 5 * time.Second})
	syncer := &Syncer{Client: client, Store: st, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if _, _, err := syncer.SyncJob(ctx, *job); err != nil {
		t.Fatal(err)
	}
	updated, err := st.GetPentagiJob(ctx, org.ID, job.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Status != "failed" || !strings.Contains(updated.LastError, "no longer exists") || updated.LastSyncedAt == nil {
		t.Fatalf("missing flow job: %+v", updated)
	}
}

func TestSyncJobRefusesUnscopedTaskBeforeBackendAccess(t *testing.T) {
	st, org, _ := pentagiSyncTestStore(t)
	var backendHits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		backendHits.Add(1)
		writeSyncEnvelope(w, pentagiFlowForSync(102, "running"))
	}))
	t.Cleanup(upstream.Close)

	ctx := context.WithoutCancel(t.Context())
	deadline := time.Now().UTC().Add(time.Hour)
	job, err := st.CreatePentagiJob(ctx, store.PentagiJob{
		OrgID: org.ID, TaskID: "102", Name: "unscoped",
		Instruction: "assess", FrameworkInput: "assess", Provider: "custom",
		Status: "running", DeadlineAt: &deadline,
	})
	if err != nil {
		t.Fatal(err)
	}
	client := pentagi.New(pentagi.Config{BaseURL: upstream.URL, Token: "sync-test-token", Timeout: 5 * time.Second})
	syncer := &Syncer{Client: client, Store: st, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if _, _, err := syncer.SyncJob(ctx, *job); err == nil {
		t.Fatal("unscoped task sync should fail")
	}
	if backendHits.Load() != 0 {
		t.Fatalf("unscoped task contacted the backend %d times", backendHits.Load())
	}
	updated, err := st.GetPentagiJob(ctx, org.ID, job.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(updated.LastError, "no authorized scope") || updated.LastSyncedAt != nil {
		t.Fatalf("unscoped job: %+v", updated)
	}
}

func pentagiSyncTestStore(t *testing.T) (*store.Store, *store.ExposureOrg, *store.CheckupScope) {
	t.Helper()
	dbURL := os.Getenv("ORBITSCALE_TEST_DATABASE_URL")
	if dbURL == "" {
		t.Skip("set ORBITSCALE_TEST_DATABASE_URL to run PentAGI sync integration tests")
	}
	ctx := t.Context()
	st, err := store.Open(ctx, dbURL)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	label := fmt.Sprintf("pentagi-sync-%d", time.Now().UnixNano())
	org, err := st.CreateExposureOrg(ctx, label, label)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	scope, err := st.CreateCheckupScope(ctx, store.CheckupScope{
		OrgID: org.ID, Domain: label + ".test", Status: "verified", VerifiedAt: &now,
		Schedule: "weekly", Enabled: true, MaxAssets: 100, Ports: []int{80, 443},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, statement := range []string{
			`DELETE FROM pentagi_assets WHERE org_id=$1`,
			`DELETE FROM pentagi_findings WHERE org_id=$1`,
			`DELETE FROM framework_usage WHERE org_id=$1`,
			`DELETE FROM pentagi_jobs WHERE org_id=$1`,
			`DELETE FROM scopes WHERE org_id=$1`,
			`DELETE FROM orgs WHERE id=$1`,
		} {
			_, _ = st.Pool.Exec(context.WithoutCancel(t.Context()), statement, org.ID)
		}
		st.Close()
	})
	return st, org, scope
}

func pentagiFlowForSync(id int64, status string) map[string]any {
	return map[string]any{
		"id": id, "status": status, "title": "sync test",
		"model": "test", "model_provider_name": "custom", "model_provider_type": "custom",
		"language": "English", "user_id": 1,
		"created_at": time.Now().UTC(), "updated_at": time.Now().UTC(),
	}
}

func writeSyncEnvelope(w http.ResponseWriter, data any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"status": "success", "data": data})
}

func tsURL(r *http.Request) string {
	return "http://" + r.Host
}
