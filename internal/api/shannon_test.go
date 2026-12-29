package api

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/orbitscale-oss/orbitscale/internal/config"
	"github.com/orbitscale-oss/orbitscale/internal/shannon"
	"github.com/orbitscale-oss/orbitscale/internal/shannonsync"
	"github.com/orbitscale-oss/orbitscale/internal/store"
)

type apiShannonRunner struct {
	calls atomic.Int32
}

func (r *apiShannonRunner) Run(_ context.Context, args ...string) (string, error) {
	call := r.calls.Add(1)
	if len(args) == 0 {
		return "", nil
	}
	switch args[0] {
	case "run":
		return fmt.Sprintf("container-%d", call), nil
	case "inspect":
		return "exited 1", nil
	case "exec":
		if containsString(args, "describe") {
			if containsString(args, "_resume_") {
				return "Status CANCELLED\n", nil
			}
			return "", errors.New("workflow not found")
		}
		if containsString(args, "list") {
			return "", nil
		}
		return "SERVING\n", nil
	}
	return "", nil
}

func shannonAPITestServer(t *testing.T) (*httptest.Server, *store.Store, *shannon.Client, *apiShannonRunner, string) {
	t.Helper()
	dbURL := os.Getenv("ORBITSCALE_TEST_DATABASE_URL")
	if dbURL == "" {
		t.Skip("set ORBITSCALE_TEST_DATABASE_URL to run API integration tests")
	}
	ctx := t.Context()
	st, err := store.Open(ctx, dbURL)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("shannon-api-%d", time.Now().UnixNano())
	org, err := st.CreateExposureOrg(ctx, name, name)
	if err != nil {
		t.Fatal(err)
	}
	key, _, err := st.CreateKeyInOrg(ctx, org.ID, "shannon-key", []string{store.ScopeSearch, store.ScopeScan}, nil, 6000)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	repo := filepath.Join(root, org.ID, "source")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "main.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runner := &apiShannonRunner{}
	client := shannon.NewWithRunner(shannon.Config{
		WorkspaceRoot: filepath.Join(root, "workspaces"), RepoRoot: root, APIKey: "test",
		TemporalContainer: "shannon-temporal",
	}, runner)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv := New(st, config.Config{Addr: "127.0.0.1:0", MaxScanHosts: 100, DefaultRateLimit: 6000}, log)
	srv.SetShannon(client, &shannonsync.Syncer{Client: client, Store: st})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(func() {
		ts.Close()
		_, _ = st.Pool.Exec(context.WithoutCancel(t.Context()), `DELETE FROM orgs WHERE id=$1`, org.ID)
		st.Close()
	})
	return ts, st, client, runner, key
}

func TestShannonCreateRejectsUnverifiedAndURLOnlyTargetsBeforeRuntime(t *testing.T) {
	ts, st, _, runner, key := shannonAPITestServer(t)
	ctx := t.Context()
	name := fmt.Sprintf("pending-%d", time.Now().UnixNano())
	pending, err := st.CreateCheckupScope(ctx, store.CheckupScope{
		OrgID: orgIDForKey(t, st, key), Domain: name + ".test", Status: "pending",
		Schedule: "weekly", Enabled: true, MaxAssets: 100, Ports: []int{443},
	})
	if err != nil {
		t.Fatal(err)
	}
	code, body := doReq(t, ts, "POST", "/v1/frameworks/shannon/tasks", key, map[string]any{
		"scope_id": pending.ID, "target_url": "https://" + pending.Domain,
		"repository": "source", "goal": "Assess the application.",
	})
	if code != 403 || errorCode(body) != "scope_not_ready" {
		t.Fatalf("pending scope: %d %+v", code, body)
	}

	now := time.Now().UTC()
	verified, err := st.CreateCheckupScope(ctx, store.CheckupScope{
		OrgID: pending.OrgID, Domain: name + "-verified.test", Status: "verified", VerifiedAt: &now,
		Schedule: "weekly", Enabled: true, MaxAssets: 100, Ports: []int{443},
	})
	if err != nil {
		t.Fatal(err)
	}
	code, body = doReq(t, ts, "POST", "/v1/frameworks/shannon/tasks", key, map[string]any{
		"scope_id": verified.ID, "target_url": "https://" + verified.Domain,
		"goal": "Assess the application.",
	})
	if code != 400 || errorCode(body) != "source_repository_required" {
		t.Fatalf("URL-only target: %d %+v", code, body)
	}
	code, body = doReq(t, ts, "POST", "/v1/frameworks/shannon/tasks", key, map[string]any{
		"scope_id": verified.ID, "target_url": "https://" + verified.Domain,
		"repository": "../outside", "goal": "Assess the application.",
	})
	if code != 400 || errorCode(body) != "shannon_invalid_request" {
		t.Fatalf("invalid source: %d %+v", code, body)
	}
	if calls := runner.calls.Load(); calls != 0 {
		t.Fatalf("runtime was contacted %d times before validation completed", calls)
	}
}

func TestShannonTaskDetailRetryAndResumeStayOnCheckpointedWorkspace(t *testing.T) {
	ts, st, client, runner, key := shannonAPITestServer(t)
	ctx := t.Context()
	orgID := orgIDForKey(t, st, key)
	now := time.Now().UTC()
	scope, err := st.CreateCheckupScope(ctx, store.CheckupScope{
		OrgID: orgID, Domain: fmt.Sprintf("retry-%d.test", time.Now().UnixNano()),
		Status: "verified", VerifiedAt: &now, Schedule: "weekly", Enabled: true,
		MaxAssets: 100, Ports: []int{443},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Create a real adapter workspace, then model an orphaned failed worker so
	// the control path exercises Shannon's checkpointed retry semantics.
	task, err := client.CreateTask(ctx, shannon.TaskRequest{
		TargetURL: "https://" + scope.Domain, Repository: "source",
		Goal: "Assess the application.", SourceNamespace: orgID,
	})
	if err != nil {
		t.Fatal(err)
	}
	workspacePath := filepath.Dir(client.ConfigPath(*task))
	agentsDir := filepath.Join(workspacePath, ".shannon", "agents")
	if err := os.MkdirAll(agentsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(agentsDir, "recon.log"), []byte("recon output\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workspacePath, ".shannon", "workflow.log"), []byte("workflow output\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workspacePath, "Security-Assessment-Report.md"), []byte("# Shannon report\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	task.ContainerID = ""
	task.Status = "failed"
	job, err := st.CreateShannonJob(ctx, orgID, scope.ID, *task,
		map[string]any{"model": task.Model, "source_namespace": orgID})
	if err != nil {
		t.Fatal(err)
	}

	code, body := doReq(t, ts, "GET", "/v1/frameworks/shannon/tasks/"+job.TaskID, key, nil)
	if code != 200 {
		t.Fatalf("detail: %d %+v", code, body)
	}
	data := body["data"].(map[string]any)
	if data["actions_available"] != true {
		t.Fatalf("actions unavailable in detail: %+v", data)
	}
	for _, path := range []string{
		"/v1/frameworks/shannon/tasks/" + job.TaskID + "/assets",
		"/v1/frameworks/shannon/tasks/" + job.TaskID + "/findings",
		"/v1/frameworks/shannon/tasks/" + job.TaskID + "/logs?agent=recon",
		"/v1/frameworks/shannon/tasks/" + job.TaskID + "/artifacts",
		"/v1/frameworks/shannon/usage",
	} {
		if code, body := doReq(t, ts, "GET", path, key, nil); code != 200 {
			t.Fatalf("%s: %d %+v", path, code, body)
		}
	}
	code, body = doReq(t, ts, "GET", "/v1/frameworks/shannon/tasks/"+job.TaskID+"/logs?agent=recon", key, nil)
	if code != 200 || !strings.Contains(fmt.Sprint(body["data"]), "recon output") {
		t.Fatalf("agent logs: %d %+v", code, body)
	}
	downloadReq, err := http.NewRequest(http.MethodGet,
		ts.URL+"/v1/frameworks/shannon/tasks/"+job.TaskID+"/artifacts/markdown", nil)
	if err != nil {
		t.Fatal(err)
	}
	downloadReq.Header.Set("Authorization", "Bearer "+key)
	downloadResp, err := http.DefaultClient.Do(downloadReq)
	if err != nil {
		t.Fatal(err)
	}
	downloadRaw, _ := io.ReadAll(downloadResp.Body)
	_ = downloadResp.Body.Close()
	if downloadResp.StatusCode != http.StatusOK ||
		!strings.Contains(string(downloadRaw), "# Shannon report") {
		t.Fatalf("artifact download=%d %s", downloadResp.StatusCode, downloadRaw)
	}

	code, body = doReq(t, ts, "POST", "/v1/frameworks/shannon/tasks/"+job.TaskID+"/control",
		key, map[string]any{"action": "pause"})
	if code != 409 || errorCode(body) != "shannon_unsupported_control" {
		t.Fatalf("pause: %d %+v", code, body)
	}
	code, body = doReq(t, ts, "POST", "/v1/frameworks/shannon/tasks/"+job.TaskID+"/control",
		key, map[string]any{"action": "resume"})
	if code != 409 || errorCode(body) != "shannon_task_not_resumable" {
		t.Fatalf("failed resume should direct the operator to retry: %d %+v", code, body)
	}

	code, body = doReq(t, ts, "POST", "/v1/frameworks/shannon/tasks/"+job.TaskID+"/control",
		key, map[string]any{"action": "retry"})
	if code != 200 {
		t.Fatalf("retry: %d %+v", code, body)
	}
	firstRun := body["data"].(map[string]any)
	firstWorkflow := fmt.Sprint(firstRun["workflow_id"])
	if firstRun["workspace"] != task.Workspace || firstRun["id"] != task.ID ||
		!strings.Contains(firstWorkflow, "_resume_") {
		t.Fatalf("retry did not resume the same checkpointed workspace: %+v", firstRun)
	}

	// The test runner reports the retry workflow as cancelled, which is the
	// status for which Orbitscale intentionally exposes the resume action.
	code, body = doReq(t, ts, "POST", "/v1/frameworks/shannon/tasks/"+job.TaskID+"/control",
		key, map[string]any{"action": "resume"})
	if code != 200 {
		t.Fatalf("resume: %d %+v", code, body)
	}
	secondRun := body["data"].(map[string]any)
	secondWorkflow := fmt.Sprint(secondRun["workflow_id"])
	if secondRun["workspace"] != task.Workspace || secondRun["id"] != task.ID ||
		!strings.Contains(secondWorkflow, "_resume_") || secondWorkflow == firstWorkflow {
		t.Fatalf("resume did not continue the same workspace with a new workflow: %+v", secondRun)
	}
	code, body = doReq(t, ts, "POST", "/v1/frameworks/shannon/tasks/"+job.TaskID+"/control",
		key, map[string]any{"action": "retry"})
	if code != 409 || errorCode(body) != "shannon_task_not_retryable" {
		t.Fatalf("cancelled retry should direct the operator to resume: %d %+v", code, body)
	}
	if got := runner.calls.Load(); got < 4 {
		t.Fatalf("runtime was not exercised for detail/retry/resume, calls=%d", got)
	}
	otherOrg, err := st.CreateExposureOrg(ctx,
		fmt.Sprintf("shannon-other-%d", time.Now().UnixNano()), "other")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = st.Pool.Exec(context.WithoutCancel(t.Context()), `DELETE FROM orgs WHERE id=$1`, otherOrg.ID)
	})
	otherKey, _, err := st.CreateKeyInOrg(ctx, otherOrg.ID, "other-key",
		[]string{store.ScopeSearch, store.ScopeScan}, nil, 6000)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{
		"/v1/frameworks/shannon/tasks/" + job.TaskID + "/logs",
		"/v1/frameworks/shannon/tasks/" + job.TaskID + "/artifacts",
		"/v1/frameworks/shannon/tasks/" + job.TaskID + "/artifacts/markdown",
	} {
		if code, _ := doReq(t, ts, "GET", path, otherKey, nil); code != http.StatusNotFound {
			t.Fatalf("cross-tenant %s=%d want 404", path, code)
		}
	}
}

func TestShannonForceSyncStaysInsideCallerOrg(t *testing.T) {
	ts, st, _, _, key := shannonAPITestServer(t)
	ctx := t.Context()
	orgA := orgIDForKey(t, st, key)
	nameA := fmt.Sprintf("sync-a-%d", time.Now().UnixNano())
	now := time.Now().UTC()
	scopeA, err := st.CreateCheckupScope(ctx, store.CheckupScope{
		OrgID: orgA, Domain: nameA + ".test", Status: "verified", VerifiedAt: &now,
		Schedule: "weekly", Enabled: true, MaxAssets: 100, Ports: []int{443},
	})
	if err != nil {
		t.Fatal(err)
	}
	orgB, err := st.CreateExposureOrg(ctx, fmt.Sprintf("shannon-api-b-%d", time.Now().UnixNano()), "other")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = st.Pool.Exec(context.WithoutCancel(t.Context()), `DELETE FROM orgs WHERE id=$1`, orgB.ID)
	})
	scopeB, err := st.CreateCheckupScope(ctx, store.CheckupScope{
		OrgID: orgB.ID, Domain: fmt.Sprintf("sync-b-%d.test", time.Now().UnixNano()),
		Status: "verified", VerifiedAt: &now, Schedule: "weekly", Enabled: true,
		MaxAssets: 100, Ports: []int{443},
	})
	if err != nil {
		t.Fatal(err)
	}
	makeJob := func(orgID, scopeID, taskID string) {
		if _, err := st.CreateShannonJob(ctx, orgID, scopeID, shannon.Task{
			ID: taskID, Workspace: taskID, WorkflowID: taskID + "-workflow",
			TargetURL: "https://example.test", Repository: "source", Status: "running",
		}, nil); err != nil {
			t.Fatal(err)
		}
	}
	makeJob(orgA, scopeA.ID, "api-tenant-a")
	makeJob(orgB.ID, scopeB.ID, "api-tenant-b")
	code, body := doReq(t, ts, "POST", "/v1/frameworks/shannon/sync", key, nil)
	if code != 200 {
		t.Fatalf("sync: %d %+v", code, body)
	}
	jobA, err := st.GetShannonJob(ctx, orgA, "api-tenant-a")
	if err != nil {
		t.Fatal(err)
	}
	jobB, err := st.GetShannonJob(ctx, orgB.ID, "api-tenant-b")
	if err != nil {
		t.Fatal(err)
	}
	if jobA.LastSyncedAt == nil {
		t.Fatal("caller task was not synced")
	}
	if jobB.LastSyncedAt != nil {
		t.Fatal("force sync crossed the caller's organization")
	}
}

func orgIDForKey(t *testing.T, st *store.Store, key string) string {
	t.Helper()
	record, err := st.LookupKey(t.Context(), key)
	if err != nil || record.OrgID == "" {
		t.Fatalf("lookup key org: %+v %v", record, err)
	}
	return record.OrgID
}

func errorCode(body map[string]any) string {
	errorBody, _ := body["error"].(map[string]any)
	code, _ := errorBody["code"].(string)
	return code
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if strings.Contains(value, want) {
			return true
		}
	}
	return false
}
