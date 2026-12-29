package shannonsync

import (
	"context"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/orbitscale-oss/orbitscale/internal/shannon"
	"github.com/orbitscale-oss/orbitscale/internal/store"
)

type syncTestRunner struct {
	calls atomic.Int32
	delay time.Duration
}

func (r *syncTestRunner) Run(ctx context.Context, args ...string) (string, error) {
	if len(args) > 0 && args[0] == "exec" {
		r.calls.Add(1)
		if r.delay > 0 {
			timer := time.NewTimer(r.delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return "", ctx.Err()
			case <-timer.C:
			}
		}
		for _, arg := range args {
			switch arg {
			case "describe":
				return "Status RUNNING\n", nil
			case "list":
				return "", nil
			}
		}
	}
	return "", nil
}

func syncFixture(t *testing.T) (*store.Store, *store.ExposureOrg, *store.CheckupScope, context.Context) {
	t.Helper()
	url := os.Getenv("ORBITSCALE_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("set ORBITSCALE_TEST_DATABASE_URL to run Shannon sync integration tests")
	}
	ctx := t.Context()
	st, err := store.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("shannon-sync-%d", time.Now().UnixNano())
	org, err := st.CreateExposureOrg(ctx, name, name)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	scope, err := st.CreateCheckupScope(ctx, store.CheckupScope{
		OrgID: org.ID, Domain: name + ".test", Status: "verified", VerifiedAt: &now,
		Schedule: "weekly", Enabled: true, MaxAssets: 100, Ports: []int{80, 443},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = st.Pool.Exec(context.WithoutCancel(t.Context()), `DELETE FROM orgs WHERE id=$1`, org.ID)
		st.Close()
	})
	return st, org, scope, ctx
}

func TestTaskFromJobRestoresTimeout(t *testing.T) {
	task := taskFromJob(store.ShannonJob{
		TaskID: "task", Workspace: "workspace",
		Options: map[string]any{
			"agent_timeout_hours": float64(0),
		},
	})
	if task.AgentTimeoutHours != 0 {
		t.Fatalf("timeout=%d", task.AgentTimeoutHours)
	}
}

func TestSyncOrgDoesNotTouchAnotherTenant(t *testing.T) {
	st, org, scope, ctx := syncFixture(t)
	other, err := st.CreateExposureOrg(ctx, fmt.Sprintf("shannon-sync-other-%d", time.Now().UnixNano()), "other")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = st.Pool.Exec(context.WithoutCancel(t.Context()), `DELETE FROM orgs WHERE id=$1`, other.ID)
	})
	now := time.Now().UTC()
	otherScope, err := st.CreateCheckupScope(ctx, store.CheckupScope{
		OrgID: other.ID, Domain: fmt.Sprintf("other-%d.test", time.Now().UnixNano()),
		Status: "verified", VerifiedAt: &now, Schedule: "weekly", Enabled: true,
		MaxAssets: 100, Ports: []int{443},
	})
	if err != nil {
		t.Fatal(err)
	}
	makeJob := func(orgID, scopeID, taskID string) store.ShannonJob {
		job, err := st.CreateShannonJob(ctx, orgID, scopeID, shannon.Task{
			ID: taskID, Workspace: taskID, WorkflowID: taskID + "-workflow",
			TargetURL: "https://example.test", Repository: "source", Status: "running",
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return *job
	}
	mine := makeJob(org.ID, scope.ID, "tenant-a-task")
	theirs := makeJob(other.ID, otherScope.ID, "tenant-b-task")

	client := shannon.NewWithRunner(shannon.Config{
		WorkspaceRoot: t.TempDir(), RepoRoot: t.TempDir(), APIKey: "test",
	}, &syncTestRunner{})
	syncer := &Syncer{Client: client, Store: st}
	jobs, _, _, err := syncer.SyncOrg(ctx, org.ID)
	if err != nil {
		t.Fatal(err)
	}
	if jobs != 1 {
		t.Fatalf("synced jobs=%d", jobs)
	}
	mineAfter, err := st.GetShannonJob(ctx, org.ID, mine.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	theirsAfter, err := st.GetShannonJob(ctx, other.ID, theirs.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	if mineAfter.LastSyncedAt == nil {
		t.Fatal("caller job was not synced")
	}
	if theirsAfter.LastSyncedAt != nil {
		t.Fatal("force sync crossed the tenant boundary")
	}
}

func TestSyncJobSerializesConcurrentRefreshes(t *testing.T) {
	st, org, scope, ctx := syncFixture(t)
	workspace := "orbitscale-concurrent-sync"
	job, err := st.CreateShannonJob(ctx, org.ID, scope.ID, shannon.Task{
		ID: workspace, Workspace: workspace, WorkflowID: "concurrent-workflow",
		TargetURL: "https://" + scope.Domain, Repository: "source", Status: "running",
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	runner := &syncTestRunner{delay: 25 * time.Millisecond}
	client := shannon.NewWithRunner(shannon.Config{
		WorkspaceRoot: t.TempDir(), RepoRoot: t.TempDir(), APIKey: "test",
	}, runner)
	syncer := &Syncer{Client: client, Store: st}
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for range 2 {
		wg.Go(func() {
			_, _, err := syncer.SyncJob(ctx, *job)
			errs <- err
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if got := runner.calls.Load(); got != 4 {
		t.Fatalf("concurrent refresh ran %d Temporal checks; want 4 for two serial status reads", got)
	}
}

func TestLockJobSerializesAndReleasesEntry(t *testing.T) {
	s := &Syncer{}
	unlock := s.lockJob("org/task")
	s.lockMu.Lock()
	if len(s.locks) != 1 {
		s.lockMu.Unlock()
		t.Fatalf("locks=%d want 1", len(s.locks))
	}
	if refs := s.locks["org/task"].refs; refs != 1 {
		s.lockMu.Unlock()
		t.Fatalf("refs=%d want 1", refs)
	}
	s.lockMu.Unlock()
	unlock()
	s.lockMu.Lock()
	if len(s.locks) != 0 {
		s.lockMu.Unlock()
		t.Fatalf("locks retained after release: %d", len(s.locks))
	}
	s.lockMu.Unlock()
	unlock = s.lockJob("org/task")
	unlock()
}
