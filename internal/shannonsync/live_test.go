package shannonsync

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/thebigbone/orbitscale/internal/shannon"
	"github.com/thebigbone/orbitscale/internal/store"
)

func TestLiveShannonSync(t *testing.T) {
	dbURL := os.Getenv("ORBITSCALE_TEST_DATABASE_URL")
	workspace := os.Getenv("ORBITSCALE_SHANNON_LIVE_WORKSPACE")
	workflowID := os.Getenv("ORBITSCALE_SHANNON_LIVE_WORKFLOW_ID")
	targetURL := strings.TrimSpace(os.Getenv("ORBITSCALE_SHANNON_LIVE_TARGET_URL"))
	parsedTarget, targetErr := url.Parse(targetURL)
	if dbURL == "" || workspace == "" || workflowID == "" || targetErr != nil || parsedTarget.Hostname() == "" {
		t.Skip("set ORBITSCALE_TEST_DATABASE_URL, ORBITSCALE_SHANNON_LIVE_TARGET_URL, and ORBITSCALE_SHANNON_LIVE_* to run the live sync test")
	}
	ctx := t.Context()
	st, err := store.Open(ctx, dbURL)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("shannon-live-%d", time.Now().UnixNano())
	org, err := st.CreateExposureOrg(ctx, name, name)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	scope, err := st.CreateCheckupScope(ctx, store.CheckupScope{
		OrgID: org.ID, Domain: parsedTarget.Hostname(), Status: "verified", VerifiedAt: &now,
		Schedule: "weekly", MaxAssets: 100, Ports: []int{80, 443},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, q := range []string{
			`DELETE FROM shannon_framework_usage WHERE org_id=$1`,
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
	client := shannon.New(shannon.Config{
		WorkspaceRoot:     os.Getenv("ORBITSCALE_SHANNON_LIVE_WORKSPACE_ROOT"),
		RepoRoot:          os.Getenv("ORBITSCALE_SHANNON_LIVE_REPO_ROOT"),
		TemporalContainer: "shannon-temporal",
		APIKey:            "live-sync-test",
	})
	job, err := st.CreateShannonJob(ctx, org.ID, scope.ID, shannon.Task{
		ID: workspace, Workspace: workspace, WorkflowID: workflowID,
		TargetURL: targetURL, Repository: ".", Status: "running",
	}, map[string]any{"model": "surplus:deepseek-v4.1-flash-1017"})
	if err != nil {
		t.Fatal(err)
	}
	syncer := &Syncer{Client: client, Store: st}
	assets, findings, err := syncer.SyncJob(ctx, *job)
	if err != nil {
		t.Fatal(err)
	}
	usage, err := st.GetShannonUsage(ctx, "shannon", org.ID, workspace)
	if err != nil || usage == nil {
		t.Fatalf("usage=%+v err=%v", usage, err)
	}
	t.Logf("task=%s assets=%d findings=%d tokens input=%d output=%d cache_read=%d cache_write=%d total=%d",
		workspace, assets, findings, usage.InputTokens, usage.OutputTokens,
		usage.CacheReadTokens, usage.CacheWriteTokens, usage.TotalTokens)
}
