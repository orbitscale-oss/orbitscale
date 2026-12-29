package api

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/orbitscale-oss/orbitscale/internal/config"
	"github.com/orbitscale-oss/orbitscale/internal/store"
)

func testExposureAPI(t *testing.T) (*httptest.Server, *store.Store, *store.ExposureOrg, *store.CheckupScope, string, string) {
	t.Helper()
	ts, st, org, scope, tenantKey, adminKey, _ := testExposureAPIWithServer(t)
	return ts, st, org, scope, tenantKey, adminKey
}

func testExposureAPIWithServer(t *testing.T) (*httptest.Server, *store.Store, *store.ExposureOrg, *store.CheckupScope, string, string, *Server) {
	t.Helper()
	url := os.Getenv("ORBITSCALE_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("set ORBITSCALE_TEST_DATABASE_URL to run API integration tests")
	}
	ctx := t.Context()
	st, err := store.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("api-exposure-%d", time.Now().UnixNano())
	org, err := st.CreateExposureOrg(ctx, name, name)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	domain := fmt.Sprintf("api-%d.test", time.Now().UnixNano())
	scope, err := st.CreateCheckupScope(ctx, store.CheckupScope{
		OrgID: org.ID, Domain: domain, Status: "verified", VerifiedAt: &now,
		Schedule: "weekly", Enabled: true, MaxAssets: 100, Ports: []int{80, 443},
	})
	if err != nil {
		t.Fatal(err)
	}
	tenantKey, _, err := st.CreateKeyInOrg(ctx, org.ID, "tenant", []string{store.ScopeSearch, store.ScopeScan}, nil, 6000)
	if err != nil {
		t.Fatal(err)
	}
	adminKey, _, err := st.CreateKey(ctx, "operator", store.AllScopes, nil, 6000)
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := config.Config{
		Addr: "127.0.0.1:0", MaxScanHosts: 100, DefaultRateLimit: 6000,
		PublicURL: "http://orbitscale.test",
	}
	srv := New(st, cfg, log)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(func() {
		ts.Close()
		cleanupAPIOrg(st, org.ID)
		st.Close()
	})
	return ts, st, org, scope, tenantKey, adminKey, srv
}

func cleanupAPIOrg(st *store.Store, orgID string) {
	ctx := context.Background()
	for _, q := range []string{
		`DELETE FROM exposure_finding_events WHERE org_id=$1`,
		`DELETE FROM exposure_findings WHERE org_id=$1`,
		`DELETE FROM validation_events WHERE org_id=$1`,
		`DELETE FROM validation_paths WHERE org_id=$1`,
		`DELETE FROM validation_findings WHERE org_id=$1`,
		`DELETE FROM validation_evidence WHERE org_id=$1`,
		`DELETE FROM validation_runs WHERE org_id=$1`,
		`DELETE FROM scopes WHERE org_id=$1`,
		`DELETE FROM orgs WHERE id=$1`,
	} {
		_, _ = st.Pool.Exec(ctx, q, orgID)
	}
}
