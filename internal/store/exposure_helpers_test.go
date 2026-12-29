package store

import (
	"fmt"
	"os"
	"testing"
	"time"
)

func exposureTestStore(t *testing.T) *Store {
	t.Helper()
	url := os.Getenv("ORBITSCALE_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("set ORBITSCALE_TEST_DATABASE_URL to run store integration tests")
	}
	ctx := t.Context()
	st, err := Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	return st
}

func makeTestOrg(t *testing.T, st *Store, label string) *ExposureOrg {
	t.Helper()
	ctx := t.Context()
	name := fmt.Sprintf("%s-%d", label, time.Now().UnixNano())
	org, err := st.CreateExposureOrg(ctx, name, name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupExposureOrg(t, st, org.ID) })
	return org
}

func cleanupExposureOrg(t *testing.T, st *Store, orgID string) {
	t.Helper()
	ctx := t.Context()
	stmts := []string{
		`DELETE FROM exposure_finding_events WHERE org_id=$1`,
		`DELETE FROM exposure_findings WHERE org_id=$1`,
		`DELETE FROM scopes WHERE org_id=$1`,
		`DELETE FROM orgs WHERE id=$1`,
	}
	for _, q := range stmts {
		if _, err := st.Pool.Exec(ctx, q, orgID); err != nil {
			t.Logf("cleanup %q: %v", q, err)
		}
	}
}

func makeVerifiedScope(t *testing.T, st *Store, orgID, domain, schedule string) *CheckupScope {
	t.Helper()
	now := time.Now().UTC()
	sc, err := st.CreateCheckupScope(t.Context(), CheckupScope{
		OrgID: orgID, Domain: domain, Status: "verified", VerifiedAt: &now,
		Schedule: schedule, Enabled: true, MaxAssets: 100, Ports: []int{80, 443},
		ProofKind: "dns", ProofToken: "challenge-" + domain,
	})
	if err != nil {
		t.Fatal(err)
	}
	return sc
}
