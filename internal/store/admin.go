package store

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// OrgSummary is the admin org list row.
type OrgSummary struct {
	ExposureOrg
	Scopes       int64 `json:"scopes"`
	Checkups     int64 `json:"checkups"`
	OpenFindings int64 `json:"open_findings"`
	CriticalOpen int64 `json:"critical_open"`
}

func (s *Store) AdminListOrgs(ctx context.Context) ([]OrgSummary, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT o.id, o.name, o.slug, o.plan, o.status, o.settings, o.kill_switch,
		       o.kill_reason, o.created_at, o.updated_at,
		       (SELECT count(*) FROM scopes sc WHERE sc.org_id=o.id),
		       (SELECT count(*) FROM orgs x WHERE x.id=o.id AND false),
		       (SELECT count(*) FROM exposure_findings f WHERE f.org_id=o.id AND f.status IN ('open','acknowledged')),
		       (SELECT count(*) FROM exposure_findings f WHERE f.org_id=o.id AND f.status IN ('open','acknowledged') AND f.severity='critical')
		FROM orgs o ORDER BY o.created_at DESC, o.id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]OrgSummary, 0)
	for rows.Next() {
		var o OrgSummary
		var settings []byte
		if err := rows.Scan(&o.ID, &o.Name, &o.Slug, &o.Plan, &o.Status, &settings,
			&o.KillSwitch, &o.KillReason, &o.CreatedAt, &o.UpdatedAt, &o.Scopes,
			&o.Checkups, &o.OpenFindings, &o.CriticalOpen); err != nil {
			return nil, err
		}
		if len(settings) > 0 {
			_ = json.Unmarshal(settings, &o.Settings)
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

// FailedProof is an admin view of a scope that has not completed control
// verification.
type FailedProof struct {
	ScopeID  string     `json:"scope_id"`
	OrgID    string     `json:"org_id"`
	Domain   string     `json:"domain"`
	Status   string     `json:"status"`
	Method   string     `json:"method,omitempty"`
	Detail   string     `json:"detail"`
	Attempts int64      `json:"attempts"`
	LastTry  *time.Time `json:"last_try,omitempty"`
}

func (s *Store) AdminFailedProofs(ctx context.Context, orgID string, limit int) ([]FailedProof, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	q := `SELECT id, org_id::text, coalesce(nullif(domain,''), value), status,
		coalesce(nullif(proof_kind,''), verification_method), coalesce(last_error,''),
		0::bigint, updated_at
		FROM scopes WHERE status <> 'verified'`
	args := []any{}
	if strings.TrimSpace(orgID) != "" {
		q += ` AND org_id=$1`
		args = append(args, orgID)
	}
	q += ` ORDER BY updated_at DESC LIMIT ` + strconv.Itoa(limit)
	rows, err := s.Pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]FailedProof, 0)
	for rows.Next() {
		var f FailedProof
		var detail string
		if err := rows.Scan(&f.ScopeID, &f.OrgID, &f.Domain, &f.Status, &f.Method, &detail, &f.Attempts, &f.LastTry); err != nil {
			return nil, err
		}
		f.Detail = firstNonEmpty(detail, "proof of control not completed")
		out = append(out, f)
	}
	return out, rows.Err()
}

// AdminStats is the compact operator dashboard.
type AdminStats struct {
	Orgs           int64 `json:"orgs"`
	Scopes         int64 `json:"scopes"`
	VerifiedScopes int64 `json:"verified_scopes"`
	FailedProofs   int64 `json:"failed_proofs"`
}

func (s *Store) AdminStats(ctx context.Context) (*AdminStats, error) {
	var st AdminStats
	err := s.Pool.QueryRow(ctx, `
		SELECT
			(SELECT count(*) FROM orgs),
			(SELECT count(*) FROM scopes WHERE coalesce(kind,'domain')='domain'),
			(SELECT count(*) FROM scopes WHERE status='verified' AND coalesce(kind,'domain')='domain'
				AND (expires_at IS NULL OR expires_at > now())),
			(SELECT count(*) FROM scopes WHERE status <> 'verified')`).Scan(
		&st.Orgs, &st.Scopes, &st.VerifiedScopes, &st.FailedProofs)
	return &st, err
}

func (s *Store) AdminListScopes(ctx context.Context, orgID string, limit int) ([]CheckupScope, error) {
	scopes, err := s.ListCheckupScopes(ctx, orgID)
	if err != nil {
		return nil, err
	}
	if limit > 0 && len(scopes) > limit {
		scopes = scopes[:limit]
	}
	return scopes, nil
}

func (s *Store) SuspendExposureOrg(ctx context.Context, orgID string, suspended bool, reason string) error {
	status := "active"
	if suspended {
		status = "suspended"
		if reason == "" {
			reason = "suspended by operator"
		}
	}
	tag, err := s.Pool.Exec(ctx, `
		UPDATE orgs SET status=$2, kill_switch=$3, kill_reason=$4, updated_at=now()
		WHERE id=$1`, orgID, status, suspended, reason)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return pgx.ErrNoRows
	}
	return nil
}
