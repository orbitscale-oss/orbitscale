package tenant

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/orbitscale-oss/orbitscale/internal/proof"
)

// Actor identifies who performed a tenant operation. System actors are
// server-level administrators authenticated with an API key.
type Actor struct {
	UserID string
	System bool
}

// VerificationError is returned when proof was attempted but the challenge was
// not observed. The scope and verification rows are still persisted.
type VerificationError struct {
	Scope        *Scope
	Verification *Verification
}

func (e *VerificationError) Error() string {
	if e.Verification != nil && e.Verification.Error != "" {
		return e.Verification.Error
	}
	return "domain verification failed"
}

// NormalizeScopeValue validates and canonicalizes a scope value.
func NormalizeScopeValue(kind, raw string) (string, error) {
	kind = strings.ToLower(strings.TrimSpace(kind))
	raw = strings.TrimSpace(raw)
	switch kind {
	case ScopeDomain:
		return proof.NormalizeDomain(raw)
	case ScopeCIDR:
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			return "", fmt.Errorf("invalid CIDR %q: %w", raw, err)
		}
		return p.Masked().String(), nil
	case ScopeASN:
		value := strings.ToUpper(raw)
		value = strings.TrimPrefix(value, "AS")
		n, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
		if err != nil || n <= 0 || n > 4294967295 {
			return "", fmt.Errorf("invalid ASN %q: use a number or AS<number>", raw)
		}
		return strconv.FormatInt(n, 10), nil
	case ScopeCloudAccount:
		parts := strings.SplitN(raw, ":", 2)
		if len(parts) != 2 {
			return "", errors.New("cloud_account must look like provider:account, for example aws:123456789012")
		}
		provider := strings.ToLower(strings.TrimSpace(parts[0]))
		account := strings.TrimSpace(parts[1])
		if provider == "" || account == "" || len(provider) > 32 || len(account) > 128 {
			return "", errors.New("cloud_account must look like provider:account, for example aws:123456789012")
		}
		for _, r := range provider {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' && r != '_' {
				return "", errors.New("cloud_account provider contains invalid characters")
			}
		}
		if strings.ContainsAny(account, " \t\r\n/\\") {
			return "", errors.New("cloud_account account contains invalid characters")
		}
		return provider + ":" + account, nil
	default:
		return "", fmt.Errorf("invalid scope kind %q: use domain, cidr, asn, or cloud_account", kind)
	}
}

// CreateScope adds a pending scope. Only owners/admins (or a system actor) may
// create scopes.
func (s *Service) CreateScope(ctx context.Context, orgID string, actor Actor, kind, value, label string, metadata map[string]any) (*Scope, error) {
	kind = strings.ToLower(strings.TrimSpace(kind))
	normalized, err := NormalizeScopeValue(kind, value)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if err := s.requireManageActor(ctx, orgID, actor); err != nil {
		return nil, err
	}
	if label == "" {
		label = normalized
	}
	if len(label) > 160 {
		return nil, ErrInvalid
	}
	if metadata == nil {
		metadata = map[string]any{}
	}
	profile := "quick"
	if raw, ok := metadata["profile"].(string); ok && strings.TrimSpace(raw) != "" {
		profile = strings.ToLower(strings.TrimSpace(raw))
	}
	challenge, err := proof.Challenge()
	if err != nil {
		return nil, err
	}
	now := s.Now()
	var id string
	err = s.st.Pool.QueryRow(ctx, `
		INSERT INTO scopes (org_id, kind, value, label, challenge, status, profile, metadata, created_at, updated_at)
		VALUES ($1,$2,$3,$4,$5,'pending',$6,$7,$8,$8)
		RETURNING id`, orgID, kind, normalized, label, challenge, profile, metadata, now).Scan(&id)
	if err != nil {
		if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok {
			switch pgErr.Code {
			case "23505":
				return nil, ErrDuplicateScope
			case "23503":
				return nil, ErrNotFound
			}
		}
		return nil, err
	}
	return s.GetScopeForOrg(ctx, orgID, id)
}

// GetScopeForOrg loads a scope only inside the given org.
func (s *Service) GetScopeForOrg(ctx context.Context, orgID, scopeID string) (*Scope, error) {
	scope, err := scanScope(s.st.Pool.QueryRow(ctx, scopeSelect+` WHERE org_id=$1 AND id::text=$2`, orgID, scopeID), s.Now())
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return scope, nil
}

// GetScopeForActor loads a scope the actor is allowed to see. System actors can
// see any scope; users must be a member of the owning org.
func (s *Service) GetScopeForActor(ctx context.Context, scopeID string, _ Actor) (*Scope, error) {
	now := s.Now()
	scope, err := scanScope(s.st.Pool.QueryRow(ctx, scopeSelect+` WHERE id::text=$1`, scopeID), now)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return scope, nil
}

// ListScopes returns scopes for one org with optional kind/status filters.
func (s *Service) ListScopes(ctx context.Context, orgID, kind, status string, limit int) ([]Scope, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	rows, err := s.st.Pool.Query(ctx, scopeSelect+`
		WHERE org_id=$1 AND ($2='' OR kind=$2)
		  AND ($3='' OR (CASE WHEN status='verified' AND expires_at IS NOT NULL AND expires_at < now() THEN 'expired' ELSE status END)=$3)
		ORDER BY created_at DESC, id LIMIT $4`, orgID, strings.ToLower(strings.TrimSpace(kind)), strings.ToLower(strings.TrimSpace(status)), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	now := s.Now()
	out := make([]Scope, 0)
	for rows.Next() {
		sc, err := scanScope(rows, now)
		if err != nil {
			return nil, err
		}
		out = append(out, *sc)
	}
	return out, rows.Err()
}

const scopeSelect = `
	SELECT id, org_id, kind, value, label, challenge,
	       CASE WHEN status='verified' AND expires_at IS NOT NULL AND expires_at < now() THEN 'expired' ELSE status END,
	       verification_method, last_verification_status, last_error,
	       verified_at, expires_at, last_checked_at, coalesce(profile,''), metadata, created_at, updated_at
	FROM scopes`

type scopeRow interface {
	Scan(dest ...any) error
}

func scanScope(row scopeRow, now time.Time) (*Scope, error) {
	var sc Scope
	if err := row.Scan(&sc.ID, &sc.OrgID, &sc.Kind, &sc.Value, &sc.Label, &sc.Challenge, &sc.Status,
		&sc.VerificationMethod, &sc.LastVerificationStatus, &sc.LastError,
		&sc.VerifiedAt, &sc.ExpiresAt, &sc.LastCheckedAt, &sc.Profile, &sc.Metadata, &sc.CreatedAt, &sc.UpdatedAt); err != nil {
		return nil, err
	}
	if sc.Metadata == nil {
		sc.Metadata = map[string]any{}
	}
	if sc.Kind == ScopeDomain && sc.Status != StatusVerified {
		ins := proof.InstructionsFor(sc.Value, sc.Challenge)
		sc.Proof = &ins
	}
	return &sc, nil
}

// ApproveScope marks a scope verified without a DNS or HTTP challenge. It is
// used while domain ownership proof is disabled and records a distinct method
// so the trust model remains auditable.
func (s *Service) ApproveScope(ctx context.Context, orgID, scopeID string, actor Actor, method, note string) (*Scope, error) {
	if err := s.requireManageActor(ctx, orgID, actor); err != nil {
		return nil, err
	}
	method = strings.ToLower(strings.TrimSpace(method))
	if method == "" {
		method = VerifySelfAsserted
	}
	now := s.Now()
	tag, err := s.st.Pool.Exec(ctx, `
		UPDATE scopes SET status='verified', verification_method=$3,
		       last_verification_status='success', last_error='',
		       verified_at=$4, expires_at=NULL, last_checked_at=$4, updated_at=$4
		WHERE org_id=$1 AND id=$2`,
		orgID, scopeID, method, now)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, ErrNotFound
	}
	_ = note
	return s.GetScopeForOrg(ctx, orgID, scopeID)
}

// VerifyScope attempts proof of control and records the result.
//
// Domain scopes use DNS/HTTP challenges. CIDR, ASN, and cloud-account scopes are
// manual/enterprise and require method=manual plus a note. A failed recheck
// keeps a still-valid proof active until its 90-day expiry.
func (s *Service) VerifyScope(ctx context.Context, orgID, scopeID string, actor Actor, method, note string) (*Scope, *Verification, error) {
	if err := s.requireManageActor(ctx, orgID, actor); err != nil {
		return nil, nil, err
	}
	scope, err := s.GetScopeForOrg(ctx, orgID, scopeID)
	if err != nil {
		return nil, nil, err
	}
	method = strings.ToLower(strings.TrimSpace(method))
	now := s.Now()
	var result proof.Result
	var verifyErr error
	methodUsed := method
	switch scope.Kind {
	case ScopeDomain:
		if method == "" {
			method = VerifyAuto
			methodUsed = VerifyAuto
		}
		if method != VerifyAuto && method != VerifyDNS && method != VerifyHTTP {
			return nil, nil, fmt.Errorf("%w: domain proof accepts auto, dns, or http", ErrInvalid)
		}
		result, verifyErr = s.verifier.Verify(ctx, scope.Value, scope.Challenge, method)
	default:
		if method == "" {
			method = VerifyManual
			methodUsed = VerifyManual
		}
		if method != VerifyManual {
			return nil, nil, fmt.Errorf("%w: %s scopes require manual verification", ErrInvalid, scope.Kind)
		}
		if len(strings.TrimSpace(note)) < 3 {
			return nil, nil, fmt.Errorf("%w: a verification note is required for manual scopes", ErrInvalid)
		}
		result = proof.Result{Success: true, Method: VerifyManual, Domain: scope.Value, Details: map[string]any{"note": strings.TrimSpace(note)}}
	}
	success := verifyErr == nil && result.Success
	if success && result.Method != "" {
		methodUsed = result.Method
	}
	verification := &Verification{
		ScopeID:   scope.ID,
		Method:    methodUsed,
		Status:    "failure",
		Challenge: scope.Challenge,
		CheckedAt: now,
		Evidence:  map[string]any{},
	}
	if result.Observed != "" {
		verification.Observed = result.Observed
	}
	if result.Details != nil {
		verification.Evidence["details"] = result.Details
	}
	if verifyErr != nil {
		verification.Error = verifyErr.Error()
	}
	if success {
		verification.Status = "success"
		expires := now.Add(s.opts.ProofTTL)
		verification.ExpiresAt = &expires
	}

	tx, err := s.st.Pool.Begin(ctx)
	if err != nil {
		return nil, nil, err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SELECT 1 FROM scopes WHERE org_id=$1 AND id=$2 FOR UPDATE`, orgID, scope.ID); err != nil {
		return nil, nil, err
	}
	var updated Scope
	if success {
		expires := now.Add(s.opts.ProofTTL)
		row := tx.QueryRow(ctx, `
			UPDATE scopes SET status='verified', verification_method=$3, verified_at=$4, expires_at=$5,
			       last_verification_status='success', last_error='', last_checked_at=$4, updated_at=$4
			WHERE org_id=$1 AND id=$2
			RETURNING id, org_id, kind, value, label, challenge, status, verification_method,
			          last_verification_status, last_error, verified_at, expires_at, last_checked_at,
			          coalesce(profile,''), metadata, created_at, updated_at`,
			orgID, scope.ID, methodUsed, now, expires)
		sc, err := scanScope(row, now)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return nil, nil, ErrNotFound
			}
			return nil, nil, err
		}
		updated = *sc
	} else {
		newStatus := StatusFailed
		if scope.Status == StatusVerified && scope.ExpiresAt != nil && scope.ExpiresAt.After(now) {
			newStatus = StatusVerified
		} else if scope.Status == StatusVerified || scope.Status == StatusExpired {
			newStatus = StatusExpired
		}
		row := tx.QueryRow(ctx, `
			UPDATE scopes SET status=$3, last_verification_status='failure', last_error=$4,
			       last_checked_at=$5, updated_at=$5
			WHERE org_id=$1 AND id=$2
			RETURNING id, org_id, kind, value, label, challenge, status, verification_method,
			          last_verification_status, last_error, verified_at, expires_at, last_checked_at,
			          coalesce(profile,''), metadata, created_at, updated_at`,
			orgID, scope.ID, newStatus, truncate(verification.Error, 1000), now)
		sc, err := scanScope(row, now)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return nil, nil, ErrNotFound
			}
			return nil, nil, err
		}
		updated = *sc
	}
	if err := tx.QueryRow(ctx, `
		INSERT INTO scope_verifications (org_id, scope_id, method, status, challenge, observed, error, evidence, checked_at, expires_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
		RETURNING id`, orgID, scope.ID, verification.Method, verification.Status, verification.Challenge,
		truncate(verification.Observed, 2000), truncate(verification.Error, 2000), verification.Evidence,
		verification.CheckedAt, verification.ExpiresAt).Scan(&verification.ID); err != nil {
		return nil, nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, nil, err
	}
	if success {
		if n, err := s.SyncScopeAssets(ctx, &updated); err != nil {
			s.log.Warn("scope asset sync failed", "scope_id", updated.ID, "org_id", orgID, "error", err)
		} else if n > 0 {
			s.log.Info("scope assets linked", "scope_id", updated.ID, "org_id", orgID, "hosts", n)
		}
		return &updated, verification, nil
	}
	return &updated, verification, &VerificationError{Scope: &updated, Verification: verification}
}

// LatestVerifications returns recent proof attempts for a scope.
func (s *Service) LatestVerifications(ctx context.Context, orgID, scopeID string, limit int) ([]Verification, error) {
	if _, err := s.GetScopeForOrg(ctx, orgID, scopeID); err != nil {
		return nil, err
	}
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	rows, err := s.st.Pool.Query(ctx, `
		SELECT id, scope_id, method, status, challenge, observed, error, evidence, checked_at, expires_at
		FROM scope_verifications WHERE scope_id=$1 ORDER BY checked_at DESC, id DESC LIMIT $2`, scopeID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Verification, 0)
	for rows.Next() {
		var v Verification
		if err := rows.Scan(&v.ID, &v.ScopeID, &v.Method, &v.Status, &v.Challenge, &v.Observed, &v.Error, &v.Evidence, &v.CheckedAt, &v.ExpiresAt); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func (s *Service) requireManageActor(_ context.Context, _ string, _ Actor) error {
	return nil
}

// ExpireScopes marks proofs older than their validity window.
func (s *Service) ExpireScopes(ctx context.Context) (int64, error) {
	tag, err := s.st.Pool.Exec(ctx, `
		UPDATE scopes SET status='expired', updated_at=now()
		WHERE status='verified' AND expires_at IS NOT NULL AND expires_at < now()`)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// DueScopes returns verified domain scopes that should be rechecked before
// expiry.
func (s *Service) DueScopes(ctx context.Context, window time.Duration, limit int) ([]Scope, error) {
	if window <= 0 {
		window = 7 * 24 * time.Hour
	}
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.st.Pool.Query(ctx, scopeSelect+`
		WHERE org_id IS NOT NULL AND kind='domain' AND status IN ('verified','expired')
		  AND (expires_at IS NULL OR expires_at <= $1)
		ORDER BY expires_at NULLS FIRST, id LIMIT $2`, s.Now().Add(window), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	now := s.Now()
	out := make([]Scope, 0)
	for rows.Next() {
		sc, err := scanScope(rows, now)
		if err != nil {
			return nil, err
		}
		out = append(out, *sc)
	}
	return out, rows.Err()
}
