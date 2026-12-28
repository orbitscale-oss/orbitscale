package store

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// Scope errors and projections used by the framework/orchestrator task-scope
// gate. Scopes live in the identity-owned scopes table.
var (
	ErrScopeNotReady      = errors.New("scope is disabled or revoked")
	ErrKillSwitch         = errors.New("exposure scanning is disabled by the kill switch")
	ErrScopeProofRequired = errors.New("verified scope proof is required for validation")
)

// ExposureOrg is the tenant record used by scopes, kill switches and admin.
type ExposureOrg struct {
	ID         string         `json:"id"`
	Name       string         `json:"name"`
	Slug       string         `json:"slug"`
	Plan       string         `json:"plan"`
	Status     string         `json:"status"`
	Settings   map[string]any `json:"settings,omitempty"`
	KillSwitch bool           `json:"kill_switch"`
	KillReason string         `json:"kill_reason,omitempty"`
	CreatedAt  time.Time      `json:"created_at"`
	UpdatedAt  time.Time      `json:"updated_at"`
}

// CheckupScope is the identity-owned scope record projected with the task
// scheduling fields frameworks still use for authorization.
type CheckupScope struct {
	ID                 string         `json:"id"`
	OrgID              string         `json:"org_id"`
	Domain             string         `json:"domain"`
	Kind               string         `json:"kind,omitempty"`
	Value              string         `json:"value,omitempty"`
	Status             string         `json:"status"`
	VerifiedAt         *time.Time     `json:"verified_at,omitempty"`
	ExpiresAt          *time.Time     `json:"expires_at,omitempty"`
	ProofKind          string         `json:"proof_kind,omitempty"`
	VerificationMethod string         `json:"verification_method,omitempty"`
	ProofToken         string         `json:"-"`
	LastError          string         `json:"last_error,omitempty"`
	Schedule           string         `json:"schedule"`
	Enabled            bool           `json:"enabled"`
	MaxAssets          int            `json:"max_assets"`
	Ports              []int          `json:"ports"`
	Profile            string         `json:"profile,omitempty"`
	Metadata           map[string]any `json:"metadata,omitempty"`
	LastCheckupAt      *time.Time     `json:"last_checkup_at,omitempty"`
	NextCheckupAt      *time.Time     `json:"next_checkup_at,omitempty"`
	CreatedAt          time.Time      `json:"created_at"`
	UpdatedAt          time.Time      `json:"updated_at"`
}

func (sc CheckupScope) ValidationReady() bool { return sc.ValidationBlockReason() == "" }

func (sc CheckupScope) ValidationBlockReason() string {
	if !sc.Enabled {
		return "scope is disabled"
	}
	switch strings.ToLower(strings.TrimSpace(sc.Status)) {
	case "verified":
	case "pending":
		return "scope proof is pending; validate control before an active run"
	case "failed":
		return "scope proof failed; re-verify control before an active run"
	case "expired":
		return "scope proof has expired; re-verify control before an active run"
	case "revoked":
		return "scope authorization was revoked"
	default:
		return "scope is not verified; active validation requires proof of control"
	}
	if sc.ExpiresAt != nil && !sc.ExpiresAt.After(time.Now().UTC()) {
		return "scope proof has expired; re-verify control before an active run"
	}
	return ""
}

type rowScanner interface {
	Scan(dest ...any) error
}

// KillSwitchState is the global emergency stop.
type KillSwitchState struct {
	Enabled   bool      `json:"enabled"`
	Reason    string    `json:"reason,omitempty"`
	UpdatedAt time.Time `json:"updated_at,omitempty"`
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func (s *Store) CreateExposureOrg(ctx context.Context, name, slug string) (*ExposureOrg, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, errors.New("org name is required")
	}
	slug = NormalizeSlug(slug)
	if slug == "" {
		slug = NormalizeSlug(name)
	}
	var o ExposureOrg
	var settings []byte
	err := s.Pool.QueryRow(ctx, `
		INSERT INTO orgs (name, slug)
		VALUES ($1, $2)
		RETURNING id, name, slug, plan, status, settings, kill_switch, kill_reason, created_at, updated_at`,
		name, slug).Scan(&o.ID, &o.Name, &o.Slug, &o.Plan, &o.Status, &settings,
		&o.KillSwitch, &o.KillReason, &o.CreatedAt, &o.UpdatedAt)
	if err != nil {
		return nil, err
	}
	if len(settings) > 0 {
		_ = json.Unmarshal(settings, &o.Settings)
	}
	return &o, nil
}

func NormalizeSlug(v string) string {
	v = strings.ToLower(strings.TrimSpace(v))
	var b strings.Builder
	lastDash := false
	for _, r := range v {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
			lastDash = false
		case r == '-' || r == '_' || r == '.' || r == ' ':
			if b.Len() > 0 && !lastDash {
				b.WriteByte('-')
				lastDash = true
			}
		}
	}
	return strings.Trim(b.String(), "-")
}

func (s *Store) GetExposureOrg(ctx context.Context, id string) (*ExposureOrg, error) {
	var o ExposureOrg
	var settings []byte
	err := s.Pool.QueryRow(ctx, `
		SELECT id, name, slug, plan, status, settings, kill_switch, kill_reason, created_at, updated_at
		FROM orgs WHERE id=$1`, id).Scan(&o.ID, &o.Name, &o.Slug, &o.Plan, &o.Status,
		&settings, &o.KillSwitch, &o.KillReason, &o.CreatedAt, &o.UpdatedAt)
	if err != nil {
		return nil, err
	}
	if len(settings) > 0 {
		_ = json.Unmarshal(settings, &o.Settings)
	}
	return &o, nil
}

func (s *Store) SetOrgKillSwitch(ctx context.Context, orgID string, enabled bool, reason string) error {
	tag, err := s.Pool.Exec(ctx, `
		UPDATE orgs SET kill_switch=$2, kill_reason=$3, updated_at=now() WHERE id=$1`,
		orgID, enabled, reason)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return pgx.ErrNoRows
	}
	return nil
}

func (s *Store) ExposureKillSwitch(ctx context.Context) (KillSwitchState, error) {
	var raw []byte
	var at time.Time
	err := s.Pool.QueryRow(ctx, `
		SELECT value, updated_at FROM exposure_settings WHERE key='kill_switch'`).Scan(&raw, &at)
	if errors.Is(err, pgx.ErrNoRows) {
		return KillSwitchState{}, nil
	}
	if err != nil {
		return KillSwitchState{}, err
	}
	var st KillSwitchState
	_ = json.Unmarshal(raw, &st)
	st.UpdatedAt = at
	return st, nil
}

func (s *Store) SetExposureKillSwitch(ctx context.Context, enabled bool, reason string) (KillSwitchState, error) {
	raw, _ := json.Marshal(map[string]any{"enabled": enabled, "reason": reason})
	var at time.Time
	err := s.Pool.QueryRow(ctx, `
		INSERT INTO exposure_settings (key, value, updated_at)
		VALUES ('kill_switch', $1, now())
		ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value, updated_at=now()
		RETURNING updated_at`, raw).Scan(&at)
	if err != nil {
		return KillSwitchState{}, err
	}
	return KillSwitchState{Enabled: enabled, Reason: reason, UpdatedAt: at}, nil
}

func (s *Store) ExposureBlocked(ctx context.Context, orgID string) (bool, string, error) {
	global, err := s.ExposureKillSwitch(ctx)
	if err != nil {
		return false, "", err
	}
	if global.Enabled {
		return true, firstNonEmpty(global.Reason, "global exposure kill switch is enabled"), nil
	}
	if strings.TrimSpace(orgID) == "" {
		return false, "", nil
	}
	var enabled bool
	var reason string
	err = s.Pool.QueryRow(ctx, `SELECT kill_switch, kill_reason FROM orgs WHERE id=$1`, orgID).Scan(&enabled, &reason)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, "", nil
	}
	if err != nil {
		return false, "", err
	}
	if enabled {
		return true, firstNonEmpty(reason, "org exposure kill switch is enabled"), nil
	}
	return false, "", nil
}

const checkupScopeColumns = `
	sc.id, sc.org_id, coalesce(nullif(sc.domain,''), sc.value),
	coalesce(nullif(sc.kind,''), 'domain'), coalesce(sc.value,''), sc.status,
	sc.verified_at, sc.expires_at,
	coalesce(nullif(sc.proof_kind,''), sc.verification_method), sc.verification_method,
	sc.proof_token, sc.last_error, sc.schedule, sc.enabled, sc.max_assets, sc.ports,
	coalesce(sc.profile,''), coalesce(sc.metadata,'{}'::jsonb), sc.last_checkup_at,
	sc.next_checkup_at, sc.created_at, sc.updated_at`

func scanCheckupScope(row rowScanner) (*CheckupScope, error) {
	var sc CheckupScope
	var metadata []byte
	if err := row.Scan(&sc.ID, &sc.OrgID, &sc.Domain, &sc.Kind, &sc.Value, &sc.Status,
		&sc.VerifiedAt, &sc.ExpiresAt, &sc.ProofKind, &sc.VerificationMethod,
		&sc.ProofToken, &sc.LastError, &sc.Schedule, &sc.Enabled, &sc.MaxAssets,
		&sc.Ports, &sc.Profile, &metadata, &sc.LastCheckupAt, &sc.NextCheckupAt, &sc.CreatedAt, &sc.UpdatedAt); err != nil {
		return nil, err
	}
	sc.Metadata = map[string]any{}
	if len(metadata) > 0 {
		_ = json.Unmarshal(metadata, &sc.Metadata)
	}
	if sc.Domain == "" {
		sc.Domain = sc.Value
	}
	if sc.Kind == "" {
		sc.Kind = "domain"
	}
	if sc.Schedule == "" {
		sc.Schedule = "continuous"
	}
	sc.Schedule = normalizeCadence(sc.Schedule)
	return &sc, nil
}

func normalizeCadence(raw string) string {
	v := strings.ToLower(strings.TrimSpace(raw))
	if v == "" {
		return "continuous"
	}
	return v
}

func validCadence(raw string) bool {
	switch normalizeCadence(raw) {
	case "continuous", "hourly", "6h", "12h", "daily", "weekly":
		return true
	default:
		return false
	}
}

func cadenceHours(raw string) int {
	switch normalizeCadence(raw) {
	case "hourly":
		return 1
	case "continuous", "6h":
		return 6
	case "12h":
		return 12
	case "daily":
		return 24
	default:
		return 168
	}
}

func (s *Store) CreateCheckupScope(ctx context.Context, sc CheckupScope) (*CheckupScope, error) {
	sc.Domain = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(sc.Domain, ".")))
	if sc.Domain == "" {
		return nil, errors.New("domain is required")
	}
	if sc.OrgID == "" {
		return nil, errors.New("org_id is required")
	}
	if sc.Schedule == "" {
		sc.Schedule = "continuous"
	}
	sc.Schedule = normalizeCadence(sc.Schedule)
	if !validCadence(sc.Schedule) {
		return nil, errors.New("schedule must be continuous, hourly, 6h, 12h, daily, or weekly")
	}
	if sc.MaxAssets <= 0 {
		sc.MaxAssets = 1000
	}
	if len(sc.Ports) == 0 {
		sc.Ports = []int{80, 443, 8080, 8443}
	}
	sc.Profile = strings.ToLower(strings.TrimSpace(sc.Profile))
	if sc.Status == "" {
		sc.Status = "pending"
	}
	if sc.ProofKind == "" {
		sc.ProofKind = "dns"
	}
	var id string
	err := s.Pool.QueryRow(ctx, `
		INSERT INTO scopes (org_id, kind, value, domain, label, challenge, status, verified_at,
			verification_method, proof_kind, proof_token, schedule, enabled, max_assets, ports,
			next_checkup_at, expires_at, last_error, profile)
		VALUES ($1,'domain',$2,$2,$2,$3,$4,$5,$6,$6,$3,$7,$8,$9,$10,$11,$12,$13,$14)
		ON CONFLICT (org_id, kind, value) DO UPDATE SET
			domain=EXCLUDED.domain, label=EXCLUDED.label, challenge=EXCLUDED.challenge,
			status=EXCLUDED.status, verified_at=EXCLUDED.verified_at,
			verification_method=EXCLUDED.verification_method,
			proof_kind=EXCLUDED.proof_kind, proof_token=EXCLUDED.proof_token,
			schedule=EXCLUDED.schedule, enabled=EXCLUDED.enabled,
			max_assets=EXCLUDED.max_assets, ports=EXCLUDED.ports, profile=EXCLUDED.profile,
			expires_at=EXCLUDED.expires_at, last_error=EXCLUDED.last_error, updated_at=now()
		RETURNING id`,
		sc.OrgID, sc.Domain, sc.ProofToken, sc.Status, sc.VerifiedAt, sc.ProofKind,
		sc.Schedule, sc.EnabledOrDefault(), sc.MaxAssets, sc.Ports, sc.NextCheckupAt,
		sc.ExpiresAt, sc.LastError, sc.Profile).Scan(&id)
	if err != nil {
		return nil, err
	}
	return s.GetCheckupScope(ctx, sc.OrgID, id)
}

func (sc CheckupScope) EnabledOrDefault() bool {
	if !sc.Enabled && strings.EqualFold(sc.Status, "verified") {
		return true
	}
	return sc.Enabled
}

func (s *Store) GetCheckupScope(ctx context.Context, orgID, id string) (*CheckupScope, error) {
	q := `SELECT ` + checkupScopeColumns + ` FROM scopes sc WHERE sc.id=$1`
	args := []any{id}
	if strings.TrimSpace(orgID) != "" {
		q += ` AND sc.org_id=$2`
		args = append(args, orgID)
	}
	return scanCheckupScope(s.Pool.QueryRow(ctx, q, args...))
}

func (s *Store) GetCheckupScopeByDomain(ctx context.Context, orgID, domain string) (*CheckupScope, error) {
	return scanCheckupScope(s.Pool.QueryRow(ctx, `SELECT `+checkupScopeColumns+`
		FROM scopes sc
		WHERE sc.org_id=$1 AND coalesce(sc.kind,'domain')='domain'
		  AND lower(coalesce(nullif(sc.domain,''), sc.value))=lower($2)
		ORDER BY sc.created_at LIMIT 1`, orgID, strings.TrimSpace(domain)))
}

func (s *Store) ListCheckupScopes(ctx context.Context, orgID string) ([]CheckupScope, error) {
	q := `SELECT ` + checkupScopeColumns + ` FROM scopes sc
		WHERE coalesce(sc.kind,'domain')='domain'`
	args := []any{}
	if strings.TrimSpace(orgID) != "" {
		q += ` AND sc.org_id=$1`
		args = append(args, orgID)
	}
	q += ` ORDER BY sc.created_at DESC, sc.id DESC`
	rows, err := s.Pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]CheckupScope, 0)
	for rows.Next() {
		sc, err := scanCheckupScope(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *sc)
	}
	return out, rows.Err()
}

func (s *Store) UpdateCheckupScopeSchedule(ctx context.Context, orgID, id, schedule string, enabled bool, maxAssets int, ports []int, dueNow bool) (*CheckupScope, error) {
	return s.UpdateCheckupScopeSettings(ctx, orgID, id, schedule, enabled, maxAssets, ports, "", dueNow)
}

func (s *Store) UpdateCheckupScopeSettings(ctx context.Context, orgID, id, schedule string, enabled bool, maxAssets int, ports []int, profile string, dueNow bool) (*CheckupScope, error) {
	schedule = normalizeCadence(schedule)
	if !validCadence(schedule) {
		return nil, errors.New("schedule must be continuous, hourly, 6h, 12h, daily, or weekly")
	}
	if maxAssets <= 0 {
		maxAssets = 1000
	}
	if len(ports) == 0 {
		ports = []int{80, 443, 8080, 8443}
	}
	profile = strings.ToLower(strings.TrimSpace(profile))
	tag, err := s.Pool.Exec(ctx, `
		UPDATE scopes SET schedule=$3, enabled=$4, max_assets=$5, ports=$6,
			profile=CASE WHEN $8 = '' THEN profile ELSE $8 END,
			next_checkup_at=CASE
				WHEN $7 THEN now()
				WHEN schedule IS DISTINCT FROM $3 THEN now() + ($9 * interval '1 hour')
				WHEN next_checkup_at IS NULL OR next_checkup_at > now() + ($9 * interval '1 hour') THEN now() + ($9 * interval '1 hour')
				ELSE next_checkup_at END,
			updated_at=now()
		WHERE id=$1 AND ($2 = '' OR org_id::text=$2)`,
		id, orgID, schedule, enabled, maxAssets, ports, dueNow, profile, cadenceHours(schedule))
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, pgx.ErrNoRows
	}
	return s.GetCheckupScope(ctx, orgID, id)
}

func (s *Store) DeferScopeCheckup(ctx context.Context, orgID, scopeID string, until time.Time) error {
	_, err := s.Pool.Exec(ctx, `
		UPDATE scopes SET next_checkup_at=$3, updated_at=now()
		WHERE org_id=$1 AND id::text=$2`, orgID, scopeID, until)
	return err
}

func (s *Store) SetCheckupScopeEnabled(ctx context.Context, scopeID string, enabled bool) error {
	tag, err := s.Pool.Exec(ctx, `UPDATE scopes SET enabled=$2, updated_at=now() WHERE id=$1`, scopeID, enabled)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return pgx.ErrNoRows
	}
	return nil
}
