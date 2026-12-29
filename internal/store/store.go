// Package store owns Postgres persistence and the merge semantics that turn
// scan observations into a consolidated, searchable host inventory.
package store

import (
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/sync/singleflight"
)

//go:embed migrations/*.sql
var migrationFS embed.FS

type cveSummarySnapshot struct {
	total        int64
	kev          int64
	publishedMin *time.Time
	publishedMax *time.Time
	yearsAsc     []CVEYearFacet
	yearsDesc    []CVEYearFacet
	expiresAt    time.Time
}

// Store is a thin wrapper around a pgx pool.
type Store struct {
	Pool *pgxpool.Pool

	metricsMu     sync.Mutex
	metricsCached *Metrics
	metricsAt     time.Time

	cveSummaryMu    sync.Mutex
	cveSummary      *cveSummarySnapshot
	cveSummaryGroup singleflight.Group
}

func (s *Store) invalidateCVECaches() {
	s.cveSummaryMu.Lock()
	s.cveSummary = nil
	s.cveSummaryMu.Unlock()
}

// Open connects to Postgres and verifies connectivity.
func Open(ctx context.Context, databaseURL string) (*Store, error) {
	cfg, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		return nil, fmt.Errorf("parse database url: %w", err)
	}
	cfg.MaxConns = max(cfg.MaxConns, 8)
	cfg.MinConns = 1
	cfg.MaxConnLifetime = time.Hour
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("connect database: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping database: %w", err)
	}
	return &Store{Pool: pool}, nil
}

// Close releases the pool.
func (s *Store) Close() { s.Pool.Close() }

// EnsureDatabase creates the target database if it does not exist. It connects
// to the maintenance database from the same URL.
func EnsureDatabase(ctx context.Context, databaseURL string) (string, error) {
	u, err := url.Parse(databaseURL)
	if err != nil {
		return "", err
	}
	name := strings.TrimPrefix(u.Path, "/")
	if name == "" {
		return "", errors.New("database url has no database name")
	}
	maint := *u
	maint.Path = "/postgres"
	conn, err := pgx.Connect(ctx, maint.String())
	if err != nil {
		return "", fmt.Errorf("connect maintenance database: %w", err)
	}
	defer conn.Close(ctx)
	var exists bool
	if err := conn.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_database WHERE datname=$1)`, name).Scan(&exists); err != nil {
		return "", err
	}
	if exists {
		return name, nil
	}
	_, err = conn.Exec(ctx, `CREATE DATABASE `+pgx.Identifier{name}.Sanitize())
	if err != nil {
		return "", fmt.Errorf("create database %q: %w", name, err)
	}
	return name, nil
}

// LatestMigrationVersion returns the highest embedded migration number.
func LatestMigrationVersion() int {
	entries, err := fs.ReadDir(migrationFS, "migrations")
	if err != nil {
		return 0
	}
	latest := 0
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".sql") {
			continue
		}
		verStr := strings.SplitN(e.Name(), "_", 2)[0]
		ver, err := strconv.Atoi(verStr)
		if err == nil && ver > latest {
			latest = ver
		}
	}
	return latest
}

// SchemaVersion returns the highest applied migration version.
func (s *Store) SchemaVersion(ctx context.Context) (int, error) {
	var version int
	if err := s.Pool.QueryRow(ctx, `SELECT coalesce(max(version),0) FROM schema_migrations`).Scan(&version); err != nil {
		return 0, err
	}
	return version, nil
}

// Migrate applies embedded migrations in version order.
func (s *Store) Migrate(ctx context.Context) error {
	entries, err := fs.ReadDir(migrationFS, "migrations")
	if err != nil {
		return err
	}
	slices.SortFunc(entries, func(a, b fs.DirEntry) int { return cmp.Compare(a.Name(), b.Name()) })
	conn, err := s.Pool.Acquire(ctx)
	if err != nil {
		return err
	}
	defer conn.Release()
	// Serialize schema migration across processes sharing one database so two
	// replicas starting at once never execute the same migration body twice.
	if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock(hashtext('orbitscale_schema_migrations'))`); err != nil {
		return fmt.Errorf("acquire migration lock: %w", err)
	}
	defer func() {
		_, _ = conn.Exec(context.WithoutCancel(ctx), `SELECT pg_advisory_unlock(hashtext('orbitscale_schema_migrations'))`)
	}()
	if _, err := conn.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (version integer PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`); err != nil {
		return err
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".sql") {
			continue
		}
		verStr := strings.SplitN(e.Name(), "_", 2)[0]
		ver, err := strconv.Atoi(verStr)
		if err != nil {
			return fmt.Errorf("bad migration name %s", e.Name())
		}
		var exists bool
		if err := conn.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version=$1)`, ver).Scan(&exists); err != nil {
			return err
		}
		if exists {
			continue
		}
		body, err := migrationFS.ReadFile("migrations/" + e.Name())
		if err != nil {
			return err
		}
		sql := "BEGIN;\n" + string(body) + "\nINSERT INTO schema_migrations(version) VALUES (" + strconv.Itoa(ver) + ");\nCOMMIT;"
		// PgConn.Exec uses the simple protocol, which permits multi-statement
		// migration files (including PL/pgSQL function bodies).
		if _, err := conn.Conn().PgConn().Exec(ctx, sql).ReadAll(); err != nil {
			_, _ = conn.Conn().PgConn().Exec(ctx, "ROLLBACK").ReadAll()
			return fmt.Errorf("migration %s: %w", e.Name(), err)
		}
	}
	return nil
}

// ServerSecret returns the installation's HMAC key, creating it on first use.
func (s *Store) ServerSecret(ctx context.Context) ([]byte, error) {
	var value string
	err := s.Pool.QueryRow(ctx, `SELECT value FROM meta WHERE key='server_secret'`).Scan(&value)
	if err == nil {
		b, err := base64.RawURLEncoding.DecodeString(value)
		if err != nil {
			return nil, fmt.Errorf("corrupt server secret: %w", err)
		}
		return b, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return nil, err
	}
	enc := base64.RawURLEncoding.EncodeToString(buf)
	if _, err := s.Pool.Exec(ctx, `INSERT INTO meta(key,value) VALUES ('server_secret',$1) ON CONFLICT (key) DO NOTHING`, enc); err != nil {
		return nil, err
	}
	// Another process may have won the race; read the winner.
	if err := s.Pool.QueryRow(ctx, `SELECT value FROM meta WHERE key='server_secret'`).Scan(&value); err != nil {
		return nil, err
	}
	return base64.RawURLEncoding.DecodeString(value)
}

const apiKeyAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

// randomAPIKey returns a 64-character alphanumeric key with no branding prefix.
func randomAPIKey() (string, error) {
	out := make([]byte, 64)
	buf := make([]byte, 128)
	for i := 0; i < len(out); {
		if _, err := rand.Read(buf); err != nil {
			return "", err
		}
		for _, b := range buf {
			// Reject the top 8 values so modulo 62 is unbiased.
			if b >= 248 {
				continue
			}
			out[i] = apiKeyAlphabet[int(b)%len(apiKeyAlphabet)]
			i++
			if i == len(out) {
				break
			}
		}
	}
	return string(out), nil
}

func isAPIKey(plain string) bool {
	if len(plain) != 64 {
		return false
	}
	for _, r := range plain {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') {
			return false
		}
	}
	return true
}

// API key scopes.
const (
	ScopeSearch = "search"
	ScopeIngest = "ingest"
	ScopeScan   = "scan"
	ScopeAgent  = "agent"
	ScopeAdmin  = "admin"
)

var AllScopes = []string{ScopeSearch, ScopeIngest, ScopeScan, ScopeAgent, ScopeAdmin}

// APIKey is the non-secret representation of a key.
type APIKey struct {
	ID           string     `json:"id"`
	Name         string     `json:"name"`
	Prefix       string     `json:"prefix"`
	OrgID        string     `json:"org_id,omitempty"`
	Scopes       []string   `json:"scopes"`
	AllowedCIDRs []string   `json:"allowed_cidrs,omitempty"`
	RateLimit    int        `json:"rate_limit"`
	CreatedAt    time.Time  `json:"created_at"`
	LastUsedAt   *time.Time `json:"last_used_at,omitempty"`
	RevokedAt    *time.Time `json:"revoked_at,omitempty"`
}

type KeyRecord struct {
	APIKey
	Hash string
}

func hashKey(secret []byte, key string) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(key))
	return hex.EncodeToString(mac.Sum(nil))
}

// CreateKey creates a key and returns its plaintext once.
func (s *Store) CreateKey(ctx context.Context, name string, scopes []string, allowedCIDRs []string, rateLimit int) (string, *APIKey, error) {
	secret, err := s.ServerSecret(ctx)
	if err != nil {
		return "", nil, err
	}
	if name == "" {
		name = "key"
	}
	if rateLimit <= 0 {
		rateLimit = 600
	}
	plain, err := randomAPIKey()
	if err != nil {
		return "", nil, err
	}
	return s.insertKey(ctx, "", name, plain[:12], plain, hashKey(secret, plain), scopes, allowedCIDRs, rateLimit)
}

// CreateKeyInOrg creates a key bound to one tenant. Org-bound keys cannot use
// the admin X-Org-ID override, which keeps beta tenants isolated.
func (s *Store) CreateKeyInOrg(ctx context.Context, orgID, name string, scopes []string, allowedCIDRs []string, rateLimit int) (string, *APIKey, error) {
	secret, err := s.ServerSecret(ctx)
	if err != nil {
		return "", nil, err
	}
	if name == "" {
		name = "key"
	}
	if rateLimit <= 0 {
		rateLimit = 600
	}
	plain, err := randomAPIKey()
	if err != nil {
		return "", nil, err
	}
	return s.insertKey(ctx, orgID, name, plain[:12], plain, hashKey(secret, plain), scopes, allowedCIDRs, rateLimit)
}

// CreateKeyWithValue creates a key using a caller-provided plaintext (used for
// ORBITSCALE_BOOTSTRAP_KEY). New keys are 64 alphanumeric characters; legacy
// orbitscale_<prefix>_<secret> values are still accepted.
func (s *Store) CreateKeyWithValue(ctx context.Context, name, plain string, scopes []string, allowedCIDRs []string, rateLimit int) (*APIKey, error) {
	secret, err := s.ServerSecret(ctx)
	if err != nil {
		return nil, err
	}
	plain = strings.TrimSpace(plain)
	var prefix string
	if strings.HasPrefix(plain, "orbitscale_") {
		rest := strings.TrimPrefix(plain, "orbitscale_")
		idx := strings.IndexByte(rest, '_')
		if idx <= 0 {
			return nil, errors.New("legacy key must look like orbitscale_<prefix>_<secret>")
		}
		prefix = strings.ToLower(rest[:idx])
	} else if isAPIKey(plain) {
		prefix = plain[:12]
	} else {
		return nil, errors.New("key must be 64 alphanumeric characters")
	}
	if rateLimit <= 0 {
		rateLimit = 600
	}
	_, k, err := s.insertKey(ctx, "", name, prefix, plain, hashKey(secret, plain), scopes, allowedCIDRs, rateLimit)
	return k, err
}
func (s *Store) insertKey(ctx context.Context, orgID, name, prefix, plain, hash string, scopes, allowedCIDRs []string, rateLimit int) (string, *APIKey, error) {
	if scopes == nil {
		scopes = []string{}
	}
	if allowedCIDRs == nil {
		allowedCIDRs = []string{}
	}
	var id string
	var created time.Time
	err := s.Pool.QueryRow(ctx, `
		INSERT INTO api_keys (org_id, name, prefix, key_hash, scopes, allowed_cidrs, rate_limit)
		VALUES (NULLIF($1,'')::uuid,$2,$3,$4,$5,$6::cidr[],$7)
		RETURNING id, created_at`, orgID, name, prefix, hash, scopes, allowedCIDRs, rateLimit).Scan(&id, &created)
	if err != nil {
		return "", nil, err
	}
	k := &APIKey{ID: id, Name: name, Prefix: prefix, OrgID: orgID, Scopes: scopes, AllowedCIDRs: allowedCIDRs, RateLimit: rateLimit, CreatedAt: created}
	return plain, k, nil
}

// LookupKey resolves a plaintext key and updates last-used asynchronously.
func (s *Store) LookupKey(ctx context.Context, plain string) (*KeyRecord, error) {
	plain = strings.TrimSpace(plain)
	var prefix string
	if strings.HasPrefix(plain, "orbitscale_") {
		rest := strings.TrimPrefix(plain, "orbitscale_")
		idx := strings.IndexByte(rest, '_')
		if idx <= 0 {
			return nil, errors.New("invalid key format")
		}
		prefix = strings.ToLower(rest[:idx])
	} else if isAPIKey(plain) {
		prefix = plain[:12]
	} else {
		return nil, errors.New("invalid key format")
	}
	var rec KeyRecord
	var cidrs []string
	err := s.Pool.QueryRow(ctx, `
		SELECT id, name, prefix, coalesce(org_id::text,''), key_hash, scopes, allowed_cidrs::text[], rate_limit, created_at, last_used_at, revoked_at
		FROM api_keys WHERE prefix=$1`, prefix).Scan(
		&rec.ID, &rec.Name, &rec.Prefix, &rec.OrgID, &rec.Hash, &rec.Scopes, &cidrs, &rec.RateLimit,
		&rec.CreatedAt, &rec.LastUsedAt, &rec.RevokedAt)
	if err != nil {
		return nil, err
	}
	rec.AllowedCIDRs = cidrs
	secret, err := s.ServerSecret(ctx)
	if err != nil {
		return nil, err
	}
	if !hmac.Equal([]byte(rec.Hash), []byte(hashKey(secret, plain))) {
		return nil, errors.New("invalid key")
	}
	if rec.RevokedAt != nil {
		return nil, errors.New("key revoked")
	}
	_, _ = s.Pool.Exec(ctx, `UPDATE api_keys SET last_used_at=now() WHERE id=$1`, rec.ID)
	return &rec, nil
}

// ListKeys returns active and revoked API key metadata without hashes.
func (s *Store) ListKeys(ctx context.Context) ([]APIKey, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT id, name, prefix, coalesce(org_id::text,''), scopes, allowed_cidrs::text[], rate_limit, created_at, last_used_at, revoked_at
		FROM api_keys ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []APIKey
	for rows.Next() {
		var k APIKey
		if err := rows.Scan(&k.ID, &k.Name, &k.Prefix, &k.OrgID, &k.Scopes, &k.AllowedCIDRs, &k.RateLimit, &k.CreatedAt, &k.LastUsedAt, &k.RevokedAt); err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

func (s *Store) RevokeKey(ctx context.Context, idOrPrefix string) error {
	tag, err := s.Pool.Exec(ctx, `
		UPDATE api_keys SET revoked_at=now()
		WHERE revoked_at IS NULL AND (id::text=$1 OR prefix=$1)`, idOrPrefix)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return pgx.ErrNoRows
	}
	return nil
}

// KeyCount returns the number of active keys.
func (s *Store) KeyCount(ctx context.Context) (int, error) {
	var n int
	err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM api_keys WHERE revoked_at IS NULL`).Scan(&n)
	return n, err
}

// Audit appends an audit record.
func (s *Store) Audit(ctx context.Context, actor, action, target string, data map[string]any) {
	if data == nil {
		data = map[string]any{}
	}
	_, _ = s.Pool.Exec(ctx, `INSERT INTO audit_log(actor,action,target,data) VALUES ($1,$2,$3,$4)`, actor, action, target, data)
}

// AuditEntry is one audit-log row.
type AuditEntry struct {
	ID     int64          `json:"id"`
	At     time.Time      `json:"at"`
	Actor  string         `json:"actor,omitempty"`
	Action string         `json:"action"`
	Target string         `json:"target,omitempty"`
	Data   map[string]any `json:"data,omitempty"`
}

// ListAudit returns recent audit entries.
func (s *Store) ListAudit(ctx context.Context, limit int) ([]AuditEntry, error) {
	return s.ListAuditFiltered(ctx, AuditFilter{Limit: limit})
}

// AuditFilter selects audit rows for export. Zero timestamps mean unbounded.
type AuditFilter struct {
	Since  time.Time
	Until  time.Time
	Action string
	Actor  string
	Limit  int
}

// ListAuditFiltered returns audit entries matching filter in descending id
// order. Limit is bounded to keep an export from exhausting a connection.
func (s *Store) ListAuditFiltered(ctx context.Context, filter AuditFilter) ([]AuditEntry, error) {
	if filter.Limit <= 0 || filter.Limit > 100000 {
		filter.Limit = 1000
	}
	query := `SELECT id, at, actor, action, target, data FROM audit_log WHERE 1=1`
	args := make([]any, 0, 5)
	if !filter.Since.IsZero() {
		args = append(args, filter.Since)
		query += fmt.Sprintf(" AND at >= $%d", len(args))
	}
	if !filter.Until.IsZero() {
		args = append(args, filter.Until)
		query += fmt.Sprintf(" AND at <= $%d", len(args))
	}
	if strings.TrimSpace(filter.Action) != "" {
		args = append(args, strings.TrimSpace(filter.Action))
		query += fmt.Sprintf(" AND action = $%d", len(args))
	}
	if strings.TrimSpace(filter.Actor) != "" {
		args = append(args, strings.TrimSpace(filter.Actor))
		query += fmt.Sprintf(" AND actor = $%d", len(args))
	}
	args = append(args, filter.Limit)
	query += fmt.Sprintf(" ORDER BY id DESC LIMIT $%d", len(args))
	rows, err := s.Pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]AuditEntry, 0)
	for rows.Next() {
		var a AuditEntry
		var data []byte
		if err := rows.Scan(&a.ID, &a.At, &a.Actor, &a.Action, &a.Target, &data); err != nil {
			return nil, err
		}
		if len(data) > 0 {
			_ = json.Unmarshal(data, &a.Data)
		}
		out = append(out, a)
	}
	return out, rows.Err()
}
