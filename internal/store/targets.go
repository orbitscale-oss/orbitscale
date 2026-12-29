package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/orbitscale-oss/orbitscale/internal/targets"
)

// TargetSource is a CIDR, ASN, or country scope.
type TargetSource struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	Kind        string     `json:"kind"`
	Value       string     `json:"value"`
	Enabled     bool       `json:"enabled"`
	LastRefresh *time.Time `json:"last_refresh,omitempty"`
	LastError   string     `json:"last_error,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
	Prefixes    int64      `json:"prefixes,omitempty"`
}

func (s *Store) CreateTargetSource(ctx context.Context, name, kind, value string) (*TargetSource, error) {
	if kind == "" || value == "" {
		return nil, errors.New("kind and value are required")
	}
	var t TargetSource
	err := s.Pool.QueryRow(ctx, `
		INSERT INTO target_sources (name, kind, value)
		VALUES ($1,$2,$3)
		RETURNING id, name, kind, value, enabled, last_refresh, last_error, created_at`,
		name, kind, value).Scan(&t.ID, &t.Name, &t.Kind, &t.Value, &t.Enabled, &t.LastRefresh, &t.LastError, &t.CreatedAt)
	return &t, err
}

func (s *Store) ListTargetSources(ctx context.Context) ([]TargetSource, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT s.id, s.name, s.kind, s.value, s.enabled, s.last_refresh, s.last_error, s.created_at,
		       (SELECT count(*) FROM target_prefixes p WHERE p.source_id=s.id)
		FROM target_sources s ORDER BY s.created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]TargetSource, 0)
	for rows.Next() {
		var t TargetSource
		if err := rows.Scan(&t.ID, &t.Name, &t.Kind, &t.Value, &t.Enabled, &t.LastRefresh, &t.LastError, &t.CreatedAt, &t.Prefixes); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *Store) GetTargetSource(ctx context.Context, id string) (*TargetSource, error) {
	var t TargetSource
	err := s.Pool.QueryRow(ctx, `
		SELECT id, name, kind, value, enabled, last_refresh, last_error, created_at
		FROM target_sources WHERE id=$1`, id).Scan(&t.ID, &t.Name, &t.Kind, &t.Value, &t.Enabled, &t.LastRefresh, &t.LastError, &t.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &t, nil
}

func (s *Store) DeleteTargetSource(ctx context.Context, id string) error {
	tag, err := s.Pool.Exec(ctx, `DELETE FROM target_sources WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return pgx.ErrNoRows
	}
	return nil
}

// ReplaceTargetPrefixes replaces a source's prefixes atomically.
func (s *Store) ReplaceTargetPrefixes(ctx context.Context, sourceID string, prefixes []targets.Prefix, refreshErr error) error {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `DELETE FROM target_prefixes WHERE source_id=$1`, sourceID); err != nil {
		return err
	}
	if len(prefixes) > 0 {
		batch := &pgx.Batch{}
		for _, p := range prefixes {
			batch.Queue(`INSERT INTO target_prefixes (source_id, cidr, country, asn, org)
				VALUES ($1,$2::cidr,$3,$4,$5) ON CONFLICT DO NOTHING`,
				sourceID, p.CIDR, p.Country, p.ASN, p.Org)
		}
		if err := tx.SendBatch(ctx, batch).Close(); err != nil {
			return err
		}
	}
	var msg string
	if refreshErr != nil {
		msg = refreshErr.Error()
	}
	if _, err := tx.Exec(ctx, `UPDATE target_sources SET last_refresh=now(), last_error=$2 WHERE id=$1`, sourceID, msg); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *Store) SourcePrefixes(ctx context.Context, sourceID string) ([]string, error) {
	rows, err := s.Pool.Query(ctx, `SELECT cidr::text FROM target_prefixes WHERE source_id=$1 ORDER BY cidr`, sourceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// SourcePrefixesWindow returns a page of a source's prefixes for rotating
// scheduled crawls.
func (s *Store) SourcePrefixesWindow(ctx context.Context, sourceID string, offset, limit int) ([]string, error) {
	if offset < 0 {
		offset = 0
	}
	if limit <= 0 || limit > 4096 {
		limit = 256
	}
	rows, err := s.Pool.Query(ctx, `
		SELECT cidr::text FROM target_prefixes WHERE source_id=$1
		ORDER BY cidr OFFSET $2 LIMIT $3`, sourceID, offset, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// CreateExclusion adds a CIDR to the global exclusion list.
func (s *Store) CreateExclusion(ctx context.Context, cidr, reason string) error {
	_, err := s.Pool.Exec(ctx, `INSERT INTO target_exclusions (cidr, reason) VALUES ($1::cidr,$2)`, cidr, reason)
	return err
}

func (s *Store) ListExclusions(ctx context.Context) ([]map[string]any, error) {
	rows, err := s.Pool.Query(ctx, `SELECT id, cidr::text, reason, created_at FROM target_exclusions ORDER BY cidr`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]map[string]any, 0)
	for rows.Next() {
		var id, cidr, reason string
		var created time.Time
		if err := rows.Scan(&id, &cidr, &reason, &created); err != nil {
			return nil, err
		}
		out = append(out, map[string]any{"id": id, "cidr": cidr, "reason": reason, "created_at": created})
	}
	return out, rows.Err()
}

func (s *Store) DeleteExclusion(ctx context.Context, id string) error {
	_, err := s.Pool.Exec(ctx, `DELETE FROM target_exclusions WHERE id=$1`, id)
	return err
}

// LoadExclusions returns the exclusion CIDR list for scope expansion.
func (s *Store) LoadExclusions(ctx context.Context) ([]string, error) {
	rows, err := s.Pool.Query(ctx, `SELECT cidr::text FROM target_exclusions ORDER BY cidr`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// CrawlProgram is a recurring scan definition.
