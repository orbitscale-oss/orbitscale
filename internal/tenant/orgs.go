package tenant

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"unicode"

	"github.com/jackc/pgx/v5"
)

// CreateOrg creates a workspace.
func (s *Service) CreateOrg(ctx context.Context, name, slug string) (*Org, error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 120 {
		return nil, ErrInvalid
	}
	now := s.Now()
	tx, err := s.st.Pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	base := slugify(slug)
	if base == "" {
		base = slugify(name)
	}
	if base == "" {
		base = "workspace"
	}
	if len(base) > 48 {
		base = strings.Trim(base[:48], "-")
	}
	slugValue, err := uniqueSlugTx(ctx, tx, base)
	if err != nil {
		return nil, err
	}
	var id string
	if err := tx.QueryRow(ctx, `
		INSERT INTO orgs (name, slug, created_at, updated_at)
		VALUES ($1,$2,$3,$3) RETURNING id`, name, slugValue, now).Scan(&id); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return s.GetOrg(ctx, id)
}

func uniqueSlugTx(ctx context.Context, tx pgx.Tx, base string) (string, error) {
	for i := 1; i <= 50; i++ {
		candidate := base
		if i > 1 {
			candidate = fmt.Sprintf("%s-%d", base, i)
		}
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM orgs WHERE slug=$1)`, candidate).Scan(&exists); err != nil {
			return "", err
		}
		if !exists {
			return candidate, nil
		}
	}
	suffix, err := newToken(4)
	if err != nil {
		return "", err
	}
	return strings.ToLower(base + "-" + strings.ReplaceAll(suffix, "_", "x")), nil
}

func slugify(raw string) string {
	raw = strings.ToLower(strings.TrimSpace(raw))
	var b strings.Builder
	lastDash := false
	for _, r := range raw {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
			lastDash = false
		case unicode.IsSpace(r) || r == '-' || r == '_' || r == '.' || r == '/':
			if b.Len() > 0 && !lastDash {
				b.WriteByte('-')
				lastDash = true
			}
		}
	}
	return strings.Trim(b.String(), "-")
}

// GetOrg loads a workspace by UUID or slug.
func (s *Service) GetOrg(ctx context.Context, idOrSlug string) (*Org, error) {
	idOrSlug = strings.TrimSpace(idOrSlug)
	if idOrSlug == "" {
		return nil, ErrNotFound
	}
	return scanOrg(s.st.Pool.QueryRow(ctx, `
		SELECT id, name, slug, settings, created_at, updated_at
		FROM orgs WHERE id::text=$1 OR slug=$1`, idOrSlug))
}

// ListAllOrgs lists workspaces.
func (s *Service) ListAllOrgs(ctx context.Context, limit int) ([]Org, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.st.Pool.Query(ctx, `
		SELECT id, name, slug, settings, created_at, updated_at
		FROM orgs ORDER BY created_at DESC, id LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Org, 0)
	for rows.Next() {
		o, err := scanOrgRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *o)
	}
	return out, rows.Err()
}

type orgRow interface {
	Scan(dest ...any) error
}

func scanOrg(row orgRow) (*Org, error) {
	o, err := scanOrgRow(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return o, err
}

func scanOrgRow(row orgRow) (*Org, error) {
	var o Org
	if err := row.Scan(&o.ID, &o.Name, &o.Slug, &o.Settings, &o.CreatedAt, &o.UpdatedAt); err != nil {
		return nil, err
	}
	return &o, nil
}

func nullString(s string) any {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	return s
}
