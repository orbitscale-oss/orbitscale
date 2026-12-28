package store

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// WaitlistSignup is one email captured from the public landing page.
type WaitlistSignup struct {
	ID        string    `json:"id"`
	Email     string    `json:"email"`
	Source    string    `json:"source"`
	CreatedAt time.Time `json:"created_at"`
}

// AddWaitlistSignup inserts an email once. It returns created=false when the
// address was already on the list.
func (s *Store) AddWaitlistSignup(ctx context.Context, email, source string) (WaitlistSignup, bool, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	if source == "" {
		source = "landing"
	}
	var out WaitlistSignup
	err := s.Pool.QueryRow(ctx, `
		INSERT INTO waitlist_signups (email, source)
		VALUES ($1, $2)
		ON CONFLICT DO NOTHING
		RETURNING id::text, email, source, created_at`, email, source).Scan(
		&out.ID, &out.Email, &out.Source, &out.CreatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return WaitlistSignup{Email: email, Source: source}, false, nil
	}
	if err != nil {
		return WaitlistSignup{}, false, err
	}
	return out, true, nil
}

// ListWaitlistSignups returns recent signups plus the total count.
func (s *Store) ListWaitlistSignups(ctx context.Context, limit int) ([]WaitlistSignup, int, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	var total int
	if err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM waitlist_signups`).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.Pool.Query(ctx, `
		SELECT id::text, email, source, created_at
		FROM waitlist_signups
		ORDER BY created_at DESC
		LIMIT $1`, limit)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := make([]WaitlistSignup, 0, limit)
	for rows.Next() {
		var item WaitlistSignup
		if err := rows.Scan(&item.ID, &item.Email, &item.Source, &item.CreatedAt); err != nil {
			return nil, 0, err
		}
		out = append(out, item)
	}
	return out, total, rows.Err()
}
