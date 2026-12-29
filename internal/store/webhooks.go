package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/orbitscale-oss/orbitscale/internal/model"
)

// Webhook is a signed event subscription.
type Webhook struct {
	ID            string     `json:"id"`
	Name          string     `json:"name"`
	URL           string     `json:"url"`
	Secret        string     `json:"-"`
	Events        []string   `json:"events"`
	Active        bool       `json:"active"`
	CreatedAt     time.Time  `json:"created_at"`
	LastSuccessAt *time.Time `json:"last_success_at,omitempty"`
	LastError     string     `json:"last_error,omitempty"`
	FailureCount  int        `json:"failure_count"`
}

// Delivery is one queued webhook event.
type Delivery struct {
	ID        int64
	WebhookID string
	URL       string
	Secret    string
	Attempts  int
	Event     model.Change
}

func (s *Store) CreateWebhook(ctx context.Context, name, rawurl, secret string, events []string) (*Webhook, error) {
	if rawurl == "" {
		return nil, errors.New("webhook url is required")
	}
	if len(events) == 0 {
		events = []string{"*"}
	}
	var w Webhook
	err := s.Pool.QueryRow(ctx, `
		INSERT INTO webhooks (name, url, secret, events)
		VALUES ($1,$2,$3,$4)
		RETURNING id, name, url, events, active, created_at, last_success_at, last_error, failure_count`,
		name, rawurl, secret, events).Scan(&w.ID, &w.Name, &w.URL, &w.Events, &w.Active, &w.CreatedAt, &w.LastSuccessAt, &w.LastError, &w.FailureCount)
	if err != nil {
		return nil, err
	}
	w.Secret = secret
	return &w, nil
}

func (s *Store) ListWebhooks(ctx context.Context) ([]Webhook, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT id, name, url, events, active, created_at, last_success_at, last_error, failure_count
		FROM webhooks ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Webhook, 0)
	for rows.Next() {
		var w Webhook
		if err := rows.Scan(&w.ID, &w.Name, &w.URL, &w.Events, &w.Active, &w.CreatedAt, &w.LastSuccessAt, &w.LastError, &w.FailureCount); err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

func (s *Store) DeleteWebhook(ctx context.Context, id string) error {
	tag, err := s.Pool.Exec(ctx, `DELETE FROM webhooks WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return errors.New("webhook not found")
	}
	return nil
}

// ClaimWebhookDeliveries reserves due deliveries for the worker.
func (s *Store) ClaimWebhookDeliveries(ctx context.Context, limit int) ([]Delivery, error) {
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	rows, err := s.Pool.Query(ctx, `
		WITH due AS (
			SELECT id FROM webhook_deliveries
			WHERE status='pending' AND next_attempt_at <= now()
			ORDER BY id LIMIT $1
			FOR UPDATE SKIP LOCKED
		)
		UPDATE webhook_deliveries d
		SET attempts=d.attempts+1, next_attempt_at=now() + interval '2 minutes'
		FROM due, webhooks w, events e
		WHERE d.id=due.id AND w.id=d.webhook_id AND e.id=d.event_id
		RETURNING d.id, w.id, w.url, w.secret, d.attempts, e.id, e.at, e.type,
		          coalesce(host(e.ip),''), coalesce(e.port,0), coalesce(e.scan_id::text,''), e.data`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Delivery
	for rows.Next() {
		var d Delivery
		var data []byte
		if err := rows.Scan(&d.ID, &d.WebhookID, &d.URL, &d.Secret, &d.Attempts,
			&d.Event.ID, &d.Event.At, &d.Event.Type, &d.Event.IP, &d.Event.Port, &d.Event.ScanID, &data); err != nil {
			return nil, err
		}
		if len(data) > 0 {
			_ = json.Unmarshal(data, &d.Event.Data)
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// FinishWebhookDelivery records success or schedules a retry.
func (s *Store) FinishWebhookDelivery(ctx context.Context, d Delivery, err error) error {
	if err == nil {
		_, e := s.Pool.Exec(ctx, `UPDATE webhook_deliveries SET status='delivered', delivered_at=now(), last_error='' WHERE id=$1`, d.ID)
		if e != nil {
			return e
		}
		_, e = s.Pool.Exec(ctx, `UPDATE webhooks SET last_success_at=now(), last_error='', failure_count=0 WHERE id=$1`, d.WebhookID)
		return e
	}
	status := "pending"
	if d.Attempts >= 8 {
		status = "failed"
	}
	_, e := s.Pool.Exec(ctx, `
		UPDATE webhook_deliveries SET status=$2, last_error=$3,
			next_attempt_at = CASE WHEN $2='pending'
				THEN now() + make_interval(secs => LEAST(3600, 5 * power(2, LEAST($4, 10)))::int)
				ELSE next_attempt_at END
		WHERE id=$1`, d.ID, status, err.Error(), d.Attempts)
	if e != nil {
		return e
	}
	_, e = s.Pool.Exec(ctx, `UPDATE webhooks SET last_error=$2, failure_count=failure_count+1 WHERE id=$1`, d.WebhookID, err.Error())
	return e
}
