package store

import (
	"context"
	"time"
)

// PruneResult reports rows removed by retention.
type PruneResult struct {
	Services          int64 `json:"services"`
	Hosts             int64 `json:"hosts"`
	Events            int64 `json:"events"`
	WebhookDeliveries int64 `json:"webhook_deliveries"`
}

// Prune removes stale services, empty hosts, old events, and delivered webhook
// rows. It never removes scans or audit records.
func (s *Store) Prune(ctx context.Context, serviceBefore, eventBefore time.Time) (*PruneResult, error) {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	res := &PruneResult{}
	tag, err := tx.Exec(ctx, `DELETE FROM services WHERE last_seen < $1`, serviceBefore)
	if err != nil {
		return nil, err
	}
	res.Services = tag.RowsAffected()
	tag, err = tx.Exec(ctx, `
		DELETE FROM hosts h
		WHERE h.last_seen < $1
		  AND NOT EXISTS (SELECT 1 FROM services s WHERE s.host_id=h.id)`, serviceBefore)
	if err != nil {
		return nil, err
	}
	res.Hosts = tag.RowsAffected()
	tag, err = tx.Exec(ctx, `DELETE FROM webhook_deliveries WHERE status='delivered' AND delivered_at < $1`, eventBefore)
	if err != nil {
		return nil, err
	}
	res.WebhookDeliveries = tag.RowsAffected()
	tag, err = tx.Exec(ctx, `DELETE FROM events WHERE at < $1`, eventBefore)
	if err != nil {
		return nil, err
	}
	res.Events = tag.RowsAffected()

	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return res, nil
}
