package tenant

import (
	"context"
	"log/slog"
	"time"

	"github.com/orbitscale-oss/orbitscale/internal/config"
	"github.com/orbitscale-oss/orbitscale/internal/store"
)

// ReverifyDue rechecks verified domain proofs that are close to expiry.
func (s *Service) ReverifyDue(ctx context.Context, window time.Duration, limit int) (checked, succeeded int, err error) {
	scopes, err := s.DueScopes(ctx, window, limit)
	if err != nil {
		return 0, 0, err
	}
	for _, sc := range scopes {
		_, v, verifyErr := s.VerifyScope(ctx, sc.OrgID, sc.ID, Actor{System: true}, VerifyAuto, "")
		checked++
		if verifyErr == nil && v != nil && v.Status == "success" {
			succeeded++
			continue
		}
		s.log.Warn("domain proof reverify failed", "scope_id", sc.ID, "org_id", sc.OrgID, "domain", sc.Value, "error", verifyErr)
	}
	return checked, succeeded, nil
}

// ReverifyLoop periodically expires stale proofs and rechecks domains before
// expiry.
func ReverifyLoop(ctx context.Context, st *store.Store, cfg config.Config, log *slog.Logger) {
	interval := cfg.ProofReverifyInterval
	if interval <= 0 {
		return
	}
	window := cfg.ProofReverifyWindow
	if window <= 0 {
		window = 7 * 24 * time.Hour
	}
	svc := New(st, cfg, log)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	// Do not hammer DNS on startup; give operators time to configure the
	// deployment and let the first interval elapse.
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if n, err := svc.ExpireScopes(ctx); err != nil {
				log.Warn("scope expiry failed", "error", err)
			} else if n > 0 {
				log.Info("expired scopes", "count", n)
			}
			checked, ok, err := svc.ReverifyDue(ctx, window, 50)
			if err != nil {
				log.Warn("scope reverify sweep failed", "error", err)
			} else if checked > 0 {
				log.Info("scope reverify sweep", "checked", checked, "succeeded", ok)
			}
		}
	}
}
