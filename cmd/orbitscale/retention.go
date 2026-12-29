package main

import (
	"context"
	"log/slog"
	"time"

	"github.com/orbitscale-oss/orbitscale/internal/config"
	"github.com/orbitscale-oss/orbitscale/internal/store"
)

func retentionLoop(ctx context.Context, st *store.Store, cfg config.Config, log *slog.Logger) {
	run := func() {
		now := time.Now().UTC()
		svcBefore := now.Add(-time.Duration(cfg.RetentionDays) * 24 * time.Hour)
		evtBefore := now.Add(-time.Duration(cfg.EventRetentionDays) * 24 * time.Hour)
		if cfg.RetentionDays <= 0 {
			svcBefore = now.Add(-3650 * 24 * time.Hour)
		}
		if cfg.EventRetentionDays <= 0 {
			evtBefore = now.Add(-3650 * 24 * time.Hour)
		}
		res, err := st.Prune(ctx, svcBefore, evtBefore)
		if err != nil {
			log.Warn("retention prune failed", "error", err)
			return
		}
		log.Info("retention prune complete", "services", res.Services, "hosts", res.Hosts, "events", res.Events)
	}
	run()
	t := time.NewTicker(24 * time.Hour)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			run()
		}
	}
}
