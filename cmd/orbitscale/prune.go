package main

import (
	"context"
	"flag"
	"time"

	"github.com/orbitscale-oss/orbitscale/internal/config"
)

func cmdPrune(ctx context.Context, args []string) error {
	cfg := config.Load()
	fs := flag.NewFlagSet("prune", flag.ContinueOnError)
	dbURL := fs.String("database-url", cfg.DatabaseURL, "Postgres connection URL")
	services := fs.Int("services-days", cfg.RetentionDays, "delete services not seen in N days (0 = skip)")
	events := fs.Int("events-days", cfg.EventRetentionDays, "delete events older than N days (0 = skip)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	st, err := openCVEStore(ctx, *dbURL)
	if err != nil {
		return err
	}
	defer st.Close()
	now := time.Now().UTC()
	svcBefore := now.Add(-3650 * 24 * time.Hour)
	evtBefore := now.Add(-3650 * 24 * time.Hour)
	if *services > 0 {
		svcBefore = now.Add(-time.Duration(*services) * 24 * time.Hour)
	}
	if *events > 0 {
		evtBefore = now.Add(-time.Duration(*events) * 24 * time.Hour)
	}
	res, err := st.Prune(ctx, svcBefore, evtBefore)
	if err != nil {
		return err
	}
	printJSON(res)
	return nil
}
