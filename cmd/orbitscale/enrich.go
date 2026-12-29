package main

import (
	"context"
	"errors"
	"flag"
	"os"

	"github.com/orbitscale-oss/orbitscale/internal/client"
	"github.com/orbitscale-oss/orbitscale/internal/config"
)

func cmdEnrich(ctx context.Context, args []string) error {
	cfg := config.Load()
	fs := flag.NewFlagSet("enrich", flag.ContinueOnError)
	serverURL := fs.String("server", cfg.AgentServer, "Orbitscale server URL")
	key := fs.String("key", cfg.AgentKey, "API key")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return errors.New("usage: orbitscale enrich IP")
	}
	if *key == "" {
		*key = os.Getenv("ORBITSCALE_API_KEY")
	}
	v, err := client.New(*serverURL, *key).Enrich(ctx, fs.Arg(0))
	if err != nil {
		return err
	}
	printJSON(v)
	return nil
}
