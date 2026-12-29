package main

import (
	"context"
	"errors"
	"flag"
	"os"

	"github.com/orbitscale-oss/orbitscale/internal/client"
	"github.com/orbitscale-oss/orbitscale/internal/config"
)

func cmdAgents(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] != "list" {
		return errors.New("usage: orbitscale agents list")
	}
	cfg := config.Load()
	fs := flag.NewFlagSet("agents list", flag.ContinueOnError)
	serverURL := fs.String("server", cfg.AgentServer, "Orbitscale server URL")
	key := fs.String("key", cfg.AgentKey, "API key with agent scope")
	limit := fs.Int("limit", 50, "max agents")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *key == "" {
		*key = os.Getenv("ORBITSCALE_API_KEY")
	}
	agents, err := client.New(*serverURL, *key).Agents(ctx, *limit)
	if err != nil {
		return err
	}
	printJSON(agents)
	return nil
}
