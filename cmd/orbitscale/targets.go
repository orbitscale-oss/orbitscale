package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/orbitscale-oss/orbitscale/internal/config"
	"github.com/orbitscale-oss/orbitscale/internal/store"
	"github.com/orbitscale-oss/orbitscale/internal/targets"
)

func cmdTargets(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: orbitscale targets add|refresh|list|rm")
	}
	cfg := config.Load()
	switch args[0] {
	case "add":
		fs := flag.NewFlagSet("targets add", flag.ContinueOnError)
		dbURL := fs.String("database-url", cfg.DatabaseURL, "Postgres connection URL")
		name := fs.String("name", "", "source name")
		kind := fs.String("kind", "cidr", "cidr|asn|country")
		value := fs.String("value", "", "CIDR list, AS1234, or country code")
		refresh := fs.Bool("refresh", true, "refresh prefixes immediately")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *value == "" {
			return errors.New("--value is required")
		}
		st, err := openCVEStore(ctx, *dbURL)
		if err != nil {
			return err
		}
		defer st.Close()
		src, err := st.CreateTargetSource(ctx, *name, strings.ToLower(*kind), *value)
		if err != nil {
			return err
		}
		if *refresh {
			if err := refreshSource(ctx, st, src); err != nil {
				fmt.Fprintln(os.Stderr, "refresh:", err)
			}
		}
		printJSON(src)
		return nil
	case "refresh":
		fs := flag.NewFlagSet("targets refresh", flag.ContinueOnError)
		dbURL := fs.String("database-url", cfg.DatabaseURL, "Postgres connection URL")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		st, err := openCVEStore(ctx, *dbURL)
		if err != nil {
			return err
		}
		defer st.Close()
		var sources []store.TargetSource
		if fs.NArg() > 0 {
			src, err := st.GetTargetSource(ctx, fs.Arg(0))
			if err != nil {
				return err
			}
			sources = []store.TargetSource{*src}
		} else {
			sources, err = st.ListTargetSources(ctx)
			if err != nil {
				return err
			}
		}
		for _, src := range sources {
			if err := refreshSource(ctx, st, &src); err != nil {
				fmt.Fprintln(os.Stderr, "refresh", src.ID, src.Name, ":", err)
			} else {
				fmt.Fprintln(os.Stderr, "refreshed", src.ID, src.Name)
			}
		}
		return nil
	case "list":
		fs := flag.NewFlagSet("targets list", flag.ContinueOnError)
		dbURL := fs.String("database-url", cfg.DatabaseURL, "Postgres connection URL")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		st, err := openCVEStore(ctx, *dbURL)
		if err != nil {
			return err
		}
		defer st.Close()
		items, err := st.ListTargetSources(ctx)
		if err != nil {
			return err
		}
		printJSON(items)
		return nil
	case "rm":
		fs := flag.NewFlagSet("targets rm", flag.ContinueOnError)
		dbURL := fs.String("database-url", cfg.DatabaseURL, "Postgres connection URL")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() < 1 {
			return errors.New("usage: orbitscale targets rm ID")
		}
		st, err := openCVEStore(ctx, *dbURL)
		if err != nil {
			return err
		}
		defer st.Close()
		if err := st.DeleteTargetSource(ctx, fs.Arg(0)); err != nil {
			return err
		}
		fmt.Println("deleted", fs.Arg(0))
		return nil
	}
	return fmt.Errorf("unknown targets command %q", args[0])
}

func refreshSource(ctx context.Context, st *store.Store, src *store.TargetSource) error {
	prefixes, err := targets.Resolve(ctx, src.Kind, src.Value, src.Name)
	return st.ReplaceTargetPrefixes(ctx, src.ID, prefixes, err)
}

func cmdExclusions(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: orbitscale exclusions add|list|rm")
	}
	cfg := config.Load()
	switch args[0] {
	case "add":
		fs := flag.NewFlagSet("exclusions add", flag.ContinueOnError)
		dbURL := fs.String("database-url", cfg.DatabaseURL, "Postgres connection URL")
		cidr := fs.String("cidr", "", "CIDR to exclude")
		reason := fs.String("reason", "", "reason")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *cidr == "" {
			return errors.New("--cidr is required")
		}
		st, err := openCVEStore(ctx, *dbURL)
		if err != nil {
			return err
		}
		defer st.Close()
		if err := st.CreateExclusion(ctx, *cidr, *reason); err != nil {
			return err
		}
		fmt.Println("excluded", *cidr)
		return nil
	case "list":
		fs := flag.NewFlagSet("exclusions list", flag.ContinueOnError)
		dbURL := fs.String("database-url", cfg.DatabaseURL, "Postgres connection URL")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		st, err := openCVEStore(ctx, *dbURL)
		if err != nil {
			return err
		}
		defer st.Close()
		items, err := st.ListExclusions(ctx)
		if err != nil {
			return err
		}
		printJSON(items)
		return nil
	case "rm":
		fs := flag.NewFlagSet("exclusions rm", flag.ContinueOnError)
		dbURL := fs.String("database-url", cfg.DatabaseURL, "Postgres connection URL")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() < 1 {
			return errors.New("usage: orbitscale exclusions rm ID")
		}
		st, err := openCVEStore(ctx, *dbURL)
		if err != nil {
			return err
		}
		defer st.Close()
		if err := st.DeleteExclusion(ctx, fs.Arg(0)); err != nil {
			return err
		}
		fmt.Println("deleted", fs.Arg(0))
		return nil
	}
	return fmt.Errorf("unknown exclusions command %q", args[0])
}
