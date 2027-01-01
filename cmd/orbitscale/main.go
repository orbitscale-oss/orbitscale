// Command orbitscale is the single binary for the API server, scanning agents, CLI,
// and MCP bridge.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/orbitscale-oss/orbitscale/internal/agent"
	"github.com/orbitscale-oss/orbitscale/internal/api"
	"github.com/orbitscale-oss/orbitscale/internal/artex"
	"github.com/orbitscale-oss/orbitscale/internal/artexsync"
	"github.com/orbitscale-oss/orbitscale/internal/buildinfo"
	"github.com/orbitscale-oss/orbitscale/internal/cairn"
	"github.com/orbitscale-oss/orbitscale/internal/cairnsync"
	"github.com/orbitscale-oss/orbitscale/internal/client"
	"github.com/orbitscale-oss/orbitscale/internal/config"
	"github.com/orbitscale-oss/orbitscale/internal/deepaudit"
	"github.com/orbitscale-oss/orbitscale/internal/deepsec"
	"github.com/orbitscale-oss/orbitscale/internal/egress"
	"github.com/orbitscale-oss/orbitscale/internal/ingest"
	"github.com/orbitscale-oss/orbitscale/internal/intel"
	"github.com/orbitscale-oss/orbitscale/internal/mcpserver"
	"github.com/orbitscale-oss/orbitscale/internal/metis"
	"github.com/orbitscale-oss/orbitscale/internal/model"
	"github.com/orbitscale-oss/orbitscale/internal/orbverify"
	"github.com/orbitscale-oss/orbitscale/internal/pentagi"
	"github.com/orbitscale-oss/orbitscale/internal/pentagisync"
	"github.com/orbitscale-oss/orbitscale/internal/safehttp"
	"github.com/orbitscale-oss/orbitscale/internal/scan"
	"github.com/orbitscale-oss/orbitscale/internal/scope"
	"github.com/orbitscale-oss/orbitscale/internal/shannon"
	"github.com/orbitscale-oss/orbitscale/internal/shannonsync"
	"github.com/orbitscale-oss/orbitscale/internal/store"
	"github.com/orbitscale-oss/orbitscale/internal/strix"
	"github.com/orbitscale-oss/orbitscale/internal/strixsync"
	"github.com/orbitscale-oss/orbitscale/internal/tenant"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := runContext(ctx, os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "orbitscale:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	return runContext(context.Background(), args)
}

func runContext(ctx context.Context, args []string) error {
	if len(args) == 0 {
		usage()
		return nil
	}
	switch args[0] {
	case "server":
		return cmdServer(ctx, args[1:])
	case "agent":
		return cmdAgent(ctx, args[1:])
	case "agents":
		return cmdAgents(ctx, args[1:])
	case "scan":
		return cmdScan(ctx, args[1:])
	case "probe":
		return cmdProbe(ctx, args[1:])
	case "validate":
		return cmdValidate(ctx, args[1:])
	case "search":
		return cmdSearch(ctx, args[1:])
	case "host":
		return cmdHost(ctx, args[1:])
	case "enrich":
		return cmdEnrich(ctx, args[1:])
	case "facets":
		return cmdFacets(ctx, args[1:])
	case "stats":
		return cmdStats(ctx, args[1:])
	case "changes":
		return cmdChanges(ctx, args[1:])
	case "ingest":
		return cmdIngest(ctx, args[1:])
	case "targets":
		return cmdTargets(ctx, args[1:])
	case "exclusions":
		return cmdExclusions(ctx, args[1:])
	case "prune":
		return cmdPrune(ctx, args[1:])
	case "cves":
		return cmdCVEs(ctx, args[1:])
	case "keys":
		return cmdKeys(ctx, args[1:])
	case "migrate", "init":
		return cmdMigrate(ctx, args[1:], args[0] == "init")
	case "mcp":
		return cmdMCP(ctx, args[1:])
	case "framework-proxy":
		return cmdFrameworkProxy(ctx, args[1:])
	case "version", "--version", "-v":
		fmt.Printf("orbitscale %s (%s)\n", buildinfo.Version, buildinfo.Commit)
		return nil
	case "help", "--help", "-h":
		usage()
		return nil
	default:
		return fmt.Errorf("unknown command %q (try: orbitscale help)", args[0])
	}
}

func usage() {
	fmt.Print(`orbitscale - agent-native reconnaissance search

Usage:
  orbitscale server [flags]             run the API and MCP endpoint
  orbitscale agent [flags]              run a scanning worker
  orbitscale agents list [flags]        list registered agents and egress IDs
  orbitscale scan [flags]               create a scan and optionally run it locally
  orbitscale probe [flags]              scan targets locally, print JSON, no database
  orbitscale validate [flags]           dry-run plan for an authorized validation framework
  orbitscale search [flags]             query a Orbitscale server
  orbitscale host [flags] IP            fetch one host
  orbitscale enrich [flags] IP          compact host view for FailFast/decision systems
  orbitscale facets [flags]             aggregate a field
  orbitscale stats [flags]              inventory totals
  orbitscale changes [flags]            read the change feed
  orbitscale ingest [flags] FILE        import Nmap XML or JSONL
  orbitscale targets add|refresh|list|rm     manage CIDR/ASN/country sources
  orbitscale exclusions add|list|rm          manage global scan exclusions
  orbitscale prune [flags]                   retention cleanup
  orbitscale cves sync|import|rematch   sync CVE/KEV/EPSS feeds and match inventory
  orbitscale cves backfill [flags]      resumable NVD publication backfill (max 120d chunks)
  orbitscale cves coverage [flags]      verify loaded CVE publication years
  orbitscale cves list|get|stats        inspect the CVE catalog and exposure
  orbitscale keys create|list|revoke    manage API keys (direct database access)
  orbitscale migrate [flags]            apply migrations
  orbitscale init [flags]               create the database and apply migrations
  orbitscale mcp [flags]                MCP over stdio (proxies to a server)
  orbitscale framework-proxy [flags]    sanitizer egress proxy for framework target traffic
  orbitscale version

Environment:
  ORBITSCALE_DATABASE_URL, ORBITSCALE_ADDR, ORBITSCALE_BOOTSTRAP_KEY,
  ORBITSCALE_ALLOW_PUBLIC_SCANNING, ORBITSCALE_MAX_SCAN_HOSTS,
  ORBITSCALE_AGENT_SERVER, ORBITSCALE_AGENT_KEY, ORBITSCALE_AGENT_ID

Run "orbitscale <command> -h" for command flags.
`)
}

func logLevel(s string) slog.Level {
	switch strings.ToLower(s) {
	case "debug":
		return slog.LevelDebug
	case "warn", "warning":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	}
	return slog.LevelInfo
}

func setupLog(level string) *slog.Logger {
	l := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: logLevel(level)}))
	slog.SetDefault(l)
	return l
}

func cmdServer(ctx context.Context, args []string) error {
	cfg := config.Load()
	fs := flag.NewFlagSet("server", flag.ContinueOnError)
	addr := fs.String("addr", cfg.Addr, "listen address")
	dbURL := fs.String("database-url", cfg.DatabaseURL, "Postgres connection URL")
	allowPublic := fs.Bool("allow-public", cfg.AllowPublicScanning, "allow public IP scans (explicit opt-in)")
	maxHosts := fs.Int("max-scan-hosts", cfg.MaxScanHosts, "maximum hosts per scan")
	noMigrate := fs.Bool("no-migrate", false, "do not apply migrations at startup")
	logLevelFlag := fs.String("log-level", cfg.LogLevel, "debug|info|warn|error")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg.Addr = *addr
	cfg.DatabaseURL = *dbURL
	cfg.AllowPublicScanning = *allowPublic
	cfg.MaxScanHosts = *maxHosts
	log := setupLog(*logLevelFlag)

	st, err := store.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer st.Close()
	if !*noMigrate {
		if err := st.Migrate(ctx); err != nil {
			return fmt.Errorf("migrate: %w", err)
		}
	}
	if err := st.FailInterruptedRuns(ctx); err != nil {
		log.Warn("failed to mark interrupted runs", "error", err)
	}
	if _, err := st.ServerSecret(ctx); err != nil {
		return fmt.Errorf("server secret: %w", err)
	}
	if err := bootstrapKey(ctx, st, cfg, log); err != nil {
		return err
	}

	if cfg.CVESync {
		go cveSyncLoop(ctx, st, cfg, log)
	}
	// Seed the intel feed registry even if the background fetcher is disabled.
	if err := st.EnsureIntelSources(ctx, intel.DefaultSources()); err != nil {
		log.Warn("intel source registry init failed", "error", err)
	}
	var intelRunner *intel.Syncer
	if cfg.IntelSync {
		fetcher := intel.NewFetcher(safehttp.New(safehttp.Options{
			Timeout: 45 * time.Second, AllowPrivate: cfg.AllowPrivateOutbound,
		}))
		fetcher.GitHubToken = cfg.IntelGitHubToken
		fetcher.PacketStormSecret = cfg.IntelPacketStormSecret
		if cfg.IntelPacketStormSecret != "" {
			if err := st.SetIntelSourceEnabled(ctx, "packetstorm", true); err != nil {
				log.Warn("packetstorm source could not be enabled", "error", err)
			}
		}
		intelRunner = intel.NewSyncer(st, fetcher, intel.SyncOptions{
			Interval: cfg.IntelSyncInterval, BackfillMonths: cfg.IntelBackfillMonths,
			MaxItems: cfg.IntelMaxItems,
		}, log)
		go intelRunner.Run(ctx)
	}
	go webhookLoop(ctx, st, log, cfg.AllowPrivateOutbound)
	go tenant.ReverifyLoop(ctx, st, cfg, log)
	if cfg.RetentionDays > 0 || cfg.EventRetentionDays > 0 {
		go retentionLoop(ctx, st, cfg, log)
	}

	// Background lease reaper and scan finalizer.
	go func() {
		t := time.NewTicker(15 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if err := st.RequeueExpired(ctx); err != nil {
					log.Warn("lease reaper failed", "error", err)
				}
			}
		}
	}()

	apiServer := api.New(st, cfg, log)
	if intelRunner != nil {
		apiServer.SetIntelSyncer(intelRunner)
	}
	orbverifyCfg := orbverify.ConfigFromEnv()
	orbverifyCfg.DisableNoiseFilter = !cfg.FrameworkNoiseFilter
	apiServer.SetOrbverify(orbverify.New(orbverifyCfg, st, log))
	apiServer.SetMetis(metis.New(metis.Config{
		Binary: cfg.MetisBinary, Venv: cfg.MetisVenv,
		Container: cfg.MetisContainer, ContainerBinary: cfg.MetisContainerBinary,
		RepoRoot: cfg.MetisRepoRoot, WorkspaceRoot: cfg.MetisWorkspaceRoot,
		Model: cfg.MetisModel, BaseURL: cfg.MetisBaseURL, APIKey: cfg.MetisAPIKey,
		EmbeddingModel: cfg.MetisEmbeddingModel, EmbeddingBaseURL: cfg.MetisEmbeddingBaseURL,
		Backend: cfg.MetisBackend, ChromaDir: cfg.MetisChromaDir,
		Checkpoints: cfg.MetisCheckpoints, Timeout: cfg.MetisTimeout,
		Concurrency: cfg.MetisConcurrency, MaxWorkers: cfg.MetisMaxWorkers,
		MaxTokenLength: cfg.MetisMaxTokenLength,
		MaxActiveNodes: cfg.MetisMaxActiveNodes, MaxConcurrentExecutions: cfg.MetisMaxConcurrentExecutions,
		ReviewCodeIncludePaths: cfg.MetisReviewIncludePaths,
		ReviewCodeExcludePaths: cfg.MetisReviewExcludePaths,
		Formats:                cfg.MetisFormats, LogLevel: cfg.MetisLogLevel,
	}))
	log.Info("Metis code-review connector registered", "metis_binary", cfg.MetisBinary)
	runStaggered := func(delay time.Duration, fn func(context.Context)) {
		go func() {
			if delay > 0 {
				t := time.NewTimer(delay)
				defer t.Stop()
				select {
				case <-ctx.Done():
					return
				case <-t.C:
				}
			}
			fn(ctx)
		}()
	}
	if strings.TrimSpace(cfg.CairnURL) != "" {
		cairnClient := cairn.New(cairn.Config{
			BaseURL: cfg.CairnURL, Token: cfg.CairnToken,
			Timeout: cfg.CairnTimeout, DispatchProfile: cfg.CairnDispatchProfile,
		})
		cairnSyncer := &cairnsync.Syncer{Client: cairnClient, Store: st, Log: log}
		apiServer.SetCairn(cairnClient, cairnSyncer)
		runStaggered(2*time.Second, func(c context.Context) { cairnSyncer.Run(c, cfg.CairnSyncInterval) })
		log.Info("Cairn connector enabled", "dispatch_profile_configured", strings.TrimSpace(cfg.CairnDispatchProfile) != "")
	}
	if strings.TrimSpace(cfg.ArtexURL) != "" {
		artexClient := artex.New(artex.Config{
			BaseURL: cfg.ArtexURL, Token: cfg.ArtexToken,
			Username: cfg.ArtexUsername, Password: cfg.ArtexPassword,
		})
		artexSyncer := &artexsync.Syncer{Client: artexClient, Store: st, Log: log}
		apiServer.SetArtex(artexClient, artexSyncer)
		runStaggered(6*time.Second, func(c context.Context) { artexSyncer.Run(c, cfg.ArtexSyncInterval) })
		log.Info("ARTEX connector enabled", "url", cfg.ArtexURL)
	}
	if strings.TrimSpace(cfg.PentagiURL) != "" {
		pentagiClient := pentagi.New(pentagi.Config{
			BaseURL: cfg.PentagiURL, Token: cfg.PentagiToken,
			Username: cfg.PentagiUsername, Password: cfg.PentagiPassword,
			Timeout: cfg.PentagiTimeout, TLSInsecure: cfg.PentagiTLSInsecure,
		})
		pentagiSyncer := &pentagisync.Syncer{Client: pentagiClient, Store: st, Log: log}
		apiServer.SetPentagi(pentagiClient, pentagiSyncer, cfg.PentagiProvider, cfg.PentagiModel, cfg.PentagiFallbackModel)
		runStaggered(10*time.Second, func(c context.Context) { pentagiSyncer.Run(c, cfg.PentagiSyncInterval) })
		log.Info("PentAGI connector enabled", "provider", cfg.PentagiProvider)
	}
	if strings.TrimSpace(cfg.StrixURL) != "" {
		strixClient := strix.New(strix.Config{
			BaseURL: cfg.StrixURL, Token: cfg.StrixToken,
			Username: cfg.StrixUsername, Password: cfg.StrixPassword,
		})
		strixSyncer := &strixsync.Syncer{Client: strixClient, Store: st, Log: log}
		apiServer.SetStrix(strixClient, strixSyncer)
		runStaggered(14*time.Second, func(c context.Context) { strixSyncer.Run(c, cfg.StrixSyncInterval) })
		log.Info("Strix connector enabled")
	}
	if strings.TrimSpace(cfg.ShannonWorkspaceRoot) != "" && strings.TrimSpace(cfg.ShannonRepoRoot) != "" {
		shannonClient := shannon.New(shannon.Config{
			WorkspaceRoot: cfg.ShannonWorkspaceRoot, RepoRoot: cfg.ShannonRepoRoot,
			ComposeFile: cfg.ShannonComposeFile, Network: cfg.ShannonNetwork,
			TemporalContainer: cfg.ShannonTemporalName, TemporalImage: cfg.ShannonTemporalImage,
			Image: cfg.ShannonImage, BaseURL: cfg.ShannonBaseURL, Model: cfg.ShannonModel,
			FallbackModel: cfg.ShannonFallbackModel, APIKey: cfg.ShannonAPIKey,
			HostOverrides:    cfg.ShannonHostOverrides,
			CommandTimeout:   cfg.ShannonCommandTimeout,
			FrameworkProxy:   cfg.FrameworkProxyURL,
			FrameworkProxyCA: cfg.FrameworkProxyCA,
		})
		shannonSyncer := &shannonsync.Syncer{Client: shannonClient, Store: st, Log: log}
		apiServer.SetShannon(shannonClient, shannonSyncer)
		go func() {
			initCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
			defer cancel()
			if err := shannonClient.EnsureInfrastructure(initCtx); err != nil {
				log.Warn("Shannon infrastructure is not ready", "error", err)
			}
		}()
		runStaggered(18*time.Second, func(c context.Context) { shannonSyncer.Run(c, cfg.ShannonSyncInterval) })
		log.Info("Shannon connector enabled", "image", cfg.ShannonImage, "model", cfg.ShannonModel)
	}
	if strings.TrimSpace(cfg.DeepsecBinary) != "" && strings.TrimSpace(cfg.DeepsecRepoRoot) != "" && strings.TrimSpace(cfg.DeepsecWorkspaceRoot) != "" {
		deepsecClient := deepsec.New(deepsec.Config{
			Binary: cfg.DeepsecBinary, RepoRoot: cfg.DeepsecRepoRoot,
			WorkspaceRoot: cfg.DeepsecWorkspaceRoot, PiAgentDir: cfg.DeepsecPiAgentDir,
			NodeModules: cfg.DeepsecNodeModules,
			BaseURL:     cfg.DeepsecBaseURL, Model: cfg.DeepsecModel, APIKey: cfg.DeepsecAPIKey,
			ThinkingLevel: cfg.DeepsecThinkingLevel, Concurrency: cfg.DeepsecConcurrency,
		})
		apiServer.SetDeepsec(deepsecClient)
		log.Info("DeepSec code-scanning connector enabled", "model", cfg.DeepsecModel)
	}
	if strings.TrimSpace(cfg.DeepauditURL) != "" {
		deepauditClient := deepaudit.New(deepaudit.Config{
			BaseURL: cfg.DeepauditURL, Email: cfg.DeepauditEmail,
			Password: cfg.DeepauditPassword, Token: cfg.DeepauditToken,
			RepoRoot: cfg.DeepauditRepoRoot, WorkspaceRoot: cfg.DeepauditWorkspaceRoot,
			ZipStagingRoot: cfg.DeepauditZipStagingRoot, Model: cfg.DeepauditModel,
			LLMBaseURL: cfg.DeepauditLLMBaseURL, Timeout: cfg.DeepauditTimeout,
		})
		deepauditSyncer := &deepaudit.Syncer{Client: deepauditClient, Store: st, Log: log}
		apiServer.SetDeepaudit(deepauditClient, deepauditSyncer)
		runStaggered(22*time.Second, func(c context.Context) { deepauditSyncer.Run(c, cfg.DeepauditSyncInterval) })
		log.Info("DeepAudit code-audit connector enabled", "url", cfg.DeepauditURL, "model", cfg.DeepauditModel)
	}
	handler := apiServer.Handler()
	srv := &http.Server{
		Addr:              cfg.Addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       cfg.ReadTimeout,
		WriteTimeout:      cfg.WriteTimeout,
		IdleTimeout:       cfg.IdleTimeout,
		MaxHeaderBytes:    cfg.MaxHeaderBytes,
	}
	errCh := make(chan error, 1)
	go func() {
		log.Info("orbitscale server listening", "addr", cfg.Addr, "version", buildinfo.Version, "allow_public_scanning", cfg.AllowPublicScanning)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()
	select {
	case err := <-errCh:
		apiServer.SetReady(false)
		telemetryCtx, telemetryCancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		apiServer.Close(telemetryCtx)
		telemetryCancel()
		return err
	case <-ctx.Done():
	}
	log.Info("draining orbitscale server", "timeout", cfg.ShutdownTimeout)
	apiServer.SetReady(false)
	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cfg.ShutdownTimeout)
	defer cancel()
	shutdownErr := srv.Shutdown(shutdownCtx)
	telemetryCtx, telemetryCancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	apiServer.Close(telemetryCtx)
	telemetryCancel()
	return shutdownErr
}

func bootstrapKey(ctx context.Context, st *store.Store, cfg config.Config, log *slog.Logger) error {
	n, err := st.KeyCount(ctx)
	if err != nil {
		return fmt.Errorf("count keys: %w", err)
	}
	if n > 0 {
		return nil
	}
	var plain string
	var key *store.APIKey
	fromEnv := false
	if cfg.BootstrapKey != "" {
		plain = strings.TrimSpace(cfg.BootstrapKey)
		fromEnv = plain != ""
	}
	if plain != "" {
		key, err = st.CreateKeyWithValue(ctx, "bootstrap", plain, store.AllScopes, nil, 6000)
		if err != nil {
			log.Warn("bootstrap key was not created; generating a new key", "error", err)
			plain = ""
			fromEnv = false
		}
	}
	if plain == "" {
		plain, key, err = st.CreateKey(ctx, "bootstrap", store.AllScopes, nil, 6000)
		if err != nil {
			return fmt.Errorf("create bootstrap key: %w", err)
		}
	}
	if fromEnv {
		log.Info("bootstrap API key created from ORBITSCALE_BOOTSTRAP_KEY (not printed to logs)", "key_id", key.ID)
		return nil
	}
	fmt.Fprintf(os.Stderr, `
============================================================
 Orbitscale bootstrap API key (shown once, store it securely)
 %s
 id: %s   scopes: %s
============================================================
`, plain, key.ID, strings.Join(key.Scopes, ","))
	log.Info("bootstrap API key created", "key_id", key.ID)
	return nil
}

func cmdMigrate(ctx context.Context, args []string, create bool) error {
	cfg := config.Load()
	fs := flag.NewFlagSet("migrate", flag.ContinueOnError)
	dbURL := fs.String("database-url", cfg.DatabaseURL, "Postgres connection URL")
	if err := fs.Parse(args); err != nil {
		return err
	}
	setupLog(cfg.LogLevel)
	if create {
		name, err := store.EnsureDatabase(ctx, *dbURL)
		if err != nil {
			return err
		}
		fmt.Println("database ready:", name)
	}
	st, err := store.Open(ctx, *dbURL)
	if err != nil {
		return err
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		return err
	}
	fmt.Println("migrations applied")
	return nil
}

func cmdKeys(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: orbitscale keys create|list|revoke")
	}
	cfg := config.Load()
	switch args[0] {
	case "create":
		fs := flag.NewFlagSet("keys create", flag.ContinueOnError)
		dbURL := fs.String("database-url", cfg.DatabaseURL, "Postgres connection URL")
		name := fs.String("name", "key", "key name")
		scopes := fs.String("scopes", "search", "comma-separated scopes: search,ingest,scan,agent,admin")
		cidrs := fs.String("allowed-cidrs", "", "comma-separated CIDRs that may use the key")
		rate := fs.Int("rate", cfg.DefaultRateLimit, "requests per minute")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		st, err := store.Open(ctx, *dbURL)
		if err != nil {
			return err
		}
		defer st.Close()
		var list []string
		for _, s := range strings.Split(*scopes, ",") {
			if s = strings.TrimSpace(s); s != "" {
				list = append(list, s)
			}
		}
		var allowed []string
		for _, s := range strings.Split(*cidrs, ",") {
			if s = strings.TrimSpace(s); s != "" {
				allowed = append(allowed, s)
			}
		}
		plain, key, err := st.CreateKey(ctx, *name, list, allowed, *rate)
		if err != nil {
			return err
		}
		printJSON(map[string]any{"key": plain, "id": key.ID, "name": key.Name, "scopes": key.Scopes, "rate_limit": key.RateLimit})
		return nil
	case "list":
		fs := flag.NewFlagSet("keys list", flag.ContinueOnError)
		dbURL := fs.String("database-url", cfg.DatabaseURL, "Postgres connection URL")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		st, err := store.Open(ctx, *dbURL)
		if err != nil {
			return err
		}
		defer st.Close()
		keys, err := st.ListKeys(ctx)
		if err != nil {
			return err
		}
		printJSON(keys)
		return nil
	case "revoke":
		if len(args) < 2 {
			return errors.New("usage: orbitscale keys revoke ID_OR_PREFIX")
		}
		fs := flag.NewFlagSet("keys revoke", flag.ContinueOnError)
		dbURL := fs.String("database-url", cfg.DatabaseURL, "Postgres connection URL")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() < 1 {
			return errors.New("usage: orbitscale keys revoke ID_OR_PREFIX")
		}
		st, err := store.Open(ctx, *dbURL)
		if err != nil {
			return err
		}
		defer st.Close()
		if err := st.RevokeKey(ctx, fs.Arg(0)); err != nil {
			return err
		}
		fmt.Println("revoked", fs.Arg(0))
		return nil
	}
	return fmt.Errorf("unknown keys command %q", args[0])
}

func cmdAgent(ctx context.Context, args []string) error {
	cfg := config.Load()
	fs := flag.NewFlagSet("agent", flag.ContinueOnError)
	serverURL := fs.String("server", cfg.AgentServer, "Orbitscale server URL")
	key := fs.String("key", cfg.AgentKey, "API key with agent scope")
	id := fs.String("id", cfg.AgentID, "agent id")
	concurrency := fs.Int("concurrency", cfg.AgentConcurrency, "concurrent tasks")
	rate := fs.Int("rate", cfg.AgentRate, "connection attempts per second")
	allowPublic := fs.Bool("allow-public", cfg.AgentPublic, "allow public targets (server still enforces scope)")
	timeout := fs.Duration("timeout", cfg.AgentTimeout, "per-port probe timeout")
	egressURL := fs.String("egress", cfg.AgentEgress, "direct | vpn | socks5://[user:pass@]host:port")
	egressID := fs.String("egress-id", cfg.AgentEgressID, "label for this egress (for example vpn-de-1)")
	masscanBin := fs.String("masscan-bin", cfg.MasscanBinary, "masscan binary")
	masscanRate := fs.Int("masscan-rate", cfg.MasscanRate, "masscan packets/second")
	masscanWait := fs.Duration("masscan-wait", cfg.MasscanWait, "masscan wait after scan")
	discoveryFallback := fs.Bool("discovery-fallback", cfg.DiscoveryFallback, "fall back to stateful scan when masscan fails")
	logLevelFlag := fs.String("log-level", cfg.LogLevel, "debug|info|warn|error")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *key == "" {
		return errors.New("agent key required: --key or ORBITSCALE_AGENT_KEY")
	}
	log := setupLog(*logLevelFlag)
	a, err := agent.New(agent.Config{
		Server: *serverURL, APIKey: *key, ID: *id, Concurrency: *concurrency,
		Rate: *rate, AllowPublic: *allowPublic, Timeout: *timeout,
		Egress: *egressURL, EgressID: *egressID,
		MasscanBinary: *masscanBin, MasscanRate: *masscanRate, MasscanWait: *masscanWait,
		DiscoveryFallback: *discoveryFallback,
		Logger:            log,
	})
	if err != nil {
		return err
	}
	return a.Run(ctx)
}

type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error {
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			*s = append(*s, p)
		}
	}
	return nil
}

func cmdScan(ctx context.Context, args []string) error {
	cfg := config.Load()
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	serverURL := fs.String("server", cfg.AgentServer, "Orbitscale server URL")
	key := fs.String("key", cfg.AgentKey, "API key with scan and agent scopes")
	name := fs.String("name", "", "scan name")
	ports := fs.String("ports", "top100", "port preset/range/list")
	modules := fs.String("modules", "tcp,banner,tls,http,favicon,dns,mqtt,rdp", "probe modules")
	allowPublic := fs.Bool("allow-public", false, "allow public targets")
	runLocal := fs.Bool("run", true, "run an embedded agent until the scan finishes")
	concurrency := fs.Int("concurrency", cfg.AgentConcurrency, "concurrent tasks")
	rate := fs.Int("rate", cfg.AgentRate, "connection attempts per second")
	timeout := fs.Duration("timeout", cfg.AgentTimeout, "per-port probe timeout")
	id := fs.String("agent-id", cfg.AgentID, "agent id")
	chunkSize := fs.Int("chunk-size", 1, "IPs per leased task (use 64-256 for broad crawls)")
	discoveryMode := fs.String("discovery", "", "discovery mode: none|masscan")
	egressURL := fs.String("egress", cfg.AgentEgress, "direct | vpn | socks5://[user:pass@]host:port")
	egressID := fs.String("egress-id", cfg.AgentEgressID, "label for this egress (for example vpn-de-1)")
	var targets stringList
	fs.Var(&targets, "target", "target IP/CIDR/hostname (repeatable or comma-separated)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *key == "" {
		return errors.New("API key required: --key or ORBITSCALE_AGENT_KEY")
	}
	targets = append(targets, fs.Args()...)
	if len(targets) == 0 {
		return errors.New("at least one --target is required")
	}
	c := client.New(*serverURL, *key)
	var mods []string
	for _, m := range strings.Split(*modules, ",") {
		if m = strings.TrimSpace(m); m != "" {
			mods = append(mods, m)
		}
	}
	scanOptions := map[string]any{"chunk_size": *chunkSize}
	if *discoveryMode != "" {
		scanOptions["discovery"] = *discoveryMode
		scanOptions["discovery_rate"] = *rate
	}
	sc, err := c.CreateScan(ctx, client.CreateScanRequest{
		Name: *name, Targets: targets, Ports: *ports, Modules: mods, AllowPublic: *allowPublic,
		EgressID: *egressID, Options: scanOptions,
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "scan %s queued: %d host(s), ports %s\n", sc.ID, sc.Progress.Total, *ports)
	if !*runLocal {
		printJSON(sc)
		return nil
	}
	log := setupLog(cfg.LogLevel)
	a, err := agent.New(agent.Config{
		Server: *serverURL, APIKey: *key, ID: *id, Concurrency: *concurrency,
		Rate: *rate, AllowPublic: *allowPublic || cfg.AgentPublic, Timeout: *timeout,
		Egress: *egressURL, EgressID: *egressID,
		MasscanBinary: cfg.MasscanBinary, MasscanRate: cfg.MasscanRate, MasscanWait: cfg.MasscanWait,
		DiscoveryFallback: cfg.DiscoveryFallback, Logger: log,
	})
	if err != nil {
		return err
	}
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan struct{})
	go func() {
		_ = a.Run(runCtx)
		close(done)
	}()
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			cancel()
			cancelCtx, cancelRequest := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			_ = c.CancelScan(cancelCtx, sc.ID)
			cancelRequest()
			<-done
			return ctx.Err()
		case <-ticker.C:
			cur, err := c.Scan(ctx, sc.ID)
			if err != nil {
				continue
			}
			switch cur.Status {
			case "completed", "failed", "cancelled":
				cancel()
				<-done
				printJSON(cur)
				if cur.Status == "failed" {
					return fmt.Errorf("scan failed: %s", cur.Error)
				}
				return nil
			}
		}
	}
}

func cmdProbe(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("probe", flag.ContinueOnError)
	portsSpec := fs.String("ports", "top100", "port preset/range/list")
	modulesSpec := fs.String("modules", "tcp,banner,tls,http,favicon,dns,mqtt,rdp", "probe modules")
	allowPublic := fs.Bool("allow-public", false, "allow public targets")
	concurrency := fs.Int("concurrency", 64, "port concurrency per host")
	timeout := fs.Duration("timeout", 5*time.Second, "per-port timeout")
	rate := fs.Int("rate", 0, "connection attempts per second (0 = unlimited)")
	egressURL := fs.String("egress", "direct", "direct | vpn | socks5://[user:pass@]host:port")
	var targets stringList
	fs.Var(&targets, "target", "target IP/CIDR/hostname (repeatable or comma-separated)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	targets = append(targets, fs.Args()...)
	if len(targets) == 0 {
		return errors.New("at least one --target is required")
	}
	ports, err := scope.ParsePorts(*portsSpec)
	if err != nil {
		return err
	}
	var mods []string
	for _, m := range strings.Split(*modulesSpec, ",") {
		if m = strings.TrimSpace(m); m != "" {
			mods = append(mods, m)
		}
	}
	ips, err := scope.Expand(ctx, targets, scope.Config{AllowPublic: *allowPublic, MaxHosts: 1024})
	if err != nil {
		return err
	}
	dialer, err := egress.FromURL(*egressURL)
	if err != nil {
		return err
	}
	sc := scan.New(scan.Config{Concurrency: *concurrency, Timeout: *timeout, RatePerSecond: *rate, AllowPublic: *allowPublic, Dialer: dialer})
	out := make([]model.Host, 0, len(ips))
	for _, ip := range ips {
		h, err := sc.ScanHost(ctx, ip, ports, mods, *timeout)
		if err != nil {
			fmt.Fprintln(os.Stderr, "warn:", ip, err)
			continue
		}
		out = append(out, h)
	}
	printJSON(out)
	return nil
}

func cmdSearch(ctx context.Context, args []string) error {
	cfg := config.Load()
	fs := flag.NewFlagSet("search", flag.ContinueOnError)
	serverURL := fs.String("server", cfg.AgentServer, "Orbitscale server URL")
	key := fs.String("key", cfg.AgentKey, "API key")
	query := fs.String("q", "", "Orbitscale query")
	limit := fs.Int("limit", 50, "page size")
	cursor := fs.String("cursor", "", "page cursor")
	sortBy := fs.String("sort", "last_seen", "last_seen|first_seen|ip")
	order := fs.String("order", "desc", "asc|desc")
	detail := fs.String("detail", "summary", "summary|full")
	format := fs.String("format", "json", "json|table")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *key == "" {
		*key = os.Getenv("ORBITSCALE_API_KEY")
	}
	if *key == "" {
		return errors.New("API key required: --key or ORBITSCALE_AGENT_KEY or ORBITSCALE_API_KEY")
	}
	c := client.New(*serverURL, *key)
	res, err := c.Search(ctx, client.SearchRequest{
		Query: *query, Limit: *limit, Cursor: *cursor, Sort: *sortBy, Order: *order, Detail: *detail,
	})
	if err != nil {
		return err
	}
	if *format == "json" {
		printJSON(res)
		return nil
	}
	fmt.Printf("%-40s %-6s %-8s %-18s %-24s %s\n", "IP", "PORT", "PROTO", "PRODUCT", "VERSION", "HTTP TITLE")
	for _, h := range res.Data {
		if len(h.Services) == 0 {
			fmt.Printf("%-40s\n", h.IP)
			continue
		}
		for _, s := range h.Services {
			title := ""
			if s.HTTP != nil {
				title = s.HTTP.Title
			}
			fmt.Printf("%-40s %-6d %-8s %-18s %-24s %s\n", h.IP, s.Port, s.Protocol, s.Product, s.Version, title)
		}
	}
	fmt.Fprintf(os.Stderr, "-- %d/%d hosts", len(res.Data), res.Page.Total)
	if res.Page.NextCursor != "" {
		fmt.Fprintf(os.Stderr, " cursor=%s", res.Page.NextCursor)
	}
	fmt.Fprintln(os.Stderr)
	return nil
}

func cmdHost(ctx context.Context, args []string) error {
	cfg := config.Load()
	fs := flag.NewFlagSet("host", flag.ContinueOnError)
	serverURL := fs.String("server", cfg.AgentServer, "Orbitscale server URL")
	key := fs.String("key", cfg.AgentKey, "API key")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return errors.New("usage: orbitscale host IP")
	}
	if *key == "" {
		*key = os.Getenv("ORBITSCALE_API_KEY")
	}
	h, err := client.New(*serverURL, *key).Host(ctx, fs.Arg(0))
	if err != nil {
		return err
	}
	printJSON(h)
	return nil
}

func cmdFacets(ctx context.Context, args []string) error {
	cfg := config.Load()
	fs := flag.NewFlagSet("facets", flag.ContinueOnError)
	serverURL := fs.String("server", cfg.AgentServer, "Orbitscale server URL")
	key := fs.String("key", cfg.AgentKey, "API key")
	field := fs.String("field", "port", "field to aggregate")
	query := fs.String("q", "", "optional query")
	limit := fs.Int("limit", 25, "max buckets")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *key == "" {
		*key = os.Getenv("ORBITSCALE_API_KEY")
	}
	res, err := client.New(*serverURL, *key).Facets(ctx, *query, *field, *limit)
	if err != nil {
		return err
	}
	printJSON(res)
	return nil
}

func cmdStats(ctx context.Context, args []string) error {
	cfg := config.Load()
	fs := flag.NewFlagSet("stats", flag.ContinueOnError)
	serverURL := fs.String("server", cfg.AgentServer, "Orbitscale server URL")
	key := fs.String("key", cfg.AgentKey, "API key")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *key == "" {
		*key = os.Getenv("ORBITSCALE_API_KEY")
	}
	v, err := client.New(*serverURL, *key).Stats(ctx)
	if err != nil {
		return err
	}
	printJSON(v)
	return nil
}

func cmdChanges(ctx context.Context, args []string) error {
	cfg := config.Load()
	fs := flag.NewFlagSet("changes", flag.ContinueOnError)
	serverURL := fs.String("server", cfg.AgentServer, "Orbitscale server URL")
	key := fs.String("key", cfg.AgentKey, "API key")
	since := fs.Int64("since-id", 0, "event id cursor")
	limit := fs.Int("limit", 100, "max events")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *key == "" {
		*key = os.Getenv("ORBITSCALE_API_KEY")
	}
	changes, err := client.New(*serverURL, *key).Changes(ctx, *since, *limit)
	if err != nil {
		return err
	}
	printJSON(map[string]any{"data": changes})
	return nil
}

func cmdIngest(ctx context.Context, args []string) error {
	cfg := config.Load()
	fs := flag.NewFlagSet("ingest", flag.ContinueOnError)
	serverURL := fs.String("server", cfg.AgentServer, "Orbitscale server URL")
	key := fs.String("key", cfg.AgentKey, "API key")
	typ := fs.String("type", "nmap", "nmap|jsonl")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *key == "" {
		*key = os.Getenv("ORBITSCALE_API_KEY")
	}
	c := client.New(*serverURL, *key)
	var r *os.File
	if fs.NArg() > 0 {
		f, err := os.Open(fs.Arg(0))
		if err != nil {
			return err
		}
		defer f.Close()
		r = f
	} else {
		r = os.Stdin
	}
	var result map[string]any
	var err error
	switch *typ {
	case "nmap":
		result, err = c.IngestNmap(ctx, r)
	case "jsonl":
		hosts, perr := ingest.JSONL(r, "jsonl")
		if perr != nil {
			return perr
		}
		result, err = c.IngestHosts(ctx, hosts, "jsonl")
	default:
		return fmt.Errorf("unknown ingest type %q (nmap|jsonl)", *typ)
	}
	if err != nil {
		return err
	}
	printJSON(result)
	return nil
}

func cmdMCP(ctx context.Context, args []string) error {
	cfg := config.Load()
	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	serverURL := fs.String("server", cfg.AgentServer, "Orbitscale server URL")
	key := fs.String("key", cfg.AgentKey, "API key with search scope")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *key == "" {
		*key = os.Getenv("ORBITSCALE_API_KEY")
	}
	if *key == "" {
		return errors.New("API key required: --key, ORBITSCALE_AGENT_KEY, or ORBITSCALE_API_KEY")
	}
	srv := mcpserver.New(client.New(*serverURL, *key))
	return srv.Run(ctx, &mcp.StdioTransport{})
}

func printJSON(v any) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}
