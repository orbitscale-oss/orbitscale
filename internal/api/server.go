// Package api exposes Orbitscale over a JSON HTTP API and MCP.
package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/orbitscale-oss/orbitscale/internal/artex"
	"github.com/orbitscale-oss/orbitscale/internal/artexsync"
	"github.com/orbitscale-oss/orbitscale/internal/buildinfo"
	"github.com/orbitscale-oss/orbitscale/internal/cairn"
	"github.com/orbitscale-oss/orbitscale/internal/cairnsync"
	"github.com/orbitscale-oss/orbitscale/internal/config"
	"github.com/orbitscale-oss/orbitscale/internal/deepsec"
	"github.com/orbitscale-oss/orbitscale/internal/metis"
	"github.com/orbitscale-oss/orbitscale/internal/orbverify"
	"github.com/orbitscale-oss/orbitscale/internal/orchestrator"
	"github.com/orbitscale-oss/orbitscale/internal/pentagi"
	"github.com/orbitscale-oss/orbitscale/internal/pentagisync"
	"github.com/orbitscale-oss/orbitscale/internal/query"
	"github.com/orbitscale-oss/orbitscale/internal/shannon"
	"github.com/orbitscale-oss/orbitscale/internal/shannonsync"
	"github.com/orbitscale-oss/orbitscale/internal/store"
	"github.com/orbitscale-oss/orbitscale/internal/strix"
	"github.com/orbitscale-oss/orbitscale/internal/strixsync"
	"github.com/orbitscale-oss/orbitscale/internal/telemetry"
	"github.com/orbitscale-oss/orbitscale/internal/tenant"
	"github.com/orbitscale-oss/orbitscale/internal/validation"
	"github.com/orbitscale-oss/orbitscale/internal/webui"
)

// Server wires the HTTP API to persistence and the query engine.
type Server struct {
	store            *store.Store
	tenant           *tenant.Service
	cfg              config.Config
	log              *slog.Logger
	mux              *http.ServeMux
	started          time.Time
	mcp              http.Handler
	intelSyncer      IntelSyncer
	validation       *validation.Engine
	validationDry    *validation.Engine
	orchestrator     *orchestrator.Engine
	cairn            *cairn.Client
	cairnSyncer      *cairnsync.Syncer
	artex            *artex.Client
	artexSyncer      *artexsync.Syncer
	pentagi          *pentagi.Client
	pentagiSyncer    *pentagisync.Syncer
	pentagiProvider  string
	pentagiModel     string
	pentagiFallback  string
	strix            *strix.Client
	strixSyncer      *strixsync.Syncer
	strixUICache     strixUICache
	fwPerf           frameworkPerfCache
	shannon          *shannon.Client
	shannonSyncer    *shannonsync.Syncer
	deepsec          *deepsec.Client
	mu               sync.Mutex
	deepauditRTField *deepauditRuntime
	deepauditOnce    sync.Once
	metisClient      *metis.Client
	metisOnce        sync.Once
	orbverifyClient  *orbverify.Client
	orbverifyOnce    sync.Once
	runsMu           sync.Mutex
	runCancels       map[string]context.CancelFunc
	bgCtx            context.Context
	bgCancel         context.CancelFunc
	trustedProxies   []netip.Prefix
	stats            *runtimeMetrics
	statsOnce        sync.Once
	tel              *telemetry.Tracer
	ready            atomic.Bool
}

// New builds the API server and registers routes.
func New(st *store.Store, cfg config.Config, log *slog.Logger) *Server {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	cfg = cfg.WithDefaults()
	bgCtx, bgCancel := context.WithCancel(context.Background())
	s := &Server{
		store: st, tenant: tenant.New(st, cfg, log),
		cfg: cfg, log: log, mux: http.NewServeMux(), started: time.Now(),
		bgCtx: bgCtx, bgCancel: bgCancel,
		runCancels:     map[string]context.CancelFunc{},
		trustedProxies: parseTrustedProxies(cfg.TrustedProxies),
		stats:          newRuntimeMetrics(),
		tel: telemetry.New(telemetry.Config{
			Enabled: cfg.OTelEnabled, Endpoint: cfg.OTelEndpoint,
			ServiceName: cfg.OTelServiceName, SampleRatio: cfg.OTelSampleRatio,
			Version: buildinfo.Version, Logger: log,
		}),
	}
	s.ready.Store(true)
	sandbox := validation.Sandbox(validation.NewDryRunSandbox())
	if strings.EqualFold(strings.TrimSpace(cfg.ValidationSandbox), "docker") {
		sandbox = validation.NewDockerSandbox("docker")
	}
	s.validation = buildValidationEngine(st, cfg, log, sandbox)
	s.validationDry = buildValidationEngine(st, cfg, log, validation.NewDryRunSandbox())
	s.mcp = s.newMCPHandler()
	s.orchestrator = orchestrator.New(st, log)
	s.orchestrator.EnableActiveValidationWithRoots(cfg.DeepsecRepoRoot, map[string]string{
		"deepsec": cfg.DeepsecRepoRoot, "deepaudit": cfg.DeepauditRepoRoot,
		"metis": cfg.MetisRepoRoot,
	})
	if strings.TrimSpace(cfg.ChainAPIKey) != "" && strings.TrimSpace(cfg.ChainBinary) != "" {
		s.orchestrator.EnableChainAgents(orchestrator.ChainAgentConfig{
			Binary: cfg.ChainBinary, WorkspaceRoot: cfg.ChainWorkspaceRoot,
			BaseURL: cfg.ChainBaseURL, Model: cfg.ChainModel, APIKey: cfg.ChainAPIKey,
			ThinkingLevel: cfg.ChainThinkingLevel, Workers: cfg.ChainWorkers, Timeout: cfg.ChainTimeout,
			DisableNoiseFilter: !cfg.FrameworkNoiseFilter,
		})
	}
	s.routes()
	go s.resumeOrchestratorOrchestrations()
	return s
}

// buildValidationEngine wires the offensive validation harness with one
// sandbox backend. The dry-run engine is kept separately so a run recorded as
// dry-run can never accidentally execute in the Docker backend.
func buildValidationEngine(st *store.Store, cfg config.Config, log *slog.Logger, sandbox validation.Sandbox) *validation.Engine {
	hosts := controlPlaneHosts(cfg)
	pentagi := validation.NewPentAGIAdapter(validation.PentAGIConfig{
		Sandbox:           sandbox,
		Image:             cfg.ValidationPentAGIImage,
		Model:             cfg.ValidationPentAGIModel,
		EgressProxyURL:    cfg.ValidationEgressProxy,
		ControlPlaneHosts: hosts,
	})
	artex := validation.NewARTEXAdapter(validation.ShellConfig{
		Sandbox: sandbox, Image: cfg.ValidationARTEXImage, Model: cfg.ValidationPentAGIModel,
		EgressProxyURL: cfg.ValidationEgressProxy, ControlPlaneHosts: hosts,
	})
	strix := validation.NewStrixAdapter(validation.ShellConfig{
		Sandbox: sandbox, Image: cfg.ValidationStrixImage, Model: cfg.ValidationPentAGIModel,
		EgressProxyURL: cfg.ValidationEgressProxy, ControlPlaneHosts: hosts,
	})
	reg, err := validation.NewRegistry(pentagi, artex, strix)
	if err != nil {
		log.Error("validation framework registration failed", "error", err)
		reg = nil
	}
	policy := validation.DefaultPolicy()
	if cfg.ValidationMaxTimeBudget > 0 {
		policy.MaxTimeBudget = cfg.ValidationMaxTimeBudget
	}
	policy.ControlPlaneHosts = hosts
	return validation.NewEngine(validation.EngineOptions{
		Registry: reg,
		Policy:   policy,
		KillSwitch: func(ctx context.Context, scope validation.Scope) (bool, string, error) {
			if strings.TrimSpace(scope.OrgID) == "" {
				return false, "", nil
			}
			return st.ExposureBlocked(ctx, scope.OrgID)
		},
	})
}

func controlPlaneHosts(cfg config.Config) []string {
	hosts := []string{"orbitscale", "orbitscale.internal", "orbitscale.local"}
	if u, err := url.Parse(cfg.PublicURL); err == nil && u.Hostname() != "" {
		hosts = append(hosts, u.Hostname())
	}
	if host, _, err := net.SplitHostPort(cfg.Addr); err == nil {
		host = strings.TrimSpace(host)
		if host != "" && host != "0.0.0.0" && host != "::" {
			hosts = append(hosts, host)
		}
	}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, raw := range addrs {
			if ipNet, ok := raw.(*net.IPNet); ok && ipNet.IP != nil {
				hosts = append(hosts, ipNet.IP.String())
			}
		}
	}
	return hosts
}

// SetCairn wires the private Cairn API client and fact-graph importer.
func (s *Server) SetCairn(client *cairn.Client, syncer *cairnsync.Syncer) {
	s.cairn = client
	s.cairnSyncer = syncer
}

// SetArtex wires the ARTEX API client and importer.
func (s *Server) SetArtex(client *artex.Client, syncer *artexsync.Syncer) {
	s.artex = client
	s.artexSyncer = syncer
}

// SetPentagi wires the PentAGI API client and importer.
func (s *Server) SetPentagi(client *pentagi.Client, syncer *pentagisync.Syncer, provider, model, fallback string) {
	s.pentagi = client
	s.pentagiSyncer = syncer
	s.pentagiProvider = strings.TrimSpace(provider)
	s.pentagiModel = strings.TrimSpace(model)
	s.pentagiFallback = strings.TrimSpace(fallback)
}

// SetDeepsec wires the local Vercel DeepSec code-scanning client.
func (s *Server) SetDeepsec(client *deepsec.Client) {
	s.deepsec = client
}

// SetStrix wires the private Strix bridge client and artifact importer.
func (s *Server) SetStrix(client *strix.Client, syncer *strixsync.Syncer) {
	s.strix = client
	s.strixSyncer = syncer
}

// SetShannon wires the Shannon container adapter and importer.
func (s *Server) SetShannon(client *shannon.Client, syncer *shannonsync.Syncer) {
	s.shannon = client
	s.shannonSyncer = syncer
}

// SetReady flips the readiness probe. It is set false as soon as shutdown
// begins so load balancers stop sending new traffic before the listener
// closes.
func (s *Server) SetReady(ready bool) { s.ready.Store(ready) }

// Close cancels background server work and flushes telemetry.
func (s *Server) Close(ctx context.Context) {
	if s.bgCancel != nil {
		s.bgCancel()
	}
	s.runsMu.Lock()
	cancels := make([]context.CancelFunc, 0, len(s.runCancels))
	for _, cancel := range s.runCancels {
		cancels = append(cancels, cancel)
	}
	clear(s.runCancels)
	s.runsMu.Unlock()
	for _, cancel := range cancels {
		cancel()
	}
	s.CloseTelemetry(ctx)
}

func (s *Server) registerRunCancel(runID string, cancel context.CancelFunc) {
	s.runsMu.Lock()
	if s.runCancels == nil {
		s.runCancels = map[string]context.CancelFunc{}
	}
	s.runCancels[runID] = cancel
	s.runsMu.Unlock()
}

func (s *Server) unregisterRunCancel(runID string) {
	s.runsMu.Lock()
	delete(s.runCancels, runID)
	s.runsMu.Unlock()
}

func (s *Server) cancelRun(runID string) {
	s.runsMu.Lock()
	cancel := s.runCancels[runID]
	s.runsMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// CloseTelemetry flushes queued trace spans. Call once during shutdown.
func (s *Server) CloseTelemetry(ctx context.Context) {
	if s.tel != nil {
		s.tel.Close(ctx)
	}
}

func (s *Server) routes() {
	// Public discovery and health endpoints. The schema is not secret: the
	// search data and write operations are what require authentication.
	s.mux.HandleFunc("GET /{$}", s.handleRoot)
	s.mux.HandleFunc("GET /ui", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/ui/", http.StatusTemporaryRedirect)
	})
	s.mux.Handle("GET /ui/", webui.Handler())
	s.mux.HandleFunc("GET /healthz", s.handleHealthz)
	s.mux.HandleFunc("GET /readyz", s.handleReady)
	s.mux.HandleFunc("GET /v1/health", s.handleHealth)
	s.mux.HandleFunc("GET /v1/ready", s.handleReady)
	s.mux.HandleFunc("GET /v1/version", s.handleVersion)
	s.mux.HandleFunc("GET /v1/schema", s.handleSchema)
	s.mux.HandleFunc("GET /v1/capabilities", s.handleCapabilities)

	// API-key session lookup and workspaces.
	s.mux.HandleFunc("GET /v1/auth/session", s.handleSession)
	s.mux.Handle("GET /v1/orgs", s.requireIdentity(http.HandlerFunc(s.handleListOrgs)))
	s.mux.Handle("POST /v1/orgs", s.requireIdentity(http.HandlerFunc(s.handleCreateOrg)))
	s.mux.Handle("GET /v1/orgs/{id}", s.requireIdentity(http.HandlerFunc(s.handleGetOrg)))
	s.mux.Handle("GET /v1/orgs/{id}/assets", s.requireIdentity(http.HandlerFunc(s.handleListOrgAssets)))
	s.mux.Handle("GET /v1/scopes", s.requireIdentity(http.HandlerFunc(s.handleListScopes)))
	s.mux.Handle("POST /v1/scopes", s.requireIdentity(http.HandlerFunc(s.handleCreateScope)))
	s.mux.Handle("GET /v1/scopes/{id}", s.requireIdentity(http.HandlerFunc(s.handleGetScope)))
	s.mux.Handle("POST /v1/scopes/{id}/verify", s.requireIdentity(http.HandlerFunc(s.handleVerifyScope)))
	s.mux.Handle("GET /v1/scopes/{id}/assets", s.requireIdentity(http.HandlerFunc(s.handleListScopeAssets)))
	s.mux.Handle("GET /v1/scopes/{id}/verifications", s.requireIdentity(http.HandlerFunc(s.handleListScopeVerifications)))

	s.mux.Handle("GET /v1/search", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleSearchGet)))
	s.mux.Handle("POST /v1/search", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleSearch)))
	s.mux.Handle("GET /v1/hosts/{ip}", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleHost)))
	s.mux.Handle("GET /v1/facets", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleFacets)))
	s.mux.Handle("GET /v1/stats", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleStats)))
	s.mux.Handle("GET /metrics", s.requireGlobalAdmin(store.ScopeSearch, http.HandlerFunc(s.handleMetrics)))
	s.mux.Handle("GET /v1/enrich", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleEnrich)))
	s.mux.Handle("GET /v1/changes", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleChanges)))
	s.mux.Handle("GET /v1/cves", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleListCVEs)))
	s.mux.Handle("GET /v1/cves/{id}", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleGetCVE)))
	s.mux.Handle("GET /v1/vulns/stats", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleVulnStats)))

	// Public exploit and vulnerability intelligence feed. Reads are available
	// to any authenticated principal; global items are shared and org-scoped
	// items stay inside their tenant. Sync and source registration are admin.
	s.mux.Handle("GET /v1/intel", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleListIntel)))
	s.mux.Handle("GET /v1/intel/sources", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleIntelSources)))
	s.mux.Handle("GET /v1/intel/stats", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleIntelStats)))
	s.mux.Handle("GET /v1/intel/runs", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleIntelRuns)))
	s.mux.Handle("GET /v1/intel/{id}", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleGetIntel)))
	s.mux.Handle("POST /v1/intel/sync", s.requireGlobalAdmin(store.ScopeAdmin, http.HandlerFunc(s.handleIntelSync)))
	s.mux.Handle("POST /v1/intel/sources", s.requireGlobalAdmin(store.ScopeAdmin, http.HandlerFunc(s.handleCreateIntelSource)))
	s.mux.Handle("POST /v1/intel/sources/{id}/sync", s.requireGlobalAdmin(store.ScopeAdmin, http.HandlerFunc(s.handleIntelSourceSync)))

	s.mux.Handle("POST /v1/ingest/hosts", s.auth(store.ScopeIngest, http.HandlerFunc(s.handleIngestHosts)))
	s.mux.Handle("POST /v1/ingest/nmap", s.auth(store.ScopeIngest, http.HandlerFunc(s.handleIngestNmap)))
	s.mux.Handle("POST /v1/ingest/jsonl", s.auth(store.ScopeIngest, http.HandlerFunc(s.handleIngestJSONL)))
	s.mux.Handle("POST /v1/cves/import", s.requireGlobalAdmin(store.ScopeIngest, http.HandlerFunc(s.handleImportCVEs)))
	s.mux.Handle("POST /v1/cves/rematch", s.requireGlobalAdmin(store.ScopeAdmin, http.HandlerFunc(s.handleRematchCVEs)))

	s.mux.Handle("GET /v1/scans", s.auth(store.ScopeScan, http.HandlerFunc(s.handleListScans)))
	s.mux.Handle("POST /v1/scans", s.auth(store.ScopeScan, http.HandlerFunc(s.handleCreateScan)))
	s.mux.Handle("GET /v1/scans/{id}", s.auth(store.ScopeScan, http.HandlerFunc(s.handleGetScan)))
	s.mux.Handle("POST /v1/scans/{id}/cancel", s.auth(store.ScopeScan, http.HandlerFunc(s.handleCancelScan)))

	s.mux.Handle("POST /v1/agents/register", s.auth(store.ScopeAgent, http.HandlerFunc(s.handleRegisterAgent)))
	s.mux.Handle("POST /v1/agents/heartbeat", s.auth(store.ScopeAgent, http.HandlerFunc(s.handleHeartbeatAgent)))
	s.mux.Handle("GET /v1/agents", s.auth(store.ScopeAgent, http.HandlerFunc(s.handleListAgents)))

	s.mux.Handle("POST /v1/agent/lease", s.auth(store.ScopeAgent, http.HandlerFunc(s.handleLease)))
	s.mux.Handle("POST /v1/agent/tasks/{id}/heartbeat", s.auth(store.ScopeAgent, http.HandlerFunc(s.handleHeartbeat)))
	s.mux.Handle("POST /v1/agent/tasks/{id}/complete", s.auth(store.ScopeAgent, http.HandlerFunc(s.handleComplete)))
	s.mux.Handle("POST /v1/agent/tasks/{id}/fail", s.auth(store.ScopeAgent, http.HandlerFunc(s.handleFail)))
	s.mux.Handle("GET /v1/agent/stats", s.auth(store.ScopeAgent, http.HandlerFunc(s.handleAgentStats)))
	s.mux.Handle("GET /v1/agent/tasks", s.auth(store.ScopeAgent, http.HandlerFunc(s.handleAgentTasks)))

	s.mux.HandleFunc("POST /v1/waitlist", s.handleWaitlistJoin)
	s.mux.Handle("GET /v1/waitlist", s.requireGlobalAdmin(store.ScopeAdmin, http.HandlerFunc(s.handleListWaitlist)))

	s.mux.Handle("GET /v1/keys", s.requireGlobalAdmin(store.ScopeAdmin, http.HandlerFunc(s.handleListKeys)))
	s.mux.Handle("POST /v1/keys", s.requireGlobalAdmin(store.ScopeAdmin, http.HandlerFunc(s.handleCreateKey)))
	s.mux.Handle("DELETE /v1/keys/{id}", s.requireGlobalAdmin(store.ScopeAdmin, http.HandlerFunc(s.handleRevokeKey)))
	s.mux.Handle("GET /v1/targets", s.requireGlobalAdmin(store.ScopeAdmin, http.HandlerFunc(s.handleListTargets)))
	s.mux.Handle("POST /v1/targets", s.requireGlobalAdmin(store.ScopeAdmin, http.HandlerFunc(s.handleCreateTarget)))
	s.mux.Handle("DELETE /v1/targets/{id}", s.requireGlobalAdmin(store.ScopeAdmin, http.HandlerFunc(s.handleDeleteTarget)))
	s.mux.Handle("POST /v1/targets/{id}/refresh", s.requireGlobalAdmin(store.ScopeAdmin, http.HandlerFunc(s.handleRefreshTarget)))
	s.mux.Handle("GET /v1/exclusions", s.requireGlobalAdmin(store.ScopeAdmin, http.HandlerFunc(s.handleListExclusions)))
	s.mux.Handle("POST /v1/exclusions", s.requireGlobalAdmin(store.ScopeAdmin, http.HandlerFunc(s.handleCreateExclusion)))
	s.mux.Handle("DELETE /v1/exclusions/{id}", s.requireGlobalAdmin(store.ScopeAdmin, http.HandlerFunc(s.handleDeleteExclusion)))
	s.mux.Handle("GET /v1/webhooks", s.requireGlobalAdmin(store.ScopeAdmin, http.HandlerFunc(s.handleListWebhooks)))
	s.mux.Handle("GET /v1/audit", s.requireGlobalAdmin(store.ScopeAdmin, http.HandlerFunc(s.handleAudit)))
	s.mux.Handle("GET /v1/audit/export", s.requireGlobalAdmin(store.ScopeAdmin, http.HandlerFunc(s.handleAuditExport)))
	s.mux.Handle("POST /v1/webhooks", s.requireGlobalAdmin(store.ScopeAdmin, http.HandlerFunc(s.handleCreateWebhook)))
	s.mux.Handle("DELETE /v1/webhooks/{id}", s.requireGlobalAdmin(store.ScopeAdmin, http.HandlerFunc(s.handleDeleteWebhook)))

	// External exposure control plane.
	orchestratorRoutes(s)

	s.mux.Handle("GET /v1/artex/status", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleArtexStatus)))
	s.mux.Handle("GET /v1/artex/tasks", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleListArtexTasks)))
	s.mux.Handle("GET /v1/artex/tasks/{id}/detail", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleArtexTaskDetail)))
	s.mux.Handle("GET /v1/artex/tasks/{id}/activity/{seq}", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleArtexTaskActivityDetail)))
	s.mux.Handle("GET /v1/artex/tasks/{id}/history", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleArtexTaskHistory)))
	s.mux.Handle("PATCH /v1/artex/tasks/{id}", s.authSession(store.ScopeScan, http.HandlerFunc(s.handleArtexTaskUpdate)))
	s.mux.Handle("DELETE /v1/artex/tasks/{id}", s.authSession(store.ScopeScan, http.HandlerFunc(s.handleArtexTaskDelete)))
	s.mux.Handle("POST /v1/artex/tasks/{id}/control", s.authSession(store.ScopeScan, http.HandlerFunc(s.handleArtexTaskControl)))
	s.mux.Handle("POST /v1/artex/tasks/{id}/extend", s.authSession(store.ScopeScan, http.HandlerFunc(s.handleArtexTaskExtend)))
	s.mux.Handle("GET /v1/artex/tasks/{id}/goals", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleArtexTaskGoals)))
	s.mux.Handle("POST /v1/artex/tasks/{id}/goals", s.authSession(store.ScopeScan, http.HandlerFunc(s.handleArtexTaskGoals)))
	s.mux.Handle("POST /v1/artex/tasks/{id}/sync", s.authSession(store.ScopeScan, http.HandlerFunc(s.handleSyncArtexTask)))
	s.mux.Handle("POST /v1/artex/tasks", s.authSession(store.ScopeScan, http.HandlerFunc(s.handleCreateArtexTask)))
	s.mux.Handle("POST /v1/artex/sync", s.authSession(store.ScopeScan, http.HandlerFunc(s.handleSyncArtex)))
	s.mux.Handle("GET /v1/artex/assets", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleListArtexAssets)))
	s.mux.Handle("GET /v1/artex/findings", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleListArtexFindings)))
	s.mux.Handle("GET /v1/frameworks/usage", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleFrameworkUsage)))
	s.mux.Handle("GET /v1/frameworks/egress", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleFrameworkEgress)))
	s.mux.Handle("GET /v1/frameworks/traffic", s.requireGlobalAdmin(store.ScopeAdmin, http.HandlerFunc(s.handleListFrameworkTraffic)))
	s.mux.Handle("GET /v1/frameworks/traffic/{name}", s.requireGlobalAdmin(store.ScopeAdmin, http.HandlerFunc(s.handleDownloadFrameworkTraffic)))
	s.mux.Handle("GET /v1/agent-traces", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleListAgentTraces)))
	s.mux.Handle("GET /v1/agent-traces/{id}", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleGetAgentTrace)))
	s.mux.Handle("GET /v1/agent-traces/{id}/download", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleDownloadAgentTrace)))
	s.mux.Handle("GET /v1/vuln-alerts", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleListVulnAlerts)))
	s.mux.Handle("POST /v1/vuln-alerts/resync", s.authSession(store.ScopeScan, http.HandlerFunc(s.handleResyncVulnAlerts)))
	s.mux.Handle("POST /v1/vuln-alerts/{id}/read", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleReadVulnAlert)))
	exposureFindingsRoutes(s)

	// Cairn fact-graph framework. Cairn projects are Orbitscale tasks; confirmed
	// facts become findings, and no proxy or raw console route is exposed.
	s.mux.Handle("GET /v1/frameworks/cairn/status", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleCairnStatus)))
	s.mux.Handle("GET /v1/frameworks/cairn/settings", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleCairnSettings)))
	s.mux.Handle("PUT /v1/frameworks/cairn/settings", s.authSession(store.ScopeAdmin, http.HandlerFunc(s.handleUpdateCairnSettings)))
	s.mux.Handle("GET /v1/frameworks/cairn/tasks", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleListCairnTasks)))
	s.mux.Handle("POST /v1/frameworks/cairn/tasks", s.authSession(store.ScopeScan, http.HandlerFunc(s.handleCreateCairnTask)))
	s.mux.Handle("GET /v1/frameworks/cairn/tasks/{id}", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleCairnTaskDetail)))
	s.mux.Handle("GET /v1/frameworks/cairn/tasks/{id}/detail", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleCairnTaskDetail)))
	s.mux.Handle("DELETE /v1/frameworks/cairn/tasks/{id}", s.authSession(store.ScopeScan, http.HandlerFunc(s.handleDeleteCairnTask)))
	s.mux.Handle("POST /v1/frameworks/cairn/tasks/{id}/control", s.authSession(store.ScopeScan, http.HandlerFunc(s.handleCairnTaskControl)))
	s.mux.Handle("POST /v1/frameworks/cairn/tasks/{id}/hint", s.authSession(store.ScopeScan, http.HandlerFunc(s.handleCairnTaskHint)))
	s.mux.Handle("PUT /v1/frameworks/cairn/tasks/{id}/title", s.authSession(store.ScopeScan, http.HandlerFunc(s.handleCairnTaskTitle)))
	s.mux.Handle("GET /v1/frameworks/cairn/tasks/{id}/events", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleCairnTaskEvents)))
	s.mux.Handle("POST /v1/frameworks/cairn/tasks/{id}/reason/{action}", s.authSession(store.ScopeScan, http.HandlerFunc(s.handleCairnTaskReason)))
	s.mux.Handle("GET /v1/frameworks/cairn/tasks/{id}/intents", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleCairnTaskIntents)))
	s.mux.Handle("POST /v1/frameworks/cairn/tasks/{id}/intents", s.authSession(store.ScopeScan, http.HandlerFunc(s.handleCairnTaskIntents)))
	s.mux.Handle("POST /v1/frameworks/cairn/tasks/{id}/intents/{intentId}/{action}", s.authSession(store.ScopeScan, http.HandlerFunc(s.handleCairnTaskIntentAction)))
	s.mux.Handle("GET /v1/frameworks/cairn/tasks/{id}/stream", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleCairnTaskStream)))
	s.mux.Handle("GET /v1/frameworks/cairn/tasks/{id}/export", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleCairnTaskExport)))
	s.mux.Handle("POST /v1/frameworks/cairn/tasks/{id}/sync", s.authSession(store.ScopeScan, http.HandlerFunc(s.handleSyncCairnTask)))
	s.mux.Handle("POST /v1/frameworks/cairn/sync", s.authSession(store.ScopeScan, http.HandlerFunc(s.handleSyncCairn)))
	s.mux.Handle("GET /v1/frameworks/cairn/assets", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleListCairnAssets)))
	s.mux.Handle("GET /v1/frameworks/cairn/findings", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleListCairnFindings)))
	s.mux.Handle("GET /v1/frameworks/cairn/usage", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleCairnUsage)))

	// PentAGI framework bridge. Backend URL and credentials remain server-side;
	// every task operation is authorized through the Orbitscale job record first.
	s.mux.Handle("GET /v1/frameworks/pentagi/status", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handlePentagiStatus)))
	s.mux.Handle("GET /v1/frameworks/pentagi/tasks", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleListPentagiTasks)))
	s.mux.Handle("POST /v1/frameworks/pentagi/tasks", s.authSession(store.ScopeScan, http.HandlerFunc(s.handleCreatePentagiTask)))
	s.mux.Handle("GET /v1/frameworks/pentagi/tasks/{id}/detail", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handlePentagiTaskDetail)))
	s.mux.Handle("GET /v1/frameworks/pentagi/tasks/{id}/logs", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handlePentagiTaskLogs)))
	s.mux.Handle("GET /v1/frameworks/pentagi/tasks/{id}/stream", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handlePentagiTaskStream)))
	s.mux.Handle("GET /v1/frameworks/pentagi/tasks/{id}/analytics", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handlePentagiTaskAnalytics)))
	s.mux.Handle("GET /v1/frameworks/pentagi/tasks/{id}/export", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handlePentagiTaskExport)))
	s.mux.Handle("GET /v1/frameworks/pentagi/tasks/{id}/assistants", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handlePentagiTaskAssistants)))
	s.mux.Handle("POST /v1/frameworks/pentagi/tasks/{id}/assistants", s.authSession(store.ScopeScan, http.HandlerFunc(s.handlePentagiTaskAssistants)))
	s.mux.Handle("PUT /v1/frameworks/pentagi/tasks/{id}/assistants/{assistantId}", s.authSession(store.ScopeScan, http.HandlerFunc(s.handlePentagiTaskAssistantAction)))
	s.mux.Handle("DELETE /v1/frameworks/pentagi/tasks/{id}/assistants/{assistantId}", s.authSession(store.ScopeScan, http.HandlerFunc(s.handlePentagiTaskAssistantAction)))
	s.mux.Handle("DELETE /v1/frameworks/pentagi/tasks/{id}", s.authSession(store.ScopeScan, http.HandlerFunc(s.handleDeletePentagiTask)))
	s.mux.Handle("POST /v1/frameworks/pentagi/tasks/{id}/approve", s.authSession(store.ScopeScan, http.HandlerFunc(s.handleApprovePentagiTask)))
	s.mux.Handle("POST /v1/frameworks/pentagi/tasks/{id}/deny", s.authSession(store.ScopeScan, http.HandlerFunc(s.handleDenyPentagiTask)))
	s.mux.Handle("POST /v1/frameworks/pentagi/tasks/{id}/control", s.authSession(store.ScopeScan, http.HandlerFunc(s.handlePentagiTaskControl)))
	s.mux.Handle("POST /v1/frameworks/pentagi/tasks/{id}/extend", s.authSession(store.ScopeScan, http.HandlerFunc(s.handleExtendPentagiTask)))
	s.mux.Handle("POST /v1/frameworks/pentagi/tasks/{id}/retry", s.authSession(store.ScopeScan, http.HandlerFunc(s.handleRetryPentagiTask)))
	s.mux.Handle("POST /v1/frameworks/pentagi/tasks/{id}/sync", s.authSession(store.ScopeScan, http.HandlerFunc(s.handleSyncPentagiTask)))
	s.mux.Handle("GET /v1/frameworks/pentagi/tasks/{id}/assets", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handlePentagiTaskAssets)))
	s.mux.Handle("GET /v1/frameworks/pentagi/tasks/{id}/findings", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handlePentagiTaskFindings)))
	s.mux.Handle("POST /v1/frameworks/pentagi/sync", s.authSession(store.ScopeScan, http.HandlerFunc(s.handleSyncPentagi)))
	s.mux.Handle("GET /v1/frameworks/pentagi/assets", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleListPentagiAssets)))
	s.mux.Handle("GET /v1/frameworks/pentagi/findings", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleListPentagiFindings)))
	s.mux.Handle("GET /v1/frameworks/pentagi/usage", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handlePentagiUsage)))

	// Strix OSS offensive framework. The bridge is private; every route checks
	// tenant ownership through strix_jobs before forwarding a task operation.
	s.mux.Handle("GET /v1/frameworks/strix/status", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleStrixStatus)))
	s.mux.Handle("GET /v1/frameworks/strix/options", s.authSession(store.ScopeScan, http.HandlerFunc(s.handleStrixOptions)))
	s.mux.Handle("GET /v1/frameworks/strix/tasks", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleListStrixTasks)))
	s.mux.Handle("POST /v1/frameworks/strix/tasks", s.authSession(store.ScopeScan, http.HandlerFunc(s.handleCreateStrixTask)))
	s.mux.Handle("GET /v1/frameworks/strix/tasks/{id}", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleStrixTaskDetail)))
	s.mux.Handle("GET /v1/frameworks/strix/tasks/{id}/detail", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleStrixTaskDetail)))
	s.mux.Handle("POST /v1/frameworks/strix/tasks/{id}/control", s.authSession(store.ScopeScan, http.HandlerFunc(s.handleStrixTaskControl)))
	s.mux.Handle("POST /v1/frameworks/strix/tasks/{id}/extend", s.authSession(store.ScopeScan, http.HandlerFunc(s.handleStrixTaskExtend)))
	s.mux.Handle("POST /v1/frameworks/strix/tasks/{id}/instruction", s.authSession(store.ScopeScan, http.HandlerFunc(s.handleStrixTaskInstruction)))
	s.mux.Handle("GET /v1/frameworks/strix/tasks/{id}/approvals", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleStrixTaskApprovals)))
	s.mux.Handle("POST /v1/frameworks/strix/tasks/{id}/approvals/decide", s.authSession(store.ScopeScan, http.HandlerFunc(s.handleStrixTaskApprovalDecision)))
	s.mux.Handle("POST /v1/frameworks/strix/tasks/{id}/steer", s.authSession(store.ScopeScan, http.HandlerFunc(s.handleStrixTaskSteer)))
	s.mux.Handle("GET /v1/frameworks/strix/tasks/{id}/logs", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleStrixTaskLogs)))
	s.mux.Handle("GET /v1/frameworks/strix/tasks/{id}/stream", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleStrixTaskStream)))
	s.mux.Handle("GET /v1/frameworks/strix/tasks/{id}/export", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleStrixTaskExport)))
	s.mux.Handle("GET /v1/frameworks/strix/tasks/{id}/export/{format}", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleStrixTaskExport)))
	s.mux.Handle("POST /v1/frameworks/strix/tasks/{id}/retry", s.authSession(store.ScopeScan, http.HandlerFunc(s.handleStrixTaskRetry)))
	s.mux.Handle("POST /v1/frameworks/strix/tasks/{id}/sync", s.authSession(store.ScopeScan, http.HandlerFunc(s.handleStrixTaskSync)))
	s.mux.Handle("POST /v1/frameworks/strix/sync", s.authSession(store.ScopeScan, http.HandlerFunc(s.handleSyncStrix)))
	s.mux.Handle("GET /v1/frameworks/strix/assets", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleListStrixAssets)))
	s.mux.Handle("GET /v1/frameworks/strix/findings", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleListStrixFindings)))
	s.mux.Handle("GET /v1/frameworks/strix/usage", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleStrixUsage)))
	s.mux.Handle("GET /v1/frameworks/strix/tasks/{id}/assets", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleStrixTaskAssets)))
	s.mux.Handle("GET /v1/frameworks/strix/tasks/{id}/coverage", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleStrixTaskCoverage)))
	s.mux.Handle("GET /v1/frameworks/strix/tasks/{id}/report", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleStrixTaskReport)))
	s.mux.Handle("GET /v1/frameworks/strix/tasks/{id}/artifacts", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleStrixTaskArtifacts)))
	s.mux.Handle("GET /v1/frameworks/strix/tasks/{id}/run", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleStrixTaskRun)))
	s.mux.Handle("GET /v1/frameworks/strix/tasks/{id}/findings", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleStrixTaskFindings)))
	s.mux.Handle("GET /v1/frameworks/strix/tasks/{id}/events", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleStrixTaskEvents)))
	s.mux.Handle("GET /v1/frameworks/strix/tasks/{id}/agents", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleStrixTaskAgents)))
	s.mux.Handle("GET /v1/frameworks/strix/tasks/{id}/approvals/history", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleStrixTaskApprovalHistory)))
	s.mux.Handle("GET /v1/frameworks/strix/tasks/{id}/usage", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleStrixTaskUsage)))

	// Vercel DeepSec code scanning. Runs the pinned CLI in a tenant workspace.
	s.mux.Handle("GET /v1/frameworks/deepsec/status", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleDeepsecStatus)))
	s.mux.Handle("GET /v1/frameworks/deepsec/options", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleDeepsecOptions)))
	s.mux.Handle("GET /v1/frameworks/deepsec/tasks", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleListDeepsecTasks)))
	s.mux.Handle("POST /v1/frameworks/deepsec/tasks", s.authSession(store.ScopeScan, http.HandlerFunc(s.handleCreateDeepsecTask)))
	s.mux.Handle("POST /v1/frameworks/deepsec/repositories", s.authSession(store.ScopeScan, http.HandlerFunc(s.handleAddDeepsecRepository)))
	s.mux.Handle("GET /v1/frameworks/deepsec/tasks/{id}", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleDeepsecTaskDetail)))
	s.mux.Handle("GET /v1/frameworks/deepsec/tasks/{id}/detail", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleDeepsecTaskDetail)))
	s.mux.Handle("GET /v1/frameworks/deepsec/tasks/{id}/stream", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleDeepsecTaskStream)))
	s.mux.Handle("POST /v1/frameworks/deepsec/tasks/{id}/stop", s.authSession(store.ScopeScan, http.HandlerFunc(s.handleDeepsecTaskStop)))
	s.mux.Handle("POST /v1/frameworks/deepsec/tasks/{id}/resume", s.authSession(store.ScopeScan, http.HandlerFunc(s.handleDeepsecTaskResume)))
	s.mux.Handle("POST /v1/frameworks/deepsec/tasks/{id}/retry", s.authSession(store.ScopeScan, http.HandlerFunc(s.handleDeepsecTaskRetry)))
	s.mux.Handle("POST /v1/frameworks/deepsec/tasks/{id}/commands", s.authSession(store.ScopeScan, http.HandlerFunc(s.handleDeepsecTaskCommand)))
	s.mux.Handle("POST /v1/frameworks/deepsec/tasks/{id}/export", s.authSession(store.ScopeScan, http.HandlerFunc(s.handleDeepsecTaskExport)))
	s.mux.Handle("GET /v1/frameworks/deepsec/tasks/{id}/artifacts", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleDeepsecTaskArtifacts)))
	s.mux.Handle("GET /v1/frameworks/deepsec/tasks/{id}/artifacts/{path...}", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleDeepsecTaskArtifact)))
	s.mux.Handle("GET /v1/frameworks/deepsec/tasks/{id}/report", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleDeepsecTaskReport)))

	// Shannon. Its public surface is a Temporal-backed CLI/container workflow,
	// not an HTTP API; Orbitscale owns all task and artifact access.
	s.mux.Handle("GET /v1/frameworks/shannon/status", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleShannonStatus)))
	s.mux.Handle("GET /v1/frameworks/shannon/options", s.authSession(store.ScopeScan, http.HandlerFunc(s.handleShannonOptions)))
	s.mux.Handle("GET /v1/frameworks/shannon/usage", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleShannonUsage)))
	s.mux.Handle("GET /v1/frameworks/shannon/tasks", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleListShannonTasks)))
	s.mux.Handle("POST /v1/frameworks/shannon/tasks", s.authSession(store.ScopeScan, http.HandlerFunc(s.handleCreateShannonTask)))
	s.mux.Handle("GET /v1/frameworks/shannon/tasks/{id}", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleShannonTaskDetail)))
	s.mux.Handle("GET /v1/frameworks/shannon/tasks/{id}/assets", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleListShannonAssets)))
	s.mux.Handle("GET /v1/frameworks/shannon/tasks/{id}/findings", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleListShannonFindings)))
	s.mux.Handle("GET /v1/frameworks/shannon/tasks/{id}/logs", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleShannonLogs)))
	s.mux.Handle("GET /v1/frameworks/shannon/tasks/{id}/stream", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleShannonTaskStream)))
	s.mux.Handle("GET /v1/frameworks/shannon/tasks/{id}/export", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleShannonTaskExport)))
	s.mux.Handle("GET /v1/frameworks/shannon/tasks/{id}/artifacts", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleShannonArtifacts)))
	s.mux.Handle("GET /v1/frameworks/shannon/tasks/{id}/artifacts/{name}", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleShannonArtifactDownload)))
	s.mux.Handle("POST /v1/frameworks/shannon/tasks/{id}/control", s.authSession(store.ScopeScan, http.HandlerFunc(s.handleShannonTaskControl)))
	s.mux.Handle("POST /v1/frameworks/shannon/tasks/{id}/validate", s.authSession(store.ScopeScan, http.HandlerFunc(s.handleShannonTaskValidate)))
	s.mux.Handle("PUT /v1/frameworks/shannon/tasks/{id}/config", s.authSession(store.ScopeScan, http.HandlerFunc(s.handleShannonConfig)))
	s.mux.Handle("POST /v1/frameworks/shannon/tasks/{id}/config", s.authSession(store.ScopeScan, http.HandlerFunc(s.handleShannonConfig)))
	s.mux.Handle("POST /v1/frameworks/shannon/tasks/{id}/sync", s.authSession(store.ScopeScan, http.HandlerFunc(s.handleSyncShannonTask)))
	s.mux.Handle("POST /v1/frameworks/shannon/sync", s.authSession(store.ScopeScan, http.HandlerFunc(s.handleSyncShannon)))
	s.mux.Handle("GET /v1/frameworks/shannon/assets", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleListShannonAssets)))
	s.mux.Handle("GET /v1/frameworks/shannon/findings", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleListShannonFindings)))

	// Offensive validation harness. Creation produces a pending-approval plan;
	// approval is a separate, digest-bound human action that executes it.
	s.mux.Handle("POST /v1/validations", s.authSession(store.ScopeScan, http.HandlerFunc(s.handleCreateValidation)))
	s.mux.Handle("GET /v1/validations", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleListValidations)))
	s.mux.Handle("GET /v1/validations/{id}", s.authSession(store.ScopeSearch, http.HandlerFunc(s.handleGetValidation)))
	s.mux.Handle("POST /v1/validations/{id}/approve", s.authSession(store.ScopeScan, http.HandlerFunc(s.handleApproveValidation)))
	s.mux.Handle("POST /v1/validations/{id}/cancel", s.authSession(store.ScopeScan, http.HandlerFunc(s.handleCancelValidation)))

	s.mux.Handle("GET /v1/admin/orgs", s.auth(store.ScopeAdmin, http.HandlerFunc(s.handleAdminOrgs)))
	s.mux.Handle("POST /v1/admin/orgs", s.auth(store.ScopeAdmin, http.HandlerFunc(s.handleAdminCreateOrg)))
	s.mux.Handle("POST /v1/admin/orgs/{id}/suspend", s.auth(store.ScopeAdmin, http.HandlerFunc(s.handleAdminSuspendOrg)))
	s.mux.Handle("GET /v1/admin/scopes", s.auth(store.ScopeAdmin, http.HandlerFunc(s.handleAdminScopes)))
	s.mux.Handle("POST /v1/admin/scopes/{id}/stop", s.auth(store.ScopeAdmin, http.HandlerFunc(s.handleAdminStopScope)))
	s.mux.Handle("GET /v1/admin/summary", s.auth(store.ScopeAdmin, http.HandlerFunc(s.handleAdminStats)))
	s.mux.Handle("GET /v1/admin/overview", s.auth(store.ScopeAdmin, http.HandlerFunc(s.handleAdminStats)))
	s.mux.Handle("GET /v1/admin/stats", s.auth(store.ScopeAdmin, http.HandlerFunc(s.handleAdminStats)))
	s.mux.Handle("GET /v1/admin/kill-switch", s.auth(store.ScopeAdmin, http.HandlerFunc(s.handleGetKillSwitch)))
	s.mux.Handle("POST /v1/admin/kill-switch", s.auth(store.ScopeAdmin, http.HandlerFunc(s.handleSetKillSwitch)))
	s.mux.Handle("GET /v1/admin/failed-proofs", s.auth(store.ScopeAdmin, http.HandlerFunc(s.handleAdminFailedProofs)))
	s.mux.Handle("GET /v1/admin/cve-sync", s.auth(store.ScopeAdmin, http.HandlerFunc(s.handleAdminCVESync)))

	s.registerDeepauditRoutes()
	registerMetisRoutes(s)
	s.registerOrbverifyRoutes()

	if s.mcp != nil {
		s.mux.Handle("/mcp", s.auth(store.ScopeSearch, s.mcp))
	}
	s.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeErr(w, r, http.StatusNotFound, "not_found", "unknown endpoint", "GET /v1/capabilities lists available endpoints")
	})
}

// Handler returns the fully wrapped HTTP handler.
func (s *Server) Handler() http.Handler {
	return s.middleware(gzipMiddleware(s.mux))
}

type ctxKey string

const requestIDKey ctxKey = "request_id"

func requestID(ctx context.Context) string {
	v, _ := ctx.Value(requestIDKey).(string)
	return v
}

type statusWriter struct {
	http.ResponseWriter
	status int
	bytes  int
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status != 0 {
		return
	}
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	n, err := w.ResponseWriter.Write(b)
	w.bytes += n
	return n, err
}

// Unwrap lets http.ResponseController reach the underlying connection for
// streaming responses such as SSE and for per-response write deadlines.
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// Flush forwards streaming flushes through the metrics status wrapper.
func (w *statusWriter) Flush() {
	if flusher, ok := w.ResponseWriter.(http.Flusher); ok {
		if w.status == 0 {
			w.status = http.StatusOK
		}
		flusher.Flush()
	}
}

func (s *Server) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		s.statsOnce.Do(func() {
			if s.stats == nil {
				s.stats = newRuntimeMetrics()
			}
		})
		idBytes := make([]byte, 8)
		_, _ = rand.Read(idBytes)
		id := hex.EncodeToString(idBytes)
		ctx := context.WithValue(r.Context(), requestIDKey, id)
		if s.tel != nil {
			ctx = s.tel.Extract(ctx, r.Header.Get("Traceparent"))
		}
		ctx, span := s.tel.Start(ctx, "HTTP "+r.Method+" "+r.URL.Path)
		r = r.WithContext(ctx)

		sw := &statusWriter{ResponseWriter: w}
		sw.Header().Set("X-Request-ID", id)
		s.securityHeaders(sw, r)
		s.applyCORS(sw, r)
		if traceID := telemetry.TraceID(ctx); traceID != "" {
			sw.Header().Set("X-Trace-ID", traceID)
			if spanID := telemetry.SpanID(ctx); spanID != "" {
				sw.Header().Set("Traceparent", "00-"+traceID+"-"+spanID+"-01")
			}
		}

		s.stats.begin()
		status := 0
		var handlerErr error
		defer func() {
			if rec := recover(); rec != nil {
				s.stats.panic()
				s.log.Error("panic serving request", "panic", rec, "path", r.URL.Path, "request_id", id)
				if sw.status == 0 {
					writeErr(sw, r, http.StatusInternalServerError, "internal_error", "internal server error", "")
				}
				handlerErr = fmt.Errorf("panic: %v", rec)
				status = http.StatusInternalServerError
			}
			if sw.status != 0 {
				status = sw.status
			}
			if status == 0 && r.Context().Err() == context.DeadlineExceeded {
				handlerErr = context.DeadlineExceeded
				writeErr(sw, r, http.StatusGatewayTimeout, "request_timeout", "request exceeded the time budget", "retry with a smaller request")
				status = http.StatusGatewayTimeout
			}
			sw.Header().Set("X-Request-ID", id)
			s.stats.end(status, time.Since(start))
			if span != nil {
				span.End(handlerErr)
			}
			s.log.Info("http",
				"method", r.Method, "path", r.URL.Path, "status", status,
				"bytes", sw.bytes, "duration_ms", time.Since(start).Milliseconds(),
				"request_id", id, "trace_id", telemetry.TraceID(ctx))
		}()

		if s.corsPreflight(sw, r) {
			return
		}
		if !isProbePath(r.URL.Path) && s.stats.inflight.Load() > int64(s.cfg.MaxInflight) {
			s.stats.loadShed("global")
			sw.Header().Set("Retry-After", "1")
			writeErr(sw, r, http.StatusServiceUnavailable, "load_shed",
				"server is at capacity", "retry shortly")
			return
		}
		if s.cfg.MaxRequestBodyBytes > 0 && r.Body != nil {
			bodyLimit := s.cfg.MaxRequestBodyBytes
			if bodyLimit >= 128<<20 && (r.URL.Path == "/v1/cves/import" || strings.HasSuffix(r.URL.Path, "/zip") || strings.HasSuffix(r.URL.Path, "/upload")) {
				bodyLimit = 256 << 20
			}
			r.Body = http.MaxBytesReader(sw, r.Body, bodyLimit)
		}
		r = r.WithContext(context.WithValue(r.Context(), requestIDKey, id))
		ctx = r.Context()
		exemptTimeout := strings.HasSuffix(r.URL.Path, "/stream") ||
			r.URL.Path == "/mcp" ||
			(strings.HasPrefix(r.URL.Path, "/v1/validations/") && strings.HasSuffix(r.URL.Path, "/approve"))
		if s.cfg.RequestTimeout > 0 && !exemptTimeout {
			var cancel context.CancelFunc
			r, cancel = withTimeoutRequest(r, s.cfg.RequestTimeout)
			ctx = r.Context()
			defer cancel()
		}
		next.ServeHTTP(sw, r)
	})
}

// withTimeoutRequest keeps a reference to the original request while bounding
// its context. It exists to keep middleware readable and to make the timeout
// easy to exercise in tests.
func withTimeoutRequest(r *http.Request, timeout time.Duration) (*http.Request, context.CancelFunc) {
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	return r.WithContext(ctx), cancel
}

func isProbePath(path string) bool {
	switch path {
	case "/healthz", "/readyz", "/v1/health", "/v1/ready":
		return true
	}
	return false
}

func (s *Server) handleRoot(w http.ResponseWriter, r *http.Request) {
	if strings.Contains(r.Header.Get("Accept"), "text/html") {
		http.Redirect(w, r, "/ui/", http.StatusTemporaryRedirect)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"name":    "orbitscale",
		"version": buildinfo.Version,
		"tagline": "agent-native reconnaissance search",
		"docs":    "/v1/schema",
		"mcp":     "/mcp",
	})
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok\n"))
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	s.writeHealth(w, r, false)
}

func (s *Server) handleReady(w http.ResponseWriter, r *http.Request) {
	s.writeHealth(w, r, true)
}

func (s *Server) writeHealth(w http.ResponseWriter, r *http.Request, readiness bool) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	checks := map[string]any{}
	status := http.StatusOK
	ready := s.ready.Load()
	db := "ok"
	schema := 0
	required := store.LatestMigrationVersion()
	if s.store == nil || s.store.Pool == nil {
		db = "unavailable"
		status = http.StatusServiceUnavailable
	} else if err := s.store.Pool.Ping(ctx); err != nil {
		db = "unavailable"
		status = http.StatusServiceUnavailable
	} else if v, err := s.store.SchemaVersion(ctx); err != nil {
		db = "degraded"
		status = http.StatusServiceUnavailable
	} else {
		schema = v
		if required > 0 && v < required {
			status = http.StatusServiceUnavailable
		}
	}
	if readiness && !ready {
		status = http.StatusServiceUnavailable
	}
	checks["database"] = db
	checks["schema_version"] = schema
	checks["schema_required"] = required
	checks["draining"] = !ready
	if s.cfg.CVESync && s.store != nil && s.store.Pool != nil && db == "ok" {
		if syncState, err := s.store.GetCVESyncState(ctx, "nvd-api"); err != nil {
			checks["cve_sync"] = map[string]any{"status": "unknown", "error": err.Error()}
		} else if syncState == nil {
			checks["cve_sync"] = map[string]any{"status": "pending"}
		} else {
			syncStatus := "ok"
			if syncState.ConsecutiveFailures > 0 {
				syncStatus = "backoff"
			}
			checks["cve_sync"] = map[string]any{
				"status":               syncStatus,
				"last_success_at":      syncState.LastSuccessAt,
				"next_attempt_at":      syncState.NextAttemptAt,
				"consecutive_failures": syncState.ConsecutiveFailures,
			}
		}
	}
	if db != "ok" || (required > 0 && schema < required) || (readiness && !ready) {
		w.Header().Set("Retry-After", "5")
	}
	state := "ok"
	if status != http.StatusOK {
		state = "degraded"
	}
	writeJSON(w, status, map[string]any{
		"status":     state,
		"ready":      status == http.StatusOK,
		"version":    buildinfo.Version,
		"commit":     buildinfo.Commit,
		"database":   db,
		"checks":     checks,
		"uptime_sec": int64(time.Since(s.started).Seconds()),
		"time":       time.Now().UTC(),
	})
}

func (s *Server) handleVersion(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{
		"version": buildinfo.Version, "commit": buildinfo.Commit, "date": buildinfo.Date,
	})
}

const grammar = `expr  := and (OR and)*
and   := unary ((AND)? unary)*
unary := (NOT | -) unary | "(" expr ")" | term
term  := FIELD ":" value | free-text

Fields accept substring matches by default, * and ? wildcards, quoted phrases,
comparisons for numeric/time fields (>, >=, <, <=), and != negation. Adjacent
terms are ANDed. Service fields match a single open service for positive
predicates; NOT field:value means the host has no matching service.`

func (s *Server) handleSchema(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"version": buildinfo.Version,
		"fields":  query.Schema(),
		"grammar": grammar,
		"examples": []string{
			`port:443 has:cert tls.expired:true`,
			`product:nginx http.title:"admin"`,
			`ip:10.0.0.0/8 port:22`,
			`country:DE has:http last_seen:<7d`,
			`favicon.hash:-123456`,
			`asn:13335 tag:cdn`,
			`cve.kev:true`,
			`vuln:true cve.severity:critical cve.epss:>0.5`,
			`NOT port:80 last_seen:>24h`,
		},
		"has_values": []string{"http", "tls", "cert", "banner", "favicon", "ssh", "ftp", "smtp", "script", "product", "title"},
		"facets":     []string{"port", "product", "protocol", "http.server", "tls.issuer_cn", "country", "asn", "org", "tag", "os", "cve.severity", "cve.id"},
		"sort":       []string{"last_seen", "first_seen", "ip"},
		"limits": map[string]any{
			"limit_default": 50, "limit_max": 1000, "facet_max": 200,
			"max_scan_hosts": s.cfg.MaxScanHosts,
		},
	})
}

func (s *Server) handleCapabilities(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"name":            "orbitscale",
		"version":         buildinfo.Version,
		"auth":            "Authorization: Bearer <api-key>",
		"public_scanning": s.cfg.AllowPublicScanning,
		"search": map[string]any{
			"endpoint": "/v1/search", "methods": []string{"GET", "POST"},
			"query_param": "q", "default_limit": 50, "max_limit": 1000,
			"detail": []string{"summary", "full"}, "sort": []string{"last_seen", "first_seen", "ip"},
		},
		"facets":  "/v1/facets?field=port&q=port:443",
		"host":    "/v1/hosts/{ip}",
		"stats":   "/v1/stats",
		"metrics": "/metrics",
		"vulns":   "/v1/vulns/stats",
		"cves":    "/v1/cves",
		"intel": map[string]any{
			"feed": "/v1/intel", "item": "/v1/intel/{id}",
			"sources": "/v1/intel/sources", "stats": "/v1/intel/stats", "runs": "/v1/intel/runs",
			"sync": "POST /v1/intel/sync", "filters": []string{"source", "cve", "exploit", "severity", "since", "q"},
		},
		"changes": "/v1/changes?since_id=0",
		"scans":   "/v1/scans",
		"agent":   "/v1/agent/lease",
		"mcp":     map[string]any{"endpoint": "/mcp", "transport": "streamable-http"},
		"schema":  "/v1/schema",
		"identity": map[string]any{
			"api_key":     "Authorization: Bearer <api-key>",
			"session":     "GET /v1/auth/session",
			"active_org":  "X-Orbitscale-Org: <workspace-id> (alias X-Org-ID or ?org_id=)",
			"api_key_org": "bound keys resolve their own workspace; unbound operator keys select one with X-Orbitscale-Org",
		},
		"orgs":   "GET|POST /v1/orgs",
		"scopes": map[string]any{"list": "GET /v1/scopes", "create": "POST /v1/scopes", "verify": "POST /v1/scopes/{id}/verify", "kinds": scopeKindHelp},
		"validations": map[string]any{
			"create":     "POST /v1/validations",
			"list":       "GET /v1/validations",
			"detail":     "GET /v1/validations/{id}",
			"approve":    "POST /v1/validations/{id}/approve",
			"cancel":     "POST /v1/validations/{id}/cancel",
			"frameworks": s.validationFrameworks(),
			"approval":   "human approval is required; approvals are bound to the request digest",
			"sandbox":    s.validationSandboxName(),
		},
		"frameworks": map[string]any{
			"artex":     "/v1/artex/status",
			"pentagi":   "/v1/frameworks/pentagi/status",
			"strix":     "/v1/frameworks/strix/status",
			"shannon":   "/v1/frameworks/shannon/status",
			"cairn":     "/v1/frameworks/cairn/status",
			"deepsec":   "/v1/frameworks/deepsec/status",
			"deepaudit": "/v1/frameworks/deepaudit/status",
			"metis":     "/v1/frameworks/metis/status",
			"orbverify": "/v1/frameworks/orbverify/status",
			"trust":     "framework backends, URLs, credentials, and admin consoles remain server-side",
		},
	})
}

func (s *Server) validationFrameworks() []map[string]any {
	var manifests []validation.Manifest
	if s.validation != nil {
		if reg := s.validation.Registry(); reg != nil {
			manifests = reg.Manifests()
		}
	}
	out := make([]map[string]any, 0, len(manifests))
	for _, m := range manifests {
		out = append(out, map[string]any{
			"id": m.ID, "name": m.Name, "vendor": m.Vendor, "version": m.Version,
			"license": m.License, "image": m.Image, "safety_tier": m.SafetyTier,
			"allowed_tools": m.AllowedTools, "denied_actions": m.DeniedActions,
			"requires_approval": m.RequiresApproval, "playbooks": len(m.Playbooks),
			"checksum": m.Checksum(),
		})
	}
	return out
}

func (s *Server) validationSandboxName() string {
	if strings.EqualFold(strings.TrimSpace(s.cfg.ValidationSandbox), "docker") {
		return "docker"
	}
	return "dry-run"
}
