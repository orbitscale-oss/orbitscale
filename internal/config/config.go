// Package config loads Orbitscale configuration from environment variables.
package config

import (
	"os"
	"strconv"
	"strings"
	"time"
)

// Config is the process configuration. Server and agent flags override the
// relevant fields at startup.
type Config struct {
	Addr        string
	DatabaseURL string
	LogLevel    string

	AllowPublicScanning bool
	MaxScanHosts        int
	DefaultRateLimit    int
	PublicURL           string

	// HTTP server hardening and per-tenant limits.
	MaxRequestBodyBytes int64
	RequestTimeout      time.Duration
	ReadTimeout         time.Duration
	WriteTimeout        time.Duration
	IdleTimeout         time.Duration
	ShutdownTimeout     time.Duration
	MaxHeaderBytes      int
	RateLimitPerOrg     int
	ConcurrencyPerKey   int
	ConcurrencyPerOrg   int
	MaxInflight         int
	QueryTimeout        time.Duration
	QueryMaxCost        int
	QueryMaxLength      int
	TrustedProxies      []string
	CORSAllowedOrigins  []string
	HSTS                bool

	// Optional OpenTelemetry trace export. Metrics are always exposed in
	// Prometheus format on /metrics.
	OTelEnabled     bool
	OTelEndpoint    string
	OTelServiceName string
	OTelSampleRatio float64

	// Outbound HTTP destinations that are allowed to resolve to private
	// addresses. Off by default so user-supplied webhook URLs cannot be
	// used to reach the control plane's internal network (SSRF).
	AllowPrivateOutbound bool

	BootstrapKey         string
	TrustProxy           bool
	CVESync              bool
	CVESyncInterval      time.Duration
	CVESyncDays          int
	CVESyncBackoff       time.Duration
	CVESyncMaxBackoff    time.Duration
	CVESyncRematchLimit  int
	CVEBackfillChunkDays int
	NVDAPIKey            string
	RetentionDays        int
	EventRetentionDays   int

	// Public exploit/vulnerability intelligence aggregation.
	IntelSync              bool
	IntelSyncInterval      time.Duration
	IntelBackfillMonths    int
	IntelMaxItems          int
	IntelGitHubToken       string
	IntelPacketStormSecret string

	// Tenancy and proof of control.
	Env                   string
	ProofTTL              time.Duration
	ProofReverifyInterval time.Duration
	ProofReverifyWindow   time.Duration

	// ARTEX offensive-framework bridge. Empty URL disables the connector.
	ArtexURL          string
	ArtexToken        string
	ArtexUsername     string
	ArtexPassword     string
	ArtexSyncInterval time.Duration

	// Cairn fact-graph framework bridge. Empty URL disables the connector.
	// DispatchProfile names the operator-owned Cairn dispatcher configuration
	// and is never returned by the Orbitscale API.
	CairnURL             string
	CairnToken           string
	CairnSyncInterval    time.Duration
	CairnTimeout         time.Duration
	CairnDispatchProfile string
	CairnModel           string

	// PentAGI framework bridge. Empty URL disables the connector.
	PentagiURL           string
	PentagiToken         string
	PentagiUsername      string
	PentagiPassword      string
	PentagiProvider      string
	PentagiModel         string
	PentagiFallbackModel string
	PentagiSyncInterval  time.Duration
	PentagiTimeout       time.Duration
	PentagiTLSInsecure   bool

	// Strix offensive-framework bridge. Empty URL disables the connector.
	StrixURL          string
	StrixToken        string
	StrixUsername     string
	StrixPassword     string
	StrixSyncInterval time.Duration

	// Shannon offsec framework bridge. Empty workspace/repository roots disable
	// the connector. The worker is an official published container; the API key
	// and backend paths never leave the server.
	ShannonWorkspaceRoot  string
	ShannonRepoRoot       string
	ShannonComposeFile    string
	ShannonNetwork        string
	ShannonTemporalName   string
	ShannonTemporalImage  string
	ShannonImage          string
	ShannonBaseURL        string
	ShannonModel          string
	ShannonFallbackModel  string
	ShannonAPIKey         string
	ShannonHostOverrides  map[string]string
	ShannonSyncInterval   time.Duration
	ShannonCommandTimeout time.Duration

	// Vercel DeepSec code-scanning CLI. Runs inside per-task workspaces under
	// the configured source repository root.
	DeepsecBinary        string
	DeepsecRepoRoot      string
	DeepsecWorkspaceRoot string
	DeepsecPiAgentDir    string
	DeepsecNodeModules   string
	DeepsecBaseURL       string
	DeepsecModel         string
	DeepsecAPIKey        string
	DeepsecThinkingLevel string
	DeepsecConcurrency   int

	// DeepAudit code-audit platform (upstream FastAPI backend).
	DeepauditURL            string
	DeepauditEmail          string
	DeepauditPassword       string
	DeepauditToken          string
	DeepauditRepoRoot       string
	DeepauditWorkspaceRoot  string
	DeepauditZipStagingRoot string
	DeepauditModel          string
	DeepauditLLMBaseURL     string
	DeepauditSyncInterval   time.Duration
	DeepauditTimeout        time.Duration

	// Metis code-review CLI. Zero-value limits mean upstream defaults/unlimited.
	MetisBinary                  string
	MetisVenv                    string
	MetisContainer               string
	MetisContainerBinary         string
	MetisRepoRoot                string
	MetisWorkspaceRoot           string
	MetisModel                   string
	MetisBaseURL                 string
	MetisAPIKey                  string
	MetisEmbeddingModel          string
	MetisEmbeddingBaseURL        string
	MetisBackend                 string
	MetisChromaDir               string
	MetisCheckpoints             bool
	MetisTimeout                 time.Duration
	MetisConcurrency             int
	MetisMaxWorkers              int
	MetisMaxTokenLength          int64
	MetisMaxActiveNodes          int
	MetisMaxConcurrentExecutions int
	MetisReviewIncludePaths      []string
	MetisReviewExcludePaths      []string
	MetisFormats                 []string
	MetisLogLevel                string

	// Orchestrator chain-evaluation agents (Pi workers orchestrated by a lead).
	ChainBinary        string
	ChainWorkspaceRoot string
	ChainBaseURL       string
	ChainModel         string
	ChainAPIKey        string
	ChainThinkingLevel string
	ChainWorkers       int
	ChainTimeout       time.Duration

	// Offensive validation harness.
	ValidationSandbox       string
	ValidationMaxTimeBudget time.Duration
	ValidationMaxQueued     int
	ValidationPentAGIImage  string
	ValidationPentAGIModel  string
	ValidationARTEXImage    string
	ValidationStrixImage    string
	ValidationEgressProxy   string

	AgentID          string
	AgentServer      string
	AgentKey         string
	AgentConcurrency int
	AgentRate        int
	AgentPublic      bool
	AgentTimeout     time.Duration
	AgentEgress      string
	AgentEgressID    string
	// FrameworkEgressInterface optionally binds framework egress probes to a
	// local network interface (for example a WireGuard tunnel). Empty or
	// "direct" disables interface-bound probing.
	FrameworkEgressInterface string
	// FrameworkEvasion appends detection-hygiene guidance to web-pentest
	// framework task instructions without changing scope or test coverage.
	FrameworkEvasion bool
	// FrameworkNoiseFilter appends Orbitscale's default finding-exclusion
	// policy to framework scan instructions so common low-signal and
	// out-of-scope classes are excluded from findings unless chained.
	FrameworkNoiseFilter bool
	// FrameworkProxyURL and FrameworkProxyCA configure wrappers that can route
	// framework target traffic through the Orbitscale egress sanitizer proxy.
	FrameworkProxyURL string
	FrameworkProxyCA  string
	// FrameworkTrafficDir stores captured framework target traffic as PCAP files.
	FrameworkTrafficDir string
	MasscanBinary       string
	MasscanRate         int
	MasscanWait         time.Duration
	DiscoveryFallback   bool
}

// Load reads the environment. It is intentionally dependency-free so agents
// can start from a bare container.
func Load() Config {
	loadDotEnv()
	metisBaseURL := env("ORBITSCALE_METIS_BASE_URL", "https://api.openai.com/v1")
	metisAPIKey := os.Getenv("ORBITSCALE_METIS_API_KEY")
	if metisAPIKey == "" {
		metisAPIKey = os.Getenv("ORBITSCALE_SHANNON_AI_API_KEY")
	}
	if metisAPIKey == "" {
		metisAPIKey = os.Getenv("ORBITSCALE_DEEPSEC_AI_API_KEY")
	}
	metisFormats := envList("ORBITSCALE_METIS_FORMATS")
	if len(metisFormats) == 0 {
		metisFormats = []string{"json", "sarif", "html", "csv"}
	}
	c := Config{
		Addr:                   env("ORBITSCALE_ADDR", ":8080"),
		DatabaseURL:            env("ORBITSCALE_DATABASE_URL", "postgres://orbitscale:orbitscale@127.0.0.1:5432/orbitscale?sslmode=disable"),
		LogLevel:               env("ORBITSCALE_LOG_LEVEL", "info"),
		AllowPublicScanning:    envBool("ORBITSCALE_ALLOW_PUBLIC_SCANNING", false),
		MaxScanHosts:           envInt("ORBITSCALE_MAX_SCAN_HOSTS", 65536),
		DefaultRateLimit:       envInt("ORBITSCALE_RATE_LIMIT", 600),
		PublicURL:              env("ORBITSCALE_PUBLIC_URL", "http://127.0.0.1:8080"),
		MaxRequestBodyBytes:    envInt64("ORBITSCALE_MAX_REQUEST_BYTES", 128<<20),
		RequestTimeout:         envDuration("ORBITSCALE_REQUEST_TIMEOUT", 60*time.Second),
		ReadTimeout:            envDuration("ORBITSCALE_READ_TIMEOUT", 60*time.Second),
		WriteTimeout:           envDuration("ORBITSCALE_WRITE_TIMEOUT", 60*time.Second),
		IdleTimeout:            envDuration("ORBITSCALE_IDLE_TIMEOUT", 120*time.Second),
		ShutdownTimeout:        envDuration("ORBITSCALE_SHUTDOWN_TIMEOUT", 20*time.Second),
		MaxHeaderBytes:         envInt("ORBITSCALE_MAX_HEADER_BYTES", 1<<20),
		RateLimitPerOrg:        envInt("ORBITSCALE_ORG_RATE_LIMIT", 3000),
		ConcurrencyPerKey:      envInt("ORBITSCALE_KEY_CONCURRENCY", 32),
		ConcurrencyPerOrg:      envInt("ORBITSCALE_ORG_CONCURRENCY", 64),
		MaxInflight:            envInt("ORBITSCALE_MAX_INFLIGHT", 512),
		QueryTimeout:           envDuration("ORBITSCALE_QUERY_TIMEOUT", 10*time.Second),
		QueryMaxCost:           envInt("ORBITSCALE_QUERY_MAX_COST", 200),
		QueryMaxLength:         envInt("ORBITSCALE_QUERY_MAX_LENGTH", 4096),
		TrustedProxies:         envList("ORBITSCALE_TRUSTED_PROXIES"),
		CORSAllowedOrigins:     envList("ORBITSCALE_CORS_ALLOWED_ORIGINS"),
		HSTS:                   envBool("ORBITSCALE_HSTS", false),
		OTelEnabled:            envBool("ORBITSCALE_OTEL_ENABLED", false),
		OTelEndpoint:           env("ORBITSCALE_OTEL_EXPORTER_OTLP_ENDPOINT", ""),
		OTelServiceName:        env("ORBITSCALE_OTEL_SERVICE_NAME", "orbitscale"),
		OTelSampleRatio:        envFloat("ORBITSCALE_OTEL_SAMPLE_RATIO", 1),
		AllowPrivateOutbound:   envBool("ORBITSCALE_ALLOW_PRIVATE_OUTBOUND", false),
		BootstrapKey:           os.Getenv("ORBITSCALE_BOOTSTRAP_KEY"),
		TrustProxy:             envBool("ORBITSCALE_TRUST_PROXY", false),
		CVESync:                envBool("ORBITSCALE_CVE_SYNC", false),
		CVESyncInterval:        envDuration("ORBITSCALE_CVE_SYNC_INTERVAL", 24*time.Hour),
		CVESyncDays:            envInt("ORBITSCALE_CVE_SYNC_DAYS", 3),
		CVESyncBackoff:         envDuration("ORBITSCALE_CVE_SYNC_BACKOFF", time.Minute),
		CVESyncMaxBackoff:      envDuration("ORBITSCALE_CVE_SYNC_MAX_BACKOFF", 6*time.Hour),
		CVESyncRematchLimit:    envInt("ORBITSCALE_CVE_SYNC_REMATCH_LIMIT", 5000),
		CVEBackfillChunkDays:   envInt("ORBITSCALE_CVE_BACKFILL_CHUNK_DAYS", 120),
		NVDAPIKey:              os.Getenv("NVD_API_KEY"),
		RetentionDays:          envInt("ORBITSCALE_RETENTION_DAYS", 0),
		EventRetentionDays:     envInt("ORBITSCALE_EVENT_RETENTION_DAYS", 30),
		IntelSync:              envBool("ORBITSCALE_INTEL_SYNC", true),
		IntelSyncInterval:      envDuration("ORBITSCALE_INTEL_SYNC_INTERVAL", 5*time.Minute),
		IntelBackfillMonths:    envInt("ORBITSCALE_INTEL_BACKFILL_MONTHS", 3),
		IntelMaxItems:          envInt("ORBITSCALE_INTEL_MAX_ITEMS", 500),
		IntelGitHubToken:       os.Getenv("ORBITSCALE_INTEL_GITHUB_TOKEN"),
		IntelPacketStormSecret: os.Getenv("ORBITSCALE_INTEL_PACKETSTORM_SECRET"),

		ArtexURL:                     env("ORBITSCALE_ARTEX_URL", ""),
		ArtexToken:                   env("ORBITSCALE_ARTEX_TOKEN", ""),
		ArtexUsername:                env("ORBITSCALE_ARTEX_USERNAME", "ARTEX"),
		ArtexPassword:                env("ORBITSCALE_ARTEX_PASSWORD", ""),
		ArtexSyncInterval:            envDuration("ORBITSCALE_ARTEX_SYNC_INTERVAL", 30*time.Second),
		PentagiURL:                   env("ORBITSCALE_PENTAGI_URL", ""),
		PentagiToken:                 os.Getenv("ORBITSCALE_PENTAGI_TOKEN"),
		PentagiUsername:              env("ORBITSCALE_PENTAGI_USERNAME", "admin@pentagi.com"),
		PentagiPassword:              os.Getenv("ORBITSCALE_PENTAGI_PASSWORD"),
		PentagiProvider:              env("ORBITSCALE_PENTAGI_PROVIDER", "custom"),
		PentagiModel:                 env("ORBITSCALE_PENTAGI_TASK_MODEL", "gpt-4o-mini"),
		PentagiFallbackModel:         env("ORBITSCALE_PENTAGI_TASK_FALLBACK_MODEL", "gpt-4o-mini"),
		PentagiSyncInterval:          envDuration("ORBITSCALE_PENTAGI_SYNC_INTERVAL", 30*time.Second),
		PentagiTimeout:               envDuration("ORBITSCALE_PENTAGI_TIMEOUT", 30*time.Second),
		PentagiTLSInsecure:           envBool("ORBITSCALE_PENTAGI_TLS_INSECURE", false),
		StrixURL:                     env("ORBITSCALE_STRIX_URL", ""),
		StrixToken:                   env("ORBITSCALE_STRIX_TOKEN", ""),
		StrixUsername:                env("ORBITSCALE_STRIX_USERNAME", "strix"),
		StrixPassword:                os.Getenv("ORBITSCALE_STRIX_PASSWORD"),
		StrixSyncInterval:            envDuration("ORBITSCALE_STRIX_SYNC_INTERVAL", 30*time.Second),
		CairnURL:                     env("ORBITSCALE_CAIRN_URL", ""),
		CairnToken:                   os.Getenv("ORBITSCALE_CAIRN_TOKEN"),
		CairnSyncInterval:            envDuration("ORBITSCALE_CAIRN_SYNC_INTERVAL", 30*time.Second),
		CairnTimeout:                 envDuration("ORBITSCALE_CAIRN_TIMEOUT", 30*time.Second),
		CairnDispatchProfile:         env("ORBITSCALE_CAIRN_DISPATCH_PROFILE", "default"),
		CairnModel:                   env("ORBITSCALE_CAIRN_MODEL", ""),
		ShannonWorkspaceRoot:         env("ORBITSCALE_SHANNON_WORKSPACE_ROOT", ""),
		ShannonRepoRoot:              env("ORBITSCALE_SHANNON_REPO_ROOT", ""),
		ShannonComposeFile:           env("ORBITSCALE_SHANNON_COMPOSE_FILE", ""),
		ShannonNetwork:               env("ORBITSCALE_SHANNON_NETWORK", "shannon-net"),
		ShannonTemporalName:          env("ORBITSCALE_SHANNON_TEMPORAL_CONTAINER", "shannon-temporal"),
		ShannonTemporalImage:         env("ORBITSCALE_SHANNON_TEMPORAL_IMAGE", "temporalio/temporal:latest"),
		ShannonImage:                 env("ORBITSCALE_SHANNON_IMAGE", "keygraph/shannon:latest"),
		ShannonBaseURL:               env("ORBITSCALE_SHANNON_AI_BASE_URL", "https://api.openai.com/v1"),
		ShannonModel:                 env("ORBITSCALE_SHANNON_MODEL", "openai:gpt-4o-mini"),
		ShannonFallbackModel:         env("ORBITSCALE_SHANNON_FALLBACK_MODEL", "openai:gpt-4o-mini"),
		ShannonAPIKey:                os.Getenv("ORBITSCALE_SHANNON_AI_API_KEY"),
		ShannonHostOverrides:         envHostMap("ORBITSCALE_SHANNON_HOST_OVERRIDES"),
		ShannonSyncInterval:          envDuration("ORBITSCALE_SHANNON_SYNC_INTERVAL", 30*time.Second),
		ShannonCommandTimeout:        envDuration("ORBITSCALE_SHANNON_COMMAND_TIMEOUT", 45*time.Second),
		DeepsecBinary:                env("ORBITSCALE_DEEPSEC_BINARY", "/opt/orbitscale/deepsec/node_modules/.bin/deepsec"),
		DeepsecRepoRoot:              env("ORBITSCALE_DEEPSEC_REPO_ROOT", "/var/lib/orbitscale/deepsec/repos"),
		DeepsecWorkspaceRoot:         env("ORBITSCALE_DEEPSEC_WORKSPACE_ROOT", "/var/lib/orbitscale/deepsec/workspaces"),
		DeepsecPiAgentDir:            env("ORBITSCALE_DEEPSEC_PI_AGENT_DIR", "/opt/orbitscale/deepsec/pi-agent"),
		DeepsecNodeModules:           env("ORBITSCALE_DEEPSEC_NODE_MODULES", ""),
		DeepsecBaseURL:               env("ORBITSCALE_DEEPSEC_AI_BASE_URL", "https://api.openai.com/v1"),
		DeepsecModel:                 env("ORBITSCALE_DEEPSEC_MODEL", "openai/gpt-4o-mini"),
		DeepsecAPIKey:                env("ORBITSCALE_DEEPSEC_AI_API_KEY", os.Getenv("ORBITSCALE_SHANNON_AI_API_KEY")),
		DeepsecThinkingLevel:         env("ORBITSCALE_DEEPSEC_THINKING_LEVEL", "high"),
		DeepsecConcurrency:           envInt("ORBITSCALE_DEEPSEC_CONCURRENCY", 2),
		DeepauditURL:                 env("ORBITSCALE_DEEPAUDIT_URL", ""),
		DeepauditEmail:               env("ORBITSCALE_DEEPAUDIT_EMAIL", ""),
		DeepauditPassword:            os.Getenv("ORBITSCALE_DEEPAUDIT_PASSWORD"),
		DeepauditToken:               os.Getenv("ORBITSCALE_DEEPAUDIT_TOKEN"),
		DeepauditRepoRoot:            env("ORBITSCALE_DEEPAUDIT_REPO_ROOT", "/var/lib/orbitscale/deepaudit/repos"),
		DeepauditWorkspaceRoot:       env("ORBITSCALE_DEEPAUDIT_WORKSPACE_ROOT", "/var/lib/orbitscale/deepaudit/workspaces"),
		DeepauditZipStagingRoot:      env("ORBITSCALE_DEEPAUDIT_ZIP_STAGING_ROOT", "/var/lib/orbitscale/deepaudit/workspaces/zips"),
		DeepauditModel:               env("ORBITSCALE_DEEPAUDIT_MODEL", "gpt-4o-mini"),
		DeepauditLLMBaseURL:          env("ORBITSCALE_DEEPAUDIT_LLM_BASE_URL", "https://api.openai.com/v1"),
		DeepauditSyncInterval:        envDuration("ORBITSCALE_DEEPAUDIT_SYNC_INTERVAL", 30*time.Second),
		DeepauditTimeout:             envDuration("ORBITSCALE_DEEPAUDIT_TIMEOUT", 60*time.Second),
		MetisBinary:                  env("ORBITSCALE_METIS_BINARY", "metis"),
		MetisVenv:                    env("ORBITSCALE_METIS_VENV", ""),
		MetisContainer:               env("ORBITSCALE_METIS_CONTAINER", ""),
		MetisContainerBinary:         env("ORBITSCALE_METIS_CONTAINER_BINARY", "metis"),
		MetisRepoRoot:                env("ORBITSCALE_METIS_REPO_ROOT", "/var/lib/orbitscale/metis/repos"),
		MetisWorkspaceRoot:           env("ORBITSCALE_METIS_WORKSPACE_ROOT", "/var/lib/orbitscale/metis/workspaces"),
		MetisModel:                   env("ORBITSCALE_METIS_MODEL", "gpt-4o-mini"),
		MetisBaseURL:                 metisBaseURL,
		MetisAPIKey:                  metisAPIKey,
		MetisEmbeddingModel:          env("ORBITSCALE_METIS_EMBEDDING_MODEL", "text-embedding-3-large"),
		MetisEmbeddingBaseURL:        env("ORBITSCALE_METIS_EMBEDDING_BASE_URL", metisBaseURL),
		MetisBackend:                 env("ORBITSCALE_METIS_BACKEND", "chroma"),
		MetisChromaDir:               env("ORBITSCALE_METIS_CHROMA_DIR", ""),
		MetisCheckpoints:             envBool("ORBITSCALE_METIS_CHECKPOINTS", true),
		MetisTimeout:                 envDuration("ORBITSCALE_METIS_TIMEOUT", 0),
		MetisConcurrency:             envInt("ORBITSCALE_METIS_CONCURRENCY", 0),
		MetisMaxWorkers:              envInt("ORBITSCALE_METIS_MAX_WORKERS", 0),
		MetisMaxTokenLength:          int64(envInt("ORBITSCALE_METIS_MAX_TOKEN_LENGTH", 0)),
		MetisMaxActiveNodes:          envInt("ORBITSCALE_METIS_MAX_ACTIVE_NODES", 0),
		MetisMaxConcurrentExecutions: envInt("ORBITSCALE_METIS_MAX_CONCURRENT_EXECUTIONS", 0),
		MetisReviewIncludePaths:      envList("ORBITSCALE_METIS_REVIEW_INCLUDE_PATHS"),
		MetisReviewExcludePaths:      envList("ORBITSCALE_METIS_REVIEW_EXCLUDE_PATHS"),
		MetisFormats:                 metisFormats,
		MetisLogLevel:                env("ORBITSCALE_METIS_LOG_LEVEL", "ERROR"),
		ChainBinary:                  env("ORBITSCALE_CHAIN_BINARY", "pi"),
		ChainWorkspaceRoot:           env("ORBITSCALE_CHAIN_WORKSPACE_ROOT", "/var/lib/orbitscale/orchestrator/chains"),
		ChainBaseURL:                 env("ORBITSCALE_CHAIN_AI_BASE_URL", "https://api.openai.com/v1"),
		ChainModel:                   env("ORBITSCALE_CHAIN_MODEL", "openai/gpt-4o-mini"),
		ChainAPIKey:                  os.Getenv("ORBITSCALE_CHAIN_AI_API_KEY"),
		ChainThinkingLevel:           env("ORBITSCALE_CHAIN_THINKING_LEVEL", "high"),
		ChainWorkers:                 envInt("ORBITSCALE_CHAIN_WORKERS", 3),
		ChainTimeout:                 envDuration("ORBITSCALE_CHAIN_TIMEOUT", 5*time.Minute),
		ValidationSandbox:            env("ORBITSCALE_VALIDATION_SANDBOX", "dry-run"),
		ValidationMaxTimeBudget:      envDuration("ORBITSCALE_VALIDATION_MAX_TIME", 30*time.Minute),
		ValidationMaxQueued:          envInt("ORBITSCALE_VALIDATION_MAX_QUEUED", 25),
		ValidationPentAGIImage:       env("ORBITSCALE_PENTAGI_IMAGE", "pentagi:operator-provided"),
		ValidationPentAGIModel:       env("ORBITSCALE_PENTAGI_MODEL", "operator-configured"),
		ValidationARTEXImage:         env("ORBITSCALE_ARTEX_IMAGE", "artex:operator-provided"),
		ValidationStrixImage:         env("ORBITSCALE_STRIX_IMAGE", "strix:operator-provided"),
		ValidationEgressProxy:        os.Getenv("ORBITSCALE_VALIDATION_EGRESS_PROXY"),

		AgentID:                  os.Getenv("ORBITSCALE_AGENT_ID"),
		AgentServer:              env("ORBITSCALE_AGENT_SERVER", "http://127.0.0.1:8080"),
		AgentKey:                 os.Getenv("ORBITSCALE_AGENT_KEY"),
		AgentConcurrency:         envInt("ORBITSCALE_AGENT_CONCURRENCY", 2),
		AgentRate:                envInt("ORBITSCALE_AGENT_RATE", 200),
		AgentPublic:              envBool("ORBITSCALE_AGENT_ALLOW_PUBLIC", false),
		AgentTimeout:             envDuration("ORBITSCALE_AGENT_TIMEOUT", 5*time.Second),
		AgentEgress:              env("ORBITSCALE_AGENT_EGRESS", "direct"),
		AgentEgressID:            env("ORBITSCALE_AGENT_EGRESS_ID", ""),
		FrameworkEgressInterface: env("ORBITSCALE_FRAMEWORK_EGRESS_INTERFACE", ""),
		FrameworkEvasion:         envBool("ORBITSCALE_FRAMEWORK_EVASION", true),
		FrameworkNoiseFilter:     envBool("ORBITSCALE_FRAMEWORK_NOISE_FILTER", true),
		FrameworkProxyURL:        env("ORBITSCALE_FRAMEWORK_PROXY_URL", ""),
		FrameworkProxyCA:         env("ORBITSCALE_FRAMEWORK_PROXY_CA", ""),
		FrameworkTrafficDir:      env("ORBITSCALE_FRAMEWORK_TRAFFIC_DIR", "/var/lib/orbitscale/framework-traffic"),
		MasscanBinary:            env("ORBITSCALE_MASSCAN_BIN", "masscan"),
		MasscanRate:              envInt("ORBITSCALE_MASSCAN_RATE", 1000),
		MasscanWait:              envDuration("ORBITSCALE_MASSCAN_WAIT", 3*time.Second),
		DiscoveryFallback:        envBool("ORBITSCALE_DISCOVERY_FALLBACK", false),

		Env:                   env("ORBITSCALE_ENV", "development"),
		ProofTTL:              envDuration("ORBITSCALE_PROOF_TTL", 90*24*time.Hour),
		ProofReverifyInterval: envDuration("ORBITSCALE_PROOF_REVERIFY_INTERVAL", 24*time.Hour),
		ProofReverifyWindow:   envDuration("ORBITSCALE_PROOF_REVERIFY_WINDOW", 7*24*time.Hour),
	}
	return c
}

// WithDefaults fills the hardening values for callers that construct Config
// directly (tests, embedded deployments). Explicit non-zero values win.
func (c Config) WithDefaults() Config {
	if c.DefaultRateLimit <= 0 {
		c.DefaultRateLimit = 600
	}
	if c.MaxRequestBodyBytes <= 0 {
		c.MaxRequestBodyBytes = 128 << 20
	}
	if c.RequestTimeout <= 0 {
		c.RequestTimeout = 60 * time.Second
	}
	if c.ReadTimeout <= 0 {
		c.ReadTimeout = 60 * time.Second
	}
	if c.WriteTimeout <= 0 {
		c.WriteTimeout = 60 * time.Second
	}
	if c.IdleTimeout <= 0 {
		c.IdleTimeout = 120 * time.Second
	}
	if c.ShutdownTimeout <= 0 {
		c.ShutdownTimeout = 20 * time.Second
	}
	if c.MaxHeaderBytes <= 0 {
		c.MaxHeaderBytes = 1 << 20
	}
	if c.RateLimitPerOrg <= 0 {
		c.RateLimitPerOrg = 3000
	}
	if c.ConcurrencyPerKey <= 0 {
		c.ConcurrencyPerKey = 32
	}
	if c.ConcurrencyPerOrg <= 0 {
		c.ConcurrencyPerOrg = 64
	}
	if c.MaxInflight <= 0 {
		c.MaxInflight = 512
	}
	if c.QueryTimeout <= 0 {
		c.QueryTimeout = 10 * time.Second
	}
	if c.QueryMaxCost <= 0 {
		c.QueryMaxCost = 200
	}
	if c.QueryMaxLength <= 0 {
		c.QueryMaxLength = 4096
	}
	if strings.TrimSpace(c.OTelServiceName) == "" {
		c.OTelServiceName = "orbitscale"
	}
	if c.OTelSampleRatio <= 0 || c.OTelSampleRatio > 1 {
		c.OTelSampleRatio = 1
	}
	if strings.TrimSpace(c.Env) == "" {
		c.Env = "development"
	}
	if c.CVESyncInterval <= 0 {
		c.CVESyncInterval = 24 * time.Hour
	}
	if c.CVESyncDays <= 0 {
		c.CVESyncDays = 3
	}
	if c.CVESyncBackoff <= 0 {
		c.CVESyncBackoff = time.Minute
	}
	if c.CVESyncMaxBackoff <= 0 {
		c.CVESyncMaxBackoff = 6 * time.Hour
	}
	if c.CVESyncMaxBackoff < c.CVESyncBackoff {
		c.CVESyncMaxBackoff = c.CVESyncBackoff
	}
	if c.CVESyncRematchLimit <= 0 {
		c.CVESyncRematchLimit = 5000
	}
	if c.CVEBackfillChunkDays <= 0 || c.CVEBackfillChunkDays > 120 {
		c.CVEBackfillChunkDays = 120
	}
	if c.CairnSyncInterval <= 0 {
		c.CairnSyncInterval = 30 * time.Second
	}
	if c.CairnTimeout <= 0 {
		c.CairnTimeout = 30 * time.Second
	}
	if strings.TrimSpace(c.CairnDispatchProfile) == "" {
		c.CairnDispatchProfile = "default"
	}
	if strings.TrimSpace(c.ShannonNetwork) == "" {
		c.ShannonNetwork = "shannon-net"
	}
	if strings.TrimSpace(c.ShannonTemporalName) == "" {
		c.ShannonTemporalName = "shannon-temporal"
	}
	if strings.TrimSpace(c.ShannonTemporalImage) == "" {
		c.ShannonTemporalImage = "temporalio/temporal:latest"
	}
	if strings.TrimSpace(c.ShannonImage) == "" {
		c.ShannonImage = "keygraph/shannon:latest"
	}
	if strings.TrimSpace(c.ShannonBaseURL) == "" {
		c.ShannonBaseURL = "https://api.openai.com/v1"
	}
	if strings.TrimSpace(c.ShannonModel) == "" {
		c.ShannonModel = "openai:gpt-4o-mini"
	}
	if strings.TrimSpace(c.ShannonFallbackModel) == "" {
		c.ShannonFallbackModel = c.ShannonModel
	}
	if c.ShannonSyncInterval <= 0 {
		c.ShannonSyncInterval = 30 * time.Second
	}
	if c.ShannonCommandTimeout <= 0 {
		c.ShannonCommandTimeout = 45 * time.Second
	}
	if c.DeepauditSyncInterval <= 0 {
		c.DeepauditSyncInterval = 30 * time.Second
	}
	if c.DeepauditTimeout <= 0 {
		c.DeepauditTimeout = 60 * time.Second
	}
	if strings.TrimSpace(c.ChainBinary) == "" {
		c.ChainBinary = "pi"
	}
	if strings.TrimSpace(c.ChainWorkspaceRoot) == "" {
		c.ChainWorkspaceRoot = "/var/lib/orbitscale/orchestrator/chains"
	}
	if strings.TrimSpace(c.ChainBaseURL) == "" {
		c.ChainBaseURL = "https://api.openai.com/v1"
	}
	if strings.TrimSpace(c.ChainModel) == "" {
		c.ChainModel = "openai/gpt-4o-mini"
	}
	if strings.TrimSpace(c.ChainAPIKey) == "" {
		c.ChainAPIKey = firstNonEmptyString(c.DeepsecAPIKey, c.ShannonAPIKey)
	}
	if strings.TrimSpace(c.ChainThinkingLevel) == "" {
		c.ChainThinkingLevel = "high"
	}
	if c.ChainWorkers <= 0 {
		c.ChainWorkers = 3
	}
	if c.ChainWorkers > 6 {
		c.ChainWorkers = 6
	}
	if c.ChainTimeout <= 0 {
		c.ChainTimeout = 5 * time.Minute
	}
	return c
}

// loadDotEnv reads a local .env file for developer convenience. It never
// overwrites variables already present in the environment, so containers and
// supervisors remain authoritative.
func loadDotEnv() {
	data, err := os.ReadFile(".env")
	if err != nil {
		return
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		v = strings.Trim(v, `"'`)
		if k == "" {
			continue
		}
		if _, exists := os.LookupEnv(k); !exists {
			_ = os.Setenv(k, v)
		}
	}
}

func env(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func envInt(k string, def int) int {
	v := strings.TrimSpace(os.Getenv(k))
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		return def
	}
	return n
}

func envInt64(k string, def int64) int64 {
	v := strings.TrimSpace(os.Getenv(k))
	if v == "" {
		return def
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n <= 0 {
		return def
	}
	return n
}

func envFloat(k string, def float64) float64 {
	v := strings.TrimSpace(os.Getenv(k))
	if v == "" {
		return def
	}
	n, err := strconv.ParseFloat(v, 64)
	if err != nil || n <= 0 {
		return def
	}
	return n
}

func envList(k string) []string {
	raw := strings.TrimSpace(os.Getenv(k))
	if raw == "" {
		return nil
	}
	out := make([]string, 0, 4)
	for _, item := range strings.Split(raw, ",") {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}

func envHostMap(k string) map[string]string {
	out := map[string]string{}
	for _, item := range envList(k) {
		host, value, ok := strings.Cut(item, "=")
		host = strings.TrimSpace(host)
		value = strings.TrimSpace(value)
		if ok && host != "" && value != "" {
			out[host] = value
		}
	}
	return out
}

func envBool(k string, def bool) bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(k)))
	switch v {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	}
	return def
}

func envDuration(k string, def time.Duration) time.Duration {
	v := strings.TrimSpace(os.Getenv(k))
	if v == "" {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		return def
	}
	return d
}

func firstNonEmptyString(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}
