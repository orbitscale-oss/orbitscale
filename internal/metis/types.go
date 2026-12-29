package metis

import (
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Config controls the server-side Metis CLI adapter. Zero-value timeouts mean
// unlimited execution; zero-value concurrency keeps the upstream default.
type Config struct {
	Binary                  string
	Venv                    string
	Container               string
	ContainerBinary         string
	RepoRoot                string
	WorkspaceRoot           string
	Model                   string
	BaseURL                 string
	APIKey                  string
	EmbeddingModel          string
	EmbeddingBaseURL        string
	Backend                 string
	ChromaDir               string
	Checkpoints             bool
	Timeout                 time.Duration
	Concurrency             int
	MaxWorkers              int
	MaxTokenLength          int64
	MaxActiveNodes          int
	MaxConcurrentExecutions int
	ReviewCodeIncludePaths  []string
	ReviewCodeExcludePaths  []string
	Formats                 []string
	LogLevel                string
	ExtraEnv                []string
}

const (
	// DefaultBaseURL is a neutral OpenAI-compatible endpoint used when the
	// operator does not configure a provider base URL.
	DefaultBaseURL = "https://api.openai.com/v1"
	// DefaultModel is a generic model used when no model is configured.
	DefaultModel = "gpt-4o-mini"
	// DefaultEmbeddingModel keeps the upstream OpenAI-compatible embedding default.
	DefaultEmbeddingModel = "text-embedding-3-large"
)

// ConfigFromEnv builds the adapter configuration from ORBITSCALE_METIS_* env
// vars. The default endpoint is a neutral OpenAI-compatible route.
func ConfigFromEnv() Config {
	baseURL := env("ORBITSCALE_METIS_BASE_URL", DefaultBaseURL)
	apiKey := os.Getenv("ORBITSCALE_METIS_API_KEY")
	if strings.TrimSpace(apiKey) == "" {
		apiKey = os.Getenv("ORBITSCALE_SHANNON_AI_API_KEY")
	}
	if strings.TrimSpace(apiKey) == "" {
		apiKey = os.Getenv("ORBITSCALE_DEEPSEC_AI_API_KEY")
	}
	formats := envList("ORBITSCALE_METIS_FORMATS")
	if len(formats) == 0 {
		formats = []string{"json", "sarif", "html", "csv"}
	}
	return Config{
		Binary:                  env("ORBITSCALE_METIS_BINARY", "metis"),
		Venv:                    env("ORBITSCALE_METIS_VENV", ""),
		Container:               env("ORBITSCALE_METIS_CONTAINER", ""),
		ContainerBinary:         env("ORBITSCALE_METIS_CONTAINER_BINARY", "metis"),
		RepoRoot:                env("ORBITSCALE_METIS_REPO_ROOT", "/var/lib/orbitscale/metis/repos"),
		WorkspaceRoot:           env("ORBITSCALE_METIS_WORKSPACE_ROOT", "/var/lib/orbitscale/metis/workspaces"),
		Model:                   env("ORBITSCALE_METIS_MODEL", DefaultModel),
		BaseURL:                 baseURL,
		APIKey:                  apiKey,
		EmbeddingModel:          env("ORBITSCALE_METIS_EMBEDDING_MODEL", DefaultEmbeddingModel),
		EmbeddingBaseURL:        env("ORBITSCALE_METIS_EMBEDDING_BASE_URL", baseURL),
		Backend:                 env("ORBITSCALE_METIS_BACKEND", "chroma"),
		ChromaDir:               env("ORBITSCALE_METIS_CHROMA_DIR", ""),
		Checkpoints:             envBool("ORBITSCALE_METIS_CHECKPOINTS", true),
		Timeout:                 envDuration("ORBITSCALE_METIS_TIMEOUT", 0),
		Concurrency:             envInt("ORBITSCALE_METIS_CONCURRENCY", 0),
		MaxWorkers:              envInt("ORBITSCALE_METIS_MAX_WORKERS", 0),
		MaxTokenLength:          int64(envInt("ORBITSCALE_METIS_MAX_TOKEN_LENGTH", 0)),
		MaxActiveNodes:          envInt("ORBITSCALE_METIS_MAX_ACTIVE_NODES", 0),
		MaxConcurrentExecutions: envInt("ORBITSCALE_METIS_MAX_CONCURRENT_EXECUTIONS", 0),
		ReviewCodeIncludePaths:  envList("ORBITSCALE_METIS_REVIEW_INCLUDE_PATHS"),
		ReviewCodeExcludePaths:  envList("ORBITSCALE_METIS_REVIEW_EXCLUDE_PATHS"),
		Formats:                 formats,
		LogLevel:                env("ORBITSCALE_METIS_LOG_LEVEL", "ERROR"),
	}
}

// CommandOptions models the complete metis CLI flag and interactive command
// surface. Model/embedding/checkpoint fields map into the per-task trusted
// metis.yaml; all other fields are forwarded as CLI argv.
type CommandOptions struct {
	ProjectSchema       string   `json:"project_schema,omitempty"`
	Config              string   `json:"config,omitempty"`
	ChromaDir           string   `json:"chroma_dir,omitempty"`
	QdrantURL           string   `json:"qdrant_url,omitempty"`
	CodebasePath        string   `json:"codebase_path,omitempty"`
	Backend             string   `json:"backend,omitempty"`
	LogFile             string   `json:"log_file,omitempty"`
	LogLevel            string   `json:"log_level,omitempty"`
	LogWorkflowDebug    bool     `json:"log_workflow_debug,omitempty"`
	LogWorkflowDebugDir string   `json:"log_workflow_debug_path,omitempty"`
	CustomPrompt        string   `json:"custom_prompt,omitempty"`
	CustomPromptContent string   `json:"custom_prompt_content,omitempty"`
	Version             bool     `json:"version,omitempty"`
	Verbose             bool     `json:"verbose,omitempty"`
	Quiet               bool     `json:"quiet,omitempty"`
	OutputFile          []string `json:"output_file,omitempty"`
	OutputFiles         []string `json:"output_files,omitempty"`
	Interactive         bool     `json:"interactive,omitempty"`
	Triage              bool     `json:"triage,omitempty"`
	IncludeTriaged      bool     `json:"include_triaged,omitempty"`
	Model               string   `json:"model,omitempty"`
	EmbeddingModel      string   `json:"embedding_model,omitempty"`
	ReasoningEffort     string   `json:"reasoning_effort,omitempty"`
	Temperature         *float64 `json:"temperature,omitempty"`
	MaxTokens           *int     `json:"max_tokens,omitempty"`
	SimilarityTopK      *int     `json:"similarity_top_k,omitempty"`
	MaxTokenLength      int64    `json:"max_token_length,omitempty"`
	Concurrency         int      `json:"concurrency,omitempty"`
	MaxWorkers          int      `json:"max_workers,omitempty"`
	Checkpoints         *bool    `json:"checkpoints,omitempty"`
	Target              string   `json:"target,omitempty"`
	Path                string   `json:"path,omitempty"`
	Question            string   `json:"question,omitempty"`
	Patch               string   `json:"patch,omitempty"`
	PatchName           string   `json:"patch_name,omitempty"`
	Formats             []string `json:"formats,omitempty"`
	OutputPrefix        string   `json:"output_prefix,omitempty"`
	Args                []string `json:"args,omitempty"`
}

// RunRequest is one CLI command invocation inside one preserved task workspace.
type RunRequest struct {
	TaskID         string         `json:"task_id"`
	RunID          string         `json:"run_id,omitempty"`
	OrgID          string         `json:"org_id,omitempty"`
	Workspace      string         `json:"workspace"`
	RepoPath       string         `json:"repo_path,omitempty"`
	Command        string         `json:"command,omitempty"`
	Target         string         `json:"target,omitempty"`
	Question       string         `json:"question,omitempty"`
	Options        CommandOptions `json:"options"`
	TimeoutSeconds int            `json:"timeout_seconds,omitempty"`
	LogName        string         `json:"log_name,omitempty"`
}

// CommandRecord is one historical invocation and log file in task metadata.
type CommandRecord struct {
	RunID       string   `json:"run_id,omitempty"`
	Command     string   `json:"command"`
	Target      string   `json:"target,omitempty"`
	Question    string   `json:"question,omitempty"`
	Args        []string `json:"args,omitempty"`
	StartedAt   string   `json:"started_at,omitempty"`
	CompletedAt string   `json:"completed_at,omitempty"`
	Status      string   `json:"status,omitempty"`
	Log         string   `json:"log,omitempty"`
	Trace       string   `json:"trace,omitempty"`
	Phase       string   `json:"phase,omitempty"`
	Error       string   `json:"error,omitempty"`
}

// TaskMeta is persisted in the workspace so resume/retry keep every launch
// option and command history.
type TaskMeta struct {
	TaskID         string          `json:"task_id"`
	OrgID          string          `json:"org_id,omitempty"`
	Name           string          `json:"name,omitempty"`
	Repository     string          `json:"repository,omitempty"`
	RepoPath       string          `json:"repo_path,omitempty"`
	Goal           string          `json:"goal,omitempty"`
	Command        string          `json:"command"`
	Target         string          `json:"target,omitempty"`
	Question       string          `json:"question,omitempty"`
	Options        CommandOptions  `json:"options"`
	TimeoutSeconds int             `json:"timeout_seconds,omitempty"`
	Runs           []CommandRecord `json:"runs,omitempty"`
	History        []CommandRecord `json:"history,omitempty"`
	CreatedAt      string          `json:"created_at,omitempty"`
	UpdatedAt      string          `json:"updated_at,omitempty"`
}

// Artifact describes one output/report/export/trace/log file in a workspace.
type Artifact struct {
	Name        string `json:"name"`
	Path        string `json:"path"`
	Kind        string `json:"kind"`
	ContentType string `json:"content_type,omitempty"`
	Size        int64  `json:"size"`
	ModifiedAt  string `json:"modified_at,omitempty"`
}

// ConsoleLog is one full raw CLI log file. API responses redact but never
// truncate it.
type ConsoleLog struct {
	Name       string `json:"name"`
	Path       string `json:"path"`
	Size       int64  `json:"size"`
	ModifiedAt string `json:"modified_at,omitempty"`
	Content    string `json:"content,omitempty"`
}

// Finding is one normalized Metis review finding.
type Finding struct {
	ID             string         `json:"id"`
	ExternalID     string         `json:"external_id"`
	Title          string         `json:"title"`
	Name           string         `json:"name"`
	VulnClass      string         `json:"vuln_class"`
	CWE            string         `json:"cwe,omitempty"`
	Severity       string         `json:"severity"`
	Status         string         `json:"status"`
	Confidence     string         `json:"confidence,omitempty"`
	Summary        string         `json:"summary"`
	Evidence       string         `json:"evidence"`
	Recommendation string         `json:"recommendation"`
	FilePath       string         `json:"file_path"`
	LineNumbers    []int          `json:"line_numbers,omitempty"`
	Verification   string         `json:"verification,omitempty"`
	Data           map[string]any `json:"data,omitempty"`
}

// Asset is one normalized task asset (source file/repository).
type Asset struct {
	ID         string         `json:"id"`
	ExternalID string         `json:"external_id"`
	Type       string         `json:"type"`
	Value      string         `json:"value"`
	Path       string         `json:"path,omitempty"`
	Data       map[string]any `json:"data,omitempty"`
}

// Event is one normalized trace/console/activity event.
type Event struct {
	ID      string         `json:"id"`
	At      string         `json:"at,omitempty"`
	Session string         `json:"session"`
	Kind    string         `json:"kind"`
	Label   string         `json:"label,omitempty"`
	Tool    string         `json:"tool,omitempty"`
	Message string         `json:"message"`
	IsError bool           `json:"is_error,omitempty"`
	Data    map[string]any `json:"data,omitempty"`
}

// Usage aggregates token usage imported from Metis usage summaries/traces.
type Usage struct {
	InputTokens      int64          `json:"input_tokens"`
	OutputTokens     int64          `json:"output_tokens"`
	CacheReadTokens  int64          `json:"cache_read_tokens"`
	CacheWriteTokens int64          `json:"cache_write_tokens"`
	TotalTokens      int64          `json:"total_tokens"`
	Requests         int64          `json:"requests"`
	Turns            int64          `json:"turns"`
	CostUSD          float64        `json:"cost_usd"`
	FilesAnalyzed    int            `json:"files_analyzed"`
	Candidates       int            `json:"candidates"`
	Models           map[string]any `json:"models,omitempty"`
}

// WorkspaceDetails is the complete inspected workspace state for one task.
type WorkspaceDetails struct {
	Runs      []CommandRecord `json:"runs"`
	Findings  []Finding       `json:"findings"`
	Assets    []Asset         `json:"assets"`
	Events    []Event         `json:"events"`
	Usage     Usage           `json:"usage"`
	Artifacts []Artifact      `json:"artifacts"`
	Reports   []Artifact      `json:"reports"`
	Exports   []Artifact      `json:"exports"`
	Console   []ConsoleLog    `json:"console_logs"`
	Traces    []Artifact      `json:"traces"`
	TaskMeta  *TaskMeta       `json:"task_meta,omitempty"`
}

// RunUpdate is emitted by the async CLI runner to keep the store synchronized.
type RunUpdate struct {
	Status    string
	Phase     string
	LastError string
	Summary   map[string]any
	Run       *CommandRecord
	Details   *WorkspaceDetails
}

// RepositoryRequest supports cloning or selecting an existing workspace repo.
type RepositoryRequest struct {
	URL    string `json:"url"`
	Branch string `json:"branch"`
	Name   string `json:"name"`
	Path   string `json:"path"`
}

var safeNamespace = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)

var safeCommandChars = regexp.MustCompile(`^[A-Za-z0-9_@%+=:,./-]+$`)

func env(key, fallback string) string {
	if value, ok := os.LookupEnv(key); ok && strings.TrimSpace(value) != "" {
		return strings.TrimSpace(value)
	}
	return fallback
}

func envInt(key string, fallback int) int {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback
	}
	value, err := strconv.Atoi(raw)
	if err != nil {
		return fallback
	}
	return value
}

func envBool(key string, fallback bool) bool {
	raw := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	switch raw {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		return fallback
	}
}

func envList(key string) []string {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if value := strings.TrimSpace(part); value != "" {
			out = append(out, value)
		}
	}
	return out
}

func envDuration(key string, fallback time.Duration) time.Duration {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback
	}
	if seconds, err := strconv.Atoi(raw); err == nil {
		if seconds <= 0 {
			return 0
		}
		return time.Duration(seconds) * time.Second
	}
	value, err := time.ParseDuration(raw)
	if err != nil || value <= 0 {
		return 0
	}
	return value
}
