// Package shannon integrates Orbitscale with the Shannon autonomous pentest framework.
//
// Shannon does not expose a REST API. Its public integration surface is the
// Temporal-backed worker container and the artifacts written under a workspace.
// This package wraps that CLI/container contract, normalizes its report output,
// and keeps the Docker network, workspaces, and credentials server-side.
package shannon

import "time"

const (
	// DefaultAgentTimeoutHours defers to Shannon's own default when zero.
	DefaultAgentTimeoutHours = 0
)

// Config controls the local Shannon container adapter. An empty WorkspaceRoot or
// RepoRoot disables the connector.
type Config struct {
	DockerBinary      string
	WorkspaceRoot     string
	RepoRoot          string
	ComposeFile       string
	Network           string
	TemporalContainer string
	TemporalImage     string
	Image             string
	Model             string
	APIKey            string
	BaseURL           string
	FallbackModel     string
	HostOverrides     map[string]string
	CommandTimeout    time.Duration
	FrameworkProxy    string
	FrameworkProxyCA  string
}

// Rule is one Shannon scope/focus rule.
type Rule struct {
	Description string `json:"description,omitempty" yaml:"description,omitempty"`
	Type        string `json:"type" yaml:"type"`
	Value       string `json:"value" yaml:"value"`
}

// Rules controls what Shannon should avoid or prioritize.
type Rules struct {
	Avoid []Rule `json:"avoid,omitempty" yaml:"avoid,omitempty"`
	Focus []Rule `json:"focus,omitempty" yaml:"focus,omitempty"`
}

// SuccessCondition is Shannon's login success predicate.
type SuccessCondition struct {
	Type  string `json:"type" yaml:"type"`
	Value string `json:"value" yaml:"value"`
}

// EmailLogin configures a mailbox-backed login flow.
type EmailLogin struct {
	Address  string `json:"address" yaml:"address"`
	Password string `json:"password,omitempty" yaml:"password,omitempty"`
	TOTP     string `json:"totp_secret,omitempty" yaml:"totp_secret,omitempty"`
}

// Credentials are passed to Shannon's authenticated-testing runtime.
type Credentials struct {
	Username   string      `json:"username" yaml:"username"`
	Password   string      `json:"password,omitempty" yaml:"password,omitempty"`
	TOTP       string      `json:"totp_secret,omitempty" yaml:"totp_secret,omitempty"`
	EmailLogin *EmailLogin `json:"email_login,omitempty" yaml:"email_login,omitempty"`
}

// Authentication configures Shannon's login flow. Secrets are written only to
// the server-side workspace config and never returned by the API.
type Authentication struct {
	LoginType        string            `json:"login_type" yaml:"login_type"`
	LoginURL         string            `json:"login_url" yaml:"login_url"`
	Credentials      Credentials       `json:"credentials" yaml:"credentials"`
	LoginFlow        []string          `json:"login_flow,omitempty" yaml:"login_flow,omitempty"`
	SuccessCondition *SuccessCondition `json:"success_condition,omitempty" yaml:"success_condition,omitempty"`
}

// ReportOptions mirrors Shannon's structured report filters.
type ReportOptions struct {
	MinSeverity   string `json:"min_severity,omitempty" yaml:"min_severity,omitempty"`
	MinConfidence string `json:"min_confidence,omitempty" yaml:"min_confidence,omitempty"`
	Guidance      string `json:"guidance,omitempty" yaml:"guidance,omitempty"`
	SARIF         *bool  `json:"sarif,omitempty" yaml:"-"`
}

// TaskRequest is the complete user-relevant Shannon task contract Orbitscale supports.
type TaskRequest struct {
	Name                   string          `json:"name,omitempty"`
	TargetURL              string          `json:"target_url"`
	Repository             string          `json:"repository"`
	Description            string          `json:"description,omitempty"`
	Goal                   string          `json:"goal,omitempty"`
	RulesOfEngagement      string          `json:"rules_of_engagement,omitempty"`
	Exploit                *bool           `json:"exploit,omitempty"`
	AgenticSAST            *bool           `json:"agentic_sast,omitempty"`
	AgentTimeoutHours      int             `json:"agent_timeout_hours,omitempty"`
	MaxConcurrency         int             `json:"max_concurrency,omitempty"`
	Model                  string          `json:"model,omitempty"`
	Rules                  Rules           `json:"rules,omitempty"`
	Authentication         *Authentication `json:"authentication,omitempty"`
	ClearAuthentication    bool            `json:"clear_authentication,omitempty"`
	ValidateAuth           bool            `json:"validate_auth,omitempty"`
	ValidateModel          bool            `json:"validate_model,omitempty"`
	Report                 ReportOptions   `json:"report,omitempty"`
	ClearRules             bool            `json:"clear_rules,omitempty"`
	ClearRulesOfEngagement bool            `json:"clear_rules_of_engagement,omitempty"`
	ClearReport            bool            `json:"clear_report,omitempty"`
	ClearAgentTimeout      bool            `json:"clear_agent_timeout,omitempty"`
	ClearMaxConcurrency    bool            `json:"clear_max_concurrency,omitempty"`
	SourceNamespace        string          `json:"-"`
}

// Task is the normalized task identity returned by the adapter. Workspace is
// Orbitscale's stable external task id; WorkflowID changes when a workspace resumes.
type Task struct {
	ID                string    `json:"id"`
	Workspace         string    `json:"workspace"`
	WorkflowID        string    `json:"workflow_id"`
	Model             string    `json:"model"`
	AgentTimeoutHours int       `json:"agent_timeout_hours,omitempty"`
	MaxConcurrency    int       `json:"max_concurrency,omitempty"`
	TaskQueue         string    `json:"-"`
	ContainerID       string    `json:"-"`
	TargetURL         string    `json:"target_url"`
	Repository        string    `json:"repository"`
	Name              string    `json:"name"`
	Description       string    `json:"description"`
	Goal              string    `json:"goal"`
	Status            string    `json:"status"`
	Phase             string    `json:"phase,omitempty"`
	StartedAt         time.Time `json:"started_at,omitempty"`
	UpdatedAt         time.Time `json:"updated_at,omitempty"`
	LastError         string    `json:"last_error,omitempty"`
	ValidateAuth      bool      `json:"validate_auth,omitempty"`
	ValidateModel     bool      `json:"validate_model,omitempty"`
	ConfigFile        string    `json:"-"`
	WorkspaceDir      string    `json:"-"`
	SourceNamespace   string    `json:"-"`
}

// AgentRun is one Shannon agent/phase row derived from status artifacts.
type AgentRun struct {
	Key              string  `json:"key"`
	Label            string  `json:"label"`
	Phase            string  `json:"phase"`
	Status           string  `json:"status"`
	Attempt          int     `json:"attempt,omitempty"`
	DurationMS       int64   `json:"duration_ms,omitempty"`
	CostUSD          float64 `json:"cost_usd,omitempty"`
	Turns            int     `json:"turns,omitempty"`
	Error            string  `json:"error,omitempty"`
	InputTokens      int64   `json:"input_tokens,omitempty"`
	OutputTokens     int64   `json:"output_tokens,omitempty"`
	CacheReadTokens  int64   `json:"cache_read_tokens,omitempty"`
	CacheWriteTokens int64   `json:"cache_write_tokens,omitempty"`
	TotalTokens      int64   `json:"total_tokens,omitempty"`
}

// TokenUsage is cumulative usage for one framework task or resume history.
type TokenUsage struct {
	Model            string  `json:"model,omitempty"`
	InputTokens      int64   `json:"input_tokens"`
	OutputTokens     int64   `json:"output_tokens"`
	CacheReadTokens  int64   `json:"cache_read_tokens"`
	CacheWriteTokens int64   `json:"cache_write_tokens"`
	TotalTokens      int64   `json:"total_tokens"`
	Turns            int     `json:"turns"`
	CostUSD          float64 `json:"cost_usd"`
}

// Status is a point-in-time, bounded view of one Shannon run.
type Status struct {
	Status         string     `json:"status"`
	TemporalStatus string     `json:"temporal_status,omitempty"`
	Phase          string     `json:"phase,omitempty"`
	ElapsedMS      int64      `json:"elapsed_ms,omitempty"`
	StartedAt      *time.Time `json:"started_at,omitempty"`
	EndedAt        *time.Time `json:"ended_at,omitempty"`
	FailureMessage string     `json:"failure_message,omitempty"`
	PartialReasons []string   `json:"partial_reasons,omitempty"`
	UsageComplete  *bool      `json:"usage_accounting_complete,omitempty"`
	TotalCostUSD   float64    `json:"total_cost_usd,omitempty"`
	TotalTurns     int        `json:"total_turns,omitempty"`
	Running        bool       `json:"running"`
	Runs           []AgentRun `json:"runs"`
	Usage          TokenUsage `json:"usage"`
}

// Asset is one normalized Shannon network asset.
type Asset struct {
	ExternalID string         `json:"external_id"`
	Type       string         `json:"type"`
	Value      string         `json:"value"`
	URL        string         `json:"url,omitempty"`
	Domain     string         `json:"domain,omitempty"`
	IP         string         `json:"ip,omitempty"`
	Port       int            `json:"port,omitempty"`
	Method     string         `json:"method,omitempty"`
	Source     string         `json:"source"`
	Data       map[string]any `json:"data,omitempty"`
}

// Finding is one normalized Shannon finding.
type Finding struct {
	ExternalID  string         `json:"external_id"`
	Title       string         `json:"title"`
	Category    string         `json:"category"`
	Severity    string         `json:"severity"`
	Status      string         `json:"status"`
	Confidence  string         `json:"confidence,omitempty"`
	OWASP       string         `json:"owasp,omitempty"`
	Location    string         `json:"location,omitempty"`
	Summary     string         `json:"summary"`
	Impact      string         `json:"impact,omitempty"`
	Evidence    string         `json:"evidence,omitempty"`
	Remediation string         `json:"remediation,omitempty"`
	AuthState   string         `json:"auth_state,omitempty"`
	Data        map[string]any `json:"data,omitempty"`
}

// ArtifactBundle is the complete structured result Shannon exposes for a task.
type ArtifactBundle struct {
	Report      map[string]any `json:"report,omitempty"`
	ReportError string         `json:"report_error,omitempty"`
	SARIF       map[string]any `json:"sarif,omitempty"`
	SARIFError  string         `json:"sarif_error,omitempty"`
	Markdown    string         `json:"-"`
	Assets      []Asset        `json:"assets"`
	Findings    []Finding      `json:"findings"`
	Coverage    map[string]any `json:"coverage"`
	NotAssessed []string       `json:"not_assessed,omitempty"`
}

// ArtifactFile is one fixed, tenant-owned Shannon deliverable. File paths are
// resolved server-side from an allow-list and never exposed to the caller.
type ArtifactFile struct {
	Name        string `json:"name"`
	Filename    string `json:"filename"`
	ContentType string `json:"content_type"`
	Size        int    `json:"size"`
	Available   bool   `json:"available"`
}

// ArtifactContent carries the bounded bytes for one exported deliverable.
type ArtifactContent struct {
	ArtifactFile
	Data []byte `json:"-"`
}

// Detail is the full task bundle rendered by Orbitscale. Raw is intentionally
// framework-native data that can grow without breaking the normalized fields.
type Detail struct {
	Task        Task             `json:"task"`
	Status      Status           `json:"status"`
	Request     map[string]any   `json:"request"`
	Config      map[string]any   `json:"config"`
	Scope       map[string]any   `json:"scope"`
	Constraints map[string]any   `json:"constraints"`
	Credentials map[string]any   `json:"credentials"`
	Coverage    map[string]any   `json:"coverage"`
	Intents     []AgentRun       `json:"intents"`
	Goals       []map[string]any `json:"goals"`
	Runs        []AgentRun       `json:"runs"`
	Assets      []Asset          `json:"assets"`
	Findings    []Finding        `json:"findings"`
	Activity    string           `json:"activity"`
	Raw         ArtifactBundle   `json:"raw"`
}
