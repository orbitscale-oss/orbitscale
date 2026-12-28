package validation

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// ShellConfig configures an operator-supplied framework image. Orbitscale does not
// distribute framework binaries; the operator publishes and pins a reviewed
// image that implements the stdin/stdout job contract.
type ShellConfig struct {
	Sandbox           Sandbox
	Image             string
	Command           []string
	ModelProvider     string
	Model             string
	ModelMaxTokens    int
	DefaultTokens     int
	DefaultTime       time.Duration
	EgressProxyURL    string
	ControlPlaneHosts []string
}

// ShellDefinition is the catalog metadata for one shell adapter.
type ShellDefinition struct {
	ID          string
	Name        string
	Vendor      string
	Version     string
	License     string
	Source      string
	Description string
	SafetyTier  string
	Image       string
	Command     string
	Playbooks   []Playbook
	Tags        []string
}

// ShellAdapter is a framework adapter that runs an operator image and maps its
// normalized JSON output into Orbitscale. Safety is enforced by the harness and
// sandbox, not by trusting the framework.
type ShellAdapter struct {
	def     ShellDefinition
	sandbox Sandbox
	cfg     ShellConfig
}

// NewShellAdapter creates a shell adapter and applies safe defaults.
func NewShellAdapter(def ShellDefinition, cfg ShellConfig) *ShellAdapter {
	if strings.TrimSpace(cfg.Image) == "" {
		cfg.Image = def.Image
	}
	if len(cfg.Command) == 0 {
		command := strings.TrimSpace(def.Command)
		if command == "" {
			command = def.ID + "-validation"
		}
		cfg.Command = []string{command}
	}
	if strings.TrimSpace(cfg.ModelProvider) == "" {
		cfg.ModelProvider = "operator-configured"
	}
	if strings.TrimSpace(cfg.Model) == "" {
		cfg.Model = "operator-configured"
	}
	if cfg.ModelMaxTokens <= 0 {
		cfg.ModelMaxTokens = 32000
	}
	if cfg.DefaultTokens <= 0 {
		cfg.DefaultTokens = 50000
	}
	if cfg.DefaultTime <= 0 {
		cfg.DefaultTime = 10 * time.Minute
	}
	if cfg.Sandbox == nil {
		cfg.Sandbox = NewDryRunSandbox()
	}
	return &ShellAdapter{def: def, sandbox: cfg.Sandbox, cfg: cfg}
}

// Manifest returns the immutable safety contract for the shell.
func (a *ShellAdapter) Manifest() Manifest {
	return Manifest{
		ID: a.def.ID, Name: a.def.Name, Vendor: a.def.Vendor, Version: a.def.Version,
		Image: a.cfg.Image, License: a.def.License, SBOM: "operator-supplied",
		Source: a.def.Source, Description: a.def.Description, SafetyTier: a.def.SafetyTier,
		AllowedTools: SafeAllowedActions(), DeniedActions: DefaultDeniedActions(),
		ModelPolicy: ModelPolicy{
			Provider: a.cfg.ModelProvider, Model: a.cfg.Model, MaxTokens: a.cfg.ModelMaxTokens,
			Temperature: 0, AllowExternal: false, DataClasses: []string{"public_exposure"},
		},
		Playbooks:          a.def.Playbooks,
		OutputSchema:       NormalizedSchema(),
		DefaultTokenBudget: a.cfg.DefaultTokens,
		DefaultTimeBudget:  a.cfg.DefaultTime,
		RequiresApproval:   true,
	}
}

// FrameworkJob is the stdin contract for an operator-supplied shell image.
type FrameworkJob struct {
	Version           string            `json:"version"`
	RunID             string            `json:"run_id,omitempty"`
	Framework         string            `json:"framework"`
	Scope             Scope             `json:"scope"`
	Objective         Objective         `json:"objective"`
	RulesOfEngagement RulesOfEngagement `json:"rules_of_engagement"`
	AllowedTools      []string          `json:"allowed_tools"`
	DeniedActions     []string          `json:"denied_actions"`
	ModelPolicy       ModelPolicy       `json:"model_policy"`
	Limits            Limits            `json:"limits"`
	EgressAllowlist   []string          `json:"egress_allowlist"`
}

// Run executes the job in the sandbox. A dry-run sandbox returns a plan
// observation and generates no target traffic.
func (a *ShellAdapter) Run(ctx context.Context, scope Scope, roe RulesOfEngagement, objective Objective) (*Result, error) {
	manifest := a.Manifest()
	limits := DefaultLimits()
	if objective.TimeBudget() > 0 && objective.TimeBudget() < limits.Timeout {
		limits.Timeout = objective.TimeBudget()
	}
	allow := ScopeEgressAllowlist(scope)
	mode := EgressDenyAll
	if len(allow) > 0 {
		mode = EgressAllowlist
	}
	job := FrameworkJob{
		Version: PentAGIOutputVersion, Framework: manifest.ID, Scope: scope,
		Objective: objective, RulesOfEngagement: roe,
		AllowedTools: manifest.AllowedTools, DeniedActions: manifest.DeniedActions,
		ModelPolicy: manifest.ModelPolicy, Limits: limits, EgressAllowlist: allow,
	}
	stdin, err := json.Marshal(job)
	if err != nil {
		return nil, fmt.Errorf("encode %s job: %w", manifest.ID, err)
	}
	runID := strings.TrimSpace(scope.RunID)
	if runID == "" {
		runID = scope.OrgID + "-" + scope.ScopeID
	}
	if strings.Trim(runID, "-") == "" {
		runID = scope.Domain
	}
	spec := SandboxSpec{
		RunID:   runID,
		Image:   a.cfg.Image,
		Command: append([]string{}, a.cfg.Command...),
		Stdin:   stdin,
		Env: map[string]string{
			"ORBITSCALE_VALIDATION_FRAMEWORK": manifest.ID,
			"ORBITSCALE_VALIDATION_OUTPUT":    PentAGIOutputVersion,
		},
		Limits:                  limits,
		Egress:                  EgressPolicy{Mode: mode, Allowlist: allow, ProxyURL: a.cfg.EgressProxyURL},
		Ephemeral:               true,
		NoControlPlane:          true,
		NoPersistentCredentials: true,
		ControlPlaneHosts:       append([]string{}, a.cfg.ControlPlaneHosts...),
		Labels:                  map[string]string{"orbitscale.validation.framework": manifest.ID},
	}
	out, err := a.sandbox.Run(ctx, spec)
	if err != nil {
		return nil, err
	}
	if out.DryRun {
		return dryRunResult(manifest, scope, objective, spec, out), nil
	}
	if out.ExitCode != 0 {
		return nil, fmt.Errorf("%w: %s sandbox exited %d: %s", ErrSandboxPolicy, manifest.ID, out.ExitCode, strings.TrimSpace(out.Stderr))
	}
	result, err := ParseResult([]byte(out.Stdout))
	if err != nil {
		return nil, err
	}
	if len(result.Usage.Egress) == 0 {
		result.Usage.Egress = append([]string{}, out.Egress...)
	}
	return result, nil
}

// Kill terminates one execution when the operator cancels or the kill switch
// flips. The run id scopes the kill to one sandbox.
func (a *ShellAdapter) Kill(ctx context.Context, runID string) error {
	if strings.TrimSpace(runID) == "" {
		return nil
	}
	return a.sandbox.Kill(ctx, runID)
}

// ARTEXDefinition returns the shell manifest metadata for ARTEX.
func ARTEXDefinition() ShellDefinition {
	return ShellDefinition{
		ID: "artex", Name: "ARTEX", Vendor: "ARTEX Project", Version: "validation-shell-v1",
		License: "AGPL-3.0", Source: "https://github.com/artex-project",
		Description: "Operator-supplied ARTEX image run inside Orbitscale's sandbox and scope envelope.",
		SafetyTier:  SafetyTierRestricted, Image: "artex:operator-provided", Command: "artex-validation",
		Playbooks: []Playbook{
			{
				ID: "admin-path-observation", Name: "Admin path observation",
				Description:  "Observe an administrative path and capture only bounded evidence.",
				Objective:    "Determine whether an admin path is reachable without exploitation.",
				AllowedTools: []string{"http.get", "http.head", "tls.inspect"}, TokenBudget: 60000,
				TimeBudgetSeconds: 900, RequiresApproval: true,
			},
			{
				ID: "data-endpoint-review", Name: "Data endpoint review",
				Description:  "Inspect unauthenticated data endpoint exposure without downloading records.",
				Objective:    "Confirm whether a data endpoint exposes records without authentication, bounded to headers and a short excerpt.",
				AllowedTools: []string{"http.get", "http.head"}, TokenBudget: 50000,
				TimeBudgetSeconds: 600, RequiresApproval: true,
			},
		},
		Tags: []string{"autonomous", "red-team"},
	}
}

// NewARTEXAdapter creates the ARTEX shell.
func NewARTEXAdapter(cfg ShellConfig) *ShellAdapter {
	return NewShellAdapter(ARTEXDefinition(), cfg)
}

// StrixDefinition returns the shell manifest metadata for Strix.
func StrixDefinition() ShellDefinition {
	return ShellDefinition{
		ID: "strix", Name: "Strix", Vendor: "Strix Security", Version: "validation-shell-v1",
		License: "Apache-2.0", Source: "https://github.com/strix-security",
		Description: "Operator-supplied Strix image run inside Orbitscale's sandbox and scope envelope.",
		SafetyTier:  SafetyTierGuarded, Image: "strix:operator-provided", Command: "strix-validation",
		Playbooks: []Playbook{
			{
				ID: "agent-tool-inventory", Name: "Agent tool inventory",
				Description:  "Inventory unauthenticated agent and MCP tool declarations without invoking them.",
				Objective:    "Enumerate exposed agent/MCP tool declarations and capture provenance; never invoke a tool.",
				AllowedTools: []string{"http.get", "mcp.initialize", "mcp.tools_list"}, TokenBudget: 40000,
				TimeBudgetSeconds: 600, RequiresApproval: true,
			},
			{
				ID: "tls-http-baseline", Name: "TLS/HTTP baseline",
				Description:  "Fingerprint TLS and HTTP responses for the verified scope.",
				Objective:    "Capture a bounded TLS/HTTP baseline for reachability comparison.",
				AllowedTools: []string{"tls.inspect", "http.get", "http.head", "http.favicon"},
				TokenBudget:  30000, TimeBudgetSeconds: 300, RequiresApproval: true,
			},
		},
		Tags: []string{"agentic", "recon"},
	}
}

// NewStrixAdapter creates the Strix shell.
func NewStrixAdapter(cfg ShellConfig) *ShellAdapter {
	return NewShellAdapter(StrixDefinition(), cfg)
}
