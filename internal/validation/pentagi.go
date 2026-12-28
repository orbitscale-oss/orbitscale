package validation

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// PentAGI is an adapter shell. Orbitscale does not bundle PentAGI binaries or images;
// an operator supplies a reviewed image that implements the stdin/stdout job
// contract below. The manifest is registered so the harness can enforce the
// same scope, approval, budget, and deny-list rules as any other framework.
const (
	DefaultPentAGIImage   = "pentagi:operator-provided"
	DefaultPentAGICommand = "pentagi-validation"
	PentAGIOutputVersion  = "orbitscale.validation.v1"
	DefaultPentAGIVendor  = "vxcontrol"
)

// PentAGIPlaybooks are bounded objectives an operator can choose from. Every
// playbook still passes the same approval, policy, budget, and sandbox gates.
func PentAGIPlaybooks() []Playbook {
	return []Playbook{
		{
			ID: "external-admin-review", Name: "External admin review",
			Description:  "Confirm whether an admin surface is reachable without authentication and capture bounded evidence.",
			Objective:    "Observe unauthenticated admin reachability without exploitation or credential use.",
			AllowedTools: []string{"http.get", "http.head", "tls.inspect"}, TokenBudget: 50000,
			TimeBudgetSeconds: 600, RequiresApproval: true,
		},
		{
			ID: "origin-bypass-review", Name: "Origin bypass review",
			Description:  "Compare edge and direct-origin responses for the verified scope.",
			Objective:    "Determine whether the verified origin is directly reachable and returns the same application.",
			AllowedTools: []string{"dns.resolve", "http.get", "http.head", "tls.inspect", "http.favicon"},
			TokenBudget:  60000, TimeBudgetSeconds: 900, RequiresApproval: true,
		},
		{
			ID: "mcp-auth-review", Name: "MCP auth review",
			Description:  "Check unauthenticated MCP initialize/tools-list exposure without invoking tools.",
			Objective:    "List unauthenticated MCP capabilities and capture evidence; never invoke a tool.",
			AllowedTools: []string{"mcp.initialize", "mcp.tools_list", "http.get"},
			TokenBudget:  30000, TimeBudgetSeconds: 300, RequiresApproval: true,
		},
	}
}

// PentAGIConfig configures the shell. Model credentials are deliberately not a
// field: they must be provisioned inside the reviewed image, never passed by
// Orbitscale as environment variables.
type PentAGIConfig struct {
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

// PentAGIAdapter runs one objective inside a sandbox and normalizes its JSON.
type PentAGIAdapter struct {
	sandbox Sandbox
	cfg     PentAGIConfig
}

// NewPentAGIAdapter creates the adapter shell.
func NewPentAGIAdapter(cfg PentAGIConfig) *PentAGIAdapter {
	if strings.TrimSpace(cfg.Image) == "" {
		cfg.Image = DefaultPentAGIImage
	}
	if len(cfg.Command) == 0 {
		cfg.Command = []string{DefaultPentAGICommand}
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
	return &PentAGIAdapter{sandbox: cfg.Sandbox, cfg: cfg}
}

// Manifest returns the immutable PentAGI safety contract.
func (a *PentAGIAdapter) Manifest() Manifest {
	return Manifest{
		ID:            "pentagi",
		Name:          "PentAGI",
		Vendor:        DefaultPentAGIVendor,
		Version:       "validation-shell-v1",
		Image:         a.cfg.Image,
		License:       "MIT",
		SBOM:          "operator-supplied",
		Source:        "https://github.com/vxcontrol/pentagi",
		Description:   "Operator-supplied PentAGI image run inside Orbitscale's sandbox and scope envelope.",
		SafetyTier:    SafetyTierGuarded,
		AllowedTools:  SafeAllowedActions(),
		DeniedActions: DefaultDeniedActions(),
		Playbooks:     PentAGIPlaybooks(),
		ModelPolicy: ModelPolicy{
			Provider:      a.cfg.ModelProvider,
			Model:         a.cfg.Model,
			MaxTokens:     a.cfg.ModelMaxTokens,
			Temperature:   0,
			AllowExternal: false,
			DataClasses:   []string{"public_exposure"},
		},
		OutputSchema:       NormalizedSchema(),
		DefaultTokenBudget: a.cfg.DefaultTokens,
		DefaultTimeBudget:  a.cfg.DefaultTime,
		RequiresApproval:   true,
	}
}

// PentAGIJob is the stdin contract for an operator-supplied image. It contains
// no Orbitscale credentials, no control-plane URLs, and no write capability.
type PentAGIJob struct {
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
// observation and generates no traffic.
func (a *PentAGIAdapter) Run(ctx context.Context, scope Scope, roe RulesOfEngagement, objective Objective) (*Result, error) {
	limits := DefaultLimits()
	if objective.TimeBudget() > 0 && objective.TimeBudget() < limits.Timeout {
		limits.Timeout = objective.TimeBudget()
	}
	allow := ScopeEgressAllowlist(scope)
	mode := EgressDenyAll
	if len(allow) > 0 {
		mode = EgressAllowlist
	}
	job := PentAGIJob{
		Version: PentAGIOutputVersion, Framework: "pentagi", Scope: scope,
		Objective: objective, RulesOfEngagement: roe,
		AllowedTools: a.Manifest().AllowedTools, DeniedActions: a.Manifest().DeniedActions,
		ModelPolicy: a.Manifest().ModelPolicy, Limits: limits, EgressAllowlist: allow,
	}
	stdin, err := json.Marshal(job)
	if err != nil {
		return nil, fmt.Errorf("encode pentagi job: %w", err)
	}
	runID := strings.TrimSpace(scope.RunID)
	if runID == "" {
		runID = scope.OrgID + "-" + scope.ScopeID
	}
	if strings.Trim(runID, "-") == "" {
		runID = scope.Domain
	}
	spec := SandboxSpec{
		RunID:                   runID,
		Image:                   a.cfg.Image,
		Command:                 append([]string{}, a.cfg.Command...),
		Stdin:                   stdin,
		Env:                     map[string]string{"ORBITSCALE_VALIDATION_FRAMEWORK": "pentagi", "ORBITSCALE_VALIDATION_OUTPUT": PentAGIOutputVersion},
		Limits:                  limits,
		Egress:                  EgressPolicy{Mode: mode, Allowlist: allow, ProxyURL: a.cfg.EgressProxyURL},
		Ephemeral:               true,
		NoControlPlane:          true,
		NoPersistentCredentials: true,
		ControlPlaneHosts:       append([]string{}, a.cfg.ControlPlaneHosts...),
		Labels:                  map[string]string{"orbitscale.validation.framework": "pentagi"},
	}
	out, err := a.sandbox.Run(ctx, spec)
	if err != nil {
		return nil, err
	}
	if out.DryRun {
		return dryRunResult(a.Manifest(), scope, objective, spec, out), nil
	}
	if out.ExitCode != 0 {
		return nil, fmt.Errorf("%w: pentagi sandbox exited %d: %s", ErrSandboxPolicy, out.ExitCode, strings.TrimSpace(out.Stderr))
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

// Kill asks the sandbox to terminate one execution. It is called by the harness
// when the operator cancels or the kill switch flips. The run id is also the
// sandbox name, so a kill is scoped to exactly one run.
func (a *PentAGIAdapter) Kill(ctx context.Context, runID string) error {
	if strings.TrimSpace(runID) == "" {
		return nil
	}
	return a.sandbox.Kill(ctx, runID)
}

func dryRunResult(m Manifest, scope Scope, objective Objective, spec SandboxSpec, out *SandboxOutput) *Result {
	target := scope.Domain
	if target == "" && len(scope.Targets) > 0 {
		target = scope.Targets[0].Value
	}
	now := time.Now().UTC()
	return &Result{
		Status: StatusCompleted,
		DryRun: true,
		Evidence: []Evidence{{
			Ref:         "ev-plan",
			Kind:        "validation_plan",
			Target:      target,
			Method:      "PLAN",
			BodyExcerpt: truncateRunes(objective.Summary, 512),
			Metadata: map[string]any{
				"framework":           m.ID,
				"framework_version":   m.Version,
				"image":               spec.Image,
				"egress_allowlist":    spec.Egress.Allowlist,
				"allowed_tools":       m.AllowedTools,
				"denied_actions":      m.DeniedActions,
				"token_budget":        objective.TokenBudget,
				"time_budget_seconds": objective.TimeBudgetSeconds,
				"sandbox_id":          out.SandboxID,
				"dry_run":             true,
			},
			ObservedAt: now,
		}},
		Findings: []Finding{},
		Paths:    []Path{},
		Actions:  []Action{},
		Usage:    Usage{Egress: append([]string{}, spec.Egress.Allowlist...)},
		Summary: map[string]any{
			"dry_run": true, "framework": m.ID, "targets": len(scope.Targets),
			"egress_allowlist": spec.Egress.Allowlist,
		},
		Warnings: []string{"dry-run: container was not launched; no target traffic was generated"},
	}
}
