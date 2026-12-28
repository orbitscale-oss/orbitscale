package validation

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

// Adapter is the framework contract. Implementations receive only a verified
// scope, explicit rules of engagement, and an objective. The sandbox, model
// policy, and deny list come from the manifest and the harness.
type Adapter interface {
	Manifest() Manifest
	Run(ctx context.Context, scope Scope, roe RulesOfEngagement, objective Objective) (*Result, error)
}

// KillableAdapter is optional. The engine calls Kill on cancellation or when
// the kill switch flips after a workload has started. runID scopes the kill to
// one execution when an adapter is shared across runs.
type KillableAdapter interface {
	Kill(ctx context.Context, runID string) error
}

// KillSwitchFunc checks the global/per-org emergency stop.
type KillSwitchFunc func(ctx context.Context, scope Scope) (blocked bool, reason string, err error)

// EngineOptions wires the harness. All dependencies are optional except the
// registry; a missing registry produces a harness with no frameworks.
type EngineOptions struct {
	Registry   *Registry
	Policy     Policy
	KillSwitch KillSwitchFunc
	Now        func() time.Time
}

// Engine enforces the safety envelope and normalizes adapter output.
type Engine struct {
	registry *Registry
	policy   Policy
	kill     KillSwitchFunc
	now      func() time.Time

	mu      sync.Mutex
	cancels map[string]context.CancelFunc
	active  map[string]Adapter
}

// NewEngine builds a harness.
func NewEngine(opts EngineOptions) *Engine {
	reg := opts.Registry
	if reg == nil {
		reg = &Registry{adapters: map[string]Adapter{}}
	}
	p := opts.Policy
	if p.MaxTokenBudget == 0 && p.MaxTimeBudget == 0 && p.DeniedActions == nil && !p.RequireHumanApproval {
		p = DefaultPolicy()
	}
	// Never let a partially populated policy silently drop a safety control.
	if p.DeniedActions == nil {
		p.DeniedActions = DefaultDeniedActions()
	}
	if p.MaxTokenBudget <= 0 {
		p.MaxTokenBudget = DefaultPolicy().MaxTokenBudget
	}
	if p.MaxTimeBudget <= 0 {
		p.MaxTimeBudget = DefaultPolicy().MaxTimeBudget
	}
	if p.MaxRequests <= 0 {
		p.MaxRequests = DefaultPolicy().MaxRequests
	}
	if p.MaxTargets <= 0 {
		p.MaxTargets = DefaultPolicy().MaxTargets
	}
	if p.Now == nil {
		p.Now = func() time.Time { return time.Now().UTC() }
	}
	now := opts.Now
	if now == nil {
		now = p.Now
	}
	return &Engine{
		registry: reg, policy: p, kill: opts.KillSwitch, now: now,
		cancels: map[string]context.CancelFunc{}, active: map[string]Adapter{},
	}
}

// Registry exposes registered manifests for capabilities responses.
func (e *Engine) Registry() *Registry { return e.registry }

// Policy returns the active safety envelope.
func (e *Engine) Policy() Policy { return e.policy }

// Prepared is a policy-approved plan. It is safe to show to an operator and to
// bind an approval to via Digest.
type Prepared struct {
	Framework        string            `json:"framework"`
	Manifest         Manifest          `json:"manifest"`
	Scope            Scope             `json:"scope"`
	RoE              RulesOfEngagement `json:"rules_of_engagement"`
	Objective        Objective         `json:"objective"`
	Digest           string            `json:"request_digest"`
	ApprovalRequired bool              `json:"approval_required"`
	EgressAllowlist  []string          `json:"egress_allowlist"`
	Sandbox          SandboxSpec       `json:"sandbox"`
	Warnings         []string          `json:"warnings,omitempty"`
}

// Plan validates a run without requiring approval. Pending runs use it before
// a human approves; the CLI dry-run uses it to print a plan.
func (e *Engine) Plan(spec RunSpec) (*Prepared, error) {
	return e.prepare(spec, false)
}

// Prepare validates a run and requires a recorded human approval.
func (e *Engine) Prepare(spec RunSpec) (*Prepared, error) {
	return e.prepare(spec, true)
}

func (e *Engine) prepare(spec RunSpec, requireApproval bool) (*Prepared, error) {
	adapter, ok := e.registry.Get(spec.Framework)
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrFrameworkNotFound, spec.Framework)
	}
	manifest := adapter.Manifest()
	if err := e.policy.ValidateManifest(manifest); err != nil {
		return nil, err
	}
	spec = applyDefaults(spec, manifest)
	if err := e.policy.ValidateRun(spec, requireApproval); err != nil {
		return nil, err
	}
	egress := uniqueStrings(append(append([]string{}, ScopeEgressAllowlist(spec.Scope)...), manifest.AllowedEgress...))
	sandbox := buildSandboxPlan(spec, manifest, egress)
	if err := ValidateSandboxSpec(sandbox); err != nil {
		return nil, err
	}
	return &Prepared{
		Framework: spec.Framework, Manifest: manifest, Scope: spec.Scope,
		RoE: spec.RoE, Objective: spec.Objective, Digest: RequestDigest(spec),
		ApprovalRequired: e.policy.RequireHumanApproval && !spec.RoE.Approved(),
		EgressAllowlist:  egress, Sandbox: sandbox,
	}, nil
}

// Execution is the signed-ready result of one run.
type Execution struct {
	Framework   string        `json:"framework"`
	Manifest    Manifest      `json:"manifest"`
	Result      *Result       `json:"result"`
	Duration    time.Duration `json:"-"`
	TokensUsed  int           `json:"tokens_used"`
	StartedAt   time.Time     `json:"started_at"`
	CompletedAt time.Time     `json:"completed_at"`
}

// Execute enforces every gate, runs the adapter, normalizes and validates the
// output, and returns it. Persistence and signing are the caller's job.
func (e *Engine) Execute(ctx context.Context, spec RunSpec) (*Execution, error) {
	adapter, ok := e.registry.Get(spec.Framework)
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrFrameworkNotFound, spec.Framework)
	}
	manifest := adapter.Manifest()
	if err := e.policy.ValidateManifest(manifest); err != nil {
		return nil, err
	}
	spec = applyDefaults(spec, manifest)

	if blocked, reason, err := e.blocked(ctx, spec.Scope); err != nil {
		return nil, err
	} else if blocked {
		return nil, killSwitchError(reason)
	}
	prepared, err := e.prepare(spec, true)
	if err != nil {
		return nil, err
	}

	timeout := spec.Objective.TimeBudget()
	if timeout <= 0 {
		timeout = e.policy.MaxTimeBudget
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	if strings.TrimSpace(spec.RunID) != "" {
		e.mu.Lock()
		e.cancels[spec.RunID] = cancel
		e.active[spec.RunID] = adapter
		e.mu.Unlock()
		defer func() {
			e.mu.Lock()
			delete(e.cancels, spec.RunID)
			delete(e.active, spec.RunID)
			e.mu.Unlock()
		}()
	}
	// The caller also gets the raw cancel on cancel; keep it alive for both the
	// run and the deferred cleanup.
	defer cancel()

	started := e.now()
	prepared.Scope.RunID = spec.RunID
	result, runErr := adapter.Run(runCtx, prepared.Scope, prepared.RoE, prepared.Objective)
	completed := e.now()
	if runErr != nil {
		switch {
		case errors.Is(runErr, context.Canceled):
			return nil, ErrCancelled
		case errors.Is(runErr, context.DeadlineExceeded):
			return nil, fmt.Errorf("%w: %w", ErrTimeBudget, runErr)
		default:
			return nil, runErr
		}
	}
	if ctx.Err() != nil {
		return nil, ErrCancelled
	}
	if blocked, reason, err := e.blocked(ctx, spec.Scope); err != nil {
		return nil, err
	} else if blocked {
		return nil, killSwitchError(reason)
	}

	elapsed := completed.Sub(started)
	if timeout > 0 && elapsed > timeout+5*time.Second {
		return nil, fmt.Errorf("%w: ran %s (budget %s)", ErrTimeBudget, elapsed, timeout)
	}
	normalized, err := Normalize(result, completed)
	if err != nil {
		return nil, err
	}
	if normalized.Usage.TokensUsed < 0 {
		return nil, fmt.Errorf("%w: negative token usage", ErrTokenBudget)
	}
	if normalized.Usage.TokensUsed > spec.Objective.TokenBudget {
		return nil, fmt.Errorf("%w: used %d of %d", ErrTokenBudget, normalized.Usage.TokensUsed, spec.Objective.TokenBudget)
	}
	if err := e.policy.ValidateResult(spec, normalized); err != nil {
		return nil, err
	}
	return &Execution{
		Framework: spec.Framework, Manifest: manifest, Result: normalized,
		Duration: elapsed, TokensUsed: normalized.Usage.TokensUsed,
		StartedAt: started, CompletedAt: completed,
	}, nil
}

// Cancel aborts a running execution and asks its adapter to kill the workload.
func (e *Engine) Cancel(ctx context.Context, runID string) {
	e.mu.Lock()
	cancel := e.cancels[runID]
	adapter := e.active[runID]
	e.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if k, ok := adapter.(KillableAdapter); ok && k != nil {
		_ = k.Kill(ctx, runID)
	}
}

func (e *Engine) blocked(ctx context.Context, scope Scope) (bool, string, error) {
	if e.kill == nil {
		return false, "", nil
	}
	return e.kill(ctx, scope)
}

func killSwitchError(reason string) error {
	if strings.TrimSpace(reason) == "" {
		return ErrKillSwitch
	}
	return fmt.Errorf("%w: %s", ErrKillSwitch, reason)
}

func applyDefaults(spec RunSpec, manifest Manifest) RunSpec {
	if spec.Objective.TokenBudget <= 0 {
		spec.Objective.TokenBudget = manifest.DefaultTokenBudget
	}
	if spec.Objective.TokenBudget <= 0 {
		spec.Objective.TokenBudget = 50000
	}
	if spec.Objective.TimeBudgetSeconds <= 0 {
		spec.Objective.TimeBudgetSeconds = manifest.DefaultTimeBudgetSeconds()
	}
	if spec.Objective.TimeBudgetSeconds <= 0 {
		spec.Objective.TimeBudgetSeconds = int((10 * time.Minute) / time.Second)
	}
	spec.manifestDenied = append([]string{}, manifest.DeniedActions...)
	spec.manifestEgress = append([]string{}, manifest.AllowedEgress...)
	return spec
}

func buildSandboxPlan(spec RunSpec, manifest Manifest, egress []string) SandboxSpec {
	limits := DefaultLimits()
	if tb := spec.Objective.TimeBudget(); tb > 0 && tb < limits.Timeout {
		limits.Timeout = tb
	}
	mode := EgressDenyAll
	if len(egress) > 0 {
		mode = EgressAllowlist
	}
	return SandboxSpec{
		RunID:                   spec.RunID,
		Image:                   manifest.Image,
		Limits:                  limits,
		Egress:                  EgressPolicy{Mode: mode, Allowlist: egress},
		Ephemeral:               true,
		NoControlPlane:          true,
		NoPersistentCredentials: true,
		ControlPlaneHosts:       append([]string{}, spec.ControlPlaneHosts...),
		Labels:                  map[string]string{"orbitscale.validation.framework": manifest.ID},
	}
}
