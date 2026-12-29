package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/orbitscale-oss/orbitscale/internal/config"
	"github.com/orbitscale-oss/orbitscale/internal/validation"
)

type multiString []string

func (m *multiString) String() string { return strings.Join(*m, ",") }
func (m *multiString) Set(v string) error {
	*m = append(*m, v)
	return nil
}

// cmdValidate is the safe local preflight for the offensive validation
// harness. It never needs a database and never launches a target workload
// unless the operator explicitly turns dry-run off.
func cmdValidate(ctx context.Context, args []string) error {
	cfg := config.Load()
	fs := flag.NewFlagSet("validate", flag.ContinueOnError)
	scopeFlag := fs.String("scope", "", "verified domain or CIDR (required)")
	var targets multiString
	fs.Var(&targets, "target", "target inside the scope (repeatable; default: the scope itself)")
	framework := fs.String("framework", "pentagi", "validation framework id")
	objective := fs.String("objective", "Validate external exposure without exploitation", "objective summary")
	success := fs.String("success", "", "success criteria")
	authorizedBy := fs.String("authorized-by", "", "who authorized this validation (required)")
	authorizationRef := fs.String("authorization-ref", "", "SOW/ticket/authorization reference (required)")
	approvedBy := fs.String("approved-by", "", "human approver (required with --dry-run=false)")
	tokenBudget := fs.Int("token-budget", 0, "token budget (0 = framework default)")
	timeBudget := fs.Duration("time-budget", 10*time.Minute, "time budget")
	dryRun := fs.Bool("dry-run", true, "print the plan and generate no traffic")
	sandboxName := fs.String("sandbox", "dry-run", "sandbox backend: dry-run or docker")
	jsonOut := fs.Bool("json", false, "emit JSON")
	output := fs.String("out", "-", "write output to a file (\"-\" for stdout)")
	quiet := fs.Bool("quiet", false, "suppress the human summary")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q (use --scope)", fs.Arg(0))
	}
	scopeValue := strings.TrimSpace(*scopeFlag)
	if scopeValue == "" {
		return errors.New("--scope is required (a domain or CIDR you have proven control over)")
	}
	if strings.TrimSpace(*authorizedBy) == "" {
		return errors.New("--authorized-by is required: only validate targets you are authorized to test")
	}
	if strings.TrimSpace(*authorizationRef) == "" {
		return errors.New("--authorization-ref is required: name the SOW, ticket, or written authorization")
	}
	allowed, err := cliAllowedTarget(scopeValue)
	if err != nil {
		return err
	}
	reqTargets := make([]validation.Target, 0, len(targets))
	for _, t := range targets {
		if strings.TrimSpace(t) != "" {
			reqTargets = append(reqTargets, validation.Target{Kind: "auto", Value: strings.TrimSpace(t)})
		}
	}
	if len(reqTargets) == 0 {
		reqTargets = append(reqTargets, allowed...)
	}
	roe := validation.RulesOfEngagement{
		AuthorizedBy:      strings.TrimSpace(*authorizedBy),
		AuthorizationRef:  strings.TrimSpace(*authorizationRef),
		AllowedActions:    validation.SafeAllowedActions(),
		ProhibitedActions: validation.DefaultDeniedActions(),
		MaxRequests:       200,
	}
	if !*dryRun {
		if strings.TrimSpace(*approvedBy) == "" {
			return errors.New("--approved-by is required with --dry-run=false: a human must approve execution")
		}
		now := time.Now().UTC()
		roe.ApprovedBy = strings.TrimSpace(*approvedBy)
		roe.ApprovedAt = &now
	}
	sandboxMode := strings.ToLower(strings.TrimSpace(*sandboxName))
	if !*dryRun && sandboxMode != "docker" {
		return errors.New("--dry-run=false requires --sandbox docker; local execution must use a real sandbox")
	}
	var sandbox validation.Sandbox
	switch {
	case *dryRun:
		sandbox = validation.NewDryRunSandbox()
	case sandboxMode == "docker":
		sandbox = validation.NewDockerSandbox("docker")
	default:
		return fmt.Errorf("unknown --sandbox %q (use dry-run or docker)", sandboxMode)
	}
	hosts := cliControlPlaneHosts(cfg)
	adapter := validation.NewPentAGIAdapter(validation.PentAGIConfig{
		Sandbox: sandbox, Image: cfg.ValidationPentAGIImage, Model: cfg.ValidationPentAGIModel,
		EgressProxyURL: cfg.ValidationEgressProxy, ControlPlaneHosts: hosts,
	})
	registry, err := validation.NewRegistry(
		adapter,
		validation.NewARTEXAdapter(validation.ShellConfig{
			Sandbox: sandbox, Image: cfg.ValidationARTEXImage, Model: cfg.ValidationPentAGIModel,
			EgressProxyURL: cfg.ValidationEgressProxy, ControlPlaneHosts: hosts,
		}),
		validation.NewStrixAdapter(validation.ShellConfig{
			Sandbox: sandbox, Image: cfg.ValidationStrixImage, Model: cfg.ValidationPentAGIModel,
			EgressProxyURL: cfg.ValidationEgressProxy, ControlPlaneHosts: hosts,
		}),
	)
	if err != nil {
		return err
	}
	policy := validation.DefaultPolicy()
	if cfg.ValidationMaxTimeBudget > 0 {
		policy.MaxTimeBudget = cfg.ValidationMaxTimeBudget
	}
	policy.ControlPlaneHosts = hosts
	engine := validation.NewEngine(validation.EngineOptions{Registry: registry, Policy: policy})
	spec := validation.RunSpec{
		Framework: strings.ToLower(strings.TrimSpace(*framework)),
		Scope: validation.Scope{
			Domain: cliDomain(scopeValue), Targets: reqTargets, AllowedTargets: allowed,
		},
		RoE: roe,
		Objective: validation.Objective{
			Summary: strings.TrimSpace(*objective), SuccessCriteria: strings.TrimSpace(*success),
			TokenBudget: *tokenBudget, TimeBudgetSeconds: int(timeBudget.Seconds()),
		},
		ControlPlaneHosts: hosts,
	}
	if *dryRun {
		prepared, err := engine.Plan(spec)
		if err != nil {
			return err
		}
		plan := map[string]any{
			"dry_run": true, "approval_required": prepared.ApprovalRequired,
			"plan": prepared, "notice": "dry-run: no target traffic was generated",
		}
		return writeValidateOutput(*output, *jsonOut, *quiet, plan, validatePlanHuman(prepared))
	}
	ctx, cancel := context.WithTimeout(ctx, *timeBudget)
	defer cancel()
	exec, err := engine.Execute(ctx, spec)
	if err != nil {
		return err
	}
	// A local execution has no Orbitscale server secret. Emit a deterministic digest
	// of the normalized result instead of pretending it is a durable signature.
	payload, _ := json.Marshal(exec.Result)
	sum := sha256Hex(payload)
	out := map[string]any{
		"dry_run": exec.Result.DryRun, "result": exec.Result, "digest": "sha256:" + sum,
		"notice": "local execution: signature requires the Orbitscale API persistence path",
	}
	return writeValidateOutput(*output, *jsonOut, *quiet, out, validateResultHuman(exec))
}

func cliAllowedTarget(scope string) ([]validation.Target, error) {
	value := strings.TrimSpace(scope)
	value = strings.TrimPrefix(value, "https://")
	value = strings.TrimPrefix(value, "http://")
	value = strings.TrimSuffix(value, "/")
	if value == "" {
		return nil, errors.New("--scope is empty")
	}
	if strings.Contains(value, "/") {
		return []validation.Target{{Kind: "cidr", Value: value}}, nil
	}
	return []validation.Target{{Kind: "domain", Value: strings.ToLower(value)}}, nil
}

func cliDomain(scope string) string {
	v := strings.TrimSpace(scope)
	v = strings.TrimPrefix(v, "https://")
	v = strings.TrimPrefix(v, "http://")
	return strings.TrimSuffix(strings.ToLower(v), "/")
}

func cliControlPlaneHosts(cfg config.Config) []string {
	hosts := []string{"orbitscale", "orbitscale.internal", "orbitscale.local", "127.0.0.1", "localhost", "::1"}
	if u, err := parseURLHost(cfg.PublicURL); err == nil && u != "" {
		hosts = append(hosts, u)
	}
	return hosts
}

func parseURLHost(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	raw = strings.TrimPrefix(raw, "https://")
	raw = strings.TrimPrefix(raw, "http://")
	raw = strings.SplitN(raw, "/", 2)[0]
	if i := strings.LastIndex(raw, ":"); i > 0 && !strings.Contains(raw[i:], "]") {
		raw = raw[:i]
	}
	return strings.Trim(raw, "[]"), nil
}

func writeValidateOutput(path string, asJSON, quiet bool, payload any, human string) error {
	var w io.Writer = os.Stdout
	if path != "" && path != "-" {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		defer f.Close()
		w = f
	}
	if asJSON {
		enc := json.NewEncoder(w)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		return enc.Encode(payload)
	}
	if quiet {
		return nil
	}
	_, err := io.WriteString(w, human)
	return err
}

func validatePlanHuman(p *validation.Prepared) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Orbitscale validation plan (DRY RUN - no traffic)\n")
	fmt.Fprintf(&b, "Framework: %s %s (%s, %s)\n", p.Manifest.Name, p.Manifest.Version, p.Manifest.License, p.Manifest.Image)
	fmt.Fprintf(&b, "Scope: %s\n", p.Scope.Domain)
	for _, t := range p.Scope.Targets {
		fmt.Fprintf(&b, "Target: %s\n", t.Value)
	}
	fmt.Fprintf(&b, "Objective: %s\n", p.Objective.Summary)
	fmt.Fprintf(&b, "Authorization: %s (%s)\n", p.RoE.AuthorizedBy, p.RoE.AuthorizationRef)
	fmt.Fprintf(&b, "Approval required: %t\n", p.ApprovalRequired)
	fmt.Fprintf(&b, "Request digest: %s\n", p.Digest)
	fmt.Fprintf(&b, "Token budget: %d\n", p.Objective.TokenBudget)
	fmt.Fprintf(&b, "Time budget: %ds\n", p.Objective.TimeBudgetSeconds)
	fmt.Fprintf(&b, "Sandbox: image=%s network=%s egress=[%s] cpu=%.1f memory=%dMB pids=%d timeout=%s\n",
		p.Sandbox.Image, p.Sandbox.Egress.Mode, strings.Join(p.Sandbox.Egress.Allowlist, ","),
		p.Sandbox.Limits.CPU, p.Sandbox.Limits.MemoryMB, p.Sandbox.Limits.PIDs, p.Sandbox.Limits.Timeout)
	fmt.Fprintf(&b, "Denied actions: %s\n", strings.Join(p.Manifest.DeniedActions, ", "))
	if p.ApprovalRequired {
		fmt.Fprintln(&b, "Next: POST /v1/validations/{id}/approve in Orbitscale; this local plan cannot execute.")
	}
	return b.String()
}

func validateResultHuman(exec *validation.Execution) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Orbitscale validation result\nFramework: %s\nStatus: %s\nDry run: %t\n",
		exec.Framework, exec.Result.Status, exec.Result.DryRun)
	fmt.Fprintf(&b, "Tokens: %d\nDuration: %s\n", exec.TokensUsed, exec.Duration)
	if len(exec.Result.Findings) == 0 {
		fmt.Fprintln(&b, "Findings: none")
	}
	for _, f := range exec.Result.Findings {
		fmt.Fprintf(&b, "[%s] %s\n  asset: %s\n  path: %s\n  fix: %s\n", strings.ToUpper(f.Severity), f.Title, f.Asset, f.Path, f.Remediation)
	}
	for _, w := range exec.Result.Warnings {
		fmt.Fprintf(&b, "warning: %s\n", w)
	}
	return b.String()
}

// sha256Hex is local to the CLI so it does not need the store secret.
func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
