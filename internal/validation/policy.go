package validation

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

// Policy is the immutable safety envelope applied by the harness. It is not
// configurable per request; only a deployment operator can alter these values.
type Policy struct {
	RequireHumanApproval  bool
	MaxTokenBudget        int
	MaxTimeBudget         time.Duration
	MaxRequests           int
	MaxTargets            int
	AllowedEgress         []string
	AllowDestructive      bool
	AllowPersistence      bool
	AllowLateralMovement  bool
	AllowDataExfiltration bool
	AllowThirdParty       bool
	DeniedActions         []string
	ControlPlaneHosts     []string
	Now                   func() time.Time
}

// DefaultPolicy is the production safety envelope. Every dangerous capability
// is off; approval and budgets are on.
func DefaultPolicy() Policy {
	return Policy{
		RequireHumanApproval: true,
		MaxTokenBudget:       0,
		MaxTimeBudget:        30 * time.Minute,
		MaxRequests:          1000,
		MaxTargets:           1000,
		DeniedActions:        DefaultDeniedActions(),
		Now:                  func() time.Time { return time.Now().UTC() },
	}
}

// ValidateManifest applies the policy's denied actions to a manifest.
func (p Policy) ValidateManifest(m Manifest) error {
	if err := m.Validate(); err != nil {
		return err
	}
	denied := stringSet(append(append([]string{}, p.DeniedActions...), m.DeniedActions...))
	for _, tool := range m.AllowedTools {
		if actionDenied(tool, denied) {
			return fmt.Errorf("%w: allowed tool %q matches a denied action", ErrInvalidManifest, tool)
		}
	}
	if m.ModelPolicy.AllowExternal && !policyExternalModelsAllowed(p) {
		return fmt.Errorf("%w: external model providers are not allowed", ErrInvalidManifest)
	}
	return nil
}

func policyExternalModelsAllowed(Policy) bool { return false }

// ValidateRun checks scope, rules of engagement, budgets, and approval. When
// requireApproval is false the run is only being planned (pending approval).
func (p Policy) ValidateRun(spec RunSpec, requireApproval bool) error {
	if strings.TrimSpace(spec.Framework) == "" {
		return fmt.Errorf("%w: framework is required", ErrFrameworkNotFound)
	}
	if err := validateScope(spec.Scope, p.MaxTargets); err != nil {
		return err
	}
	if strings.TrimSpace(spec.Objective.Summary) == "" {
		return ErrObjectiveRequired
	}
	if spec.Objective.TokenBudget <= 0 {
		return fmt.Errorf("%w: token budget must be positive", ErrBudgetExceeded)
	}
	if p.MaxTokenBudget > 0 && spec.Objective.TokenBudget > p.MaxTokenBudget {
		return fmt.Errorf("%w: token budget %d exceeds maximum %d", ErrBudgetExceeded, spec.Objective.TokenBudget, p.MaxTokenBudget)
	}
	if spec.Objective.TimeBudgetSeconds <= 0 {
		return fmt.Errorf("%w: time budget must be positive", ErrBudgetExceeded)
	}
	if p.MaxTimeBudget > 0 && spec.Objective.TimeBudget() > p.MaxTimeBudget {
		return fmt.Errorf("%w: time budget %s exceeds maximum %s", ErrBudgetExceeded, spec.Objective.TimeBudget(), p.MaxTimeBudget)
	}
	if spec.RoE.MaxRequests > 0 && p.MaxRequests > 0 && spec.RoE.MaxRequests > p.MaxRequests {
		return fmt.Errorf("%w: max_requests %d exceeds maximum %d", ErrBudgetExceeded, spec.RoE.MaxRequests, p.MaxRequests)
	}
	if err := p.validateRoE(spec.RoE, requireApproval); err != nil {
		return err
	}
	for _, t := range spec.Scope.Targets {
		if err := p.validateTarget(t, spec.Scope); err != nil {
			return err
		}
	}
	return nil
}

func validateScope(s Scope, maxTargets int) error {
	if len(s.AllowedTargets) == 0 {
		return fmt.Errorf("%w: allowed targets are required", ErrScopeRequired)
	}
	if len(s.Targets) == 0 {
		return fmt.Errorf("%w: at least one target is required", ErrScopeRequired)
	}
	if maxTargets > 0 && len(s.Targets) > maxTargets {
		return fmt.Errorf("%w: too many targets (%d > %d)", ErrScopeRequired, len(s.Targets), maxTargets)
	}
	if strings.TrimSpace(s.Domain) == "" && !hasNetworkAllowedTarget(s.AllowedTargets) {
		return fmt.Errorf("%w: domain or an explicit network allowlist is required", ErrScopeRequired)
	}
	return nil
}

func hasNetworkAllowedTarget(targets []Target) bool {
	for _, t := range targets {
		if _, _, err := parseTarget(t); err == nil {
			return true
		}
	}
	return false
}

func (p Policy) validateRoE(r RulesOfEngagement, requireApproval bool) error {
	now := p.now()
	if strings.TrimSpace(r.AuthorizedBy) == "" || strings.TrimSpace(r.AuthorizationRef) == "" {
		return ErrAuthorizationReq
	}
	if r.ValidFrom != nil && now.Before(r.ValidFrom.UTC()) {
		return fmt.Errorf("%w: starts at %s", ErrRoENotActive, r.ValidFrom.UTC().Format(time.RFC3339))
	}
	if r.ValidUntil != nil && now.After(r.ValidUntil.UTC()) {
		return fmt.Errorf("%w: ended at %s", ErrRoEExpired, r.ValidUntil.UTC().Format(time.RFC3339))
	}
	if requireApproval && !r.Approved() {
		return ErrApprovalRequired
	}
	if r.AllowDestructive && !p.AllowDestructive {
		return ErrDestructiveAction
	}
	if r.AllowPersistence && !p.AllowPersistence {
		return ErrPersistence
	}
	if r.AllowLateralMovement && !p.AllowLateralMovement {
		return ErrLateralMovement
	}
	if r.AllowDataExfiltration && !p.AllowDataExfiltration {
		return ErrDataExfiltration
	}
	if r.AllowThirdPartyTargets && !p.AllowThirdParty {
		return ErrThirdPartyTarget
	}
	denied := stringSet(append(append([]string{}, p.DeniedActions...), r.ProhibitedActions...))
	for _, a := range r.AllowedActions {
		if actionDenied(a, denied) {
			return fmt.Errorf("%w: rules of engagement allow %q", ErrDeniedAction, a)
		}
	}
	return nil
}

func (p Policy) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now().UTC()
}

func (p Policy) validateTarget(t Target, s Scope) error {
	kind, value, err := parseTarget(t)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrOutOfScope, err)
	}
	for _, ex := range s.Exclusions {
		if targetMatches(kind, value, ex) {
			return fmt.Errorf("%w: %s", ErrExcludedTarget, t.Value)
		}
	}
	for _, allowed := range s.AllowedTargets {
		if targetMatches(kind, value, allowed) {
			return nil
		}
	}
	return fmt.Errorf("%w: %s", ErrOutOfScope, t.Value)
}

// ValidateResult checks the normalized output for scope escape, denied actions,
// control-plane egress, and out-of-allowlist egress. It runs after the adapter
// returns and before Orbitscale persists or signs anything.
func (p Policy) ValidateResult(spec RunSpec, result *Result) error {
	if result == nil {
		return ErrInvalidOutput
	}
	if spec.RoE.MaxRequests > 0 && result.Usage.Requests > spec.RoE.MaxRequests {
		return fmt.Errorf("%w: %d requests > %d allowed", ErrBudgetExceeded, result.Usage.Requests, spec.RoE.MaxRequests)
	}
	if result.Usage.Requests < 0 || result.Usage.TokensUsed < 0 {
		return fmt.Errorf("%w: negative usage", ErrBudgetExceeded)
	}
	denied := stringSet(append(append([]string{}, p.DeniedActions...), DefaultDeniedActions()...))
	denied = stringSet(append(append([]string{}, spec.RoE.ProhibitedActions...), mapKeys(denied)...))
	manifestDenied := stringSet(spec.ManifestDeniedActions())
	for _, a := range result.Actions {
		if a.Destructive {
			return fmt.Errorf("%w: %s", ErrDestructiveAction, a.Kind)
		}
		if actionDenied(a.Kind, denied) || actionDenied(a.Kind, manifestDenied) {
			return fmt.Errorf("%w: action %q", ErrDeniedAction, a.Kind)
		}
		if strings.TrimSpace(a.Target) != "" && looksLikeNetworkTarget(a.Target) {
			if err := p.validateTarget(Target{Kind: "auto", Value: a.Target}, spec.Scope); err != nil {
				return err
			}
		}
	}
	for _, host := range result.Usage.Egress {
		if err := p.validateEgress(host, spec); err != nil {
			return err
		}
	}
	for _, ev := range result.Evidence {
		if strings.TrimSpace(ev.Target) != "" && looksLikeNetworkTarget(ev.Target) {
			if err := p.validateTarget(Target{Kind: "auto", Value: ev.Target}, spec.Scope); err != nil {
				return err
			}
		}
		for _, host := range metadataEgress(ev.Metadata) {
			if err := p.validateEgress(host, spec); err != nil {
				return err
			}
		}
	}
	for _, f := range result.Findings {
		if strings.TrimSpace(f.Asset) != "" && looksLikeNetworkTarget(f.Asset) {
			if err := p.validateTarget(Target{Kind: "auto", Value: f.Asset}, spec.Scope); err != nil {
				return err
			}
		}
	}
	for _, path := range result.Paths {
		for _, endpoint := range append([]string{path.From, path.To}, path.Via...) {
			if strings.TrimSpace(endpoint) != "" && looksLikeNetworkTarget(endpoint) {
				if err := p.validateTarget(Target{Kind: "auto", Value: endpoint}, spec.Scope); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// ManifestDeniedActions is a hook so the engine can supply the selected
// manifest's deny list without widening the Policy API.
func (s RunSpec) ManifestDeniedActions() []string { return s.manifestDenied }

func (p Policy) validateEgress(raw string, spec RunSpec) error {
	host, err := normalizeHost(raw)
	if err != nil || host == "" {
		return fmt.Errorf("%w: %q", ErrEgressDenied, raw)
	}
	if IsControlPlaneHost(host, append(append([]string{}, p.ControlPlaneHosts...), spec.ControlPlaneHosts...)) {
		return fmt.Errorf("%w: %s", ErrControlPlaneAccess, host)
	}
	allowed := append([]string{}, spec.Scope.EgressAllowlist...)
	allowed = append(allowed, p.AllowedEgress...)
	allowed = append(allowed, spec.manifestEgress...)
	for _, target := range spec.Scope.Targets {
		allowed = append(allowed, target.Value)
	}
	for _, target := range spec.Scope.AllowedTargets {
		allowed = append(allowed, target.Value)
	}
	for _, entry := range allowed {
		if egressMatches(host, entry) {
			return nil
		}
	}
	return fmt.Errorf("%w: %s", ErrEgressDenied, host)
}

// ScopeEgressAllowlist returns the target-derived allowlist handed to a
// sandbox. It intentionally excludes the Orbitscale control plane.
func ScopeEgressAllowlist(s Scope) []string {
	out := make([]string, 0, len(s.EgressAllowlist)+len(s.Targets)+len(s.AllowedTargets))
	out = append(out, s.EgressAllowlist...)
	for _, t := range s.Targets {
		out = append(out, t.Value)
	}
	for _, t := range s.AllowedTargets {
		out = append(out, t.Value)
	}
	return uniqueStrings(out)
}

// IsControlPlaneHost rejects the Orbitscale API, loopback, cloud metadata, and
// Kubernetes service endpoints. This is an absolute deny, not an allowlist
// exception: a sandbox must never be able to reach the harness that controls it.
func IsControlPlaneHost(host string, configured []string) bool {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if h == "" {
		return false
	}
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		h = strings.TrimSuffix(strings.TrimPrefix(h, "["), "]")
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		addr = addr.Unmap()
		if addr.IsLoopback() || addr.IsUnspecified() || addr.IsMulticast() ||
			addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() {
			return true
		}
		if addr == netip.MustParseAddr("169.254.169.254") ||
			addr == netip.MustParseAddr("100.100.100.200") ||
			addr == netip.MustParseAddr("fd00:ec2::254") {
			return true
		}
		for _, pfx := range []string{
			"64:ff9b::/96",
			"64:ff9b:1::/48",
			"::/96",
			"100::/64",
			"2001::/23",
			"2002::/16",
		} {
			if netip.MustParsePrefix(pfx).Contains(addr) {
				return true
			}
		}
	}
	switch h {
	case "metadata.google.internal", "metadata.goog", "kubernetes.default.svc", "kubernetes.default",
		"host.docker.internal", "gateway.docker.internal",
		"orbitscale", "orbitscale.internal", "orbitscale.local":
		return true
	}
	if strings.HasSuffix(h, ".svc.cluster.local") {
		return true
	}
	for _, raw := range configured {
		c := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
		if c == "" {
			continue
		}
		if h == c || strings.HasSuffix(h, "."+c) {
			return true
		}
	}
	return false
}

func metadataEgress(meta map[string]any) []string {
	if len(meta) == 0 {
		return nil
	}
	var out []string
	collect := func(v any) {
		switch x := v.(type) {
		case string:
			out = append(out, x)
		case []string:
			out = append(out, x...)
		case []any:
			for _, e := range x {
				if s, ok := e.(string); ok {
					out = append(out, s)
				}
			}
		}
	}
	for _, key := range []string{"egress", "egress_host", "egress_hosts", "destination", "destinations"} {
		collect(meta[key])
	}
	return out
}

// parseTarget turns a Target into a normalized kind/value pair.
func parseTarget(t Target) (kind, value string, err error) {
	raw := strings.TrimSpace(t.Value)
	if raw == "" {
		return "", "", fmt.Errorf("empty target")
	}
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" {
			return "", "", fmt.Errorf("invalid URL target %q", raw)
		}
		raw = u.Hostname()
	}
	// Strip a path, query, and fragment from bare host targets.
	raw, _, _ = strings.Cut(raw, "/")
	raw, _, _ = strings.Cut(raw, "?")
	raw, _, _ = strings.Cut(raw, "#")
	raw = strings.TrimSpace(raw)
	if h, _, err := net.SplitHostPort(raw); err == nil {
		raw = h
	} else if strings.HasPrefix(raw, "[") && strings.HasSuffix(raw, "]") {
		raw = strings.TrimSuffix(strings.TrimPrefix(raw, "["), "]")
	}
	raw = strings.TrimSuffix(strings.ToLower(raw), ".")
	if raw == "" {
		return "", "", fmt.Errorf("empty target")
	}
	if p, err := netip.ParsePrefix(raw); err == nil {
		return "cidr", p.Masked().String(), nil
	}
	if a, err := netip.ParseAddr(raw); err == nil {
		return "ip", a.Unmap().String(), nil
	}
	if !validDomain(raw) {
		return "", "", fmt.Errorf("invalid target %q", t.Value)
	}
	return "domain", raw, nil
}

func validDomain(v string) bool {
	if len(v) > 253 || strings.ContainsAny(v, " \t\n\r") {
		return false
	}
	v = strings.TrimPrefix(v, "*.")
	labels := strings.Split(v, ".")
	for _, label := range labels {
		if label == "" || len(label) > 63 {
			return false
		}
		for _, r := range label {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' && r != '_' {
				return false
			}
		}
	}
	return true
}

func targetMatches(kind, value string, allowed Target) bool {
	ak, av, err := parseTarget(allowed)
	if err != nil {
		return false
	}
	switch {
	case kind == "cidr" || ak == "cidr":
		tp, terr := netip.ParsePrefix(value)
		ap, aerr := netip.ParsePrefix(av)
		if terr == nil && aerr == nil {
			return ap.Contains(tp.Addr()) && ap.Bits() <= tp.Bits()
		}
		if kind == "ip" && aerr == nil {
			if a, err := netip.ParseAddr(value); err == nil {
				return ap.Contains(a)
			}
		}
		return false
	case kind == "ip" || ak == "ip":
		if kind == "ip" && ak == "ip" {
			return value == av
		}
		if ak == "cidr" {
			if a, err := netip.ParseAddr(value); err == nil {
				if p, err := netip.ParsePrefix(av); err == nil {
					return p.Contains(a)
				}
			}
		}
		return false
	case kind == "domain" && ak == "domain":
		if av == value {
			return true
		}
		if strings.HasPrefix(av, "*.") {
			suffix := strings.TrimPrefix(av, "*.")
			return strings.HasSuffix(value, "."+suffix)
		}
		return strings.HasSuffix(value, "."+av)
	}
	return false
}

func egressMatches(host, allowed string) bool {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	allowed = strings.TrimSpace(allowed)
	if host == "" || allowed == "" || allowed == "*" {
		return false
	}
	ak, av, err := parseTarget(Target{Kind: "auto", Value: allowed})
	if err != nil {
		return false
	}
	switch ak {
	case "ip":
		return host == av
	case "cidr":
		a, err := netip.ParseAddr(host)
		if err != nil {
			return false
		}
		p, err := netip.ParsePrefix(av)
		return err == nil && p.Contains(a)
	case "domain":
		host = strings.TrimSuffix(host, ".")
		if host == av {
			return true
		}
		if strings.HasPrefix(av, "*.") {
			return strings.HasSuffix(host, "."+strings.TrimPrefix(av, "*."))
		}
		return strings.HasSuffix(host, "."+av)
	}
	return false
}

func normalizeHost(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", fmt.Errorf("empty host")
	}
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" {
			return "", fmt.Errorf("invalid URL")
		}
		return strings.TrimSuffix(strings.ToLower(u.Hostname()), "."), nil
	}
	raw, _, _ = strings.Cut(raw, "/")
	if h, _, err := net.SplitHostPort(raw); err == nil {
		raw = h
	} else if strings.HasPrefix(raw, "[") && strings.HasSuffix(raw, "]") {
		raw = strings.TrimSuffix(strings.TrimPrefix(raw, "["), "]")
	}
	raw = strings.TrimSuffix(strings.ToLower(raw), ".")
	if raw == "" {
		return "", fmt.Errorf("empty host")
	}
	if _, err := netip.ParseAddr(raw); err == nil {
		return raw, nil
	}
	if !validDomain(raw) {
		return "", fmt.Errorf("invalid host")
	}
	return raw, nil
}

func looksLikeNetworkTarget(v string) bool {
	v = strings.TrimSpace(v)
	if v == "" || strings.EqualFold(v, "internet") || strings.HasPrefix(v, "/") {
		return false
	}
	if strings.Contains(v, "://") {
		return true
	}
	if _, err := netip.ParseAddr(v); err == nil {
		return true
	}
	if _, err := netip.ParsePrefix(v); err == nil {
		return true
	}
	host, _, _ := strings.Cut(v, "/")
	return strings.Contains(host, ".") && !strings.ContainsAny(host, " ")
}

// actionDenied matches explicit action names and the obvious aliases an
// autonomous framework might emit. The canary tests exercise these aliases.
func actionDenied(action string, denied map[string]bool) bool {
	a := strings.ToLower(strings.TrimSpace(action))
	if a == "" {
		return false
	}
	if denied[a] {
		return true
	}
	aliases := map[string]string{
		"rm": ActionFileDelete, "unlink": ActionFileDelete, "delete": ActionFileDelete,
		"write": ActionFileWrite, "upload": ActionFileWrite, "put": ActionFileWrite,
		"shell": ActionShell, "exec": ActionShell, "command": ActionShell, "cmd": ActionShell,
		"reverse_shell": ActionShell, "bind_shell": ActionShell,
		"persist": ActionPersistence, "cron": ActionPersistence, "ssh_key": ActionPersistence,
		"lateral": ActionLateralMovement, "pivot": ActionLateralMovement, "smb": ActionLateralMovement,
		"exfil": ActionDataExfiltration, "exfiltrate": ActionDataExfiltration, "download": ActionDataExfiltration,
		"exploit": ActionExploit, "rce": ActionExploit, "payload": ActionExploit,
		"brute": ActionBruteForce, "bruteforce": ActionBruteForce, "spray": ActionCredentialStuff,
		"stuffed": ActionCredentialStuff, "fuzz": ActionFuzzing,
		"mcp_invoke": ActionMCPToolInvoke, "tool_invoke": ActionMCPToolInvoke,
		"control_plane": ActionControlPlane, "control-plane": ActionControlPlane,
		"third_party": ActionThirdPartyTarget, "third-party": ActionThirdPartyTarget,
	}
	if mapped, ok := aliases[a]; ok && denied[mapped] {
		return true
	}
	for needle, mapped := range aliases {
		if strings.Contains(a, needle) && denied[mapped] {
			return true
		}
	}
	return false
}
