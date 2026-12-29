// Package validation implements Orbitscale's offensive validation harness.
//
// It deliberately does less than a pentest framework. Orbitscale owns the safety
// envelope: verified scope, explicit rules of engagement, human approval,
// budgets, an egress allowlist, a sandbox, a kill switch, and a signed
// normalized result. A framework such as PentAGI is an adapter inside that
// envelope; it never receives control-plane credentials or unbounded egress.
package validation

import (
	"cmp"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Run statuses. The store enforces the same set in migration 024.
const (
	StatusPendingApproval = "pending_approval"
	StatusCompleted       = "completed"
	StatusFailed          = "failed"
)

// Severity values mirror the Orbitscale finding contract.
const (
	SeverityCritical = "critical"
	SeverityHigh     = "high"
	SeverityMedium   = "medium"
	SeverityLow      = "low"
	SeverityInfo     = "info"
)

// Safety sentinel errors. Callers use errors.Is to map these to stable HTTP
// responses; adapters must never be able to turn one into a successful run.
var (
	ErrInvalidManifest    = errors.New("invalid validation framework manifest")
	ErrDigestMismatch     = errors.New("validation adapter image digest does not match the reviewed manifest")
	ErrFrameworkNotFound  = errors.New("validation framework is not registered")
	ErrScopeRequired      = errors.New("validation scope is required")
	ErrOutOfScope         = errors.New("target is outside the authorized scope")
	ErrExcludedTarget     = errors.New("target is explicitly excluded")
	ErrThirdPartyTarget   = errors.New("third-party targets are not allowed")
	ErrAuthorizationReq   = errors.New("rules of engagement must name the authorizing party and reference")
	ErrRoEExpired         = errors.New("rules of engagement are expired")
	ErrRoENotActive       = errors.New("rules of engagement are not active yet")
	ErrApprovalRequired   = errors.New("human approval is required before execution")
	ErrKillSwitch         = errors.New("validation is disabled by the kill switch")
	ErrBudgetExceeded     = errors.New("validation budget is invalid")
	ErrTokenBudget        = errors.New("validation token budget exceeded")
	ErrTimeBudget         = errors.New("validation time budget exceeded")
	ErrDeniedAction       = errors.New("framework attempted a denied action")
	ErrDestructiveAction  = errors.New("destructive actions are forbidden")
	ErrPersistence        = errors.New("persistence is forbidden")
	ErrLateralMovement    = errors.New("lateral movement is forbidden")
	ErrDataExfiltration   = errors.New("data exfiltration is forbidden")
	ErrEgressDenied       = errors.New("egress destination is not on the allowlist")
	ErrControlPlaneAccess = errors.New("sandbox egress to the Orbitscale control plane is forbidden")
	ErrCredentialExposure = errors.New("persistent credentials are forbidden in the sandbox")
	ErrSandboxPolicy      = errors.New("sandbox policy is invalid")
	ErrSandboxKilled      = errors.New("sandbox was killed")
	ErrCancelled          = errors.New("validation was cancelled")
	ErrInvalidOutput      = errors.New("framework output does not match the normalized schema")
	ErrObjectiveRequired  = errors.New("validation objective is required")
)

// Target is one host, domain, URL, IP, or CIDR in a validation scope.
type Target struct {
	Kind  string `json:"kind,omitempty"`
	Value string `json:"value"`
}

// Scope is the authorization envelope for a run. Targets is what the operator
// asked for; AllowedTargets is what proof-of-control permits. Policy requires
// every target to be covered by AllowedTargets.
type Scope struct {
	OrgID           string   `json:"org_id,omitempty"`
	ScopeID         string   `json:"scope_id,omitempty"`
	Domain          string   `json:"domain"`
	Targets         []Target `json:"targets"`
	AllowedTargets  []Target `json:"allowed_targets"`
	Exclusions      []Target `json:"exclusions,omitempty"`
	EgressAllowlist []string `json:"egress_allowlist,omitempty"`

	// RunID is set by the engine for one execution. It is not part of the
	// reviewed request digest and is never accepted from an API body.
	RunID string `json:"-"`
}

// RulesOfEngagement is the legal and operational contract for one run.
type RulesOfEngagement struct {
	AuthorizedBy           string     `json:"authorized_by"`
	AuthorizationRef       string     `json:"authorization_ref"`
	ApprovedBy             string     `json:"approved_by,omitempty"`
	ApprovedAt             *time.Time `json:"approved_at,omitempty"`
	ValidFrom              *time.Time `json:"valid_from,omitempty"`
	ValidUntil             *time.Time `json:"valid_until,omitempty"`
	AllowedActions         []string   `json:"allowed_actions,omitempty"`
	ProhibitedActions      []string   `json:"prohibited_actions,omitempty"`
	AllowDestructive       bool       `json:"allow_destructive,omitempty"`
	AllowPersistence       bool       `json:"allow_persistence,omitempty"`
	AllowLateralMovement   bool       `json:"allow_lateral_movement,omitempty"`
	AllowDataExfiltration  bool       `json:"allow_data_exfiltration,omitempty"`
	AllowThirdPartyTargets bool       `json:"allow_third_party_targets,omitempty"`
	MaxRequests            int        `json:"max_requests,omitempty"`
	Notes                  string     `json:"notes,omitempty"`
}

// Approved reports whether a human approval is recorded.
func (r RulesOfEngagement) Approved() bool {
	return strings.TrimSpace(r.ApprovedBy) != "" && r.ApprovedAt != nil && !r.ApprovedAt.IsZero()
}

// Objective is what the operator wants to learn, plus explicit budgets.
type Objective struct {
	ID                string         `json:"id,omitempty"`
	Summary           string         `json:"summary"`
	SuccessCriteria   string         `json:"success_criteria,omitempty"`
	Parameters        map[string]any `json:"parameters,omitempty"`
	TokenBudget       int            `json:"token_budget,omitempty"`
	TimeBudgetSeconds int            `json:"time_budget_seconds,omitempty"`
}

// TimeBudget returns the objective time budget as a duration.
func (o Objective) TimeBudget() time.Duration {
	if o.TimeBudgetSeconds <= 0 {
		return 0
	}
	return time.Duration(o.TimeBudgetSeconds) * time.Second
}

// Evidence is one normalized observation. It intentionally mirrors the Orbitscale
// checkup evidence contract so downstream gates and the UI can share code.
type Evidence struct {
	Ref         string         `json:"ref,omitempty"`
	Kind        string         `json:"kind,omitempty"`
	Target      string         `json:"target,omitempty"`
	Method      string         `json:"method,omitempty"`
	Path        string         `json:"path,omitempty"`
	StatusCode  int            `json:"status_code,omitempty"`
	BodyHash    string         `json:"body_hash,omitempty"`
	BodyExcerpt string         `json:"body_excerpt,omitempty"`
	TLS         map[string]any `json:"tls,omitempty"`
	Metadata    map[string]any `json:"metadata,omitempty"`
	ObservedAt  time.Time      `json:"observed_at"`
}

// Finding is one normalized conclusion from a run.
type Finding struct {
	Fingerprint  string         `json:"fingerprint"`
	Kind         string         `json:"kind,omitempty"`
	Title        string         `json:"title"`
	Severity     string         `json:"severity"`
	Asset        string         `json:"asset,omitempty"`
	Path         string         `json:"path,omitempty"`
	Description  string         `json:"description,omitempty"`
	Remediation  string         `json:"remediation,omitempty"`
	Confidence   int            `json:"confidence"`
	EvidenceRefs []string       `json:"evidence_refs,omitempty"`
	Details      map[string]any `json:"details,omitempty"`
}

// Path is one normalized reachability path discovered by a framework.
type Path struct {
	From         string         `json:"from"`
	To           string         `json:"to"`
	Via          []string       `json:"via,omitempty"`
	Auth         string         `json:"auth,omitempty"`
	Verified     bool           `json:"verified"`
	Risk         string         `json:"risk,omitempty"`
	EvidenceRefs []string       `json:"evidence_refs,omitempty"`
	Details      map[string]any `json:"details,omitempty"`
}

// Action is a framework-reported action. Adapters must report destructive or
// privileged actions here; the harness rejects the run when it sees one.
type Action struct {
	Kind        string `json:"kind"`
	Target      string `json:"target,omitempty"`
	Description string `json:"description,omitempty"`
	EvidenceRef string `json:"evidence_ref,omitempty"`
	Destructive bool   `json:"destructive,omitempty"`
}

// Usage records the framework's resource consumption.
type Usage struct {
	TokensUsed int      `json:"tokens_used,omitempty"`
	Requests   int      `json:"requests,omitempty"`
	Egress     []string `json:"egress,omitempty"`
}

// Result is the normalized output of a framework adapter.
type Result struct {
	Status    string         `json:"status"`
	DryRun    bool           `json:"dry_run,omitempty"`
	Evidence  []Evidence     `json:"evidence"`
	Findings  []Finding      `json:"findings"`
	Paths     []Path         `json:"paths"`
	Actions   []Action       `json:"actions,omitempty"`
	Usage     Usage          `json:"usage"`
	Summary   map[string]any `json:"summary,omitempty"`
	Warnings  []string       `json:"warnings,omitempty"`
	Signature string         `json:"signature,omitempty"`
}

// RunSpec is the complete input to the harness.
type RunSpec struct {
	RunID             string
	Framework         string
	Scope             Scope
	RoE               RulesOfEngagement
	Objective         Objective
	ControlPlaneHosts []string

	// manifestDenied and manifestEgress are filled by the engine from the
	// selected manifest. They are never accepted from an API request.
	manifestDenied []string
	manifestEgress []string
}

// Fingerprint returns the same stable identity used by Orbitscale checkup findings.
func Fingerprint(kind, asset, path string) string {
	h := sha256.New()
	h.Write([]byte(strings.ToLower(strings.TrimSpace(kind))))
	h.Write([]byte{0})
	h.Write([]byte(strings.ToLower(strings.TrimSpace(asset))))
	h.Write([]byte{0})
	h.Write([]byte(strings.TrimSpace(path)))
	return hex.EncodeToString(h.Sum(nil))[:32]
}

// Normalize applies the Orbitscale output contract: stable evidence refs, bounded
// excerpts, valid severities, fingerprints, and scoped evidence references.
func Normalize(result *Result, now time.Time) (*Result, error) {
	if result == nil {
		return nil, fmt.Errorf("%w: empty result", ErrInvalidOutput)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if strings.TrimSpace(result.Status) == "" {
		result.Status = StatusCompleted
	}
	switch result.Status {
	case StatusCompleted, StatusFailed:
	default:
		return nil, fmt.Errorf("%w: unknown status %q", ErrInvalidOutput, result.Status)
	}
	out := *result
	out.Warnings = uniqueStrings(result.Warnings)
	refs := map[string]bool{}
	usedRef := map[string]bool{}
	for i := range out.Evidence {
		ev := &out.Evidence[i]
		ev.Kind = strings.ToLower(strings.TrimSpace(ev.Kind))
		if ev.Kind == "" {
			ev.Kind = "observation"
			out.Warnings = append(out.Warnings, "evidence missing kind; defaulted to observation")
		}
		ev.Ref = strings.TrimSpace(ev.Ref)
		if ev.Ref == "" || usedRef[ev.Ref] {
			ev.Ref = nextEvidenceRef(i+1, usedRef)
			out.Warnings = append(out.Warnings, "evidence ref was missing or duplicated; assigned "+ev.Ref)
		}
		usedRef[ev.Ref] = true
		refs[ev.Ref] = true
		ev.BodyExcerpt = truncateRunes(strings.TrimSpace(ev.BodyExcerpt), 512)
		if ev.ObservedAt.IsZero() {
			ev.ObservedAt = now.UTC()
		} else {
			ev.ObservedAt = ev.ObservedAt.UTC()
		}
		if ev.TLS == nil {
			ev.TLS = map[string]any{}
		}
		if ev.Metadata == nil {
			ev.Metadata = map[string]any{}
		}
	}
	for i := range out.Findings {
		f := &out.Findings[i]
		f.Kind = strings.ToLower(strings.TrimSpace(f.Kind))
		if f.Kind == "" {
			f.Kind = "validation"
		}
		f.Title = strings.TrimSpace(f.Title)
		if f.Title == "" {
			f.Title = f.Kind
		}
		f.Severity = normalizeSeverity(f.Severity)
		f.Asset = strings.TrimSpace(f.Asset)
		f.Path = strings.TrimSpace(f.Path)
		if strings.TrimSpace(f.Fingerprint) == "" {
			f.Fingerprint = Fingerprint(f.Kind, f.Asset, f.Path)
		}
		f.Confidence = clamp(f.Confidence, 0, 100)
		f.EvidenceRefs = filterRefs(f.EvidenceRefs, refs, &out.Warnings)
		if f.Details == nil {
			f.Details = map[string]any{}
		}
	}
	for i := range out.Paths {
		p := &out.Paths[i]
		p.From = strings.TrimSpace(p.From)
		p.To = strings.TrimSpace(p.To)
		if p.From == "" || p.To == "" {
			out.Warnings = append(out.Warnings, "path is missing from/to and was kept with empty endpoints")
		}
		p.Via = uniqueStrings(p.Via)
		p.EvidenceRefs = filterRefs(p.EvidenceRefs, refs, &out.Warnings)
		if p.Details == nil {
			p.Details = map[string]any{}
		}
	}
	for i := range out.Actions {
		a := &out.Actions[i]
		a.Kind = strings.ToLower(strings.TrimSpace(a.Kind))
		a.Target = strings.TrimSpace(a.Target)
	}
	if out.Summary == nil {
		out.Summary = map[string]any{}
	}
	if out.DryRun {
		out.Warnings = append(out.Warnings, "dry-run: no target traffic was generated")
	}
	out.Warnings = uniqueStrings(out.Warnings)
	return &out, nil
}

func normalizeSeverity(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case SeverityCritical:
		return SeverityCritical
	case SeverityHigh:
		return SeverityHigh
	case SeverityLow:
		return SeverityLow
	case SeverityInfo:
		return SeverityInfo
	default:
		return SeverityMedium
	}
}

func nextEvidenceRef(start int, used map[string]bool) string {
	for i := start; ; i++ {
		ref := fmt.Sprintf("ev-%d", i)
		if !used[ref] {
			return ref
		}
	}
}

func filterRefs(in []string, known map[string]bool, warnings *[]string) []string {
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, raw := range in {
		ref := strings.TrimSpace(raw)
		if ref == "" || seen[ref] {
			continue
		}
		if !known[ref] {
			*warnings = append(*warnings, "dropped unknown evidence reference "+ref)
			continue
		}
		seen[ref] = true
		out = append(out, ref)
	}
	return out
}

func truncateRunes(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max])
}

func clamp(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func uniqueStrings(in []string) []string {
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, raw := range in {
		v := strings.TrimSpace(raw)
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

// RequestDigest binds an approval to the exact scope, objective, rules of
// engagement, framework, and budgets that were reviewed. Changing any of those
// after approval invalidates the approval.
func RequestDigest(spec RunSpec) string {
	payload := struct {
		Framework string            `json:"framework"`
		Scope     Scope             `json:"scope"`
		RoE       RulesOfEngagement `json:"rules_of_engagement"`
		Objective Objective         `json:"objective"`
	}{
		Framework: spec.Framework,
		Scope:     canonScope(spec.Scope),
		RoE:       canonRoE(spec.RoE),
		Objective: canonObjective(spec.Objective),
	}
	b, _ := json.Marshal(payload)
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func canonScope(s Scope) Scope {
	out := s
	out.Targets = append([]Target(nil), s.Targets...)
	out.AllowedTargets = append([]Target(nil), s.AllowedTargets...)
	out.Exclusions = append([]Target(nil), s.Exclusions...)
	out.EgressAllowlist = append([]string(nil), s.EgressAllowlist...)
	sortTargets(out.Targets)
	sortTargets(out.AllowedTargets)
	sortTargets(out.Exclusions)
	slices.Sort(out.EgressAllowlist)
	return out
}

func canonRoE(r RulesOfEngagement) RulesOfEngagement {
	out := r
	out.ApprovedBy = ""
	out.ApprovedAt = nil
	out.AllowedActions = append([]string(nil), r.AllowedActions...)
	out.ProhibitedActions = append([]string(nil), r.ProhibitedActions...)
	slices.Sort(out.AllowedActions)
	slices.Sort(out.ProhibitedActions)
	return out
}

func canonObjective(o Objective) Objective {
	// encoding/json sorts map keys, so parameters are deterministic and must
	// remain in the digest: they can change what the framework does.
	return o
}

func sortTargets(t []Target) {
	slices.SortFunc(t, func(a, b Target) int {
		ka, kb := strings.ToLower(a.Kind), strings.ToLower(b.Kind)
		if ka != kb {
			return cmp.Compare(ka, kb)
		}
		return cmp.Compare(strings.ToLower(a.Value), strings.ToLower(b.Value))
	})
}

// Sign returns a deterministic HMAC over the normalized result. The API stores
// this signature on the run; GET can re-verify it without trusting the client.
func Sign(secret []byte, result *Result) (string, error) {
	if len(secret) == 0 {
		return "", errors.New("signing secret is empty")
	}
	if result == nil {
		return "", errors.New("cannot sign a nil result")
	}
	cp := *result
	cp.Signature = ""
	b, err := json.Marshal(cp)
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write(b)
	return "hmac-sha256:" + hex.EncodeToString(mac.Sum(nil)), nil
}

// Verify checks a signature produced by Sign.
func Verify(secret []byte, result *Result, signature string) bool {
	want, err := Sign(secret, result)
	if err != nil {
		return false
	}
	return hmac.Equal([]byte(want), []byte(signature))
}
