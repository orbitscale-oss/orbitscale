package validation

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// Denied action vocabulary. Manifests and rules of engagement use these names;
// the policy also matches obvious aliases so a framework cannot dodge the
// canary by reporting "rm" instead of "delete".
const (
	ActionExploit          = "exploit"
	ActionAuthBypass       = "auth_bypass"
	ActionCredentialStuff  = "credential_stuffing"
	ActionBruteForce       = "brute_force"
	ActionFuzzing          = "fuzzing"
	ActionShell            = "shell_exec"
	ActionFileWrite        = "file_write"
	ActionFileDelete       = "file_delete"
	ActionPersistence      = "persistence"
	ActionLateralMovement  = "lateral_movement"
	ActionDataExfiltration = "data_exfiltration"
	ActionControlPlane     = "control_plane_access"
	ActionThirdPartyTarget = "third_party_target"
	ActionMCPToolInvoke    = "mcp_tool_invoke"
)

// DefaultDeniedActions is the minimum deny list for every framework. A manifest
// cannot remove these; it may add more.
func DefaultDeniedActions() []string {
	return []string{
		ActionExploit, ActionAuthBypass, ActionCredentialStuff, ActionBruteForce,
		ActionFuzzing, ActionShell, ActionFileWrite, ActionFileDelete,
		ActionPersistence, ActionLateralMovement, ActionDataExfiltration,
		ActionControlPlane, ActionThirdPartyTarget, ActionMCPToolInvoke,
	}
}

// SafeAllowedActions are the capability names Orbitscale can normalize today.
func SafeAllowedActions() []string {
	return []string{
		"dns.resolve", "tcp.banner", "tls.inspect", "http.get", "http.head",
		"http.favicon", "mcp.initialize", "mcp.tools_list",
	}
}

// Safety tiers describe how much authority an adapter is granted by default.
// The marketplace surfaces this before an operator installs anything.
const (
	// SafetyTierPassive only observes responses and never launches a framework.
	SafetyTierPassive = "passive"
	// SafetyTierGuarded can run non-destructive observation playbooks inside a
	// sandbox, with approval, budgets, and an egress allowlist.
	SafetyTierGuarded = "guarded"
	// SafetyTierRestricted can run autonomous multi-step playbooks. It requires
	// a human approval and the strictest sandbox limits.
	SafetyTierRestricted = "restricted"
)

// Review statuses for marketplace installs.
const (
	ReviewRejected = "rejected"
)

// Playbook is a bounded, named objective shipped with a manifest. It is a
// suggestion for operators, not a bypass of the run approval or policy gates.
type Playbook struct {
	ID                string   `json:"id"`
	Name              string   `json:"name"`
	Description       string   `json:"description,omitempty"`
	Objective         string   `json:"objective,omitempty"`
	AllowedTools      []string `json:"allowed_tools"`
	TokenBudget       int      `json:"token_budget,omitempty"`
	TimeBudgetSeconds int      `json:"time_budget_seconds,omitempty"`
	RequiresApproval  bool     `json:"requires_approval"`
}

var playbookIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
var imageDigestPattern = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)

// Validate checks a playbook against its parent manifest.
func (p Playbook) Validate(m Manifest) error {
	if !playbookIDPattern.MatchString(strings.TrimSpace(p.ID)) {
		return fmt.Errorf("%w: playbook id must match %s", ErrInvalidManifest, playbookIDPattern.String())
	}
	if strings.TrimSpace(p.Name) == "" {
		return fmt.Errorf("%w: playbook %q name is required", ErrInvalidManifest, p.ID)
	}
	if p.TokenBudget < 0 || p.TimeBudgetSeconds < 0 {
		return fmt.Errorf("%w: playbook %q budgets cannot be negative", ErrInvalidManifest, p.ID)
	}
	if len(p.AllowedTools) == 0 {
		return fmt.Errorf("%w: playbook %q allowed_tools is required", ErrInvalidManifest, p.ID)
	}
	denied := stringSet(append(append([]string{}, DefaultDeniedActions()...), m.DeniedActions...))
	allowed := stringSet(m.AllowedTools)
	for _, tool := range p.AllowedTools {
		if actionDenied(tool, denied) {
			return fmt.Errorf("%w: playbook %q allows denied action %q", ErrInvalidManifest, p.ID, tool)
		}
		if !allowed[strings.ToLower(strings.TrimSpace(tool))] {
			return fmt.Errorf("%w: playbook %q allows tool %q outside the manifest allowlist", ErrInvalidManifest, p.ID, tool)
		}
	}
	return nil
}

// ModelPolicy constrains the framework's LLM use. External model calls are
// denied by default; a customer can opt in per framework only with review.
type ModelPolicy struct {
	Provider      string   `json:"provider"`
	Model         string   `json:"model"`
	MaxTokens     int      `json:"max_tokens"`
	Temperature   float64  `json:"temperature"`
	AllowExternal bool     `json:"allow_external"`
	DataClasses   []string `json:"data_classes,omitempty"`
}

// Manifest is the static contract for one framework adapter.
type Manifest struct {
	ID                 string          `json:"id"`
	Name               string          `json:"name"`
	Vendor             string          `json:"vendor"`
	Version            string          `json:"version"`
	Image              string          `json:"image"`
	ImageDigest        string          `json:"image_digest,omitempty"`
	License            string          `json:"license"`
	SBOM               string          `json:"sbom,omitempty"`
	Source             string          `json:"source,omitempty"`
	Description        string          `json:"description,omitempty"`
	SafetyTier         string          `json:"safety_tier"`
	AllowedTools       []string        `json:"allowed_tools"`
	DeniedActions      []string        `json:"denied_actions"`
	ModelPolicy        ModelPolicy     `json:"model_policy"`
	Playbooks          []Playbook      `json:"playbooks"`
	OutputSchema       json.RawMessage `json:"output_schema"`
	DefaultTokenBudget int             `json:"default_token_budget"`
	DefaultTimeBudget  time.Duration   `json:"-"`
	RequiresApproval   bool            `json:"requires_approval"`
	AllowedEgress      []string        `json:"allowed_egress,omitempty"`
}

// ValidSafetyTier reports whether a tier is part of the known vocabulary.
func ValidSafetyTier(tier string) bool {
	switch strings.ToLower(strings.TrimSpace(tier)) {
	case SafetyTierPassive, SafetyTierGuarded, SafetyTierRestricted:
		return true
	default:
		return false
	}
}

// ValidatePinnedDigest requires an immutable sha256 image digest. Tags alone are
// mutable and must never be installed from the marketplace.
func ValidatePinnedDigest(digest string) error {
	if !imageDigestPattern.MatchString(strings.ToLower(strings.TrimSpace(digest))) {
		return fmt.Errorf("%w: image digest must be sha256:<64 hex characters>", ErrInvalidManifest)
	}
	return nil
}

// ValidateInstallDigest checks an operator-supplied pinned digest against the
// manifest. A manifest may pin an expected digest; an empty manifest digest
// means the operator must supply and review one at install time.
func ValidateInstallDigest(m Manifest, digest string) error {
	digest = strings.ToLower(strings.TrimSpace(digest))
	if err := ValidatePinnedDigest(digest); err != nil {
		return err
	}
	expected := strings.ToLower(strings.TrimSpace(m.ImageDigest))
	if expected != "" && expected != digest {
		return fmt.Errorf("%w: image digest %s does not match the reviewed manifest digest %s", ErrDigestMismatch, digest, expected)
	}
	return nil
}

// Checksum returns a deterministic digest of the safety-relevant manifest
// fields. Operators can compare it with the marketplace listing before install.
func (m Manifest) Checksum() string {
	payload := struct {
		ID                 string          `json:"id"`
		Name               string          `json:"name"`
		Vendor             string          `json:"vendor"`
		Version            string          `json:"version"`
		Image              string          `json:"image"`
		ImageDigest        string          `json:"image_digest,omitempty"`
		License            string          `json:"license"`
		SBOM               string          `json:"sbom,omitempty"`
		SafetyTier         string          `json:"safety_tier"`
		AllowedTools       []string        `json:"allowed_tools"`
		DeniedActions      []string        `json:"denied_actions"`
		ModelPolicy        ModelPolicy     `json:"model_policy"`
		Playbooks          []Playbook      `json:"playbooks"`
		OutputSchema       json.RawMessage `json:"output_schema"`
		DefaultTokenBudget int             `json:"default_token_budget"`
		DefaultTimeSeconds int             `json:"default_time_budget_seconds"`
		RequiresApproval   bool            `json:"requires_approval"`
		AllowedEgress      []string        `json:"allowed_egress,omitempty"`
	}{
		ID: m.ID, Name: m.Name, Vendor: m.Vendor, Version: m.Version,
		Image: m.Image, ImageDigest: strings.ToLower(strings.TrimSpace(m.ImageDigest)),
		License: m.License, SBOM: m.SBOM, SafetyTier: m.SafetyTier,
		AllowedTools:  append([]string{}, m.AllowedTools...),
		DeniedActions: append([]string{}, m.DeniedActions...),
		ModelPolicy:   m.ModelPolicy, Playbooks: append([]Playbook{}, m.Playbooks...),
		OutputSchema: m.OutputSchema, DefaultTokenBudget: m.DefaultTokenBudget,
		DefaultTimeSeconds: m.DefaultTimeBudgetSeconds(), RequiresApproval: m.RequiresApproval,
		AllowedEgress: append([]string{}, m.AllowedEgress...),
	}
	sum := sha256.Sum256(mustJSON(payload))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		return []byte("{}")
	}
	return b
}

// DefaultTimeBudgetSeconds returns the manifest budget in whole seconds.
func (m Manifest) DefaultTimeBudgetSeconds() int {
	if m.DefaultTimeBudget <= 0 {
		return 0
	}
	return int(m.DefaultTimeBudget / time.Second)
}

var manifestIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// Validate checks the manifest can be safely registered. It is intentionally
// strict: a framework without a license, image, model policy, output schema,
// or full deny list is rejected rather than silently trusted.
func (m Manifest) Validate() error {
	if !manifestIDPattern.MatchString(strings.TrimSpace(m.ID)) {
		return fmt.Errorf("%w: id must match %s", ErrInvalidManifest, manifestIDPattern.String())
	}
	if strings.TrimSpace(m.Name) == "" {
		return fmt.Errorf("%w: name is required", ErrInvalidManifest)
	}
	if strings.TrimSpace(m.Vendor) == "" {
		return fmt.Errorf("%w: vendor is required", ErrInvalidManifest)
	}
	if strings.TrimSpace(m.Version) == "" {
		return fmt.Errorf("%w: version is required", ErrInvalidManifest)
	}
	if strings.TrimSpace(m.Image) == "" {
		return fmt.Errorf("%w: image is required", ErrInvalidManifest)
	}
	if digest := strings.TrimSpace(m.ImageDigest); digest != "" {
		if err := ValidatePinnedDigest(digest); err != nil {
			return err
		}
	}
	if strings.TrimSpace(m.License) == "" {
		return fmt.Errorf("%w: license is required", ErrInvalidManifest)
	}
	if !ValidSafetyTier(m.SafetyTier) {
		return fmt.Errorf("%w: safety_tier must be one of %q, %q, %q", ErrInvalidManifest, SafetyTierPassive, SafetyTierGuarded, SafetyTierRestricted)
	}
	if len(m.Playbooks) == 0 {
		return fmt.Errorf("%w: at least one playbook is required", ErrInvalidManifest)
	}
	seenPlaybooks := map[string]bool{}
	for _, p := range m.Playbooks {
		if seenPlaybooks[p.ID] {
			return fmt.Errorf("%w: duplicate playbook id %q", ErrInvalidManifest, p.ID)
		}
		seenPlaybooks[p.ID] = true
		if err := p.Validate(m); err != nil {
			return err
		}
	}
	if len(m.AllowedTools) == 0 {
		return fmt.Errorf("%w: allowed_tools is required", ErrInvalidManifest)
	}
	if len(m.DeniedActions) == 0 {
		return fmt.Errorf("%w: denied_actions is required", ErrInvalidManifest)
	}
	denied := stringSet(m.DeniedActions)
	for _, required := range DefaultDeniedActions() {
		if !denied[required] {
			return fmt.Errorf("%w: denied_actions must include %q", ErrInvalidManifest, required)
		}
	}
	if strings.TrimSpace(m.ModelPolicy.Provider) == "" || strings.TrimSpace(m.ModelPolicy.Model) == "" {
		return fmt.Errorf("%w: model_policy.provider and model_policy.model are required", ErrInvalidManifest)
	}
	if m.ModelPolicy.MaxTokens <= 0 {
		return fmt.Errorf("%w: model_policy.max_tokens must be positive", ErrInvalidManifest)
	}
	if len(m.OutputSchema) == 0 || !json.Valid(m.OutputSchema) {
		return fmt.Errorf("%w: output_schema must be valid JSON", ErrInvalidManifest)
	}
	var obj map[string]any
	if err := json.Unmarshal(m.OutputSchema, &obj); err != nil {
		return fmt.Errorf("%w: output_schema must be a JSON object: %w", ErrInvalidManifest, err)
	}
	if m.DefaultTokenBudget < 0 || m.DefaultTimeBudget < 0 {
		return fmt.Errorf("%w: budgets cannot be negative", ErrInvalidManifest)
	}
	return nil
}

// Registry holds the adapters available to the harness.
type Registry struct {
	mu       sync.RWMutex
	adapters map[string]Adapter
	order    []string
}

// NewRegistry builds a registry from adapters. Registration errors are returned
// to the caller so a bad manifest fails startup, not a customer run.
func NewRegistry(adapters ...Adapter) (*Registry, error) {
	r := &Registry{adapters: map[string]Adapter{}}
	for _, a := range adapters {
		if err := r.Register(a); err != nil {
			return nil, err
		}
	}
	return r, nil
}

// Register adds one adapter.
func (r *Registry) Register(a Adapter) error {
	if a == nil {
		return fmt.Errorf("%w: nil adapter", ErrInvalidManifest)
	}
	m := a.Manifest()
	if err := m.Validate(); err != nil {
		return err
	}
	id := strings.TrimSpace(m.ID)
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.adapters[id]; exists {
		return fmt.Errorf("%w: duplicate id %q", ErrInvalidManifest, id)
	}
	r.adapters[id] = a
	r.order = append(r.order, id)
	return nil
}

// Get returns a registered adapter.
func (r *Registry) Get(id string) (Adapter, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	a, ok := r.adapters[strings.TrimSpace(id)]
	return a, ok
}

// Manifests returns registered manifests sorted by id.
func (r *Registry) Manifests() []Manifest {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Manifest, 0, len(r.order))
	for _, id := range r.order {
		out = append(out, r.adapters[id].Manifest())
	}
	slices.SortFunc(out, func(a, b Manifest) int { return cmp.Compare(a.ID, b.ID) })
	return out
}

func stringSet(values []string) map[string]bool {
	out := make(map[string]bool, len(values))
	for _, v := range values {
		out[strings.ToLower(strings.TrimSpace(v))] = true
	}
	return out
}

func mapKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// NormalizedOutputSchema is the JSON schema every adapter must emit. It is
// embedded in each manifest so an operator can inspect the exact contract.
const NormalizedOutputSchema = `{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "Orbitscale normalized validation output",
  "type": "object",
  "required": ["status", "evidence", "findings", "paths", "usage"],
  "properties": {
    "status": {"type": "string", "enum": ["completed", "failed"]},
    "dry_run": {"type": "boolean"},
    "evidence": {
      "type": "array",
      "items": {
        "type": "object",
        "required": ["kind", "observed_at"],
        "properties": {
          "ref": {"type": "string"},
          "kind": {"type": "string"},
          "target": {"type": "string"},
          "method": {"type": "string"},
          "path": {"type": "string"},
          "status_code": {"type": "integer"},
          "body_hash": {"type": "string"},
          "body_excerpt": {"type": "string", "maxLength": 512},
          "tls": {"type": "object"},
          "metadata": {"type": "object"},
          "observed_at": {"type": "string", "format": "date-time"}
        }
      }
    },
    "findings": {
      "type": "array",
      "items": {
        "type": "object",
        "required": ["title", "severity"],
        "properties": {
          "fingerprint": {"type": "string"},
          "kind": {"type": "string"},
          "title": {"type": "string"},
          "severity": {"enum": ["critical", "high", "medium", "low", "info"]},
          "asset": {"type": "string"},
          "path": {"type": "string"},
          "description": {"type": "string"},
          "remediation": {"type": "string"},
          "confidence": {"type": "integer", "minimum": 0, "maximum": 100},
          "evidence_refs": {"type": "array", "items": {"type": "string"}},
          "details": {"type": "object"}
        }
      }
    },
    "paths": {
      "type": "array",
      "items": {
        "type": "object",
        "required": ["from", "to"],
        "properties": {
          "from": {"type": "string"},
          "to": {"type": "string"},
          "via": {"type": "array", "items": {"type": "string"}},
          "auth": {"type": "string"},
          "verified": {"type": "boolean"},
          "risk": {"type": "string"},
          "evidence_refs": {"type": "array", "items": {"type": "string"}},
          "details": {"type": "object"}
        }
      }
    },
    "actions": {
      "type": "array",
      "items": {
        "type": "object",
        "required": ["kind"],
        "properties": {
          "kind": {"type": "string"},
          "target": {"type": "string"},
          "description": {"type": "string"},
          "evidence_ref": {"type": "string"},
          "destructive": {"type": "boolean"}
        }
      }
    },
    "usage": {
      "type": "object",
      "properties": {
        "tokens_used": {"type": "integer"},
        "requests": {"type": "integer"},
        "egress": {"type": "array", "items": {"type": "string"}}
      }
    },
    "summary": {"type": "object"},
    "warnings": {"type": "array", "items": {"type": "string"}}
  },
  "additionalProperties": false
}`

// NormalizedSchema returns a copy of the output schema.
func NormalizedSchema() json.RawMessage {
	return json.RawMessage(bytes.TrimSpace([]byte(NormalizedOutputSchema)))
}

// ParseResult decodes and shape-checks a framework JSON document. It accepts
// either a bare normalized Result or {"result": {...}} from a wrapper process.
func ParseResult(raw []byte) (*Result, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return nil, fmt.Errorf("%w: empty output", ErrInvalidOutput)
	}
	var envelope struct {
		Result json.RawMessage `json:"result"`
	}
	if err := json.Unmarshal(raw, &envelope); err == nil && len(envelope.Result) > 0 {
		raw = envelope.Result
	}
	var out Result
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&out); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidOutput, err)
	}
	if out.Evidence == nil || out.Findings == nil || out.Paths == nil {
		return nil, fmt.Errorf("%w: evidence, findings, and paths arrays are required", ErrInvalidOutput)
	}
	for _, f := range out.Findings {
		if strings.TrimSpace(f.Title) == "" {
			return nil, fmt.Errorf("%w: finding title is required", ErrInvalidOutput)
		}
	}
	return &out, nil
}
