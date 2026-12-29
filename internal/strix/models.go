package strix

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// AuthTokens is returned by the bridge login and refresh endpoints.
type AuthTokens struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token,omitempty"`
	ExpiresIn    int    `json:"expires_in,omitempty"`
	TokenType    string `json:"token_type,omitempty"`
}

// WorkspaceFile carries a small user-supplied file (for example an OpenAPI
// document) into the Strix sandbox without requiring host filesystem access.
type WorkspaceFile struct {
	Path    string `json:"path"`
	Content string `json:"content"`
}

// CreateTaskRequest exposes the user-relevant Strix options while keeping the
// model/provider configuration server-side.
type CreateTaskRequest struct {
	Name                    string          `json:"name,omitempty"`
	Targets                 []string        `json:"targets"`
	TargetList              string          `json:"target_list,omitempty"`
	TargetLists             []WorkspaceFile `json:"target_lists,omitempty"`
	Instruction             string          `json:"instruction,omitempty"`
	InstructionFile         string          `json:"instruction_file,omitempty"`
	ScanMode                string          `json:"scan_mode,omitempty"`
	ScopeMode               string          `json:"scope_mode,omitempty"`
	DiffBase                string          `json:"diff_base,omitempty"`
	MaxBudgetUSD            float64         `json:"max_budget_usd,omitempty"`
	MaxTurns                int             `json:"max_turns,omitempty"`
	MaxTokens               int64           `json:"max_tokens,omitempty"` // deprecated: accepted for compatibility and ignored
	FailOn                  string          `json:"fail_on,omitempty"`
	Skills                  []string        `json:"skills,omitempty"`
	SkillsDirs              []string        `json:"skills_dirs,omitempty"`
	SkillsDir               []string        `json:"skills_dir,omitempty"`
	Config                  string          `json:"config,omitempty"`
	MCPConfig               string          `json:"mcp_config,omitempty"`
	MCPServers              []string        `json:"mcp_servers,omitempty"`
	MCPServer               []string        `json:"mcp_server,omitempty"`
	MCPExclude              []string        `json:"mcp_exclude,omitempty"`
	Resume                  string          `json:"resume,omitempty"`
	TimeoutSeconds          int             `json:"timeout_seconds,omitempty"`
	ActionApprovals         bool            `json:"action_approvals,omitempty"`
	ActionApprovalMode      string          `json:"action_approval_mode,omitempty"`
	ActionApprovalTimeout   int             `json:"action_approval_timeout_seconds,omitempty"`
	ActionApprovalOnTimeout string          `json:"action_approval_on_timeout,omitempty"`
	WorkspaceFiles          []WorkspaceFile `json:"workspace_files,omitempty"`
	SourceRepository        string          `json:"source_repository,omitempty"`
	SourceNamespace         string          `json:"source_namespace,omitempty"`
	Metadata                map[string]any  `json:"metadata,omitempty"`
}

// Task is a Strix run known to the bridge.
type Task struct {
	ID                      string          `json:"id"`
	RunName                 string          `json:"run_name,omitempty"`
	Name                    string          `json:"name,omitempty"`
	Status                  string          `json:"status"`
	Targets                 []string        `json:"targets,omitempty"`
	TargetList              string          `json:"target_list,omitempty"`
	TargetLists             []WorkspaceFile `json:"target_lists,omitempty"`
	Instruction             string          `json:"instruction,omitempty"`
	InstructionFile         string          `json:"instruction_file,omitempty"`
	ScanMode                string          `json:"scan_mode,omitempty"`
	ScopeMode               string          `json:"scope_mode,omitempty"`
	DiffBase                string          `json:"diff_base,omitempty"`
	MaxBudgetUSD            float64         `json:"max_budget_usd,omitempty"`
	MaxTurns                int             `json:"max_turns,omitempty"`
	FailOn                  string          `json:"fail_on,omitempty"`
	Skills                  []string        `json:"skills,omitempty"`
	SkillsDirs              []string        `json:"skills_dirs,omitempty"`
	SkillsDir               []string        `json:"skills_dir,omitempty"`
	Config                  string          `json:"config,omitempty"`
	MCPConfig               string          `json:"mcp_config,omitempty"`
	MCPServers              []string        `json:"mcp_servers,omitempty"`
	MCPServer               []string        `json:"mcp_server,omitempty"`
	MCPExclude              []string        `json:"mcp_exclude,omitempty"`
	Resume                  string          `json:"resume,omitempty"`
	TimeoutSeconds          int             `json:"timeout_seconds,omitempty"`
	TimeoutAt               *time.Time      `json:"timeout_at,omitempty"`
	CreatedAt               time.Time       `json:"created_at"`
	StartedAt               *time.Time      `json:"started_at,omitempty"`
	FinishedAt              *time.Time      `json:"finished_at,omitempty"`
	UpdatedAt               time.Time       `json:"updated_at"`
	Paused                  bool            `json:"paused"`
	ExitCode                *int            `json:"exit_code,omitempty"`
	LastError               string          `json:"last_error,omitempty"`
	RetryOf                 string          `json:"retry_of,omitempty"`
	WorkspaceFiles          []WorkspaceFile `json:"workspace_files,omitempty"`
	SourceRepository        string          `json:"source_repository,omitempty"`
	SourceNamespace         string          `json:"source_namespace,omitempty"`
	ActionApprovals         bool            `json:"action_approvals,omitempty"`
	ActionApprovalMode      string          `json:"action_approval_mode,omitempty"`
	ActionApprovalTimeout   int             `json:"action_approval_timeout_seconds,omitempty"`
	ActionApprovalOnTimeout string          `json:"action_approval_on_timeout,omitempty"`
	Metadata                map[string]any  `json:"metadata,omitempty"`
	FallbackTried           bool            `json:"fallback_tried,omitempty"`
	UseFallback             bool            `json:"use_fallback,omitempty"`
}

// Asset is a framework-specific network asset extracted from Strix run input
// and structured output. IP/service assets are projected into Orbitscale inventory.
type Asset struct {
	ExternalID string         `json:"external_id"`
	Type       string         `json:"type"`
	Value      string         `json:"value"`
	Domain     string         `json:"domain,omitempty"`
	IP         string         `json:"ip,omitempty"`
	Port       *int           `json:"port,omitempty"`
	URL        string         `json:"url,omitempty"`
	Service    string         `json:"service,omitempty"`
	Data       map[string]any `json:"data,omitempty"`
}

// Finding is one validated Strix vulnerability report.
type Finding struct {
	ExternalID   string         `json:"external_id"`
	Name         string         `json:"name"`
	VulnClass    string         `json:"vuln_class,omitempty"`
	Severity     string         `json:"severity"`
	Status       string         `json:"status,omitempty"`
	Summary      string         `json:"summary,omitempty"`
	Evidence     string         `json:"evidence,omitempty"`
	Verification string         `json:"verification,omitempty"`
	Data         map[string]any `json:"data,omitempty"`
}

// Usage is normalized token and request accounting for one framework task.
// Model names are retained for cost attribution; provider credentials and
// endpoints are never included.
type Usage struct {
	Model           string         `json:"model,omitempty"`
	Provider        string         `json:"provider,omitempty"`
	Requests        int64          `json:"requests"`
	InputTokens     int64          `json:"input_tokens"`
	OutputTokens    int64          `json:"output_tokens"`
	CacheRead       int64          `json:"cache_read_tokens"`
	CacheWrite      int64          `json:"cache_write_tokens"`
	ReasoningTokens int64          `json:"reasoning_tokens"`
	TotalTokens     int64          `json:"total_tokens"`
	CostUSD         float64        `json:"cost_usd"`
	Models          []ModelUsage   `json:"models,omitempty"`
	Data            map[string]any `json:"data,omitempty"`
}

// ModelUsage is token accounting grouped by model.
type ModelUsage struct {
	Model        string  `json:"model"`
	Provider     string  `json:"provider,omitempty"`
	Requests     int64   `json:"requests"`
	InputTokens  int64   `json:"input_tokens"`
	OutputTokens int64   `json:"output_tokens"`
	CacheRead    int64   `json:"cache_read_tokens"`
	CacheWrite   int64   `json:"cache_write_tokens"`
	TotalTokens  int64   `json:"total_tokens"`
	CostUSD      float64 `json:"cost_usd"`
}

// TokenRates returns fallback USD per million input, output, and cached-input
// tokens for known models when provider-reported cost is absent. Unknown models
// return zeros; provider-reported cost remains authoritative whenever present.
func TokenRates(model string) (input, output, cached float64) {
	model = strings.ToLower(model)
	switch {
	case strings.Contains(model, "deepseek-v4.1-flash-1017"):
		return 0.15, 0.60, 0.003
	case strings.Contains(model, "glm-5.3"):
		return 1.40, 4.40, 0.26
	default:
		return 0, 0, 0
	}
}

// EffectiveSkillsDirs merges the canonical and legacy alias fields without
// dropping either. Order is preserved and duplicates are removed.
func EffectiveSkillsDirs(skillsDirs, skillsDir []string) []string {
	return uniqueNonEmpty(append(append([]string{}, skillsDirs...), skillsDir...))
}

// EffectiveMCPServers merges the repeatable --mcp-server fields.
func EffectiveMCPServers(servers, server []string) []string {
	return uniqueNonEmpty(append(append([]string{}, servers...), server...))
}

func uniqueNonEmpty(values []string) []string {
	out := make([]string, 0, len(values))
	seen := map[string]struct{}{}
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	return out
}

// TaskDetail is the full Orbitscale detail bundle for one Strix run.
type TaskDetail struct {
	Task        Task           `json:"task"`
	Run         map[string]any `json:"run,omitempty"`
	Agents      []any          `json:"agents,omitempty"`
	Events      []any          `json:"events,omitempty"`
	EventsTotal int            `json:"events_total,omitempty"`
	Assets      []Asset        `json:"assets,omitempty"`
	Findings    []Finding      `json:"findings,omitempty"`
	Coverage    any            `json:"coverage,omitempty"`
	Report      string         `json:"report,omitempty"`
	Approvals   any            `json:"approvals,omitempty"`
	Usage       Usage          `json:"usage"`
	Artifacts   map[string]any `json:"artifacts,omitempty"`
	Logs        string         `json:"logs,omitempty"`
	Traceback   string         `json:"traceback,omitempty"`
}

// ParseUsage extracts token accounting from a Strix run.json record. It
// tolerates missing details and numeric values represented as numbers or
// strings because run.json is updated incrementally during a live scan.
func ParseUsage(run map[string]any) Usage {
	raw, _ := run["llm_usage"].(map[string]any)
	if raw == nil {
		return Usage{}
	}
	usage := Usage{
		Requests:     anyInt64(raw["requests"]),
		InputTokens:  anyInt64(raw["input_tokens"]),
		OutputTokens: anyInt64(raw["output_tokens"]),
		TotalTokens:  anyInt64(raw["total_tokens"]),
		CostUSD:      anyFloat64(raw["cost"]),
	}
	usage.CacheRead, usage.CacheWrite = cacheDetails(raw)
	usage.ReasoningTokens = reasoningDetails(raw["output_tokens_details"])
	if usage.TotalTokens == 0 {
		usage.TotalTokens = usage.InputTokens + usage.OutputTokens
	}
	models := map[string]*ModelUsage{}
	if agents, ok := raw["agents"].([]any); ok {
		for _, row := range agents {
			agent, _ := row.(map[string]any)
			model := strings.TrimSpace(fmt.Sprint(agent["model"]))
			if model == "" || model == "<nil>" {
				continue
			}
			entry := models[model]
			if entry == nil {
				entry = &ModelUsage{Model: model}
				models[model] = entry
			}
			entry.Requests += anyInt64(agent["requests"])
			entry.InputTokens += anyInt64(agent["input_tokens"])
			entry.OutputTokens += anyInt64(agent["output_tokens"])
			entry.TotalTokens += anyInt64(agent["total_tokens"])
			entry.CostUSD += anyFloat64(agent["cost"])
			read, write := cacheDetails(agent)
			entry.CacheRead += read
			entry.CacheWrite += write
		}
	}
	reportedCost := usage.CostUSD
	var estimatedCost float64
	for _, entry := range models {
		if entry.CostUSD == 0 {
			inputRate, outputRate, cachedRate := TokenRates(entry.Model)
			uncachedInput := max(entry.InputTokens-entry.CacheRead, 0)
			entry.CostUSD = (float64(uncachedInput)*inputRate +
				float64(entry.CacheRead)*cachedRate +
				float64(entry.OutputTokens)*outputRate) / 1_000_000
		}
		estimatedCost += entry.CostUSD
		usage.Models = append(usage.Models, *entry)
	}
	if reportedCost == 0 {
		usage.CostUSD = estimatedCost
	}
	slices.SortFunc(usage.Models, func(a, b ModelUsage) int { return cmp.Compare(a.Model, b.Model) })
	if len(usage.Models) > 0 {
		usage.Model = usage.Models[0].Model
		usage.Provider = usage.Models[0].Provider
	}
	usage.Data = map[string]any{
		"requests": usage.Requests, "input_tokens": usage.InputTokens,
		"output_tokens": usage.OutputTokens, "cache_read_tokens": usage.CacheRead,
		"cache_write_tokens": usage.CacheWrite, "reasoning_tokens": usage.ReasoningTokens,
		"total_tokens": usage.TotalTokens, "cost_usd": usage.CostUSD, "by_model": usage.Models,
	}
	return usage
}

func cacheDetails(m map[string]any) (read, write int64) {
	switch rows := m["input_tokens_details"].(type) {
	case []any:
		for _, row := range rows {
			entry, _ := row.(map[string]any)
			read += anyInt64(entry["cached_tokens"])
			write += anyInt64(entry["cache_write_tokens"])
		}
	case map[string]any:
		read = anyInt64(rows["cached_tokens"])
		write = anyInt64(rows["cache_write_tokens"])
	}
	return read, write
}

func reasoningDetails(value any) int64 {
	var total int64
	switch rows := value.(type) {
	case []any:
		for _, row := range rows {
			entry, _ := row.(map[string]any)
			total += anyInt64(entry["reasoning_tokens"])
		}
	case map[string]any:
		total = anyInt64(rows["reasoning_tokens"])
	}
	return total
}

func anyInt64(value any) int64 {
	switch v := value.(type) {
	case int:
		return int64(v)
	case int64:
		return v
	case float64:
		return int64(v)
	case json.Number:
		n, _ := v.Int64()
		return n
	case string:
		n, _ := strconv.ParseInt(v, 10, 64)
		return n
	default:
		return 0
	}
}

func anyFloat64(value any) float64 {
	switch v := value.(type) {
	case float64:
		return v
	case int:
		return float64(v)
	case json.Number:
		n, _ := v.Float64()
		return n
	case string:
		n, _ := strconv.ParseFloat(v, 64)
		return n
	default:
		return 0
	}
}

// ParseRunArtifacts converts Strix's on-disk run/vulnerability records into
// typed bridge assets and findings. It tolerates missing fields and scalar type
// drift so a partially-written live run can still be represented.
func ParseRunArtifacts(run map[string]any, vulnerabilities []map[string]any) ([]Asset, []Finding) {
	assets := make([]Asset, 0)
	seen := map[string]struct{}{}
	addAsset := func(a Asset) {
		if strings.TrimSpace(a.Value) == "" {
			return
		}
		if a.ExternalID == "" {
			a.ExternalID = stableID(a.Type, a.Value)
		}
		key := a.Type + "\x00" + a.ExternalID
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		assets = append(assets, a)
	}

	targets := stringList(run["targets_info"])
	for _, target := range targets {
		host, u := targetHost(target)
		if host == "" {
			continue
		}
		addAsset(assetForTarget(target, host, u, map[string]any{
			"source": "target", "target": target,
		}))
	}

	findings := make([]Finding, 0, len(vulnerabilities))
	for i, raw := range vulnerabilities {
		id := firstString(raw, "id", "finding_id")
		name := firstString(raw, "title", "name", "vulnerability", "summary")
		description := firstString(raw, "description", "summary")
		evidence := firstString(raw, "evidence", "poc_description", "poc_script_code")
		target := firstString(raw, "target", "endpoint")
		if id == "" {
			identity := stableID("finding", name, target, description, evidence)
			if name == "" && target == "" && description == "" && evidence == "" {
				identity = stableID("finding", fmt.Sprint(i))
			}
			id = identity
		}
		if target != "" {
			host, u := targetHost(target)
			if host != "" {
				addAsset(assetForTarget(target, host, u, map[string]any{
					"source": "finding", "finding_id": id,
				}))
			}
		}
		findings = append(findings, Finding{
			ExternalID:   id,
			Name:         name,
			VulnClass:    firstString(raw, "cwe", "cve", "finding_class", "vulnclass"),
			Severity:     strings.ToLower(firstString(raw, "severity")),
			Status:       firstStringDefault(raw, "reported", "status", "verification_status"),
			Summary:      description,
			Evidence:     evidence,
			Verification: firstString(raw, "confidence_rationale", "fix_verification", "confidence"),
			Data:         raw,
		})
	}
	return assets, findings
}

func assetForTarget(target, host string, u *url.URL, data map[string]any) Asset {
	if u == nil {
		return Asset{Type: "domain", Value: target, Domain: host, Data: data}
	}
	value := RedactURLSecrets(RedactURLUserinfo(target))
	return Asset{
		Type: "endpoint", Value: value, Domain: host, URL: value,
		Port: URLPort(u), Service: strings.ToLower(u.Scheme), Data: data,
	}
}

// URLPort returns the explicit URL port or the scheme default when the URL is
// a web endpoint Orbitscale can project as a service observation.
func URLPort(u *url.URL) *int {
	if u == nil {
		return nil
	}
	port := 0
	if raw := u.Port(); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err == nil && parsed > 0 && parsed <= 65535 {
			port = parsed
		}
	}
	if port == 0 {
		switch strings.ToLower(u.Scheme) {
		case "http":
			port = 80
		case "https":
			port = 443
		}
	}
	if port == 0 {
		return nil
	}
	return &port
}

// RedactURLUserinfo removes credentials embedded in an observed URL while
// preserving the network-addressable value used for inventory and evidence.
func RedactURLUserinfo(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.User == nil {
		return raw
	}
	u.User = nil
	if strings.HasPrefix(raw, "//") {
		return "//" + strings.TrimPrefix(u.String(), "//")
	}
	return u.String()
}

// RedactURLSecrets removes credential-bearing query values while preserving
// the endpoint and parameter names as evidence. Public values such as client
// IDs and PKCE challenges remain visible.
func RedactURLSecrets(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.RawQuery == "" {
		return raw
	}
	values, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return raw
	}
	changed := false
	for key := range values {
		if sensitiveURLKey(key) {
			values.Set(key, "[redacted]")
			changed = true
		}
	}
	if !changed {
		return raw
	}
	u.RawQuery = values.Encode()
	return u.String()
}

// RedactURLSecretsInText applies RedactURLSecrets to absolute HTTP(S) URLs in
// framework transcripts, logs, and artifacts.
func RedactURLSecretsInText(text string) string {
	if text == "" {
		return text
	}
	return observedURLPattern.ReplaceAllStringFunc(text, func(match string) string {
		base := strings.TrimRight(match, ".,;:!?")
		suffix := strings.TrimPrefix(match, base)
		return RedactURLUserinfo(RedactURLSecrets(base)) + suffix
	})
}

var observedURLPattern = regexp.MustCompile(`(?i)https?://[^\s"'<>]+`)

var privateRuntimeHostPattern = regexp.MustCompile(`(?i)\b(?:127\.0\.0\.1|localhost|0\.0\.0\.0)\b|\[::1\]`)

// NeedsTextRedaction reports whether text could contain a URL or loopback host
// that requires regex redaction, without allocating a lowercased copy.
func NeedsTextRedaction(text string) bool {
	return strings.Contains(text, "://") ||
		containsFoldASCII(text, "127.0.0.1") ||
		containsFoldASCII(text, "localhost") ||
		containsFoldASCII(text, "0.0.0.0") ||
		strings.Contains(text, "[::1]")
}

func containsFoldASCII(s, sub string) bool {
	if len(sub) == 0 {
		return true
	}
	if len(sub) > len(s) {
		return false
	}
	first := sub[0]
	for i := 0; i <= len(s)-len(sub); i++ {
		b := s[i]
		if b >= 'A' && b <= 'Z' {
			b += 'a' - 'A'
		}
		if b != first {
			continue
		}
		match := true
		for j := 1; j < len(sub); j++ {
			c := s[i+j]
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			if c != sub[j] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

// RedactRuntimeHostsInText hides loopback addresses that framework agents may
// print in commands or tool output. Public target observations do not need
// private sandbox/runtime hosts in Orbitscale responses.
func RedactRuntimeHostsInText(text string) string {
	return privateRuntimeHostPattern.ReplaceAllString(text, "[private runtime host]")
}

func sensitiveURLKey(key string) bool {
	normalized := strings.NewReplacer("-", "", "_", "", ".", "").Replace(strings.ToLower(key))
	switch normalized {
	case "accesstoken", "refreshtoken", "idtoken", "token", "jwt",
		"apikey", "key", "secret", "clientsecret", "password", "passwd",
		"auth", "authorization", "session", "sessionid", "cookie",
		"code", "state", "sig", "signature", "credential", "credentials":
		return true
	}
	return strings.HasPrefix(normalized, "xamz") ||
		strings.HasPrefix(normalized, "xgoog") ||
		strings.HasPrefix(normalized, "xms")
}

func stableID(parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(sum[:11])
}

func stringList(v any) []string {
	switch x := v.(type) {
	case []any:
		out := make([]string, 0, len(x))
		for _, item := range x {
			switch y := item.(type) {
			case string:
				if strings.TrimSpace(y) != "" {
					out = append(out, y)
				}
			case map[string]any:
				if original := firstString(y, "original", "target", "value"); original != "" {
					out = append(out, original)
				}
			}
		}
		return out
	case []string:
		return x
	case string:
		if strings.TrimSpace(x) != "" {
			return []string{x}
		}
	}
	return nil
}

func targetHost(raw string) (string, *url.URL) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	if u, err := url.Parse(raw); err == nil && u.Scheme != "" && u.Hostname() != "" {
		return u.Hostname(), u
	}
	if strings.Contains(raw, "://") {
		return "", nil
	}
	return raw, nil
}

func firstString(m map[string]any, keys ...string) string {
	for _, key := range keys {
		if value, ok := m[key]; ok {
			switch v := value.(type) {
			case string:
				if strings.TrimSpace(v) != "" {
					return strings.TrimSpace(v)
				}
			case json.Number:
				return string(v)
			case float64:
				if v == float64(int64(v)) {
					return strconv.FormatInt(int64(v), 10)
				}
			}
		}
	}
	return ""
}

func firstStringDefault(m map[string]any, fallback string, keys ...string) string {
	if value := firstString(m, keys...); value != "" {
		return value
	}
	return fallback
}
