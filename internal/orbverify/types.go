// Package orbverify implements Orbitscale Verify, the built-in agentic
// validation harness that consumes findings and trace evidence from stored
// framework runs, verifies them against source snapshots, hydrated trace
// transcripts, and optional read-only active replay checks, and enforces a
// deterministic evidence gate on every verdict.
package orbverify

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Config controls the Orbitscale Verify Pi agents.
type Config struct {
	Binary             string
	WorkspaceRoot      string
	BaseURL            string
	Model              string
	APIKey             string
	ThinkingLevel      string
	Concurrency        int
	MaxGlobalWorkers   int
	Timeout            time.Duration
	WorkerTimeout      time.Duration
	MaxCostUSD         float64
	RepoRoots          map[string]string
	DisableNoiseFilter bool
}

func env(key, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(key)); value != "" {
		return value
	}
	return fallback
}

func envInt(key string, fallback int) int {
	value := strings.TrimSpace(os.Getenv(key))
	if value == "" {
		return fallback
	}
	n, err := strconv.Atoi(value)
	if err != nil || n < 0 {
		return fallback
	}
	return n
}

func envFloat(key string, fallback float64) float64 {
	value := strings.TrimSpace(os.Getenv(key))
	if value == "" {
		return fallback
	}
	f, err := strconv.ParseFloat(value, 64)
	if err != nil || f < 0 || math.IsNaN(f) || math.IsInf(f, 0) {
		return fallback
	}
	return f
}

func envDuration(key string, fallback time.Duration) time.Duration {
	value := strings.TrimSpace(os.Getenv(key))
	if value == "" || value == "0" {
		return fallback
	}
	if seconds, err := strconv.Atoi(value); err == nil && seconds >= 0 {
		return time.Duration(seconds) * time.Second
	}
	d, err := time.ParseDuration(value)
	if err != nil || d < 0 {
		return fallback
	}
	return d
}

func envBool(key string, fallback bool) bool {
	value := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	if value == "" {
		return fallback
	}
	switch value {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		return fallback
	}
}

// ConfigFromEnv builds the verification harness config from ORBITSCALE_ORBVERIFY_*.
func ConfigFromEnv() Config {
	apiKey := ""
	for _, key := range []string{
		"ORBITSCALE_ORBVERIFY_AI_API_KEY", "ORBITSCALE_ORBVERIFY_API_KEY",
		"ORBITSCALE_CHAIN_AI_API_KEY", "ORBITSCALE_DEEPSEC_AI_API_KEY",
		"ORBITSCALE_SHANNON_AI_API_KEY", "ORBITSCALE_METIS_API_KEY", "ANTHROPIC_API_KEY",
	} {
		if value := strings.TrimSpace(os.Getenv(key)); value != "" {
			apiKey = value
			break
		}
	}
	return Config{
		Binary:           env("ORBITSCALE_ORBVERIFY_BINARY", "pi"),
		WorkspaceRoot:    env("ORBITSCALE_ORBVERIFY_WORKSPACE_ROOT", "/var/lib/orbitscale/orbverify/workspaces"),
		BaseURL:          env("ORBITSCALE_ORBVERIFY_AI_BASE_URL", "https://api.openai.com/v1"),
		Model:            env("ORBITSCALE_ORBVERIFY_MODEL", "openai/gpt-4o-mini"),
		APIKey:           apiKey,
		ThinkingLevel:    env("ORBITSCALE_ORBVERIFY_THINKING_LEVEL", "high"),
		Concurrency:      envInt("ORBITSCALE_ORBVERIFY_CONCURRENCY", 4),
		MaxGlobalWorkers: envInt("ORBITSCALE_ORBVERIFY_MAX_GLOBAL_WORKERS", 16),
		Timeout:          envDuration("ORBITSCALE_ORBVERIFY_TIMEOUT", 0),
		WorkerTimeout:    envDuration("ORBITSCALE_ORBVERIFY_WORKER_TIMEOUT", 5*time.Minute),
		MaxCostUSD:       envFloat("ORBITSCALE_ORBVERIFY_MAX_COST_USD", 0),
		RepoRoots: map[string]string{
			"deepsec":   env("ORBITSCALE_DEEPSEC_REPO_ROOT", "/var/lib/orbitscale/deepsec/repos"),
			"deepaudit": env("ORBITSCALE_DEEPAUDIT_REPO_ROOT", "/var/lib/orbitscale/deepaudit/repos"),
			"metis":     env("ORBITSCALE_METIS_REPO_ROOT", "/var/lib/orbitscale/metis/repos"),
		},
		DisableNoiseFilter: !envBool("ORBITSCALE_FRAMEWORK_NOISE_FILTER", true),
	}
}

// Normalize fills defaults and preserves zero timeout/concurrency semantics.
func (c Config) Normalize() Config {
	if strings.TrimSpace(c.Binary) == "" {
		c.Binary = "pi"
	}
	if strings.TrimSpace(c.WorkspaceRoot) == "" {
		c.WorkspaceRoot = "/var/lib/orbitscale/orbverify/workspaces"
	}
	c.WorkspaceRoot = filepath.Clean(c.WorkspaceRoot)
	if strings.TrimSpace(c.BaseURL) == "" {
		c.BaseURL = "https://api.openai.com/v1"
	}
	if strings.TrimSpace(c.Model) == "" {
		c.Model = "openai/gpt-4o-mini"
	}
	if strings.TrimSpace(c.ThinkingLevel) == "" {
		c.ThinkingLevel = "high"
	}
	if c.MaxGlobalWorkers <= 0 {
		c.MaxGlobalWorkers = 16
	}
	if c.WorkerTimeout <= 0 {
		c.WorkerTimeout = 5 * time.Minute
	}
	if c.RepoRoots == nil {
		c.RepoRoots = map[string]string{}
	}
	return c
}

// AvailableFrameworks lists the upstream framework traces that can be verified.
// "orbverify" is intentionally excluded to prevent self-ingestion loops.
var AvailableFrameworks = []string{
	"artex", "strix", "pentagi", "shannon", "cairn",
	"deepsec", "deepaudit", "metis",
}

// FlexInt accepts JSON integers, floats, or numeric strings so LLM output
// variations like 85.5 or "85" never abort a worker result.
type FlexInt int

func (f *FlexInt) UnmarshalJSON(data []byte) error {
	raw := strings.TrimSpace(string(data))
	if raw == "" || raw == "null" {
		*f = 0
		return nil
	}
	var n int
	if err := json.Unmarshal(data, &n); err == nil {
		*f = FlexInt(n)
		return nil
	}
	var fl float64
	if err := json.Unmarshal(data, &fl); err == nil {
		*f = FlexInt(math.Round(fl))
		return nil
	}
	var s string
	if err := json.Unmarshal(data, &s); err == nil {
		s = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(s), "%"))
		if fl, err := strconv.ParseFloat(s, 64); err == nil {
			*f = FlexInt(math.Round(fl))
			return nil
		}
		switch strings.ToLower(s) {
		case "high", "certain":
			*f = 85
		case "medium", "moderate":
			*f = 60
		case "low":
			*f = 30
		default:
			*f = 0
		}
		return nil
	}
	*f = 0
	return nil
}

// RubricCheck is one structured verification check produced by a verifier worker.
type RubricCheck struct {
	ID          string `json:"id"`
	Check       string `json:"check"`
	Status      string `json:"status"` // pass, fail, not_applicable, unverifiable
	EvidenceRef string `json:"evidence_ref,omitempty"`
	Notes       string `json:"notes,omitempty"`
}

// EvidenceRef is one grounded citation pointing to a repository file, trace
// transcript, or active check artifact.
type EvidenceRef struct {
	Source   string `json:"source,omitempty"`
	FilePath string `json:"file_path,omitempty"`
	Line     int    `json:"line,omitempty"`
	Excerpt  string `json:"excerpt,omitempty"`
	Verified bool   `json:"verified,omitempty"`
	Kind     string `json:"kind,omitempty"` // repo, trace, active, candidate
	Reason   string `json:"reason,omitempty"`
}

// Candidate is one deduplicated finding extracted from framework traces or exposures.
type Candidate struct {
	ID              string         `json:"id"`
	Fingerprint     string         `json:"fingerprint"`
	EvidenceHash    string         `json:"evidence_hash,omitempty"`
	Title           string         `json:"title"`
	Summary         string         `json:"summary"`
	Severity        string         `json:"severity"`
	VulnClass       string         `json:"vuln_class"`
	CWE             string         `json:"cwe,omitempty"`
	CVE             string         `json:"cve,omitempty"`
	Repository      string         `json:"repository,omitempty"`
	CommitRef       string         `json:"commit_ref,omitempty"`
	FilePath        string         `json:"file_path,omitempty"`
	Symbol          string         `json:"symbol,omitempty"`
	Asset           string         `json:"asset,omitempty"`
	URL             string         `json:"url,omitempty"`
	Target          string         `json:"target,omitempty"`
	Route           string         `json:"route,omitempty"`
	Parameter       string         `json:"parameter,omitempty"`
	Status          string         `json:"status,omitempty"`
	Verification    string         `json:"verification,omitempty"`
	Confidence      int            `json:"confidence"`
	EvidenceText    string         `json:"evidence_text,omitempty"`
	PoC             string         `json:"poc,omitempty"`
	LineNumbers     []int          `json:"line_numbers,omitempty"`
	RepoSnapshot    string         `json:"repo_snapshot,omitempty"`
	TraceEventsFile string         `json:"trace_events_file,omitempty"`
	TraceEventCount int            `json:"trace_event_count,omitempty"`
	ActiveCheckFile string         `json:"active_check_file,omitempty"`
	ActiveVerdict   string         `json:"active_verdict,omitempty"`
	Sources         []any          `json:"sources"`
	Observations    []any          `json:"observations"`
	RawRef          map[string]any `json:"raw_ref,omitempty"`
	Raw             map[string]any `json:"raw,omitempty"`
}

// TriageItem is the planner/triage output for one candidate.
type TriageItem struct {
	CandidateID       string `json:"candidate_id"`
	Priority          string `json:"priority"`
	AttackerEntry     string `json:"attacker_entry"`
	VerificationFocus string `json:"verification_focus"`
	ThreatModel       string `json:"threat_model"`
}

// WorkerResult is one agent verification verdict.
type WorkerResult struct {
	CandidateID       string         `json:"candidate_id"`
	EvidenceHash      string         `json:"evidence_hash,omitempty"`
	Verdict           string         `json:"verdict"`
	Confidence        int            `json:"confidence"`
	Exploitability    string         `json:"exploitability,omitempty"`
	EvidenceTier      string         `json:"evidence_tier,omitempty"` // live_repro, source_verified, trace_verified, summary_only
	CitationsVerified int            `json:"citations_verified,omitempty"`
	CitationsTotal    int            `json:"citations_total,omitempty"`
	DowngradedReason  string         `json:"downgraded_reason,omitempty"`
	Summary           string         `json:"summary"`
	AttackerPath      string         `json:"attacker_path"`
	Falsification     string         `json:"falsification"`
	MissingEvidence   string         `json:"missing_evidence"`
	Remediation       string         `json:"remediation"`
	Report            string         `json:"report"`
	PoC               string         `json:"poc"`
	Rubric            []RubricCheck  `json:"rubric,omitempty"`
	EvidenceRefs      []any          `json:"evidence_refs,omitempty"`
	Data              map[string]any `json:"data,omitempty"`
}

// workerResultWire accepts flexible numeric/string confidence during JSON decoding.
type workerResultWire struct {
	CandidateID     string         `json:"candidate_id"`
	EvidenceHash    string         `json:"evidence_hash,omitempty"`
	Verdict         string         `json:"verdict"`
	Confidence      FlexInt        `json:"confidence"`
	Exploitability  string         `json:"exploitability,omitempty"`
	Summary         string         `json:"summary"`
	AttackerPath    string         `json:"attacker_path"`
	Falsification   string         `json:"falsification"`
	MissingEvidence string         `json:"missing_evidence"`
	Remediation     string         `json:"remediation"`
	Report          string         `json:"report"`
	PoC             string         `json:"poc"`
	Rubric          []RubricCheck  `json:"rubric,omitempty"`
	EvidenceRefs    []any          `json:"evidence_refs,omitempty"`
	Data            map[string]any `json:"data,omitempty"`
}

func (w workerResultWire) toResult() WorkerResult {
	return WorkerResult{
		CandidateID:     w.CandidateID,
		EvidenceHash:    w.EvidenceHash,
		Verdict:         w.Verdict,
		Confidence:      int(w.Confidence),
		Exploitability:  w.Exploitability,
		Summary:         w.Summary,
		AttackerPath:    w.AttackerPath,
		Falsification:   w.Falsification,
		MissingEvidence: w.MissingEvidence,
		Remediation:     w.Remediation,
		Report:          w.Report,
		PoC:             w.PoC,
		Rubric:          w.Rubric,
		EvidenceRefs:    w.EvidenceRefs,
		Data:            w.Data,
	}
}

// FinalFinding is one result after evaluator merge/falsification and deterministic
// evidence-gate enforcement.
type FinalFinding struct {
	WorkerResult
	CandidateIDs []string `json:"candidate_ids,omitempty"`
	Fingerprint  string   `json:"fingerprint,omitempty"`
	Title        string   `json:"title,omitempty"`
	Severity     string   `json:"severity,omitempty"`
	VulnClass    string   `json:"vuln_class,omitempty"`
	CWE          string   `json:"cwe,omitempty"`
	CVE          string   `json:"cve,omitempty"`
	Repository   string   `json:"repository,omitempty"`
	FilePath     string   `json:"file_path,omitempty"`
	Symbol       string   `json:"symbol,omitempty"`
	Asset        string   `json:"asset,omitempty"`
	URL          string   `json:"url,omitempty"`
	Target       string   `json:"target,omitempty"`
	Route        string   `json:"route,omitempty"`
	ExternalID   string   `json:"external_id,omitempty"`
	Sources      []any    `json:"sources,omitempty"`
}

type finalFindingWire struct {
	workerResultWire
	CandidateIDs []string `json:"candidate_ids,omitempty"`
	Fingerprint  string   `json:"fingerprint,omitempty"`
	Title        string   `json:"title,omitempty"`
	Severity     string   `json:"severity,omitempty"`
	VulnClass    string   `json:"vuln_class,omitempty"`
	CWE          string   `json:"cwe,omitempty"`
	CVE          string   `json:"cve,omitempty"`
	Repository   string   `json:"repository,omitempty"`
	FilePath     string   `json:"file_path,omitempty"`
	Symbol       string   `json:"symbol,omitempty"`
	Asset        string   `json:"asset,omitempty"`
	URL          string   `json:"url,omitempty"`
	Target       string   `json:"target,omitempty"`
	Route        string   `json:"route,omitempty"`
	ExternalID   string   `json:"external_id,omitempty"`
	Sources      []any    `json:"sources,omitempty"`
}

func (w finalFindingWire) toFinal() FinalFinding {
	return FinalFinding{
		WorkerResult: w.workerResultWire.toResult(),
		CandidateIDs: w.CandidateIDs,
		Fingerprint:  w.Fingerprint,
		Title:        w.Title,
		Severity:     w.Severity,
		VulnClass:    w.VulnClass,
		CWE:          w.CWE,
		CVE:          w.CVE,
		Repository:   w.Repository,
		FilePath:     w.FilePath,
		Symbol:       w.Symbol,
		Asset:        w.Asset,
		URL:          w.URL,
		Target:       w.Target,
		Route:        w.Route,
		ExternalID:   w.ExternalID,
		Sources:      w.Sources,
	}
}

// Event is one verifier activity event.
type Event struct {
	EventID string
	At      time.Time
	Session string
	Worker  string
	Kind    string
	Label   string
	Tool    string
	Message string
	IsError bool
	Data    map[string]any
}

// RunUpdate is emitted while a verification task runs.
type RunUpdate struct {
	Status    string
	Phase     string
	LastError string
	Summary   map[string]any
}

// Usage accumulates Pi token, turn, and cost accounting.
type Usage struct {
	Requests         int64
	Turns            int64
	InputTokens      int64
	OutputTokens     int64
	CacheReadTokens  int64
	CacheWriteTokens int64
	TotalTokens      int64
	CostUSD          float64
}

func (u *Usage) add(other Usage) {
	u.Requests += other.Requests
	u.Turns += other.Turns
	u.InputTokens += other.InputTokens
	u.OutputTokens += other.OutputTokens
	u.CacheReadTokens += other.CacheReadTokens
	u.CacheWriteTokens += other.CacheWriteTokens
	u.TotalTokens += other.TotalTokens
	u.CostUSD += other.CostUSD
}

// RunRequest is one Orbitscale Verify task.
type RunRequest struct {
	TaskID           string
	OrgID            string
	ScopeID          string
	Name             string
	Goal             string
	Frameworks       []string
	SourceTaskIDs    []string
	MinSeverity      string
	IncludeExposures bool
	ActiveChecks     bool
	WriteBack        bool
	Resume           bool
	MaxCostUSD       float64
	Options          map[string]any
	Workspace        string
	Concurrency      int
	Timeout          time.Duration
}

// Callbacks are the persistence hooks for one verification run.
type Callbacks struct {
	OnStatus   func(RunUpdate)
	OnEvent    func(Event)
	OnFindings func(findings []FinalFinding, usage Usage)
}
