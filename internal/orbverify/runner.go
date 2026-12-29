package orbverify

import (
	"bufio"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/orbitscale-oss/orbitscale/internal/orchestrator"
	"github.com/orbitscale-oss/orbitscale/internal/store"
)

// Client owns the Pi-backed Orbitscale Verify runtime.
type Client struct {
	cfg       Config
	store     *store.Store
	log       *slog.Logger
	mu        sync.Mutex
	running   map[string]*runHandle
	globalSem chan struct{}
}

type runHandle struct {
	cancel context.CancelFunc
}

// New creates a client. Store is used for reading framework traces and is
// optional at construction so status/options work before server wiring.
func New(cfg Config, st *store.Store, log *slog.Logger) *Client {
	cfg = cfg.Normalize()
	if log == nil {
		log = slog.Default()
	}
	return &Client{
		cfg:       cfg,
		store:     st,
		log:       log,
		running:   map[string]*runHandle{},
		globalSem: make(chan struct{}, cfg.MaxGlobalWorkers),
	}
}

// Config returns the normalized runtime configuration.
func (c *Client) Config() Config {
	if c == nil {
		return Config{}
	}
	return c.cfg
}

// SetStore attaches the store after construction.
func (c *Client) SetStore(st *store.Store) {
	if c != nil {
		c.store = st
	}
}

// Configured reports whether the harness has a model endpoint and runtime.
func (c *Client) Configured() bool {
	if c == nil {
		return false
	}
	cfg := c.cfg
	if strings.TrimSpace(cfg.APIKey) == "" || strings.TrimSpace(cfg.Model) == "" || strings.TrimSpace(cfg.BaseURL) == "" {
		return false
	}
	bin := strings.TrimSpace(cfg.Binary)
	if bin == "" {
		return false
	}
	if strings.ContainsRune(bin, filepath.Separator) {
		info, err := os.Stat(bin)
		return err == nil && !info.IsDir()
	}
	_, err := exec.LookPath(bin)
	return err == nil
}

// Health verifies the configured binary and workspace root availability.
func (c *Client) Health(ctx context.Context) error {
	if !c.Configured() {
		return errors.New("orbitscale verify is not configured")
	}
	if err := os.MkdirAll(c.cfg.WorkspaceRoot, 0o750); err != nil {
		return fmt.Errorf("verification workspace root unavailable: %w", err)
	}
	if ctx != nil {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
	}
	return nil
}

// IsRunning reports whether a task currently has an active verification run.
func (c *Client) IsRunning(taskID string) bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	_, ok := c.running[strings.TrimSpace(taskID)]
	return ok
}

// Cancel stops one running verification task.
func (c *Client) Cancel(taskID string) error {
	if c == nil {
		return errors.New("orbitscale verify is not configured")
	}
	taskID = strings.TrimSpace(taskID)
	c.mu.Lock()
	handle, ok := c.running[taskID]
	c.mu.Unlock()
	if !ok || handle == nil {
		return errors.New("orbitscale verify task is not running")
	}
	handle.cancel()
	return nil
}

// StartRun prepares the workspace and runs the agentic verification pipeline.
func (c *Client) StartRun(req RunRequest, cb Callbacks) error {
	if c == nil || !c.Configured() {
		return errors.New("orbitscale verify is not configured")
	}
	if c.store == nil {
		return errors.New("orbitscale verify store is not configured")
	}
	req.TaskID = strings.TrimSpace(req.TaskID)
	req.OrgID = strings.TrimSpace(req.OrgID)
	if req.TaskID == "" || req.OrgID == "" {
		return errors.New("task id and org id are required")
	}
	if strings.TrimSpace(req.Workspace) == "" {
		req.Workspace = filepath.Join(c.cfg.WorkspaceRoot, req.OrgID, req.TaskID)
	}
	c.mu.Lock()
	if _, exists := c.running[req.TaskID]; exists {
		c.mu.Unlock()
		return errors.New("orbitscale verify task is already running")
	}
	ctx, cancel := context.WithCancel(context.Background())
	if req.Timeout > 0 {
		ctx, cancel = context.WithTimeout(ctx, req.Timeout)
	} else if c.cfg.Timeout > 0 {
		ctx, cancel = context.WithTimeout(ctx, c.cfg.Timeout)
	}
	handle := &runHandle{cancel: cancel}
	c.running[req.TaskID] = handle
	c.mu.Unlock()
	clearRun := func() {
		c.mu.Lock()
		if c.running[req.TaskID] == handle {
			delete(c.running, req.TaskID)
		}
		c.mu.Unlock()
		cancel()
	}
	if onStatus := cb.OnStatus; onStatus != nil {
		cb.OnStatus = func(update RunUpdate) {
			switch update.Status {
			case "completed", "failed", "stopped", "timed_out":
				clearRun()
			}
			onStatus(update)
		}
	}
	go func() {
		defer clearRun()
		err := c.run(ctx, req, cb)
		if cb.OnStatus == nil {
			return
		}
		if err != nil {
			clearRun()
			status, phase, msg := "failed", "failed", err.Error()
			switch {
			case errors.Is(ctx.Err(), context.DeadlineExceeded):
				status, phase, msg = "timed_out", "timed_out", "verification task timed out"
			case errors.Is(ctx.Err(), context.Canceled) || strings.Contains(strings.ToLower(err.Error()), "context canceled"):
				status, phase, msg = "stopped", "stopped", "stopped by user"
			}
			cb.OnStatus(RunUpdate{Status: status, Phase: phase, LastError: msg})
		}
	}()
	return nil
}

type workerRun struct {
	index  int
	cand   Candidate
	triage TriageItem
	result WorkerResult
	usage  Usage
	reused bool
	err    error
}

func cleanText(value string) string { return strings.ReplaceAll(value, "\x00", "") }

func cleanCandidate(c Candidate) Candidate {
	c.Title = cleanText(c.Title)
	c.Summary = cleanText(c.Summary)
	c.Severity = cleanText(c.Severity)
	c.VulnClass = cleanText(c.VulnClass)
	c.CWE = cleanText(c.CWE)
	c.CVE = cleanText(c.CVE)
	c.Repository = cleanText(c.Repository)
	c.CommitRef = cleanText(c.CommitRef)
	c.FilePath = cleanText(c.FilePath)
	c.Symbol = cleanText(c.Symbol)
	c.Asset = cleanText(c.Asset)
	c.URL = cleanText(c.URL)
	c.Target = cleanText(c.Target)
	c.Route = cleanText(c.Route)
	c.Parameter = cleanText(c.Parameter)
	c.EvidenceText = cleanText(c.EvidenceText)
	c.PoC = cleanText(c.PoC)
	return c
}

func severityRank(severity string) int {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "critical":
		return 5
	case "high":
		return 4
	case "medium":
		return 3
	case "low":
		return 2
	default:
		return 1
	}
}

func extractLineNumbers(raw map[string]any) []int {
	seen := map[int]bool{}
	out := []int{}
	var add func(any)
	add = func(value any) {
		switch v := value.(type) {
		case float64:
			if v > 0 && v < 1000000 {
				n := int(v)
				if !seen[n] {
					seen[n] = true
					out = append(out, n)
				}
			}
		case int:
			if v > 0 && !seen[v] {
				seen[v] = true
				out = append(out, v)
			}
		case []any:
			for _, item := range v {
				add(item)
			}
		case []int:
			for _, item := range v {
				add(item)
			}
		}
	}
	for _, path := range [][]string{
		{"line_numbers"}, {"lineNumbers"}, {"line"}, {"line_number"}, {"line_start"},
		{"finding", "line_numbers"}, {"finding", "lineNumbers"}, {"finding", "line"}, {"finding", "line_number"},
		{"finding", "data", "finding", "line_numbers"}, {"finding", "data", "finding", "line"},
		{"data", "finding", "line_numbers"}, {"data", "finding", "line"},
	} {
		var cur any = raw
		for _, key := range path {
			m, ok := cur.(map[string]any)
			if !ok {
				cur = nil
				break
			}
			cur = m[key]
		}
		if cur != nil {
			add(cur)
		}
	}
	slices.Sort(out)
	return out
}

func candidateFromInput(in store.OrchestratorObservationInput) Candidate {
	c := Candidate{
		Fingerprint:  in.Fingerprint,
		Title:        in.Title,
		Summary:      in.Summary,
		Severity:     in.Severity,
		VulnClass:    in.VulnClass,
		CWE:          in.CWE,
		CVE:          in.CVEID,
		Repository:   in.Repository,
		CommitRef:    in.CommitRef,
		FilePath:     in.FilePath,
		Symbol:       in.Symbol,
		Asset:        in.Asset,
		URL:          in.URL,
		Target:       in.Target,
		Route:        in.Route,
		Parameter:    in.Parameter,
		Status:       in.Status,
		Confidence:   in.Confidence,
		EvidenceText: lookupString(in.Evidence, "evidence_text"),
		PoC:          lookupString(in.Evidence, "poc"),
		RawRef:       in.RawRef,
		Raw:          in.Raw,
	}
	if c.VulnClass == "" {
		c.VulnClass = c.CWE
	}
	if c.Fingerprint == "" {
		c.Fingerprint = in.SourceKey
	}
	c.LineNumbers = extractLineNumbers(in.Raw)
	source := map[string]any{
		"framework":         in.Framework,
		"task_id":           in.TaskID,
		"task_name":         in.TaskName,
		"source_finding_id": in.SourceFindingID,
		"trace_id":          in.TraceID,
		"trace_sha256":      in.RawRef["trace_sha256"],
		"validation_state":  in.ValidationState,
	}
	obs := map[string]any{
		"framework":         in.Framework,
		"task_id":           in.TaskID,
		"source_finding_id": in.SourceFindingID,
		"trace_id":          in.TraceID,
		"title":             in.Title,
		"summary":           in.Summary,
		"severity":          in.Severity,
		"validation_state":  in.ValidationState,
		"evidence":          in.Evidence,
		"raw_ref":           in.RawRef,
	}
	c.Sources = append(c.Sources, source)
	c.Observations = append(c.Observations, obs)
	return cleanCandidate(c)
}

func candidateDedupKey(cand Candidate, fallback string) string {
	key := cand.Fingerprint
	if key == "" {
		key = fallback
	}
	// Preserve distinct code findings in the same file when symbol or line range
	// clearly separates them so distinct vulnerabilities are not collapsed.
	if cand.FilePath != "" {
		if cand.Symbol != "" {
			key += "|sym:" + strings.ToLower(strings.TrimSpace(cand.Symbol))
		} else if len(cand.LineNumbers) > 0 {
			bucket := cand.LineNumbers[0] / 50
			key += fmt.Sprintf("|lb:%d", bucket)
		}
	} else if cand.Route != "" && !strings.Contains(key, cand.Route) {
		key += "|route:" + strings.ToLower(strings.TrimSpace(cand.Route))
	}
	return key
}

func mergeIntSlices(a, b []int) []int {
	if len(b) == 0 {
		return a
	}
	seen := make(map[int]bool, len(a)+len(b))
	out := make([]int, 0, len(a)+len(b))
	for _, n := range append(append([]int{}, a...), b...) {
		if n > 0 && !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	slices.Sort(out)
	return out
}

func (c *Client) collectCandidates(ctx context.Context, req RunRequest) ([]Candidate, map[string]store.OrchestratorTraceBundle, int, error) {
	traces, err := c.store.ListOrchestratorAgentTraces(ctx, req.OrgID, req.ScopeID)
	if err != nil {
		return nil, nil, 0, err
	}
	selected := map[string]bool{}
	for _, fw := range req.Frameworks {
		if fw = strings.ToLower(strings.TrimSpace(fw)); fw != "" && fw != "orbverify" {
			selected[fw] = true
		}
	}
	taskFilter := map[string]bool{}
	for _, tid := range req.SourceTaskIDs {
		if tid = strings.TrimSpace(tid); tid != "" {
			taskFilter[tid] = true
		}
	}
	minSev := 0
	if strings.TrimSpace(req.MinSeverity) != "" {
		minSev = severityRank(req.MinSeverity)
	}
	defaultFrameworks := map[string]bool{}
	for _, fw := range AvailableFrameworks {
		defaultFrameworks[fw] = true
	}

	byKey := map[string]*Candidate{}
	order := []string{}
	tracesByKey := map[string]store.OrchestratorTraceBundle{}
	traceCount := 0

	addCandidate := func(cand Candidate, fallbackKey string) {
		if minSev > 0 && severityRank(cand.Severity) < minSev {
			return
		}
		if cand.Title == "" {
			cand.Title = "Untitled finding"
		}
		key := candidateDedupKey(cand, fallbackKey)
		if existing, ok := byKey[key]; ok {
			existing.Sources = append(existing.Sources, cand.Sources...)
			existing.Observations = append(existing.Observations, cand.Observations...)
			if severityRank(cand.Severity) > severityRank(existing.Severity) {
				existing.Severity = cand.Severity
			}
			if len(cand.Summary) > len(existing.Summary) {
				existing.Summary = cand.Summary
			}
			if len(cand.EvidenceText) > len(existing.EvidenceText) {
				existing.EvidenceText = cand.EvidenceText
			}
			if len(cand.PoC) > len(existing.PoC) {
				existing.PoC = cand.PoC
			}
			existing.FilePath = firstNonEmpty(existing.FilePath, cand.FilePath)
			existing.Repository = firstNonEmpty(existing.Repository, cand.Repository)
			existing.CommitRef = firstNonEmpty(existing.CommitRef, cand.CommitRef)
			existing.CWE = firstNonEmpty(existing.CWE, cand.CWE)
			existing.CVE = firstNonEmpty(existing.CVE, cand.CVE)
			existing.VulnClass = firstNonEmpty(existing.VulnClass, cand.VulnClass)
			existing.Asset = firstNonEmpty(existing.Asset, cand.Asset)
			existing.URL = firstNonEmpty(existing.URL, cand.URL)
			existing.Target = firstNonEmpty(existing.Target, cand.Target)
			existing.Route = firstNonEmpty(existing.Route, cand.Route)
			existing.Parameter = firstNonEmpty(existing.Parameter, cand.Parameter)
			existing.Symbol = firstNonEmpty(existing.Symbol, cand.Symbol)
			existing.LineNumbers = mergeIntSlices(existing.LineNumbers, cand.LineNumbers)
			return
		}
		copyCand := cand
		byKey[key] = &copyCand
		order = append(order, key)
	}

	for _, trace := range traces {
		fw := strings.ToLower(strings.TrimSpace(trace.Framework))
		if fw == "" || fw == "orchestrator" || fw == "orbverify" {
			continue
		}
		if len(selected) > 0 {
			if !selected[fw] {
				continue
			}
		} else if !defaultFrameworks[fw] {
			continue
		}
		if len(taskFilter) > 0 && !taskFilter[strings.TrimSpace(trace.TaskID)] {
			continue
		}
		normalized, parseErr := orchestrator.ParseTraceFindings(trace)
		if parseErr != nil {
			if c.log != nil {
				c.log.Warn("orbitscale verify trace parse failed", "framework", fw, "task_id", trace.TaskID, "error", parseErr)
			}
			continue
		}
		if len(normalized) > 0 {
			traceCount++
			tracesByKey[fw+":"+strings.TrimSpace(trace.TaskID)] = trace
		}
		for _, n := range normalized {
			addCandidate(candidateFromInput(n.Input), n.Input.SourceKey)
		}
	}

	if req.IncludeExposures && len(taskFilter) == 0 {
		if exposures, expErr := c.store.ListOrchestratorExposureFindings(ctx, req.OrgID, req.ScopeID); expErr == nil {
			for _, exp := range exposures {
				norm := orchestrator.ParseExposureFinding(exp)
				addCandidate(candidateFromInput(norm.Input), norm.Input.SourceKey)
			}
		}
	}

	if len(order) == 0 {
		return nil, tracesByKey, traceCount, nil
	}
	out := make([]Candidate, 0, len(order))
	for _, key := range order {
		out = append(out, *byKey[key])
	}
	slices.SortStableFunc(out, func(a, b Candidate) int {
		if c := cmp.Compare(severityRank(b.Severity), severityRank(a.Severity)); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Repository, b.Repository); c != 0 {
			return c
		}
		return cmp.Compare(strings.ToLower(a.Title), strings.ToLower(b.Title))
	})
	for i := range out {
		out[i].ID = fmt.Sprintf("candidate-%04d", i+1)
	}
	return out, tracesByKey, traceCount, nil
}

var sanitizeNameRe = regexp.MustCompile(`[^a-z0-9._-]+`)

func sanitizeName(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	value = sanitizeNameRe.ReplaceAllString(value, "-")
	value = strings.Trim(value, "-.")
	if value == "" {
		value = "item"
	}
	if len(value) > 80 {
		value = value[:80]
	}
	return value
}

func shortHash(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:8])
}

// cleanRelativeRepo normalizes a repository name (supporting both flat "repo"
// and nested "owner/repo") while strictly blocking path traversal or escapes.
func cleanRelativeRepo(repo string) string {
	repo = strings.TrimSpace(strings.ReplaceAll(repo, `\`, "/"))
	repo = strings.Trim(repo, "/")
	if repo == "" || repo == "." || repo == ".." {
		return ""
	}
	parts := strings.Split(repo, "/")
	if len(parts) > 3 {
		return ""
	}
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return ""
		}
	}
	return filepath.FromSlash(strings.Join(parts, "/"))
}

func (c *Client) resolveRepoSnapshot(orgID string, cand Candidate) string {
	relRepo := cleanRelativeRepo(cand.Repository)
	if relRepo == "" {
		return ""
	}
	frameworks := []string{}
	seen := map[string]bool{}
	for _, raw := range cand.Sources {
		if m, ok := raw.(map[string]any); ok {
			fw := strings.ToLower(strings.TrimSpace(lookupString(m, "framework")))
			if fw != "" && !seen[fw] {
				seen[fw] = true
				frameworks = append(frameworks, fw)
			}
		}
	}
	tryRoot := func(root string, allowFlat bool) string {
		realRoot, rootErr := filepath.EvalSymlinks(root)
		if rootErr != nil {
			return ""
		}
		checkWithin := func(baseDir, candidate string) string {
			realBase, err := filepath.EvalSymlinks(baseDir)
			if err != nil {
				return ""
			}
			info, err := os.Stat(candidate)
			if err != nil || !info.IsDir() {
				return ""
			}
			real, err := filepath.EvalSymlinks(candidate)
			if err != nil {
				return ""
			}
			rel, err := filepath.Rel(realBase, real)
			if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
				return ""
			}
			return real
		}
		// Try full relative path (e.g. owner/repo) and leaf fallback (repo) under org namespace.
		candidates := []string{relRepo}
		if base := filepath.Base(relRepo); base != relRepo {
			candidates = append(candidates, base)
		}
		if ns := strings.TrimSpace(orgID); ns != "" {
			orgBase := filepath.Join(realRoot, ns)
			for _, sub := range candidates {
				if real := checkWithin(orgBase, filepath.Join(orgBase, sub)); real != "" {
					return real
				}
			}
		}
		if allowFlat {
			for _, sub := range candidates {
				if real := checkWithin(realRoot, filepath.Join(realRoot, sub)); real != "" {
					topSeg := strings.Split(filepath.ToSlash(sub), "/")[0]
					if strings.TrimSpace(orgID) == "" || !looksLikeUUID(topSeg) {
						return real
					}
				}
			}
		}
		return ""
	}
	topSeg := strings.Split(filepath.ToSlash(relRepo), "/")[0]
	for _, fw := range frameworks {
		if root := strings.TrimSpace(c.cfg.RepoRoots[fw]); root != "" {
			if found := tryRoot(root, orgID == "" || (fw == "deepaudit" && !looksLikeUUID(topSeg))); found != "" {
				return found
			}
		}
	}
	hasDeepaudit := len(frameworks) == 0 || slices.Contains(frameworks, "deepaudit")
	keys := make([]string, 0, len(c.cfg.RepoRoots))
	for fw := range c.cfg.RepoRoots {
		keys = append(keys, fw)
	}
	slices.Sort(keys)
	for _, fw := range keys {
		root := strings.TrimSpace(c.cfg.RepoRoots[fw])
		if root == "" {
			continue
		}
		if found := tryRoot(root, orgID == "" || (fw == "deepaudit" && hasDeepaudit && !looksLikeUUID(topSeg))); found != "" {
			return found
		}
	}
	return ""
}

func looksLikeUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < 36; i++ {
		c := s[i]
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
			continue
		}
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func providerModel(model string) (string, string) {
	model = strings.TrimSpace(model)
	for _, sep := range []string{"/", ":"} {
		if provider, id, ok := strings.Cut(model, sep); ok && provider != "" && id != "" {
			return provider, id
		}
	}
	return "openai", model
}

func orbverifyModelAPI(provider, baseURL string) string {
	lowerProvider := strings.ToLower(strings.TrimSpace(provider))
	lowerBase := strings.ToLower(strings.TrimSpace(baseURL))
	if lowerProvider == "anthropic" || strings.Contains(lowerBase, "anthropic") {
		return "anthropic-messages"
	}
	if lowerProvider == "google" || lowerProvider == "gemini" {
		return "google-generative-ai"
	}
	return "openai-completions"
}

func modelsJSON(baseURL, provider, modelID string) ([]byte, error) {
	api := orbverifyModelAPI(provider, baseURL)
	models := map[string]any{
		"providers": map[string]any{
			provider: map[string]any{
				"name": provider, "baseUrl": baseURL,
				"apiKey": "$ORBITSCALE_CHAIN_AI_API_KEY", "authHeader": api != "anthropic-messages",
				"api": api,
				"models": []map[string]any{{
					"id": modelID, "name": modelID, "reasoning": true,
					"input":         []string{"text"},
					"contextWindow": 128000,
					"maxTokens":     32768,
				}},
			},
		},
	}
	return json.MarshalIndent(models, "", "  ")
}

func filteredEnv() []string {
	allow := map[string]bool{
		"PATH": true, "HOME": true, "TMPDIR": true, "TEMP": true, "TMP": true,
		"USER": true, "LOGNAME": true, "SHELL": true, "LANG": true, "LC_ALL": true,
		"SSL_CERT_FILE": true, "SSL_CERT_DIR": true, "NODE_EXTRA_CA_CERTS": true,
		"HTTPS_PROXY": true, "HTTP_PROXY": true, "NO_PROXY": true,
	}
	out := make([]string, 0, len(allow)+2)
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		if allow[key] {
			out = append(out, entry)
		}
	}
	return out
}

func parseUsageMap(raw map[string]any) Usage {
	var u Usage
	if raw == nil {
		return u
	}
	u.Requests = 1
	u.InputTokens = int64(lookupFloat(raw, "input_tokens", "input"))
	u.OutputTokens = int64(lookupFloat(raw, "output_tokens", "output"))
	u.CacheReadTokens = int64(lookupFloat(raw, "cache_read_tokens", "cacheRead"))
	u.CacheWriteTokens = int64(lookupFloat(raw, "cache_write_tokens", "cacheWrite"))
	u.TotalTokens = u.InputTokens + u.OutputTokens
	if total := int64(lookupFloat(raw, "total_tokens", "total")); total > 0 {
		u.TotalTokens = total
	}
	if cost := lookupMap(raw, "cost"); cost != nil {
		u.CostUSD = lookupFloat(cost, "total", "cost")
		if u.CostUSD == 0 {
			u.CostUSD = lookupFloat(cost, "input") + lookupFloat(cost, "output") + lookupFloat(cost, "cacheRead") + lookupFloat(cost, "cacheWrite")
		}
	} else if cost := lookupFloat(raw, "cost_usd", "cost"); cost > 0 {
		u.CostUSD = cost
	}
	return u
}

func parseJSONL(r io.Reader) (string, Usage) {
	var finalText string
	var usage Usage
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64*1024), 16*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var event map[string]any
		if json.Unmarshal([]byte(line), &event) != nil {
			continue
		}
		switch lookupString(event, "type") {
		case "message_end":
			msg := lookupMap(event, "message")
			if msg == nil || !strings.EqualFold(lookupString(msg, "role"), "assistant") {
				continue
			}
			usage.add(parseUsageMap(lookupMap(msg, "usage")))
			if text := assistantText(msg); text != "" {
				finalText = text
			}
		case "turn_end":
			usage.Turns++
			msg := lookupMap(event, "message")
			if msg != nil && strings.EqualFold(lookupString(msg, "role"), "assistant") {
				if text := assistantText(msg); text != "" {
					finalText = text
				}
			}
		case "agent_end":
			for _, rawMsg := range anySlice(event["messages"]) {
				msg, _ := rawMsg.(map[string]any)
				if msg != nil && strings.EqualFold(lookupString(msg, "role"), "assistant") {
					if text := assistantText(msg); text != "" {
						finalText = text
					}
				}
			}
		}
	}
	return finalText, usage
}

func assistantText(msg map[string]any) string {
	if msg == nil {
		return ""
	}
	if content, ok := msg["content"].(string); ok {
		return strings.TrimSpace(content)
	}
	parts := []string{}
	for _, rawPart := range anySlice(msg["content"]) {
		part, _ := rawPart.(map[string]any)
		if part == nil {
			continue
		}
		if strings.EqualFold(lookupString(part, "type"), "text") {
			if text := lookupString(part, "text"); text != "" {
				parts = append(parts, text)
			}
		}
	}
	return strings.TrimSpace(strings.Join(parts, "\n"))
}

func anySlice(value any) []any {
	if list, ok := value.([]any); ok {
		return list
	}
	return nil
}

func lookupMap(m map[string]any, keys ...string) map[string]any {
	for _, key := range keys {
		if m == nil {
			return nil
		}
		if value, ok := m[key].(map[string]any); ok {
			return value
		}
	}
	return nil
}

func lookupString(m map[string]any, keys ...string) string {
	if m == nil {
		return ""
	}
	for _, key := range keys {
		if raw, ok := m[key]; ok && raw != nil {
			switch value := raw.(type) {
			case string:
				if strings.TrimSpace(value) != "" {
					return value
				}
			case float64:
				return fmt.Sprintf("%v", value)
			case bool:
				if value {
					return "true"
				}
			}
		}
	}
	return ""
}

func lookupFloat(m map[string]any, keys ...string) float64 {
	if m == nil {
		return 0
	}
	for _, key := range keys {
		if raw, ok := m[key]; ok && raw != nil {
			switch value := raw.(type) {
			case float64:
				return value
			case int:
				return float64(value)
			case int64:
				return float64(value)
			case json.Number:
				if f, err := value.Float64(); err == nil {
					return f
				}
			case string:
				var f float64
				if _, err := fmt.Sscanf(strings.TrimSpace(value), "%f", &f); err == nil {
					return f
				}
			}
		}
	}
	return 0
}

func validWatchFile(path, key string, requireNonEmpty bool) bool {
	if strings.TrimSpace(path) == "" {
		return false
	}
	raw, err := os.ReadFile(path)
	if err != nil || len(strings.TrimSpace(string(raw))) == 0 {
		return false
	}
	var doc map[string]any
	if json.Unmarshal(raw, &doc) != nil || doc == nil {
		return false
	}
	if key == "" {
		return true
	}
	value, ok := doc[key]
	if !ok {
		return false
	}
	if requireNonEmpty {
		if list, ok := value.([]any); ok {
			return len(list) > 0
		}
		if text, ok := value.(string); ok {
			return strings.TrimSpace(text) != ""
		}
	}
	return true
}

func writeJSONFile(path string, value any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

var fencedJSONRe = regexp.MustCompile("(?s)```(?:json)?\\s*(.*?)\\s*```")

func extractJSONFile(path string, out any) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := extractJSONText(string(raw), out); err != nil {
		return fmt.Errorf("invalid JSON in %s: %w", path, err)
	}
	return nil
}

func extractJSONText(text string, out any) error {
	text = strings.TrimSpace(text)
	if text == "" {
		return errors.New("empty agent response")
	}
	if err := json.Unmarshal([]byte(text), out); err == nil {
		return nil
	}
	// Prefer explicit ```json fenced blocks before falling back to outer braces.
	for _, m := range fencedJSONRe.FindAllStringSubmatch(text, -1) {
		if len(m) == 2 {
			if err := json.Unmarshal([]byte(strings.TrimSpace(m[1])), out); err == nil {
				return nil
			}
		}
	}
	if start := strings.Index(text, "{"); start >= 0 {
		if end := strings.LastIndex(text, "}"); end > start {
			if err := json.Unmarshal([]byte(text[start:end+1]), out); err == nil {
				return nil
			}
		}
	}
	if start := strings.Index(text, "["); start >= 0 {
		if end := strings.LastIndex(text, "]"); end > start {
			if err := json.Unmarshal([]byte(text[start:end+1]), out); err == nil {
				return nil
			}
		}
	}
	return errors.New("agent response did not contain valid JSON")
}

// runPi launches one Pi subprocess using a workspace prompt file (avoiding
// Linux 128 KiB argv limits and /proc/cmdline exposure), streams JSONL tool
// activity live while recording stdout to disk, and allows graceful exit before
// SIGTERM -> SIGKILL so final token/cost usage events are never lost.
func (c *Client) runPi(ctx context.Context, workspace, role, workerLabel, prompt, watchPath, watchKey string, requireNonEmpty bool, tools string, timeout time.Duration, cb Callbacks) (string, Usage, error) {
	provider, modelID := providerModel(c.cfg.Model)
	if timeout <= 0 {
		timeout = c.cfg.WorkerTimeout
	}
	runCtx := ctx
	cancel := func() {}
	if timeout > 0 {
		runCtx, cancel = context.WithTimeout(ctx, timeout)
	}
	defer cancel()

	// Write the full prompt into prompts/<role>.md so CLI argv stays tiny.
	safeRole := sanitizeName(role)
	promptDir := filepath.Join(workspace, "prompts")
	if err := os.MkdirAll(promptDir, 0o750); err != nil {
		return "", Usage{}, err
	}
	promptRel := filepath.ToSlash(filepath.Join("prompts", safeRole+".md"))
	if err := os.WriteFile(filepath.Join(workspace, filepath.FromSlash(promptRel)), []byte(prompt), 0o600); err != nil {
		return "", Usage{}, err
	}
	shortPrompt := fmt.Sprintf("Read `%s` and `brief.md` using the read tool, follow every instruction strictly, write the required JSON output file, and stop immediately.", promptRel)

	args := []string{
		"--provider", provider, "--model", modelID, "--thinking", c.cfg.ThinkingLevel,
		"--mode", "json", "--print", "--no-session", "--no-extensions", "--no-skills",
		"--no-prompt-templates", "--no-themes", "--no-context-files",
		"--tools", tools, shortPrompt,
	}
	execCtx, cancelExec := context.WithCancel(runCtx)
	defer cancelExec()
	cmd := exec.CommandContext(execCtx, c.cfg.Binary, args...)
	cmd.Dir = workspace
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Env = append(filteredEnv(),
		"PI_CODING_AGENT_DIR="+workspace,
		"PI_OFFLINE=1",
		"ORBITSCALE_CHAIN_AI_API_KEY="+c.cfg.APIKey,
	)

	logDir := filepath.Join(workspace, "logs")
	_ = os.MkdirAll(logDir, 0o750)
	stdoutPath := filepath.Join(logDir, safeRole+".stdout.jsonl")
	stderrPath := filepath.Join(logDir, safeRole+".stderr.log")
	stdoutFile, err := os.OpenFile(stdoutPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return "", Usage{}, err
	}
	stderrFile, err := os.OpenFile(stderrPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		_ = stdoutFile.Close()
		return "", Usage{}, err
	}
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdoutFile.Close()
		_ = stderrFile.Close()
		return "", Usage{}, err
	}
	cmd.Stderr = stderrFile

	if err := cmd.Start(); err != nil {
		_ = stdoutFile.Close()
		_ = stderrFile.Close()
		return "", Usage{}, err
	}

	// Stream JSONL stdout live into both the log file and throttled UI events.
	streamDone := make(chan struct{})
	go func() {
		defer close(streamDone)
		tee := io.TeeReader(stdoutPipe, stdoutFile)
		scanner := bufio.NewScanner(tee)
		scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
		var lastEmit time.Time
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line == "" || cb.OnEvent == nil {
				continue
			}
			if !lastEmit.IsZero() && time.Since(lastEmit) < 1200*time.Millisecond {
				continue
			}
			var ev map[string]any
			if json.Unmarshal([]byte(line), &ev) != nil {
				continue
			}
			if lookupString(ev, "type") == "tool_execution_start" {
				toolName := lookupString(ev, "toolName", "tool")
				argsMap := lookupMap(ev, "args")
				target := firstNonEmpty(lookupString(argsMap, "path", "pattern", "query"), toolName)
				if toolName != "" {
					lastEmit = time.Now()
					c.emit(cb, Event{
						Session: "verify", Worker: workerLabel, Kind: "tool_use",
						Label: toolName, Tool: toolName, Message: truncateRunes(target, 200),
					})
				}
			}
		}
		_, _ = io.Copy(io.Discard, tee)
	}()

	done := make(chan error, 1)
	finished := make(chan struct{})
	defer close(finished)
	go func() {
		<-streamDone
		done <- cmd.Wait()
	}()
	// Ensure context cancellation kills the Pi process group cleanly.
	go func() {
		select {
		case <-execCtx.Done():
			if cmd.Process != nil {
				_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
				select {
				case <-finished:
				case <-time.After(3 * time.Second):
					_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
				}
			}
		case <-finished:
		}
	}()

	watchHit := false
	var runErr error
	if strings.TrimSpace(watchPath) != "" {
		ticker := time.NewTicker(500 * time.Millisecond)
		defer ticker.Stop()
		var watchFirstSeen time.Time
		const gracePeriod = 8 * time.Second
	waitLoop:
		for {
			select {
			case runErr = <-done:
				break waitLoop
			case <-ticker.C:
				if validWatchFile(watchPath, watchKey, requireNonEmpty) {
					if watchFirstSeen.IsZero() {
						watchFirstSeen = time.Now()
						continue
					}
					// Give Pi a grace window to emit final message_end/agent_end
					// JSONL events and exit cleanly before SIGTERM -> SIGKILL.
					if time.Since(watchFirstSeen) < gracePeriod {
						continue
					}
					watchHit = true
					if cmd.Process != nil {
						_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
					}
					waitTimer := time.NewTimer(3 * time.Second)
					select {
					case runErr = <-done:
						waitTimer.Stop()
					case <-waitTimer.C:
						if cmd.Process != nil {
							_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
						}
						cancelExec()
						select {
						case runErr = <-done:
						case <-time.After(2 * time.Second):
							runErr = errors.New("agent did not exit after output was written")
						}
					}
					break waitLoop
				}
			}
		}
	} else {
		runErr = <-done
	}
	_ = stdoutFile.Close()
	_ = stderrFile.Close()
	if watchHit {
		runErr = nil
	}

	var text string
	var usage Usage
	if f, openErr := os.Open(stdoutPath); openErr == nil {
		text, usage = parseJSONL(f)
		_ = f.Close()
	}
	rawErr, _ := os.ReadFile(stderrPath)
	if runErr != nil {
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			return text, usage, fmt.Errorf("agent %s timed out: %w", role, runCtx.Err())
		}
		if errors.Is(ctx.Err(), context.Canceled) {
			return text, usage, ctx.Err()
		}
		msg := strings.TrimSpace(string(rawErr))
		if len(msg) > 400 {
			msg = msg[len(msg)-400:]
		}
		return text, usage, fmt.Errorf("agent %s failed: %w: %s", role, runErr, msg)
	}
	return text, usage, nil
}
