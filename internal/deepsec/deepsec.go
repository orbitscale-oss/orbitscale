// Package deepsec runs Vercel's DeepSec code-scanning CLI inside a per-task
// server-side workspace. Source repositories never leave the configured mount.
package deepsec

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Config struct {
	Binary             string
	RepoRoot           string
	WorkspaceRoot      string
	PiAgentDir         string
	NodeModules        string
	BaseURL            string
	Model              string
	APIKey             string
	ThinkingLevel      string
	Concurrency        int
	TaskTimeout        time.Duration
	ModelContextWindow int
	ModelMaxTokens     int
	ExtraEnv           []string
}

type Client struct {
	cfg    Config
	mu     sync.Mutex
	fileMu sync.Mutex
	runs   map[string]*runningRun
}

type runningRun struct {
	cancel context.CancelFunc
}

type RunUpdate struct {
	Status    string
	Phase     string
	LastError string
	Summary   map[string]any
}

type Run struct {
	ID          string         `json:"id"`
	Type        string         `json:"type"`
	Phase       string         `json:"phase"`
	CreatedAt   string         `json:"created_at"`
	CompletedAt string         `json:"completed_at,omitempty"`
	Stats       map[string]any `json:"stats,omitempty"`
}

type Finding struct {
	ID             string         `json:"id"`
	ExternalID     string         `json:"external_id"`
	Title          string         `json:"title"`
	Name           string         `json:"name"`
	VulnClass      string         `json:"vuln_class"`
	Severity       string         `json:"severity"`
	Status         string         `json:"status"`
	Confidence     string         `json:"confidence"`
	Summary        string         `json:"summary"`
	Evidence       string         `json:"evidence"`
	Recommendation string         `json:"recommendation"`
	FilePath       string         `json:"file_path"`
	LineNumbers    []int          `json:"line_numbers,omitempty"`
	Verification   string         `json:"verification,omitempty"`
	Data           map[string]any `json:"data,omitempty"`
}

type Event struct {
	ID      string `json:"id"`
	At      string `json:"at,omitempty"`
	Session string `json:"session"`
	Kind    string `json:"kind"`
	Label   string `json:"label,omitempty"`
	Tool    string `json:"tool,omitempty"`
	Message string `json:"message"`
	IsError bool   `json:"is_error,omitempty"`
}

type Usage struct {
	InputTokens      int64   `json:"input_tokens"`
	OutputTokens     int64   `json:"output_tokens"`
	CacheReadTokens  int64   `json:"cache_read_tokens"`
	CacheWriteTokens int64   `json:"cache_write_tokens"`
	TotalTokens      int64   `json:"total_tokens"`
	Turns            int64   `json:"turns"`
	CostUSD          float64 `json:"cost_usd"`
	FilesAnalyzed    int     `json:"files_analyzed"`
	Candidates       int     `json:"candidates"`
}

type WorkspaceDetails struct {
	Runs      []Run        `json:"runs"`
	Findings  []Finding    `json:"findings"`
	Events    []Event      `json:"events"`
	Usage     Usage        `json:"usage"`
	Artifacts []Artifact   `json:"artifacts"`
	Reports   []Artifact   `json:"reports"`
	Exports   []Artifact   `json:"exports"`
	Console   []ConsoleLog `json:"console_logs"`
	TaskMeta  *TaskMeta    `json:"task_meta,omitempty"`
}

var safeNamespace = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)

const (
	defaultDeepsecBaseURL       = "https://api.openai.com/v1"
	defaultDeepsecModel         = "openai/gpt-4o-mini"
	defaultDeepsecThinkingLevel = "high"
	defaultModelContextWindow   = 128000
	defaultModelMaxTokens       = 32768
)

func envPositiveInt(key string, fallback int) int {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback
	}
	value, err := strconv.Atoi(raw)
	if err != nil || value <= 0 {
		return fallback
	}
	return value
}

func New(cfg Config) *Client {
	cfg.Binary = strings.TrimSpace(cfg.Binary)
	if cfg.Binary == "" {
		cfg.Binary = "deepsec"
	}
	cfg.RepoRoot = filepath.Clean(strings.TrimSpace(cfg.RepoRoot))
	cfg.WorkspaceRoot = filepath.Clean(strings.TrimSpace(cfg.WorkspaceRoot))
	cfg.PiAgentDir = filepath.Clean(strings.TrimSpace(cfg.PiAgentDir))
	if strings.TrimSpace(cfg.BaseURL) == "" {
		cfg.BaseURL = defaultDeepsecBaseURL
	}
	if strings.TrimSpace(cfg.Model) == "" {
		cfg.Model = defaultDeepsecModel
	}
	if strings.TrimSpace(cfg.ThinkingLevel) == "" {
		cfg.ThinkingLevel = defaultDeepsecThinkingLevel
	}
	if cfg.Concurrency <= 0 {
		cfg.Concurrency = 2
	}
	// TaskTimeout is intentionally not defaulted. A zero value means no
	// timeout; per-run timeouts are supplied explicitly by callers.
	cfg.TaskTimeout = 0
	if cfg.ModelContextWindow <= 0 {
		cfg.ModelContextWindow = envPositiveInt("ORBITSCALE_DEEPSEC_MODEL_CONTEXT_WINDOW", defaultModelContextWindow)
	}
	if cfg.ModelMaxTokens <= 0 {
		cfg.ModelMaxTokens = envPositiveInt("ORBITSCALE_DEEPSEC_MODEL_MAX_TOKENS", defaultModelMaxTokens)
	}
	return &Client{cfg: cfg, runs: map[string]*runningRun{}}
}

func (c *Client) Config() Config { return c.cfg }

func (c *Client) Configured() bool {
	if c == nil {
		return false
	}
	return c.cfg.RepoRoot != "" && c.cfg.RepoRoot != "." &&
		c.cfg.WorkspaceRoot != "" && c.cfg.WorkspaceRoot != "." &&
		strings.TrimSpace(c.cfg.APIKey) != "" &&
		strings.TrimSpace(c.cfg.Model) != "" &&
		strings.TrimSpace(c.cfg.BaseURL) != ""
}

func (c *Client) binaryPath() (string, error) {
	if c == nil {
		return "", errors.New("DeepSec is not configured")
	}
	bin := c.cfg.Binary
	if strings.ContainsRune(bin, filepath.Separator) {
		info, err := os.Stat(bin)
		if err != nil || info.IsDir() {
			return "", errors.New("DeepSec CLI binary is unavailable")
		}
		return bin, nil
	}
	found, err := exec.LookPath(bin)
	if err != nil {
		return "", errors.New("DeepSec CLI binary is unavailable")
	}
	return found, nil
}

// nodeModulesPath resolves the node_modules directory that contains the
// installed DeepSec package so per-task workspaces can symlink it rather than
// re-running a ~1 GB dependency install for every scan.
func (c *Client) nodeModulesPath() (string, error) {
	if c == nil {
		return "", errors.New("DeepSec is not configured")
	}
	candidates := []string{}
	if configured := strings.TrimSpace(c.cfg.NodeModules); configured != "" {
		candidates = append(candidates, configured)
	}
	bin, err := c.binaryPath()
	if err != nil {
		return "", err
	}
	if resolved, resolveErr := filepath.EvalSymlinks(bin); resolveErr == nil {
		dir := filepath.Dir(resolved)
		for {
			if filepath.Base(dir) == "node_modules" {
				candidates = append(candidates, dir)
				break
			}
			parent := filepath.Dir(dir)
			if parent == dir {
				break
			}
			dir = parent
		}
	}
	if dir := filepath.Dir(filepath.Dir(bin)); filepath.Base(dir) == "node_modules" {
		candidates = append(candidates, dir)
	}
	for _, candidate := range candidates {
		abs, absErr := filepath.Abs(filepath.Clean(candidate))
		if absErr != nil {
			continue
		}
		if info, statErr := os.Stat(filepath.Join(abs, "deepsec", "package.json")); statErr == nil && !info.IsDir() {
			return abs, nil
		}
	}
	return "", errors.New("DeepSec workspace dependencies (node_modules/deepsec) are unavailable")
}

func (c *Client) Health(ctx context.Context) error {
	if !c.Configured() {
		return errors.New("DeepSec is not configured")
	}
	bin, err := c.binaryPath()
	if err != nil {
		return err
	}
	for _, dir := range []string{c.cfg.RepoRoot, c.cfg.WorkspaceRoot} {
		info, statErr := os.Stat(dir)
		if statErr != nil || !info.IsDir() {
			return fmt.Errorf("DeepSec directory is unavailable: %s", filepath.Base(dir))
		}
	}
	if _, err := c.nodeModulesPath(); err != nil {
		return err
	}
	if _, err := exec.LookPath("rg"); err != nil {
		return errors.New("ripgrep (rg) is required for DeepSec code search")
	}
	checkCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(checkCtx, bin, "--version")
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("DeepSec CLI health check failed: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

func (c *Client) Repositories(orgID string) []string {
	if c == nil || c.cfg.RepoRoot == "" || c.cfg.RepoRoot == "." {
		return []string{}
	}
	namespace := strings.TrimSpace(orgID)
	if namespace == "" || !safeNamespace.MatchString(namespace) {
		return []string{}
	}
	root := filepath.Join(c.cfg.RepoRoot, namespace)
	if _, err := os.Stat(filepath.Join(root, ".git")); err == nil {
		return []string{"."}
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return []string{}
	}
	var repos []string
	for _, entry := range entries {
		if !entry.IsDir() || strings.HasPrefix(entry.Name(), ".") {
			continue
		}
		full := filepath.Join(root, entry.Name())
		if _, err := os.Stat(filepath.Join(full, ".git")); err == nil {
			repos = append(repos, entry.Name())
			continue
		}
		if dirHasFiles(full) {
			repos = append(repos, entry.Name())
		}
	}
	slices.Sort(repos)
	return repos
}

func dirHasFiles(dir string) bool {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for _, entry := range entries {
		if entry.IsDir() {
			switch entry.Name() {
			case ".git", "node_modules", "vendor", "dist", ".next":
				continue
			}
			if dirHasFiles(filepath.Join(dir, entry.Name())) {
				return true
			}
			continue
		}
		if !strings.HasPrefix(entry.Name(), ".") {
			return true
		}
	}
	return false
}

func (c *Client) ResolveRepository(orgID, repo string) (string, error) {
	if c == nil || c.cfg.RepoRoot == "" || c.cfg.RepoRoot == "." {
		return "", errors.New("DeepSec repository root is not configured")
	}
	namespace := strings.TrimSpace(orgID)
	if namespace == "" || !safeNamespace.MatchString(namespace) {
		return "", errors.New("invalid organization namespace")
	}
	root, err := filepath.Abs(filepath.Join(c.cfg.RepoRoot, namespace))
	if err != nil {
		return "", err
	}
	repo = strings.TrimSpace(repo)
	if repo == "" {
		return "", errors.New("repository is required")
	}
	if filepath.IsAbs(repo) || strings.Contains(repo, "..") {
		return "", errors.New("repository must be a relative path under the configured repository root")
	}
	full := filepath.Join(root, filepath.Clean(repo))
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", errors.New("repository root is unavailable")
	}
	realFull, err := filepath.EvalSymlinks(full)
	if err != nil {
		return "", fmt.Errorf("source repository %q is unavailable", repo)
	}
	rel, err := filepath.Rel(realRoot, realFull)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", errors.New("repository escapes the configured root")
	}
	info, err := os.Stat(realFull)
	if err != nil || !info.IsDir() {
		return "", errors.New("repository is not a directory")
	}
	return realFull, nil
}

var allowedGitHosts = map[string]bool{
	"github.com":    true,
	"gitlab.com":    true,
	"bitbucket.org": true,
	"codeberg.org":  true,
}

func repositoryNameFromURL(parsed *url.URL) (string, error) {
	cleaned := strings.Trim(strings.TrimSpace(parsed.Path), "/")
	parts := strings.Split(cleaned, "/")
	if len(parts) < 2 {
		return "", errors.New("repository URL must include an owner and repository name")
	}
	name := strings.TrimSuffix(parts[len(parts)-1], ".git")
	var b strings.Builder
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	name = strings.Trim(b.String(), "-.")
	if name == "" || name == "." || name == ".." {
		return "", errors.New("repository URL has an invalid repository name")
	}
	if len(name) > 80 {
		name = name[:80]
	}
	return name, nil
}

func validateRepositoryURL(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("repository URL is required")
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" {
		return nil, errors.New("repository URL must be a public HTTPS Git URL")
	}
	if parsed.User != nil {
		return nil, errors.New("repository URL must not contain credentials")
	}
	host := strings.ToLower(strings.TrimPrefix(parsed.Hostname(), "www."))
	if !allowedGitHosts[host] {
		return nil, errors.New("repository host must be github.com, gitlab.com, bitbucket.org, or codeberg.org")
	}
	if ip := net.ParseIP(parsed.Hostname()); ip != nil {
		return nil, errors.New("repository URL must use a public Git host")
	}
	return parsed, nil
}

// AddRepository shallow-clones a public HTTPS Git repository into the caller's
// organization namespace under the configured repository root.
func (c *Client) AddRepository(ctx context.Context, orgID, rawURL, branch string) (string, error) {
	if c == nil || c.cfg.RepoRoot == "" || c.cfg.RepoRoot == "." {
		return "", errors.New("DeepSec repository root is not configured")
	}
	namespace := strings.TrimSpace(orgID)
	if namespace == "" || !safeNamespace.MatchString(namespace) {
		return "", errors.New("invalid organization namespace")
	}
	parsed, err := validateRepositoryURL(rawURL)
	if err != nil {
		return "", err
	}
	name, err := repositoryNameFromURL(parsed)
	if err != nil {
		return "", err
	}
	branch, err = cleanGitBranch(branch)
	if err != nil {
		return "", err
	}
	orgRoot := filepath.Join(c.cfg.RepoRoot, namespace)
	if err := os.MkdirAll(orgRoot, 0o750); err != nil {
		return "", err
	}
	finalPath := filepath.Join(orgRoot, name)
	if _, statErr := os.Stat(finalPath); statErr == nil {
		return "", fmt.Errorf("repository %q already exists", name)
	}
	tempPath := filepath.Join(orgRoot, ".clone-"+strconv.FormatInt(time.Now().UnixNano(), 36))
	args := []string{"clone", "--depth", "1", "--single-branch"}
	if branch != "" {
		args = append(args, "--branch="+branch)
	}
	args = append(args, "--", parsed.String(), tempPath)
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = orgRoot
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		_ = os.RemoveAll(tempPath)
		message := strings.TrimSpace(out.String())
		if len(message) > 600 {
			message = message[len(message)-600:]
		}
		if message == "" {
			message = err.Error()
		}
		return "", fmt.Errorf("repository clone failed: %s", c.redact(message))
	}
	if err := os.Rename(tempPath, finalPath); err != nil {
		_ = os.RemoveAll(tempPath)
		return "", fmt.Errorf("repository could not be stored: %w", err)
	}
	return name, nil
}

func providerFromBaseURL(baseURL string) string {
	parsed, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil || parsed.Hostname() == "" || net.ParseIP(parsed.Hostname()) != nil {
		return "openai"
	}
	parts := strings.Split(strings.ToLower(parsed.Hostname()), ".")
	label := parts[0]
	if (label == "api" || label == "www") && len(parts) > 1 {
		label = parts[1]
	}
	var b strings.Builder
	for _, r := range label {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "openai"
	}
	return b.String()
}

func modelProviderAndID(model, baseURL string) (string, string) {
	model = strings.TrimSpace(model)
	for _, sep := range []string{"/", ":"} {
		if provider, id, ok := strings.Cut(model, sep); ok && provider != "" && id != "" {
			return provider, id
		}
	}
	provider := providerFromBaseURL(baseURL)
	if provider == "" {
		provider = "openai"
	}
	return provider, model
}

// ProviderForModel returns the Pi/DeepSec provider name for a model and base URL.
func ProviderForModel(model, baseURL string) string {
	provider, _ := modelProviderAndID(model, baseURL)
	if provider == "" {
		return "openai"
	}
	return provider
}

func modelAPIForProvider(provider, baseURL string) string {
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

func (c *Client) ensurePiAgent() error {
	return c.ensurePiAgentForModel("")
}

func (c *Client) ensurePiAgentForModel(taskModel string) error {
	if strings.TrimSpace(c.cfg.PiAgentDir) == "" {
		return errors.New("DeepSec Pi agent directory is not configured")
	}
	if err := os.MkdirAll(c.cfg.PiAgentDir, 0o750); err != nil {
		return err
	}
	models := []string{c.cfg.Model}
	if strings.TrimSpace(taskModel) != "" {
		models = append(models, taskModel)
	}
	c.fileMu.Lock()
	defer c.fileMu.Unlock()
	modelsPath := filepath.Join(c.cfg.PiAgentDir, "models.json")
	payload := map[string]any{}
	if raw, readErr := os.ReadFile(modelsPath); readErr == nil {
		_ = json.Unmarshal(raw, &payload)
	}
	providerMap, _ := payload["providers"].(map[string]any)
	if providerMap == nil {
		providerMap = map[string]any{}
	}
	seenModel := map[string]bool{}
	for _, model := range models {
		provider, modelID := modelProviderAndID(model, c.cfg.BaseURL)
		if provider == "" || modelID == "" || seenModel[provider+"/"+modelID] {
			continue
		}
		seenModel[provider+"/"+modelID] = true
		api := modelAPIForProvider(provider, c.cfg.BaseURL)
		entry, _ := providerMap[provider].(map[string]any)
		if entry == nil {
			entry = map[string]any{}
			providerMap[provider] = entry
		}
		entry["name"] = provider
		entry["baseUrl"] = c.cfg.BaseURL
		entry["apiKey"] = "$DEEPSEC_AI_API_KEY"
		entry["authHeader"] = api != "anthropic-messages"
		entry["api"] = api
		existing, _ := entry["models"].([]any)
		updated := make([]any, 0, len(existing))
		modelEntry := map[string]any{
			"id": modelID, "name": modelID, "reasoning": false,
			"input":         []string{"text"},
			"contextWindow": c.cfg.ModelContextWindow,
			"maxTokens":     c.cfg.ModelMaxTokens,
		}
		replaced := false
		for _, row := range existing {
			existingModel, _ := row.(map[string]any)
			if existingModel != nil && stringVal(existingModel, "id") == modelID {
				updated = append(updated, modelEntry)
				replaced = true
				continue
			}
			if existingModel != nil {
				updated = append(updated, existingModel)
			}
		}
		if !replaced {
			updated = append(updated, modelEntry)
		}
		entry["models"] = updated
	}
	payload["providers"] = providerMap
	raw, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(modelsPath, raw, 0o600)
}

func (c *Client) PrepareWorkspace(orgID, taskID, name, repoPath, goal, target string) (string, error) {
	if c == nil {
		return "", errors.New("DeepSec is not configured")
	}
	if !safeNamespace.MatchString(orgID) || !safeNamespace.MatchString(taskID) {
		return "", errors.New("invalid DeepSec workspace identifiers")
	}
	if err := c.ensurePiAgent(); err != nil {
		return "", err
	}
	modules, err := c.nodeModulesPath()
	if err != nil {
		return "", err
	}
	workspace := filepath.Join(c.cfg.WorkspaceRoot, orgID, taskID)
	// Preserve an existing workspace so resumed tasks keep setup checkpoints,
	// scan records, findings, and reports. Only create missing scaffolding.
	if err := os.MkdirAll(workspace, 0o750); err != nil {
		return "", err
	}
	linkPath := filepath.Join(workspace, "node_modules")
	if _, err := os.Lstat(linkPath); os.IsNotExist(err) {
		if err := os.Symlink(modules, linkPath); err != nil {
			return "", fmt.Errorf("DeepSec workspace dependencies could not be linked: %w", err)
		}
	}
	dataDir := filepath.Join(workspace, "data", taskID)
	if err := os.MkdirAll(dataDir, 0o750); err != nil {
		return "", err
	}
	if strings.TrimSpace(goal) != "" {
		configPath := filepath.Join(dataDir, "config.json")
		config := map[string]any{}
		if raw, readErr := os.ReadFile(configPath); readErr == nil {
			_ = json.Unmarshal(raw, &config)
		}
		config["promptAppend"] = goal
		raw, marshalErr := json.MarshalIndent(config, "", "  ")
		if marshalErr != nil {
			return "", marshalErr
		}
		if err := os.WriteFile(configPath, append(raw, '\n'), 0o600); err != nil {
			return "", err
		}
	}
	return workspace, nil
}

func (c *Client) watchSetupPhase(ctx context.Context, workspace, projectID string, stop <-chan struct{}, onPhase func(string)) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	statePath := filepath.Join(workspace, "data", projectID, "setup", "setup-state.json")
	last := ""
	for {
		select {
		case <-ctx.Done():
			return
		case <-stop:
			return
		case <-ticker.C:
			raw, err := os.ReadFile(statePath)
			if err != nil {
				continue
			}
			var row map[string]any
			if json.Unmarshal(raw, &row) != nil {
				continue
			}
			phase := stringVal(row, "currentPhase")
			if phase == "" || phase == last {
				continue
			}
			last = phase
			onPhase(phase)
		}
	}
}

func (c *Client) setupErrorPhase(workspace, projectID string) string {
	raw, err := os.ReadFile(filepath.Join(workspace, "data", projectID, "setup", "setup-state.json"))
	if err != nil {
		return ""
	}
	var row map[string]any
	if json.Unmarshal(raw, &row) != nil {
		return ""
	}
	if phase := stringVal(mapVal(row["lastError"]), "phase"); phase == "process" {
		return "process"
	}
	if stringVal(row, "currentPhase") == "process" {
		return "process"
	}
	return ""
}

func (c *Client) initFailureMessage(workspace, logName string, runErr error) string {
	raw, err := readWorkspaceLogFile(workspace, logName)
	if err != nil {
		return c.stageError(workspace, logName, runErr)
	}
	lines := strings.Split(strings.ReplaceAll(string(raw), "\r", ""), "\n")
	for index := len(lines) - 1; index >= 0; index-- {
		line := strings.TrimSpace(lines[index])
		if line == "" || !strings.HasPrefix(line, "{") {
			continue
		}
		var row map[string]any
		if json.Unmarshal([]byte(line), &row) != nil {
			continue
		}
		if stringVal(row, "type") != "failure" {
			continue
		}
		message := stringVal(row, "message")
		if code := stringVal(row, "code"); code != "" {
			if code == "ZodError" {
				message = "DeepSec setup validation failed: " + message
			} else {
				message = code + ": " + message
			}
		}
		if len(message) > 2000 {
			message = message[:2000] + "…"
		}
		if strings.TrimSpace(message) != "" {
			return c.redact(message)
		}
	}
	return c.stageError(workspace, logName, runErr)
}

func (c *Client) commandEnv() []string {
	allow := map[string]bool{
		"PATH": true, "HOME": true, "TMPDIR": true, "TEMP": true, "TMP": true,
		"USER": true, "LOGNAME": true, "SHELL": true, "LANG": true, "LC_ALL": true,
		"SSL_CERT_FILE": true, "SSL_CERT_DIR": true, "NODE_EXTRA_CA_CERTS": true,
		"HTTPS_PROXY": true, "HTTP_PROXY": true, "NO_PROXY": true,
		"https_proxy": true, "http_proxy": true, "no_proxy": true,
		"DOCKER_HOST": true,
	}
	overrides := map[string]string{
		"PI_CODING_AGENT_DIR": c.cfg.PiAgentDir,
		"DEEPSEC_AI_API_KEY":  c.cfg.APIKey,
		"OPENAI_API_KEY":      c.cfg.APIKey,
		"PI_OFFLINE":          "1",
	}
	env := make([]string, 0, len(allow)+len(overrides))
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		if !allow[key] {
			continue
		}
		if _, replaced := overrides[key]; replaced {
			continue
		}
		env = append(env, entry)
	}
	for _, entry := range c.cfg.ExtraEnv {
		key, _, ok := strings.Cut(entry, "=")
		if !ok || strings.TrimSpace(key) == "" {
			continue
		}
		if _, replaced := overrides[key]; replaced {
			continue
		}
		env = append(env, entry)
	}
	for key, value := range overrides {
		if strings.TrimSpace(value) != "" {
			env = append(env, key+"="+value)
		}
	}
	return env
}

func (c *Client) CancelTask(taskID string) error {
	c.mu.Lock()
	run := c.runs[taskID]
	c.mu.Unlock()
	if run == nil {
		return errors.New("DeepSec task is not running")
	}
	run.cancel()
	return nil
}

func (c *Client) stageError(workspace, logName string, err error) string {
	tail := ""
	if raw, readErr := readWorkspaceLogFile(workspace, logName); readErr == nil {
		tail = strings.TrimSpace(stripANSI(string(raw)))
		if len(tail) > 1600 {
			tail = tail[len(tail)-1600:]
		}
	}
	if tail == "" {
		tail = err.Error()
	}
	return c.redact(tail)
}

func readWorkspaceLogFile(workspace, logName string) ([]byte, error) {
	safeName, err := sanitizeLogFileName(logName)
	if err != nil {
		return nil, err
	}
	wsRoot, err := os.OpenRoot(workspace)
	if err != nil {
		return nil, err
	}
	defer wsRoot.Close()
	return wsRoot.ReadFile(safeName)
}

const gitBranchAlphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._/-"

func cleanGitBranch(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	if len(raw) > 200 || strings.HasPrefix(raw, "-") || strings.HasPrefix(raw, "/") ||
		strings.HasSuffix(raw, "/") || strings.HasSuffix(raw, ".lock") ||
		strings.Contains(raw, "..") || strings.Contains(raw, "//") {
		return "", errors.New("repository branch is invalid")
	}
	buf := make([]byte, 0, len(raw))
	for i := 0; i < len(raw); i++ {
		idx := strings.IndexByte(gitBranchAlphabet, raw[i])
		if idx < 0 {
			return "", errors.New("repository branch is invalid")
		}
		buf = append(buf, gitBranchAlphabet[idx])
	}
	return string(buf), nil
}

func (c *Client) redact(value string) string {
	if c == nil {
		return strings.TrimSpace(value)
	}
	if strings.TrimSpace(c.cfg.APIKey) != "" {
		value = strings.ReplaceAll(value, c.cfg.APIKey, "[redacted]")
	}
	for _, pair := range []struct{ path, replacement string }{
		{c.cfg.WorkspaceRoot, "[workspace]"},
		{c.cfg.RepoRoot, "[repository-root]"},
		{c.cfg.PiAgentDir, "[agent-runtime]"},
	} {
		if strings.TrimSpace(pair.path) != "" && pair.path != "." {
			value = strings.ReplaceAll(value, pair.path, pair.replacement)
		}
	}
	return strings.TrimSpace(value)
}

// Redact removes server-side secrets and filesystem roots from a message.
func (c *Client) Redact(value string) string { return c.redact(value) }

var ansiPattern = regexp.MustCompile(`\x1b\[[0-9;]*m`)

func stripANSI(value string) string { return ansiPattern.ReplaceAllString(value, "") }

func (c *Client) Inspect(workspace, projectID string) (*WorkspaceDetails, error) {
	details := &WorkspaceDetails{Runs: []Run{}, Findings: []Finding{}, Events: []Event{}, Artifacts: []Artifact{}, Reports: []Artifact{}, Exports: []Artifact{}, Console: []ConsoleLog{}}
	if workspace == "" || projectID == "" {
		return details, nil
	}
	dataDir := filepath.Join(workspace, "data", projectID)
	details.Runs = readRuns(filepath.Join(dataDir, "runs"))
	details.Findings, details.Usage = readFindings(filepath.Join(dataDir, "files"))
	entries, _ := os.ReadDir(workspace)
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".log") {
			continue
		}
		if entry.Name() == "init.log" {
			details.Events = append(details.Events, c.readInitEvents(workspace)...)
		} else {
			session := strings.TrimSuffix(entry.Name(), ".log")
			details.Events = append(details.Events, c.readStageEvents(workspace, entry.Name(), session)...)
		}
	}
	details.Artifacts, details.Reports, details.Exports = c.Artifacts(workspace, projectID)
	details.Console = c.Logs(workspace)
	if meta, err := LoadMeta(workspace); err == nil {
		details.TaskMeta = meta
	}
	return details, nil
}

func readRuns(dir string) []Run {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return []Run{}
	}
	runs := make([]Run, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			continue
		}
		var row map[string]any
		if json.Unmarshal(raw, &row) != nil {
			continue
		}
		runs = append(runs, Run{
			ID: stringVal(row, "runId"), Type: stringVal(row, "type"),
			Phase: stringVal(row, "phase"), CreatedAt: stringVal(row, "createdAt"),
			CompletedAt: stringVal(row, "completedAt"), Stats: mapVal(row["stats"]),
		})
	}
	slices.SortStableFunc(runs, func(a, b Run) int { return cmp.Compare(a.CreatedAt, b.CreatedAt) })
	return runs
}

func readFindings(root string) ([]Finding, Usage) {
	findings := []Finding{}
	usage := Usage{}
	_ = filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil || entry == nil || entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			return nil
		}
		raw, readErr := os.ReadFile(path)
		if readErr != nil {
			return nil
		}
		var record map[string]any
		if json.Unmarshal(raw, &record) != nil {
			return nil
		}
		filePath := stringVal(record, "filePath")
		candidates := sliceVal(record["candidates"])
		usage.Candidates += len(candidates)
		if len(candidates) > 0 || len(sliceVal(record["analysisHistory"])) > 0 || len(sliceVal(record["findings"])) > 0 {
			usage.FilesAnalyzed++
		}
		for _, historyRaw := range sliceVal(record["analysisHistory"]) {
			history := mapVal(historyRaw)
			if history == nil {
				continue
			}
			usage.Turns += int64Val(history["numTurns"])
			usage.CostUSD += floatVal(history["costUsd"])
			u := mapVal(history["usage"])
			if u != nil {
				usage.InputTokens += int64Val(u["inputTokens"])
				usage.OutputTokens += int64Val(u["outputTokens"])
				usage.CacheReadTokens += int64Val(u["cacheReadInputTokens"])
				usage.CacheWriteTokens += int64Val(u["cacheCreationInputTokens"])
			}
		}
		for _, findingRaw := range sliceVal(record["findings"]) {
			row := mapVal(findingRaw)
			if row == nil {
				continue
			}
			title := stringVal(row, "title")
			slug := stringVal(row, "vulnSlug")
			id := stringVal(row, "findingId")
			if id == "" {
				sum := sha256.Sum256([]byte(filePath + "\x00" + slug + "\x00" + title))
				id = hex.EncodeToString(sum[:8])
			}
			severity := mapSeverity(stringVal(row, "severity"))
			description := stringVal(row, "description")
			recommendation := stringVal(row, "recommendation")
			lines := intSlice(row["lineNumbers"])
			verdict := ""
			status := "reported"
			if reval := mapVal(row["revalidation"]); reval != nil {
				verdict = stringVal(reval, "verdict")
				if verdict == "false-positive" || verdict == "fixed" {
					status = verdict
				} else if verdict == "true-positive" {
					status = "verified"
				}
			}
			evidence := strings.TrimSpace(strings.Join([]string{
				filePath + ":" + joinInts(lines),
				"class: " + slug + " · confidence: " + stringVal(row, "confidence"),
				"recommendation: " + recommendation,
			}, "\n"))
			findings = append(findings, Finding{
				ID: id, ExternalID: id, Title: title, Name: title, VulnClass: slug,
				Severity: severity, Status: status, Confidence: stringVal(row, "confidence"),
				Summary: description, Evidence: evidence, Recommendation: recommendation,
				FilePath: filePath, LineNumbers: lines, Verification: verdict,
				Data: map[string]any{"finding": row, "file_path": filePath},
			})
		}
		return nil
	})
	slices.SortStableFunc(findings, func(a, b Finding) int {
		if c := cmp.Compare(a.FilePath, b.FilePath); c != 0 {
			return c
		}
		return cmp.Compare(a.Title, b.Title)
	})
	usage.TotalTokens = usage.InputTokens + usage.OutputTokens + usage.CacheReadTokens + usage.CacheWriteTokens
	return findings, usage
}

func initPhaseLabel(phase string) string {
	switch phase {
	case "scaffold":
		return "Workspace scaffold"
	case "install":
		return "Workspace dependencies"
	case "login":
		return "Model route verification"
	case "info":
		return "Threat model & surface inventory"
	case "baseline-scan":
		return "Baseline pattern scan"
	case "coverage":
		return "Coverage analysis"
	case "matchers":
		return "Generated matcher creation"
	case "final-scan":
		return "Final pattern scan"
	case "process":
		return "AI investigation"
	default:
		return phase
	}
}

var initToolLine = regexp.MustCompile(`^([a-zA-Z][a-zA-Z0-9_-]*):\s+(.+)$`)

func parseInitToolLine(message string) (string, string, bool) {
	match := initToolLine.FindStringSubmatch(message)
	if len(match) != 3 {
		return "", "", false
	}
	name := strings.ToLower(match[1])
	switch name {
	case "read", "grep", "find", "ls", "glob", "rg", "search", "bash", "write", "edit":
		return name, match[2], true
	default:
		return "", "", false
	}
}

func formatInitMetrics(values map[string]any) string {
	if len(values) == 0 {
		return ""
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	parts := make([]string, 0, len(keys))
	for _, key := range keys {
		parts = append(parts, fmt.Sprintf("%s=%v", key, values[key]))
	}
	return strings.Join(parts, " · ")
}

func (c *Client) readInitEvents(workspace string) []Event {
	raw, err := os.ReadFile(filepath.Join(workspace, "init.log"))
	if err != nil {
		return []Event{}
	}
	lines := strings.Split(strings.ReplaceAll(string(raw), "\r", ""), "\n")
	events := make([]Event, 0, len(lines))
	appendEvent := func(phase, session, kind, label, tool, message string, isError bool) {
		message = strings.TrimSpace(c.redact(message))
		if message == "" {
			return
		}
		events = append(events, Event{
			ID: fmt.Sprintf("init-%d", len(events)+1), Session: session,
			Kind: kind, Label: label, Tool: tool, Message: message, IsError: isError,
		})
	}
	for _, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if line == "" || !strings.HasPrefix(line, "{") {
			continue
		}
		var top map[string]any
		if json.Unmarshal([]byte(line), &top) != nil {
			continue
		}
		switch stringVal(top, "type") {
		case "setup_event":
			ev := mapVal(top["event"])
			if ev == nil {
				continue
			}
			phase := stringVal(ev, "phase")
			session := "scan"
			if phase == "process" {
				session = "process"
			}
			eventType := stringVal(ev, "type")
			switch eventType {
			case "phase-start":
				label := initPhaseLabel(phase)
				appendEvent(phase, session, "phase", "Phase", "", "Starting "+label, false)
			case "phase-skip":
				appendEvent(phase, session, "result", "Phase skipped", "", stringVal(ev, "reason"), false)
			case "phase-complete":
				label := initPhaseLabel(phase)
				if duration := int64Val(ev["durationMs"]); duration > 0 {
					seconds := float64(duration) / 1000
					if seconds < 1 {
						appendEvent(phase, session, "result", "Phase complete", "", fmt.Sprintf("%s complete (%dms)", label, duration), false)
					} else {
						appendEvent(phase, session, "result", "Phase complete", "", fmt.Sprintf("%s complete (%.1fs)", label, seconds), false)
					}
				} else {
					appendEvent(phase, session, "result", "Phase complete", "", label+" complete", false)
				}
			case "phase-error":
				appendEvent(phase, session, "error", "Error", "", stringVal(ev, "message"), true)
			case "metrics":
				appendEvent(phase, session, "result", "Coverage metrics", "", formatInitMetrics(mapVal(ev["values"])), false)
			case "progress":
				message := stringVal(ev, "message")
				if message == "" || strings.HasPrefix(message, "Checking ") {
					continue
				}
				switch {
				case strings.HasPrefix(message, "Batch "):
					appendEvent(phase, session, "result", "Batch progress", "", message, false)
				case strings.HasPrefix(message, "Processing complete:"):
					appendEvent(phase, session, "result", "Process complete", "", message, false)
				case strings.HasPrefix(message, "Processing batch "):
					appendEvent(phase, session, "progress", "Batch", "", message, false)
				case strings.HasPrefix(message, "Generating project-specific matchers"):
					appendEvent(phase, session, "phase", "Matchers", "", message, false)
				case strings.HasPrefix(message, "Repository setup analysis complete"):
					appendEvent(phase, session, "result", "Analysis complete", "", message, false)
				default:
					appendEvent(phase, session, "text", "Progress", "", message, false)
				}
			case "log":
				message := strings.TrimSpace(stringVal(ev, "message"))
				if message == "" {
					continue
				}
				level := strings.ToLower(stringVal(ev, "level"))
				lower := strings.ToLower(message)
				switch {
				case strings.HasPrefix(message, "Reasoning:"):
					appendEvent(phase, session, "thinking", "Reasoning", "", strings.TrimSpace(strings.TrimPrefix(message, "Reasoning:")), false)
				case strings.HasPrefix(message, "Pi turn"):
					appendEvent(phase, session, "thinking", "Agent turn", "", message, false)
				case strings.HasPrefix(message, "Pi tool error:"):
					appendEvent(phase, session, "error", "Tool error", "", message, true)
				default:
					if toolName, toolDetail, ok := parseInitToolLine(message); ok {
						appendEvent(phase, session, "tool_use", "Tool call", toolName, toolDetail, false)
						continue
					}
					if level == "debug" {
						continue
					}
					if strings.Contains(message, "Investigating ") {
						appendEvent(phase, session, "tool_use", "Investigation", "", message, false)
						continue
					}
					if strings.Contains(message, "Investigation complete") {
						appendEvent(phase, session, "tool_result", "Investigation complete", "", message, false)
						continue
					}
					if strings.HasPrefix(message, "Found ") && strings.Contains(message, "match(es)") {
						appendEvent(phase, session, "result", "Matcher hit", "", message, false)
						continue
					}
					if level == "warn" {
						appendEvent(phase, session, "result", "Warning", "", message, false)
						continue
					}
					if strings.Contains(lower, "failed") || strings.Contains(lower, "error") {
						appendEvent(phase, session, "error", "Error", "", message, true)
						continue
					}
					if level == "info" {
						appendEvent(phase, session, "text", "Setup", "", message, false)
					}
				}
			}
		case "complete":
			coverage := mapVal(top["coverage"])
			process := mapVal(top["process"])
			message := ""
			if coverage != nil {
				surfaces := mapVal(coverage["surfaces"])
				message += fmt.Sprintf("Coverage passed: %v · surfaces %v/%v", coverage["passed"], surfaces["covered"], surfaces["total"])
			}
			if process != nil {
				if message != "" {
					message += " · "
				}
				message += fmt.Sprintf("AI investigation: %v analyses, %v findings, $%.4f", process["analysisCount"], process["findingCount"], floatVal(process["costUsd"]))
			}
			appendEvent("process", "process", "result", "Setup complete", "", message, false)
		case "failure":
			message := stringVal(top, "message")
			if code := stringVal(top, "code"); code != "" {
				message = code + ": " + message
			}
			if len(message) > 1200 {
				message = message[:1200] + "…"
			}
			appendEvent("scan", "scan", "error", "Error", "", message, true)
		}
	}
	return events
}

func (c *Client) readStageEvents(workspace, logName, session string) []Event {
	raw, err := os.ReadFile(filepath.Join(workspace, logName))
	if err != nil {
		return []Event{}
	}
	text := c.redact(stripANSI(string(raw)))
	lines := strings.Split(strings.ReplaceAll(text, "\r", ""), "\n")
	events := make([]Event, 0, len(lines))
	for index, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "Progress ") || strings.HasPrefix(line, "Discovering files") {
			continue
		}
		label := "Scan"
		if session == "process" {
			label = "Process"
		}
		event := Event{
			ID: fmt.Sprintf("%s-%d", session, index+1), Session: session,
			Kind: "text", Label: label, Message: line,
		}
		lower := strings.ToLower(line)
		switch {
		case strings.HasPrefix(line, "Batch "):
			event.Kind = "result"
			event.Label = "Batch progress"
		case strings.HasPrefix(line, "Processing complete:"):
			event.Kind = "result"
			event.Label = "Process complete"
		case strings.Contains(line, "Investigating"):
			event.Kind = "tool_use"
			event.Label = "Investigation"
		case strings.HasPrefix(strings.TrimSpace(strings.TrimLeft(line, ">")), "tool:"):
			event.Kind = "tool_use"
			event.Label = "Tool call"
			inner := strings.TrimSpace(strings.TrimLeft(line, ">"))
			toolSpec := strings.TrimSpace(strings.TrimPrefix(inner, "tool:"))
			toolName, toolDetail, hasDetail := strings.Cut(toolSpec, ":")
			event.Tool = strings.TrimSpace(toolName)
			if hasDetail && strings.TrimSpace(toolDetail) != "" {
				event.Message = strings.TrimSpace(toolDetail)
			} else {
				event.Message = toolSpec
			}
		case strings.HasPrefix(line, "Reasoning:"):
			event.Kind = "thinking"
			event.Label = "Reasoning"
			event.Message = strings.TrimSpace(strings.TrimPrefix(line, "Reasoning:"))
		case strings.Contains(line, "Investigation complete"):
			event.Kind = "tool_result"
			event.Label = "Investigation complete"
		case strings.HasPrefix(line, "Pi turn"):
			event.Kind = "thinking"
			event.Label = "Agent turn"
		case strings.Contains(lower, "failed") || strings.Contains(lower, "error"):
			event.Kind = "error"
			event.Label = "Error"
			event.IsError = true
		}
		events = append(events, event)
	}
	return events
}

func mapSeverity(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "critical":
		return "critical"
	case "high", "high_bug":
		return "high"
	case "medium", "bug":
		return "medium"
	case "low":
		return "low"
	default:
		return "info"
	}
}

func stringVal(m map[string]any, key string) string {
	switch value := m[key].(type) {
	case string:
		return value
	case json.Number:
		return value.String()
	case float64:
		return strconv.FormatFloat(value, 'f', -1, 64)
	default:
		return ""
	}
}

func mapVal(value any) map[string]any {
	if m, ok := value.(map[string]any); ok {
		return m
	}
	return nil
}

func sliceVal(value any) []any {
	if rows, ok := value.([]any); ok {
		return rows
	}
	return nil
}

func int64Val(value any) int64 {
	switch v := value.(type) {
	case float64:
		return int64(v)
	case int64:
		return v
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

func floatVal(value any) float64 {
	switch v := value.(type) {
	case float64:
		return v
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

func intSlice(value any) []int {
	rows, ok := value.([]any)
	if !ok {
		return nil
	}
	out := make([]int, 0, len(rows))
	for _, row := range rows {
		n := int64Val(row)
		if n > math.MaxInt {
			n = math.MaxInt
		} else if n < math.MinInt {
			n = math.MinInt
		}
		out = append(out, int(n))
	}
	return out
}

func joinInts(values []int) string {
	parts := make([]string, len(values))
	for i, value := range values {
		parts[i] = strconv.Itoa(value)
	}
	return strings.Join(parts, ",")
}
