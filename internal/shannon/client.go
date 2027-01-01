package shannon

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	defaultShannonProvider = "openai"
	defaultShannonBaseURL  = "https://api.openai.com/v1"
	defaultShannonModel    = "gpt-4o-mini"
	defaultCommandTimeout  = 45 * time.Second
	startupErrorFilename   = "startup-error.json"
	// The upstream Shannon JSON schema and run-limit parser enforce these
	// ceilings. They are validated here so an invalid launch fails before
	// Orbitscale starts Temporal or a worker container.
	maxDescriptionChars = 500
	maxRulesChars       = 1000
	maxReportGuidance   = 500
	maxRuleDescription  = 200
	maxRuleValue        = 1000
	maxLoginFlowSteps   = 20
	maxLoginFlowStep    = 500
	maxCredentialChars  = 255
)

// MaxRulesOfEngagementChars is the upstream Shannon schema ceiling.
const MaxRulesOfEngagementChars = maxRulesChars

// MaxReportGuidanceChars is the upstream Shannon schema ceiling for report.guidance.
const MaxReportGuidanceChars = maxReportGuidance

var safeWorkspaceName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,100}$`)
var safeAgentLogName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
var safeSourceNamespace = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$`)

// Client adapts Orbitscale to Shannon's Docker/Temporal CLI contract.
type Client struct {
	cfg    Config
	runner Runner
}

// New returns a client without contacting Docker or Shannon.
func New(cfg Config) *Client {
	if strings.TrimSpace(cfg.DockerBinary) == "" {
		cfg.DockerBinary = "docker"
	}
	if strings.TrimSpace(cfg.Network) == "" {
		cfg.Network = "shannon-net"
	}
	if strings.TrimSpace(cfg.TemporalContainer) == "" {
		cfg.TemporalContainer = "shannon-temporal"
	}
	if strings.TrimSpace(cfg.TemporalImage) == "" {
		cfg.TemporalImage = "temporalio/temporal:latest"
	}
	if strings.TrimSpace(cfg.Image) == "" {
		cfg.Image = "keygraph/shannon:latest"
	}
	if strings.TrimSpace(cfg.Model) == "" {
		cfg.Model = defaultShannonProvider + ":" + defaultShannonModel
	}
	if strings.TrimSpace(cfg.FallbackModel) == "" {
		cfg.FallbackModel = cfg.Model
	}
	if strings.TrimSpace(cfg.BaseURL) == "" {
		cfg.BaseURL = defaultShannonBaseURL
	}
	if cfg.CommandTimeout <= 0 {
		cfg.CommandTimeout = defaultCommandTimeout
	}
	cfg.WorkspaceRoot = filepath.Clean(strings.TrimSpace(cfg.WorkspaceRoot))
	cfg.RepoRoot = filepath.Clean(strings.TrimSpace(cfg.RepoRoot))
	return &Client{cfg: cfg, runner: dockerRunner{binary: cfg.DockerBinary, timeout: cfg.CommandTimeout}}
}

// NewWithRunner is used by adapter tests.
func NewWithRunner(cfg Config, runner Runner) *Client {
	c := New(cfg)
	if runner != nil {
		c.runner = runner
	}
	return c
}

// Configured reports whether server-side Shannon paths and runtime settings exist.
func (c *Client) Configured() bool {
	if c == nil || c.cfg.WorkspaceRoot == "." || c.cfg.WorkspaceRoot == "" ||
		c.cfg.RepoRoot == "." || c.cfg.RepoRoot == "" ||
		strings.TrimSpace(c.cfg.APIKey) == "" ||
		strings.TrimSpace(c.cfg.BaseURL) == "" {
		return false
	}
	if _, err := c.resolveModel(c.cfg.Model); err != nil {
		return false
	}
	if _, err := c.resolveModel(c.cfg.FallbackModel); err != nil {
		return false
	}
	return true
}

// Health checks Docker, the pinned latest worker image, and Shannon's Temporal
// service. It never returns or logs the backend network address.
func (c *Client) Health(ctx context.Context) error {
	if !c.Configured() {
		return errors.New("shannon is not configured")
	}
	if _, err := c.runner.Run(ctx, "info", "--format", "{{.ServerVersion}}"); err != nil {
		return fmt.Errorf("docker unavailable: %w", err)
	}
	protocol, err := c.runner.Run(ctx, "image", "inspect", c.cfg.Image, "--format",
		`{{ index .Config.Labels "shannon.worker-protocol" }}`)
	if err != nil {
		return fmt.Errorf("shannon worker image unavailable: %w", err)
	}
	if strings.TrimSpace(protocol) != "workflow-id-v1" {
		return errors.New("shannon worker image is missing the workflow-id-v1 protocol")
	}
	if err := c.temporalReady(ctx); err != nil {
		return err
	}
	return nil
}

// EnsureInfrastructure starts Temporal with the configured upstream Compose
// file and waits for it to accept work.
func (c *Client) EnsureInfrastructure(ctx context.Context) error {
	if err := c.temporalReady(ctx); err == nil {
		return nil
	}
	if strings.TrimSpace(c.cfg.ComposeFile) == "" {
		return errors.New("ORBITSCALE_SHANNON_COMPOSE_FILE is not configured")
	}
	if _, err := c.runner.Run(ctx, "compose", "-f", c.cfg.ComposeFile, "up", "-d"); err != nil {
		return err
	}
	for range 30 {
		if err := c.temporalReady(ctx); err == nil {
			return nil
		}
		timer := time.NewTimer(time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	return errors.New("shannon Temporal did not become ready")
}

func (c *Client) temporalReady(ctx context.Context) error {
	out, err := c.runner.Run(ctx, "exec", c.cfg.TemporalContainer, "temporal",
		"operator", "cluster", "health", "--address", "127.0.0.1:7233")
	if err != nil {
		return fmt.Errorf("shannon Temporal unavailable: %w", err)
	}
	if !strings.Contains(strings.ToUpper(out), "SERVING") {
		return errors.New("shannon Temporal is not serving")
	}
	return nil
}

// Options returns the server-side repositories and supported option vocabulary.
func (c *Client) Options(_ context.Context, namespace string) map[string]any {
	models := []map[string]string{}
	seenModels := map[string]bool{}
	addModel := func(spec, role string) {
		resolved, err := c.resolveModel(spec)
		if err != nil || seenModels[resolved] {
			return
		}
		seenModels[resolved] = true
		_, modelID, _ := strings.Cut(resolved, ":")
		models = append(models, map[string]string{"id": resolved, "label": modelID, "role": role})
	}
	addModel(c.cfg.Model, "default")
	addModel(c.cfg.FallbackModel, "fallback")
	return map[string]any{
		"repositories":                c.listRepositories(namespace),
		"rule_types":                  []string{"url_path", "subdomain", "domain", "method", "header", "parameter", "code_path"},
		"login_types":                 []string{"form", "sso", "api", "basic"},
		"success_types":               []string{"url_contains", "element_present", "url_equals_exactly", "text_contains"},
		"severities":                  []string{"low", "medium", "high", "critical"},
		"confidences":                 []string{"low", "medium", "high"},
		"modes":                       []string{"exploit", "analysis"},
		"default_model":               c.cfg.Model,
		"fallback_model":              c.cfg.FallbackModel,
		"default_agent_timeout_hours": DefaultAgentTimeoutHours,
		"max_agent_timeout_hours":     0,
		"agent_timeout_unlimited":     true,
		"max_concurrency_unlimited":   true,
		"validation_modes":            []string{"auth", "model"},
		"models":                      models,
		"controls":                    []string{"cancel", "resume", "retry", "fallback", "sync", "update_config"},
		"unsupported_controls": []string{
			"pause: Shannon has no resumable pause signal",
			"extend: Shannon has no per-task timeout extension; agent timeout is a launch option",
			"add_goal_at_runtime: goals are part of the launch instruction/config",
		},
	}
}

// ApplyTaskDefaults leaves zero timeout/concurrency untouched so Shannon's
// native defaults and unlimited values are passed through without an Orbitscale
// ceiling.
func ApplyTaskDefaults(req *TaskRequest) {
	_ = req
}

func (c *Client) listRepositories(namespace string) []string {
	var repos []string
	root, err := filepath.Abs(c.cfg.RepoRoot)
	if err != nil {
		return repos
	}
	namespace = strings.ToLower(strings.TrimSpace(namespace))
	if namespace != "" {
		if !safeSourceNamespace.MatchString(namespace) {
			return repos
		}
		root = filepath.Join(root, namespace)
	}
	if _, err := os.Stat(filepath.Join(root, ".git")); err == nil {
		repos = append(repos, ".")
	}
	entries, _ := os.ReadDir(root)
	for _, entry := range entries {
		if !entry.IsDir() || strings.HasPrefix(entry.Name(), ".") {
			continue
		}
		if _, err := os.Stat(filepath.Join(root, entry.Name(), ".git")); err == nil {
			repos = append(repos, entry.Name())
		}
	}
	slices.Sort(repos)
	if len(repos) == 0 {
		repos = []string{"."}
	}
	return repos
}

func (c *Client) resolveModel(requested string) (string, error) {
	spec := strings.TrimSpace(requested)
	if spec == "" {
		spec = c.cfg.Model
	}
	return resolveShannonModel(spec, c.cfg.BaseURL)
}

func resolveShannonModel(spec, baseURL string) (string, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return "", errors.New("shannon model is required")
	}
	provider, model, ok := strings.Cut(spec, ":")
	if !ok {
		provider = defaultProviderForBaseURL(baseURL)
		model = spec
	}
	provider = strings.TrimSpace(provider)
	model = strings.TrimSpace(model)
	if provider == "" || model == "" {
		return "", fmt.Errorf("invalid Shannon model %q; expected provider:model", spec)
	}
	if strings.ContainsAny(provider, " \t\r\n/:") {
		return "", fmt.Errorf("invalid Shannon model provider %q", provider)
	}
	return provider + ":" + model, nil
}

func defaultProviderForBaseURL(baseURL string) string {
	parsed, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil || parsed.Hostname() == "" || net.ParseIP(parsed.Hostname()) != nil {
		return defaultShannonProvider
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
		return defaultShannonProvider
	}
	return b.String()
}

// AlternateModel returns the configured fallback model for explicit
// operator-driven fallback after a failed run.
func (c *Client) AlternateModel(current string) string {
	currentNorm, _ := c.resolveModel(current)
	for _, candidate := range []string{c.cfg.FallbackModel, c.cfg.Model} {
		resolved, err := c.resolveModel(candidate)
		if err != nil || resolved == "" {
			continue
		}
		if currentNorm == "" || resolved != currentNorm {
			return resolved
		}
	}
	if currentNorm != "" {
		return currentNorm
	}
	return strings.TrimSpace(current)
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

func (c *Client) writeModelsConfigInRoot(root *os.Root, extraModels ...string) error {
	providers := map[string]any{}
	seenModels := map[string]bool{}
	specs := append([]string{c.cfg.Model, c.cfg.FallbackModel}, extraModels...)
	for _, spec := range specs {
		resolved, err := c.resolveModel(spec)
		if err != nil || seenModels[resolved] {
			continue
		}
		seenModels[resolved] = true
		provider, modelID, _ := strings.Cut(resolved, ":")
		entry, _ := providers[provider].(map[string]any)
		if entry == nil {
			api := modelAPIForProvider(provider, c.cfg.BaseURL)
			entry = map[string]any{
				"name":       provider,
				"baseUrl":    c.cfg.BaseURL,
				"api":        api,
				"apiKey":     "runtime-credential",
				"authHeader": api != "anthropic-messages",
				"models":     []map[string]any{},
			}
			providers[provider] = entry
		}
		models, _ := entry["models"].([]map[string]any)
		entry["models"] = append(models, map[string]any{
			"id": modelID, "name": modelID, "reasoning": false,
			"input":         []string{"text"},
			"contextWindow": 128000,
			"maxTokens":     32768,
		})
	}
	raw, err := json.MarshalIndent(map[string]any{
		"providers": providers,
	}, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	tmp := "models.json.tmp-" + randomHex(6)
	if err := root.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	if err := root.Rename(tmp, "models.json"); err != nil {
		_ = root.Remove(tmp)
		return err
	}
	return makeWorkerReadableInRoot(root, "models.json")
}

// CreateTask validates inputs, writes a private config, and starts Shannon's
// official worker image as an ephemeral Orbitscale-managed worker.
func (c *Client) CreateTask(ctx context.Context, req TaskRequest) (*Task, error) {
	ApplyTaskDefaults(&req)
	if err := validateRequest(req); err != nil {
		return nil, err
	}
	repoPath, repoContainer, err := c.resolveRepository(req.SourceNamespace, req.Repository)
	if err != nil {
		return nil, err
	}
	if err := c.EnsureInfrastructure(ctx); err != nil {
		return nil, err
	}
	workspace := newWorkspaceName(req.Name)
	model, err := c.resolveModel(req.Model)
	if err != nil {
		return nil, err
	}
	task := &Task{
		ID: workspace, Workspace: workspace, TargetURL: strings.TrimSpace(req.TargetURL),
		Repository: req.Repository, Name: firstNonEmpty(req.Name, "Shannon: "+hostname(req.TargetURL)),
		Description: req.Description, Goal: req.Goal, Status: "queued", Model: model,
		AgentTimeoutHours: req.AgentTimeoutHours, MaxConcurrency: req.MaxConcurrency,
		SourceNamespace: req.SourceNamespace,
		ValidateAuth:    req.ValidateAuth, ValidateModel: req.ValidateModel,
		StartedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
	}
	if err := c.prepareWorkspace(task, repoPath); err != nil {
		return nil, err
	}
	if err := c.WriteConfig(task, req); err != nil {
		return nil, err
	}
	if err := c.startWorker(ctx, task, repoPath, repoContainer, false); err != nil {
		return nil, err
	}
	task.Status = "running"
	return task, nil
}

// ValidateTask performs every launch validation that does not require the
// managed runtime. API handlers call it before starting Temporal or Docker so
// invalid URLs, source selectors, and Shannon config values fail fast.
func (c *Client) ValidateTask(req TaskRequest) error {
	ApplyTaskDefaults(&req)
	if err := validateRequest(req); err != nil {
		return err
	}
	_, _, err := c.resolveRepository(req.SourceNamespace, req.Repository)
	return err
}

// Resume starts a new workflow over the same workspace. Shannon checkpoints
// completed agents and only retries unfinished work.
func (c *Client) Resume(ctx context.Context, task Task) (*Task, error) {
	workspacePath, err := c.workspacePath(task.Workspace)
	if err != nil {
		return nil, err
	}
	repoPath, repoContainer, err := c.resolveRepository(task.SourceNamespace, task.Repository)
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(c.configPath(task)); err != nil {
		return nil, fmt.Errorf("shannon workspace config is unavailable: %w", err)
	}
	// Shannon persists pre-workflow startup failures under the workspace so the
	// CLI can surface them. The official CLI clears this marker before every
	// launch; Orbitscale must do the same or a successful retry remains reported as
	// failed by the stale file.
	if err := removeStartupError(workspacePath); err != nil {
		return nil, err
	}
	task.StartedAt = time.Now().UTC()
	task.UpdatedAt = task.StartedAt
	task.Status = "queued"
	task.LastError = ""
	task.ValidateAuth = false
	task.ValidateModel = false
	if err := c.startWorker(ctx, &task, repoPath, repoContainer, true); err != nil {
		return nil, err
	}
	task.Status = "running"
	return &task, nil
}

// StartValidation launches Shannon's worker in validation-only mode against an
// existing task config. The official worker accepts --validate-auth and
// --validate-model and stops after preflight without running a pentest.
func (c *Client) StartValidation(ctx context.Context, task Task, mode string) (*Task, error) {
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode != "auth" && mode != "model" {
		return nil, errors.New("validation mode must be auth or model")
	}
	workspacePath, err := c.workspacePath(task.Workspace)
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(c.configPath(task)); err != nil {
		return nil, fmt.Errorf("shannon workspace config is unavailable: %w", err)
	}
	if mode == "auth" {
		raw, readErr := os.ReadFile(c.configPath(task))
		if readErr != nil {
			return nil, readErr
		}
		var cfg map[string]any
		if yaml.Unmarshal(raw, &cfg) != nil || len(asMap(cfg["authentication"])) == 0 {
			return nil, errors.New("validate_auth requires an authentication block in the task config")
		}
	}
	repoPath, repoContainer, err := c.resolveRepository(task.SourceNamespace, task.Repository)
	if err != nil {
		return nil, err
	}
	if err := c.EnsureInfrastructure(ctx); err != nil {
		return nil, err
	}
	if err := removeStartupError(workspacePath); err != nil {
		return nil, err
	}
	task.StartedAt = time.Now().UTC()
	task.UpdatedAt = task.StartedAt
	task.Status = "queued"
	task.LastError = ""
	task.ValidateAuth = mode == "auth"
	task.ValidateModel = mode == "model"
	if err := c.startWorker(ctx, &task, repoPath, repoContainer, true); err != nil {
		return nil, err
	}
	task.Status = "running"
	return &task, nil
}

// Cancel requests cooperative Temporal cancellation and stops any stale worker
// container. It is bounded and safe to call more than once.
func (c *Client) Cancel(ctx context.Context, task Task) (map[string]any, error) {
	out := map[string]any{"cancelled": true, "workflow_id": task.WorkflowID}
	var cancelErr error
	if task.WorkflowID != "" {
		_, cancelErr = c.runner.Run(ctx, "exec", c.cfg.TemporalContainer, "temporal",
			"workflow", "cancel", "--workflow-id", task.WorkflowID, "--address", "127.0.0.1:7233")
	}
	if task.ContainerID != "" {
		_, _ = c.runner.Run(ctx, "stop", task.ContainerID)
	} else {
		ids, _ := c.runner.Run(ctx, "ps", "-q", "--filter", "label=shannon.workflow-id="+task.WorkflowID)
		for _, id := range strings.Fields(ids) {
			_, _ = c.runner.Run(ctx, "stop", id)
		}
	}
	if cancelErr != nil && !strings.Contains(strings.ToLower(cancelErr.Error()), "not found") {
		out["cancelled"] = false
		return out, fmt.Errorf("shannon workflow cancellation failed: %w", cancelErr)
	}
	return out, nil
}

// Status reads the workspace session and Temporal status, with Docker state as
// the fallback for a worker that has not registered its workflow yet.
func (c *Client) Status(ctx context.Context, task Task) (Status, error) {
	workspacePath, err := c.workspacePath(task.Workspace)
	if err != nil {
		return Status{}, err
	}
	status := Status{Status: "queued", Runs: []AgentRun{}}
	session, _ := readJSONMap(filepath.Join(workspacePath, ".shannon", "session.json"))
	applySessionStatus(&status, session)
	workflowFound := false
	workflowMissing := false
	if task.WorkflowID != "" {
		desc, descErr := c.runner.Run(ctx, "exec", c.cfg.TemporalContainer, "temporal",
			"workflow", "describe", "--workflow-id", task.WorkflowID, "--address", "127.0.0.1:7233")
		if descErr == nil {
			applyTemporalStatus(&status, desc)
			workflowFound = true
		} else if workflowNotFound(descErr) {
			workflowMissing = true
		}
		query := "WorkflowId = '" + strings.ReplaceAll(task.WorkflowID, "'", "''") + "'"
		list, listErr := c.runner.Run(ctx, "exec", c.cfg.TemporalContainer, "temporal",
			"workflow", "list", "--query", query, "--limit", "1", "--address", "127.0.0.1:7233")
		if listErr == nil {
			if applyTemporalListStatus(&status, list) {
				workflowFound = true
				workflowMissing = false
			}
		} else if !workflowNotFound(listErr) {
			workflowMissing = false
		}
	}
	containerState, exitCode, inspectErr := c.containerStatus(ctx, task.ContainerID)
	if !isTerminalStatus(status.Status) {
		switch containerState {
		case "running":
			status.Status, status.Running = "running", true
		case "exited", "dead":
			status.Status, status.Running = "failed", false
			status.FailureMessage = fmt.Sprintf("shannon worker exited before the workflow completed (exit code %d)", exitCode)
		case "":
			if workflowMissing || (inspectErr != nil && workflowNotFound(inspectErr)) {
				status.Status, status.Running = "failed", false
				status.FailureMessage = "shannon workflow and worker are no longer available; resume the task to start a new run"
			}
		}
		if !workflowFound && workflowMissing && containerState == "" && status.FailureMessage == "" {
			status.Status, status.Running = "failed", false
			status.FailureMessage = "shannon workflow is no longer available; resume the task to start a new run"
		}
	}
	if status.Phase == "" {
		status.Phase = inferPhase(c.readLogTail(workspacePath, 0))
	}
	if status.Usage.Model == "" {
		status.Usage.Model = task.Model
	}
	startup, _ := readJSONMap(filepath.Join(workspacePath, ".shannon", "startup-error.json"))
	if msg := str(startup["message"]); msg != "" {
		status.FailureMessage, status.Status = c.sanitizeText(msg), "failed"
		status.Running = false
	}
	status.FailureMessage = c.sanitizeText(status.FailureMessage)
	for i := range status.Runs {
		status.Runs[i].Error = c.sanitizeText(status.Runs[i].Error)
	}
	return status, nil
}

func (c *Client) containerStatus(ctx context.Context, containerID string) (state string, exitCode int, err error) {
	if strings.TrimSpace(containerID) == "" {
		return "", 0, nil
	}
	raw, err := c.runner.Run(ctx, "inspect", containerID, "--format", "{{.State.Status}} {{.State.ExitCode}}")
	if err != nil {
		return "", 0, err
	}
	fields := strings.Fields(raw)
	if len(fields) == 0 {
		return "", 0, nil
	}
	state = strings.ToLower(fields[0])
	if len(fields) > 1 {
		exitCode, _ = strconv.Atoi(fields[1])
	}
	return state, exitCode, nil
}

func workflowNotFound(err error) bool {
	if err == nil {
		return false
	}
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "workflow not found") ||
		strings.Contains(message, "no workflow") ||
		strings.Contains(message, "not found")
}

func isTerminalStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "completed", "partial", "failed", "cancelled", "stopped", "timed_out", "budget_exceeded":
		return true
	default:
		return false
	}
}

// Artifacts imports Shannon's canonical report.json first and falls back to
// SARIF when the report is unavailable.
func (c *Client) Artifacts(task Task) (ArtifactBundle, error) {
	workspacePath, err := c.workspacePath(task.Workspace)
	if err != nil {
		return ArtifactBundle{}, err
	}
	bundle := ArtifactBundle{
		Assets: []Asset{}, Findings: []Finding{}, Coverage: map[string]any{},
	}
	reportPaths := []string{
		filepath.Join(workspacePath, ".shannon", "deliverables", "report.json"),
		filepath.Join(workspacePath, "report.json"),
	}
	for _, p := range reportPaths {
		raw, readErr := readBounded(p, 0)
		if readErr != nil {
			continue
		}
		report, findings, assets, parseErr := ParseReport(raw)
		if parseErr != nil {
			bundle.ReportError = parseErr.Error()
			continue
		}
		bundle.Report, bundle.Findings, bundle.Assets = report, findings, assets
		meta := asMap(report["report_meta"])
		bundle.Coverage = asMap(meta["coverage"])
		for _, v := range asSlice(report["not_assessed"]) {
			if cls := str(v); cls != "" {
				bundle.NotAssessed = append(bundle.NotAssessed, cls)
			}
		}
		break
	}
	for _, p := range []string{
		filepath.Join(workspacePath, "report.sarif"),
		filepath.Join(workspacePath, ".shannon", "deliverables", "report.sarif"),
	} {
		raw, readErr := readBounded(p, 0)
		if readErr != nil {
			continue
		}
		sarif, findings, assets, parseErr := ParseSARIF(raw)
		if parseErr != nil {
			bundle.SARIFError = parseErr.Error()
			continue
		}
		bundle.SARIF = sarif
		if len(bundle.Findings) == 0 {
			bundle.Findings = findings
		}
		if len(bundle.Assets) == 0 {
			bundle.Assets = assets
		}
		break
	}
	for _, p := range []string{
		filepath.Join(workspacePath, "Security-Assessment-Report.md"),
		filepath.Join(workspacePath, ".shannon", "deliverables", "comprehensive_security_assessment_report.md"),
	} {
		if raw, err := readBounded(p, 0); err == nil {
			bundle.Markdown = string(raw)
			break
		}
	}
	for _, p := range []string{
		filepath.Join(workspacePath, ".shannon", "deliverables", "recon_deliverable.md"),
		filepath.Join(workspacePath, "recon_deliverable.md"),
	} {
		if raw, err := readBounded(p, 0); err == nil {
			bundle.Assets = append(bundle.Assets, ParseReconMarkdown(task.TargetURL, string(raw))...)
			break
		}
	}
	bundle.Assets = dedupeAssets(bundle.Assets)
	return bundle, nil
}

// Detail returns the full task bundle used by the full-page Orbitscale UI.
func (c *Client) Detail(ctx context.Context, task Task) (Detail, error) {
	workspacePath, err := c.workspacePath(task.Workspace)
	if err != nil {
		return Detail{}, err
	}
	status, err := c.Status(ctx, task)
	if err != nil {
		return Detail{}, err
	}
	artifacts, err := c.Artifacts(task)
	if err != nil {
		return Detail{}, err
	}
	config := c.SafeConfig(task)
	request := map[string]any{
		"name": task.Name, "target_url": task.TargetURL, "repository": task.Repository,
		"description": task.Description, "goal": task.Goal,
		"exploit": config["exploit"], "agentic_sast": config["agentic_sast"],
		"rules": config["rules"], "rules_of_engagement": config["rules_of_engagement"],
		"report": config["report"], "model": task.Model,
		"agent_timeout_hours": task.AgentTimeoutHours, "max_concurrency": task.MaxConcurrency,
		"has_authentication": config["authentication"] != nil,
		"validate_auth":      task.ValidateAuth, "validate_model": task.ValidateModel,
	}
	coverage := artifacts.Coverage
	if len(coverage) == 0 {
		coverage = map[string]any{
			"status": status.Status, "classes": []string{"injection", "xss", "auth", "authz", "ssrf"},
			"not_assessed": artifacts.NotAssessed,
		}
	}
	return Detail{
		Task: task, Status: status, Request: request, Config: config,
		Scope: map[string]any{
			"target_url": task.TargetURL, "repository": task.Repository,
			"rules": config["rules"], "rules_of_engagement": config["rules_of_engagement"],
		},
		Constraints: map[string]any{
			"rules": config["rules"], "rules_of_engagement": config["rules_of_engagement"],
			"approval": "Orbitscale operator approval is required to start or resume this task",
		},
		Credentials: redactMap(config["authentication"]),
		Coverage:    coverage, Intents: status.Runs, Goals: []map[string]any{
			{"objective": firstNonEmpty(task.Goal, "Assess the authorized web application and API target"), "status": status.Status},
		},
		Runs: status.Runs, Assets: artifacts.Assets, Findings: artifacts.Findings,
		Activity: c.readLogTail(workspacePath, 0), Raw: artifacts,
	}, nil
}

// Logs returns the combined workflow tail and a fixed selector for the
// per-agent logs Shannon writes under .shannon/agents. An agent argument must
// match a closed basename charset; traversal and arbitrary files are rejected.
func (c *Client) Logs(task Task, agent string) (map[string]any, error) {
	workspacePath, err := c.workspacePath(task.Workspace)
	if err != nil {
		return nil, err
	}
	agentsDir := filepath.Join(workspacePath, ".shannon", "agents")
	names := []string{}
	if entries, readErr := os.ReadDir(agentsDir); readErr == nil {
		for _, entry := range entries {
			name := strings.TrimSuffix(entry.Name(), ".log")
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".log") ||
				!safeAgentLogName.MatchString(name) {
				continue
			}
			names = append(names, name)
		}
	}
	slices.Sort(names)
	out := map[string]any{
		"workspace": task.Workspace,
		"agents":    names,
		"combined":  c.readLogTail(workspacePath, 0),
	}
	agent = strings.TrimSpace(agent)
	if agent != "" {
		if !safeAgentLogName.MatchString(agent) {
			return nil, errors.New("invalid Shannon agent log name")
		}
		found := false
		for _, name := range names {
			if name == agent {
				found = true
				break
			}
		}
		if !found {
			return nil, fmt.Errorf("shannon agent log %q is unavailable", agent)
		}
		raw, readErr := readTail(filepath.Join(agentsDir, agent+".log"), 0)
		if readErr != nil {
			return nil, readErr
		}
		out["agent"] = agent
		out["agent_log"] = c.sanitizeLog(string(raw))
	}
	return out, nil
}

// ArtifactCatalog lists the canonical deliverables that exist for one task.
func (c *Client) ArtifactCatalog(task Task) []ArtifactFile {
	catalog := make([]ArtifactFile, 0, 4)
	for _, spec := range shannonArtifactSpecs() {
		file := ArtifactFile{
			Name: spec.Name, Filename: spec.Filename, ContentType: spec.ContentType,
		}
		if path, err := c.artifactPath(task, spec); err == nil {
			if info, statErr := os.Stat(path); statErr == nil {
				file.Available = true
				file.Size = int(info.Size())
			}
		}
		catalog = append(catalog, file)
	}
	return catalog
}

// ReadArtifact loads one fixed Shannon deliverable. Paths are selected by
// allow-list and remain confined to the server-side task workspace.
func (c *Client) ReadArtifact(task Task, name string) (ArtifactContent, error) {
	name = strings.ToLower(strings.TrimSpace(name))
	for _, spec := range shannonArtifactSpecs() {
		if spec.Name != name {
			continue
		}
		raw, err := c.readArtifact(task, spec)
		if err != nil {
			return ArtifactContent{}, err
		}
		return ArtifactContent{
			ArtifactFile: ArtifactFile{
				Name: spec.Name, Filename: spec.Filename, ContentType: spec.ContentType,
				Size: len(raw), Available: true,
			},
			Data: raw,
		}, nil
	}
	return ArtifactContent{}, fmt.Errorf("unsupported Shannon artifact %q", name)
}

type shannonArtifactSpec struct {
	Name        string
	Filename    string
	ContentType string
	Paths       []string
	Text        bool
}

func shannonArtifactSpecs() []shannonArtifactSpec {
	return []shannonArtifactSpec{
		{
			Name: "pdf", Filename: "Security-Assessment-Report.pdf",
			ContentType: "application/pdf",
			Paths: []string{
				"Security-Assessment-Report.pdf",
				filepath.Join(".shannon", "deliverables", "Security-Assessment-Report.pdf"),
			},
		},
		{
			Name: "markdown", Filename: "Security-Assessment-Report.md",
			ContentType: "text/markdown; charset=utf-8", Text: true,
			Paths: []string{
				"Security-Assessment-Report.md",
				filepath.Join(".shannon", "deliverables", "comprehensive_security_assessment_report.md"),
				filepath.Join("deliverables", "comprehensive_security_assessment_report.md"),
			},
		},
		{
			Name: "json", Filename: "report.json",
			ContentType: "application/json; charset=utf-8", Text: true,
			Paths: []string{
				filepath.Join(".shannon", "deliverables", "report.json"),
				"report.json",
			},
		},
		{
			Name: "sarif", Filename: "report.sarif",
			ContentType: "application/sarif+json; charset=utf-8", Text: true,
			Paths: []string{
				"report.sarif",
				filepath.Join(".shannon", "deliverables", "report.sarif"),
			},
		},
	}
}

func (c *Client) readArtifact(task Task, spec shannonArtifactSpec) ([]byte, error) {
	workspacePath, err := c.workspacePath(task.Workspace)
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(workspacePath)
	if err != nil {
		return nil, fmt.Errorf("shannon %s artifact is unavailable", spec.Name)
	}
	defer root.Close()
	for _, relative := range spec.Paths {
		f, openErr := root.Open(filepath.Clean(relative))
		if openErr != nil {
			continue
		}
		info, statErr := f.Stat()
		if statErr != nil || !info.Mode().IsRegular() {
			_ = f.Close()
			continue
		}
		raw, readErr := io.ReadAll(io.LimitReader(f, 16<<20))
		_ = f.Close()
		if readErr != nil {
			continue
		}
		if spec.Text {
			return []byte(c.sanitizeText(string(raw))), nil
		}
		return raw, nil
	}
	return nil, fmt.Errorf("shannon %s artifact is unavailable", spec.Name)
}

func (c *Client) artifactPath(task Task, spec shannonArtifactSpec) (string, error) {
	workspacePath, err := c.workspacePath(task.Workspace)
	if err != nil {
		return "", err
	}
	for _, relative := range spec.Paths {
		path := filepath.Join(workspacePath, relative)
		info, statErr := os.Stat(path)
		if statErr != nil || !info.Mode().IsRegular() {
			continue
		}
		return path, nil
	}
	return "", fmt.Errorf("shannon %s artifact is unavailable", spec.Name)
}

// WriteConfig writes Shannon's YAML config atomically with owner-only access.
func (c *Client) WriteConfig(task *Task, req TaskRequest) error {
	if err := validateRequest(req); err != nil {
		return err
	}
	workspacePath, err := c.workspacePath(task.Workspace)
	if err != nil {
		return err
	}
	config := taskConfig(req)
	return c.writeConfigMap(task, workspacePath, config)
}

// UpdateConfig merges mutable launch settings into the existing server-side
// YAML and requires a resume/retry before Shannon reads them.
func (c *Client) UpdateConfig(task *Task, patch TaskRequest) error {
	if target := strings.TrimSpace(patch.TargetURL); target != "" {
		patch.TargetURL = target
		task.TargetURL = target
	} else {
		patch.TargetURL = task.TargetURL
	}
	if repository := strings.TrimSpace(patch.Repository); repository != "" {
		patch.Repository = repository
		task.Repository = repository
	} else {
		patch.Repository = task.Repository
	}
	if strings.TrimSpace(patch.Goal) != "" || strings.TrimSpace(patch.Description) != "" {
		goal := strings.TrimSpace(patch.Goal)
		if goal == "" {
			goal = task.Goal
		}
		description := patch.Description
		if strings.TrimSpace(description) == "" && strings.TrimSpace(patch.Goal) != "" {
			description = task.Description
		}
		patch.Goal = goal
		patch.Description = description
	}
	if err := validateRequest(patch); err != nil {
		return err
	}
	workspacePath, err := c.workspacePath(task.Workspace)
	if err != nil {
		return err
	}
	path := c.configPath(*task)
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var config map[string]any
	if err := yaml.Unmarshal(raw, &config); err != nil {
		return err
	}
	if patch.ClearAuthentication {
		delete(config, "authentication")
	}
	if strings.TrimSpace(patch.Goal) != "" || strings.TrimSpace(patch.Description) != "" {
		description := requestDescription(patch)
		if description != "" {
			config["description"] = description
		} else {
			delete(config, "description")
		}
		task.Goal = strings.TrimSpace(patch.Goal)
		task.Description = strings.TrimSpace(patch.Description)
	}
	if patch.ClearRulesOfEngagement {
		delete(config, "rules_of_engagement")
	} else if strings.TrimSpace(patch.RulesOfEngagement) != "" {
		config["rules_of_engagement"] = strings.TrimSpace(patch.RulesOfEngagement)
	}
	if patch.ClearRules {
		delete(config, "rules")
	} else if patch.Rules.Avoid != nil || patch.Rules.Focus != nil {
		if len(patch.Rules.Avoid) == 0 && len(patch.Rules.Focus) == 0 {
			delete(config, "rules")
		} else {
			config["rules"] = patch.Rules
		}
	}
	if patch.Authentication != nil {
		config["authentication"] = patch.Authentication
	}
	if patch.ClearReport {
		delete(config, "report")
	} else if patch.Report.MinSeverity != "" || patch.Report.MinConfidence != "" ||
		patch.Report.Guidance != "" || patch.Report.SARIF != nil {
		report := asMap(config["report"])
		if patch.Report.MinSeverity != "" {
			report["min_severity"] = patch.Report.MinSeverity
		}
		if patch.Report.MinConfidence != "" {
			report["min_confidence"] = patch.Report.MinConfidence
		}
		if patch.Report.Guidance != "" {
			report["guidance"] = patch.Report.Guidance
		}
		if patch.Report.SARIF != nil {
			report["sarif"] = strconv.FormatBool(*patch.Report.SARIF)
		}
		if len(report) > 0 {
			config["report"] = report
		}
	}
	if patch.Exploit != nil {
		config["exploit"] = strconv.FormatBool(*patch.Exploit)
	}
	if patch.AgenticSAST != nil {
		agentic := asMap(config["agentic_sast"])
		agentic["enabled"] = strconv.FormatBool(*patch.AgenticSAST)
		config["agentic_sast"] = agentic
	}
	if strings.TrimSpace(patch.Model) != "" {
		model, err := c.resolveModel(patch.Model)
		if err != nil {
			return err
		}
		task.Model = model
	}
	if patch.ClearAgentTimeout {
		task.AgentTimeoutHours = 0
	} else if patch.AgentTimeoutHours != 0 {
		if patch.AgentTimeoutHours < 0 {
			return errors.New("agent_timeout_hours cannot be negative")
		}
		task.AgentTimeoutHours = patch.AgentTimeoutHours
	}
	if patch.ClearMaxConcurrency {
		task.MaxConcurrency = 0
	} else if patch.MaxConcurrency != 0 {
		if patch.MaxConcurrency < 0 {
			return errors.New("max_concurrency cannot be negative")
		}
		task.MaxConcurrency = patch.MaxConcurrency
	}
	return c.writeConfigMap(task, workspacePath, config)
}

func (c *Client) writeConfigMap(task *Task, workspacePath string, config map[string]any) error {
	raw, err := yaml.Marshal(config)
	if err != nil {
		return fmt.Errorf("encode Shannon config: %w", err)
	}
	wsRoot, err := os.OpenRoot(workspacePath)
	if err != nil {
		return err
	}
	defer wsRoot.Close()
	tmp := "config.yaml.tmp-" + randomHex(6)
	if err := wsRoot.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	if err := wsRoot.Rename(tmp, "config.yaml"); err != nil {
		_ = wsRoot.Remove(tmp)
		return err
	}
	// Shannon's official image runs as UID/GID 1001. The workspace stays
	// server-side, but the config must be readable by that container user.
	_ = makeWorkerReadableInRoot(wsRoot, "config.yaml")
	task.ConfigFile = filepath.Join(workspacePath, "config.yaml")
	task.WorkspaceDir = workspacePath
	return nil
}

func makeWorkerReadableInRoot(root *os.Root, name string) error {
	if err := root.Chown(name, 1001, 1001); err != nil {
		// Non-root Orbitscale deployments may not be able to chown the host file. In
		// that case the workspace directory remains private to the server and the
		// mounted config is readable to the unprivileged worker only.
		return root.Chmod(name, 0o644)
	}
	return root.Chmod(name, 0o600)
}

// SafeConfig returns the runtime config with every credential value redacted.
func (c *Client) SafeConfig(task Task) map[string]any {
	workspacePath, err := c.workspacePath(task.Workspace)
	if err != nil {
		return map[string]any{}
	}
	root, err := os.OpenRoot(workspacePath)
	if err != nil {
		return map[string]any{}
	}
	defer root.Close()
	f, err := root.Open("config.yaml")
	if err != nil {
		return map[string]any{}
	}
	raw, err := io.ReadAll(io.LimitReader(f, 1<<20))
	_ = f.Close()
	if err != nil {
		return map[string]any{}
	}
	var cfg map[string]any
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		return map[string]any{"error": "config could not be parsed"}
	}
	safe := redactMap(cfg)
	redactHeaderRules(safe)
	return safe
}

func redactHeaderRules(config map[string]any) {
	rules := asMap(config["rules"])
	for _, group := range []string{"avoid", "focus"} {
		items, _ := rules[group].([]any)
		for _, item := range items {
			rule := asMap(item)
			if str(rule["type"]) == "header" && str(rule["value"]) != "" {
				rule["value"] = "[redacted]"
			}
		}
	}
}

func (c *Client) prepareWorkspace(task *Task, repoPath string) error {
	workspacePath, err := c.workspacePath(task.Workspace)
	if err != nil {
		return err
	}
	internal := filepath.Join(workspacePath, ".shannon")
	for _, dir := range []string{
		workspacePath, internal,
		filepath.Join(internal, "deliverables"),
		filepath.Join(internal, "scratchpad"),
		filepath.Join(internal, ".playwright-cli"),
		filepath.Join(internal, ".playwright"),
	} {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return err
		}
		if err := os.Chown(dir, 1001, 1001); err != nil {
			_ = os.Chmod(dir, 0o777)
		} else {
			_ = os.Chmod(dir, 0o750)
		}
	}
	task.WorkspaceDir = workspacePath
	return nil
}

func (c *Client) startWorker(ctx context.Context, task *Task, repoPath, repoContainer string, resume bool) error {
	model, err := c.resolveModel(task.Model)
	if err != nil {
		return err
	}
	task.Model = model
	now := time.Now().UTC()
	suffix := randomHex(4)
	task.TaskQueue = "shannon-" + suffix
	if resume {
		task.WorkflowID = fmt.Sprintf("%s_resume_%d", task.Workspace, now.UnixMilli())
	} else {
		task.WorkflowID = fmt.Sprintf("%s_shannon-%d", task.Workspace, now.UnixMilli())
	}
	containerName := "shannon-worker-" + suffix
	workspacePath, err := c.workspacePath(task.Workspace)
	if err != nil {
		return err
	}
	wsRoot, err := os.OpenRoot(workspacePath)
	if err != nil {
		return err
	}
	defer wsRoot.Close()
	shannonRoot, err := wsRoot.OpenRoot(".shannon")
	if err != nil {
		return err
	}
	defer shannonRoot.Close()
	configPath := filepath.Join(workspacePath, "config.yaml")
	modelsPath := filepath.Join(workspacePath, ".shannon", "models.json")
	if err := c.writeModelsConfigInRoot(shannonRoot, task.Model); err != nil {
		return err
	}
	args := []string{
		"run", "-d", "--name", containerName, "--network", c.cfg.Network,
		"--label", "shannon.workspace=" + task.Workspace,
		"--label", "shannon.task-queue=" + task.TaskQueue,
		"--label", "shannon.workflow-id=" + task.WorkflowID,
		"--add-host", "host.docker.internal:host-gateway",
		"-v", workspacePath + ":/app/workspaces/" + task.Workspace,
		"-v", repoPath + ":" + repoContainer + ":ro",
		"-v", filepath.Join(workspacePath, ".shannon", "deliverables") + ":" + repoContainer + "/.shannon/deliverables",
		"-v", filepath.Join(workspacePath, ".shannon", "scratchpad") + ":" + repoContainer + "/.shannon/scratchpad",
		"-v", filepath.Join(workspacePath, ".shannon", ".playwright-cli") + ":" + repoContainer + "/.shannon/.playwright-cli",
		"-v", filepath.Join(workspacePath, ".shannon", ".playwright") + ":" + repoContainer + "/.playwright",
		"-v", configPath + ":/app/configs/shannon.yaml:ro",
		"-v", modelsPath + ":/app/models.json:ro",
		"-e", "TEMPORAL_ADDRESS=" + c.cfg.TemporalContainer + ":7233",
		"-e", "SHANNON_AI_MODEL=" + task.Model,
	}
	if strings.TrimSpace(c.cfg.APIKey) != "" {
		envPath := filepath.Join(workspacePath, ".shannon", "runtime.env")
		if err := shannonRoot.WriteFile("runtime.env", []byte("SHANNON_AI_API_KEY="+c.cfg.APIKey+"\n"), 0o600); err != nil {
			return err
		}
		args = append(args, "--env-file", envPath)
	}
	if task.AgentTimeoutHours > 0 {
		args = append(args, "-e", fmt.Sprintf("SHANNON_AGENT_TIMEOUT_HOURS=%d", task.AgentTimeoutHours))
	}
	if task.MaxConcurrency > 0 {
		args = append(args, "-e", fmt.Sprintf("SHANNON_MAX_CONCURRENCY=%d", task.MaxConcurrency))
	}
	if proxy := strings.TrimSpace(c.cfg.FrameworkProxy); proxy != "" {
		noProxy := "localhost,127.0.0.1,::1"
		for _, key := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"} {
			args = append(args, "-e", key+"="+proxy)
		}
		args = append(args, "-e", "NO_PROXY="+noProxy, "-e", "no_proxy="+noProxy)
		if ca := strings.TrimSpace(c.cfg.FrameworkProxyCA); ca != "" {
			info, err := os.Stat(ca)
			if err != nil || !info.Mode().IsRegular() {
				if err == nil {
					err = fmt.Errorf("not a regular file")
				}
				return fmt.Errorf("shannon framework proxy CA %s: %w", ca, err)
			}
			containerCA := "/app/.orbitscale-framework-proxy-ca.pem"
			args = append(args, "-v", ca+":"+containerCA+":ro")
			for _, key := range []string{"SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "NODE_EXTRA_CA_CERTS", "GIT_SSL_CAINFO"} {
				args = append(args, "-e", key+"="+containerCA)
			}
		}
	}
	hosts := make([]string, 0, len(c.cfg.HostOverrides))
	for host := range c.cfg.HostOverrides {
		hosts = append(hosts, host)
	}
	slices.Sort(hosts)
	for _, host := range hosts {
		ip := strings.TrimSpace(c.cfg.HostOverrides[host])
		if net.ParseIP(ip) == nil {
			return fmt.Errorf("invalid Shannon host override for %s", host)
		}
		args = append(args, "--add-host", host+":"+ip)
	}
	args = append(args,
		"--shm-size", "2gb", "--security-opt", "seccomp=unconfined",
		c.cfg.Image,
		"node", "apps/worker/dist/temporal/worker.js", task.TargetURL, repoContainer,
		"--task-queue", task.TaskQueue,
		"--workflow-id", task.WorkflowID,
		"--workspace", task.Workspace,
		"--config", "/app/configs/shannon.yaml",
	)
	if task.ValidateAuth {
		args = append(args, "--validate-auth")
	}
	if task.ValidateModel {
		args = append(args, "--validate-model")
	}
	containerID, err := c.runner.Run(ctx, args...)
	if err != nil {
		return err
	}
	task.ContainerID = strings.TrimSpace(containerID)
	task.Status = "running"
	task.UpdatedAt = now
	return nil
}

func (c *Client) resolveRepository(namespace, repo string) (string, string, error) {
	root, err := filepath.Abs(c.cfg.RepoRoot)
	if err != nil {
		return "", "", err
	}
	namespace = strings.ToLower(strings.TrimSpace(namespace))
	if namespace != "" {
		if !safeSourceNamespace.MatchString(namespace) {
			return "", "", errors.New("source namespace is invalid")
		}
		root = filepath.Join(root, namespace)
	}
	repo = strings.TrimSpace(repo)
	if repo == "" {
		repo = "."
	}
	if filepath.IsAbs(repo) || strings.Contains(repo, "..") {
		return "", "", errors.New("repository must be a relative path under the configured repository root")
	}
	full := filepath.Join(root, filepath.Clean(repo))
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", "", errors.New("repository root is unavailable")
	}
	realFull, err := filepath.EvalSymlinks(full)
	if err != nil {
		return "", "", fmt.Errorf("source repository %q is unavailable", repo)
	}
	rel, err := filepath.Rel(realRoot, realFull)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", "", errors.New("repository escapes the configured root")
	}
	info, err := os.Stat(realFull)
	if err != nil || !info.IsDir() {
		return "", "", errors.New("repository is not a directory")
	}
	hasSource := false
	_ = filepath.WalkDir(realFull, func(path string, d os.DirEntry, err error) error {
		if err != nil || hasSource {
			return nil
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == "node_modules" || name == "vendor" || name == ".next" || name == "dist" {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type().IsRegular() && looksLikeSourceFile(d.Name()) {
			hasSource = true
		}
		return nil
	})
	if !hasSource {
		return "", "", errors.New("source repository is empty; Shannon requires the target source code")
	}
	return realFull, "/repos/" + filepath.Base(realFull), nil
}

func looksLikeSourceFile(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	switch lower {
	case "package.json", "go.mod", "go.sum", "cargo.toml", "cargo.lock", "pom.xml",
		"build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts",
		"composer.json", "gemfile", "gemfile.lock", "requirements.txt", "pyproject.toml",
		"setup.py", "setup.cfg", "mix.exs", "deno.json", "bun.lock", "bun.lockb",
		"dockerfile", "makefile":
		return true
	}
	extension := strings.ToLower(filepath.Ext(lower))
	switch extension {
	case ".go", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".vue", ".svelte",
		".py", ".rb", ".java", ".kt", ".kts", ".cs", ".fs", ".php", ".rs", ".c", ".h",
		".cc", ".cpp", ".cxx", ".hpp", ".swift", ".scala", ".clj", ".ex", ".exs",
		".erl", ".hrl", ".dart", ".lua", ".pl", ".pm", ".r", ".sql", ".sh", ".bash",
		".zsh", ".html", ".htm", ".css", ".scss", ".sass", ".less":
		return true
	default:
		return false
	}
}

func (c *Client) workspacePath(name string) (string, error) {
	if !safeWorkspaceName.MatchString(name) {
		return "", errors.New("invalid Shannon workspace name")
	}
	root, err := filepath.Abs(c.cfg.WorkspaceRoot)
	if err != nil {
		return "", err
	}
	path := filepath.Join(root, name)
	if rel, err := filepath.Rel(root, path); err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", errors.New("invalid Shannon workspace path")
	}
	return path, nil
}

func (c *Client) configPath(task Task) string {
	path, _ := c.workspacePath(task.Workspace)
	return filepath.Join(path, "config.yaml")
}

func removeStartupError(workspacePath string) error {
	err := os.Remove(filepath.Join(workspacePath, ".shannon", startupErrorFilename))
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("clear stale Shannon startup error: %w", err)
	}
	return nil
}

func validateRequest(req TaskRequest) error {
	u, err := url.Parse(strings.TrimSpace(req.TargetURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return errors.New("target_url must be an absolute http or https URL")
	}
	if u.User != nil {
		return errors.New("target_url must not contain embedded credentials")
	}
	description := requestDescription(req)
	if runeLen(description) > maxDescriptionChars {
		return fmt.Errorf("goal and environment description must total at most %d characters because Shannon uses one launch description", maxDescriptionChars)
	}
	if runeLen(req.RulesOfEngagement) > maxRulesChars {
		return fmt.Errorf("rules_of_engagement must be at most %d characters", maxRulesChars)
	}
	if runeLen(req.Report.Guidance) > maxReportGuidance {
		return fmt.Errorf("report.guidance must be at most %d characters", maxReportGuidance)
	}
	if req.ValidateAuth && req.ValidateModel {
		return errors.New("validate_auth and validate_model cannot be combined; run one validation at a time")
	}
	if req.ValidateAuth && req.Authentication == nil {
		return errors.New("validate_auth requires an authentication block in the task config")
	}
	if req.AgentTimeoutHours != 0 && (req.AgentTimeoutHours < 1 || req.AgentTimeoutHours > 12) {
		return errors.New("agent_timeout_hours must be 0 (Shannon native default) or between 1 and 12")
	}
	if req.MaxConcurrency != 0 && (req.MaxConcurrency < 1 || req.MaxConcurrency > 6) {
		return errors.New("max_concurrency must be 0 (Shannon native default) or between 1 and 6")
	}
	if err := validateReport(req.Report); err != nil {
		return err
	}
	if len(req.Rules.Avoid) > 50 || len(req.Rules.Focus) > 50 {
		return errors.New("shannon supports at most 50 avoid rules and 50 focus rules")
	}
	for _, rule := range append(append([]Rule{}, req.Rules.Avoid...), req.Rules.Focus...) {
		switch rule.Type {
		case "url_path", "subdomain", "domain", "method", "header", "parameter", "code_path":
		default:
			return fmt.Errorf("unsupported Shannon rule type %q", rule.Type)
		}
		if strings.TrimSpace(rule.Value) == "" {
			return errors.New("shannon rule value is required")
		}
		if runeLen(rule.Value) > maxRuleValue {
			return fmt.Errorf("shannon rule value must be at most %d characters", maxRuleValue)
		}
		if runeLen(rule.Description) > maxRuleDescription {
			return fmt.Errorf("shannon rule description must be at most %d characters", maxRuleDescription)
		}
	}
	if err := validateAuthentication(req.Authentication); err != nil {
		return err
	}
	return nil
}

func validateReport(report ReportOptions) error {
	if report.MinSeverity != "" {
		switch report.MinSeverity {
		case "low", "medium", "high", "critical":
		default:
			return errors.New("report.min_severity must be low, medium, high, or critical")
		}
	}
	if report.MinConfidence != "" {
		switch report.MinConfidence {
		case "low", "medium", "high":
		default:
			return errors.New("report.min_confidence must be low, medium, or high")
		}
	}
	return nil
}

func validateAuthentication(auth *Authentication) error {
	if auth == nil {
		return nil
	}
	switch auth.LoginType {
	case "form", "sso", "api", "basic":
	default:
		return errors.New("authentication.login_type must be form, sso, api, or basic")
	}
	loginURL, err := url.Parse(strings.TrimSpace(auth.LoginURL))
	if err != nil || (loginURL.Scheme != "http" && loginURL.Scheme != "https") || loginURL.Hostname() == "" {
		return errors.New("authentication.login_url must be an absolute http or https URL")
	}
	if loginURL.User != nil {
		return errors.New("authentication.login_url must not contain embedded credentials")
	}
	credentials := auth.Credentials
	if strings.TrimSpace(credentials.Username) == "" {
		return errors.New("authentication.credentials.username is required")
	}
	if runeLen(credentials.Username) > maxCredentialChars || runeLen(credentials.Password) > maxCredentialChars {
		return fmt.Errorf("authentication username and password must be at most %d characters", maxCredentialChars)
	}
	if credentials.TOTP != "" && !validTOTPSecret(credentials.TOTP) {
		return errors.New("authentication.credentials.totp_secret must be a Base32 secret")
	}
	if credentials.EmailLogin != nil {
		email := credentials.EmailLogin
		if !strings.Contains(strings.TrimSpace(email.Address), "@") || strings.TrimSpace(email.Password) == "" {
			return errors.New("authentication mailbox credentials require an address and password")
		}
		if runeLen(email.Address) > maxCredentialChars || runeLen(email.Password) > maxCredentialChars {
			return fmt.Errorf("authentication mailbox credentials must be at most %d characters", maxCredentialChars)
		}
		if email.TOTP != "" && !validTOTPSecret(email.TOTP) {
			return errors.New("authentication mailbox totp_secret must be a Base32 secret")
		}
	}
	if len(auth.LoginFlow) > maxLoginFlowSteps {
		return fmt.Errorf("authentication.login_flow supports at most %d steps", maxLoginFlowSteps)
	}
	for _, step := range auth.LoginFlow {
		if strings.TrimSpace(step) == "" {
			return errors.New("authentication.login_flow steps cannot be empty")
		}
		if runeLen(step) > maxLoginFlowStep {
			return fmt.Errorf("authentication.login_flow steps must be at most %d characters", maxLoginFlowStep)
		}
	}
	if auth.SuccessCondition == nil {
		return errors.New("authentication.success_condition is required")
	}
	switch auth.SuccessCondition.Type {
	case "url_contains", "element_present", "url_equals_exactly", "text_contains":
	default:
		return errors.New("authentication.success_condition.type is unsupported")
	}
	if strings.TrimSpace(auth.SuccessCondition.Value) == "" || runeLen(auth.SuccessCondition.Value) > maxLoginFlowStep {
		return fmt.Errorf("authentication.success_condition.value must be between 1 and %d characters", maxLoginFlowStep)
	}
	return nil
}

func validTOTPSecret(value string) bool {
	matched, _ := regexp.MatchString(`^[A-Za-z2-7]+=*$`, strings.TrimSpace(value))
	return matched
}

func requestDescription(req TaskRequest) string {
	goal := strings.TrimSpace(req.Goal)
	description := strings.TrimSpace(req.Description)
	switch {
	case goal != "" && description != "":
		return goal + "\n\nEnvironment: " + description
	case goal != "":
		return goal
	default:
		return description
	}
}

func runeLen(value string) int {
	return len([]rune(strings.TrimSpace(value)))
}

func taskConfig(req TaskRequest) map[string]any {
	exploit := true
	if req.Exploit != nil {
		exploit = *req.Exploit
	}
	agentic := false
	if req.AgenticSAST != nil {
		agentic = *req.AgenticSAST
	}
	cfg := map[string]any{
		"exploit":      strconv.FormatBool(exploit),
		"agentic_sast": map[string]any{"enabled": strconv.FormatBool(agentic)},
	}
	if description := requestDescription(req); description != "" {
		cfg["description"] = description
	}
	if rulesOfEngagement := strings.TrimSpace(req.RulesOfEngagement); rulesOfEngagement != "" {
		cfg["rules_of_engagement"] = rulesOfEngagement
	}
	if len(req.Rules.Avoid) > 0 || len(req.Rules.Focus) > 0 {
		cfg["rules"] = req.Rules
	}
	if req.Authentication != nil {
		cfg["authentication"] = req.Authentication
	}
	report := map[string]any{}
	if req.Report.MinSeverity != "" {
		report["min_severity"] = req.Report.MinSeverity
	}
	if req.Report.MinConfidence != "" {
		report["min_confidence"] = req.Report.MinConfidence
	}
	if req.Report.Guidance != "" {
		report["guidance"] = req.Report.Guidance
	}
	if req.Report.SARIF != nil {
		report["sarif"] = strconv.FormatBool(*req.Report.SARIF)
	}
	if len(report) > 0 {
		cfg["report"] = report
	}
	return cfg
}

func applySessionStatus(out *Status, session map[string]any) {
	s := asMap(session["session"])
	metrics := asMap(session["metrics"])
	status := strings.ToLower(str(s["status"]))
	switch status {
	case "in-progress", "running":
		out.Status, out.Running = "running", true
	case "completed", "partial", "failed", "cancelled":
		out.Status = status
	}
	out.ElapsedMS = numberInt64(metrics["total_duration_ms"])
	if out.ElapsedMS <= 0 {
		out.ElapsedMS = numberInt64(metrics["total_agent_duration_ms"]) +
			numberInt64(metrics["total_operational_duration_ms"])
	}
	out.TotalCostUSD = numberFloat(metrics["total_cost_usd"])
	out.TotalTurns = int(numberInt64(metrics["total_turns"]))
	out.Usage = sessionTokenUsage(metrics)
	if v, ok := metrics["usage_accounting_complete"].(bool); ok {
		out.UsageComplete = new(v)
	}
	if created := parseTime(str(s["createdAt"])); created != nil {
		out.StartedAt = created
	}
	if completed := parseTime(str(s["completedAt"])); completed != nil {
		out.EndedAt = completed
	}
	out.Runs = sessionRuns(metrics)
	if !isTerminalStatus(out.Status) {
		for _, run := range out.Runs {
			if run.Status == "running" {
				out.Running = true
			}
		}
	}
}

func sessionRuns(metrics map[string]any) []AgentRun {
	phases := asMap(metrics["phases"])
	agents := asMap(metrics["agents"])
	rows := make([]AgentRun, 0, len(phases)+len(agents))
	seen := map[string]bool{}
	add := func(prefix string, values map[string]any) {
		keys := make([]string, 0, len(values))
		for k := range values {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, key := range keys {
			if seen[key] {
				continue
			}
			seen[key] = true
			m := asMap(values[key])
			inputTokens := numberInt64(m["total_input_tokens"])
			outputTokens := numberInt64(m["total_output_tokens"])
			cacheReadTokens := numberInt64(m["total_cache_read_tokens"])
			cacheWriteTokens := numberInt64(m["total_cache_write_tokens"])
			rows = append(rows, AgentRun{
				Key: key, Label: firstNonEmpty(str(m["label"]), key), Phase: prefix,
				Status:     normalizeRunStatus(firstNonEmpty(str(m["status"]), "completed")),
				DurationMS: numberInt64(m["duration_ms"]), CostUSD: numberFloat(m["cost_usd"]),
				Turns: int(numberInt64(m["turns"])), Error: str(m["error"]),
				InputTokens: inputTokens, OutputTokens: outputTokens,
				CacheReadTokens: cacheReadTokens, CacheWriteTokens: cacheWriteTokens,
				TotalTokens: inputTokens + outputTokens + cacheReadTokens + cacheWriteTokens,
			})
		}
	}
	add("phase", phases)
	add("agent", agents)
	return rows
}

func normalizeRunStatus(status string) string {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "success", "succeeded", "done":
		return "completed"
	case "failure", "error":
		return "failed"
	case "in-progress", "in_progress":
		return "running"
	default:
		return strings.ToLower(strings.TrimSpace(status))
	}
}

func sessionTokenUsage(metrics map[string]any) TokenUsage {
	usage := TokenUsage{
		Turns:   int(numberInt64(metrics["total_turns"])),
		CostUSD: numberFloat(metrics["total_cost_usd"]),
	}
	add := func(m map[string]any) {
		usage.InputTokens += numberInt64(m["total_input_tokens"])
		usage.OutputTokens += numberInt64(m["total_output_tokens"])
		usage.CacheReadTokens += numberInt64(m["total_cache_read_tokens"])
		usage.CacheWriteTokens += numberInt64(m["total_cache_write_tokens"])
		if model := str(m["model"]); model != "" {
			usage.Model = model
		}
		for _, attemptValue := range asSlice(m["attempts"]) {
			if model := str(asMap(attemptValue)["model"]); model != "" {
				usage.Model = model
			}
		}
	}
	for _, value := range asMap(metrics["agents"]) {
		add(asMap(value))
	}
	for _, runValue := range asMap(metrics["operational"]) {
		for _, value := range asMap(runValue) {
			add(asMap(value))
		}
	}
	usage.TotalTokens = usage.InputTokens + usage.OutputTokens + usage.CacheReadTokens + usage.CacheWriteTokens
	return usage
}

func applyTemporalStatus(out *Status, description string) {
	for _, line := range strings.Split(description, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "Status":
			out.TemporalStatus = fields[1]
			switch fields[1] {
			case "RUNNING", "PAUSED":
				out.Status, out.Running = "running", true
			case "COMPLETED":
				if !isTerminalStatus(out.Status) {
					out.Status = "completed"
				}
			case "FAILED", "TIMED_OUT":
				out.Status = strings.ToLower(fields[1])
			case "CANCELLED", "CANCELED":
				out.Status = "cancelled"
			case "TERMINATED":
				out.Status = "stopped"
			}
		}
	}
	if idx := strings.Index(description, "Message: "); idx >= 0 {
		msg := description[idx+len("Message: "):]
		if end := strings.Index(msg, "\n"); end >= 0 {
			msg = msg[:end]
		}
		out.FailureMessage = strings.TrimSpace(msg)
	}
}

func applyTemporalListStatus(out *Status, output string) bool {
	found := false
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "RUNNING", "Running", "PAUSED", "Paused":
			out.Status, out.Running, out.TemporalStatus = "running", true, strings.ToUpper(fields[0])
			found = true
		case "COMPLETED", "Completed":
			if !isTerminalStatus(out.Status) {
				out.Status = "completed"
			}
			out.TemporalStatus, out.Running = "COMPLETED", false
			found = true
		case "FAILED", "Failed", "TIMED_OUT", "TimedOut":
			out.Status, out.TemporalStatus, out.Running = "failed", strings.ToUpper(fields[0]), false
			found = true
		case "CANCELLED", "Cancelled", "CANCELED", "Canceled":
			out.Status, out.TemporalStatus, out.Running = "cancelled", "CANCELLED", false
			found = true
		case "TERMINATED", "Terminated":
			out.Status, out.TemporalStatus, out.Running = "stopped", "TERMINATED", false
			found = true
		}
	}
	return found
}

func inferPhase(log string) string {
	for _, line := range reverseLines(log) {
		if idx := strings.Index(line, "Phase:"); idx >= 0 {
			item := strings.TrimSpace(line[idx+len("Phase:"):])
			if pipe := strings.Index(item, "|"); pipe >= 0 {
				item = strings.TrimSpace(item[:pipe])
			}
			if item != "" && item != "none" {
				return item
			}
		}
		if idx := strings.Index(line, "[PHASE] Starting:"); idx >= 0 {
			if item := strings.TrimSpace(line[idx+len("[PHASE] Starting:"):]); item != "" {
				return item
			}
		}
		if strings.Contains(line, "Running preflight") {
			return "preflight"
		}
	}
	return ""
}

func (c *Client) readLogTail(workspacePath string, max int64) string {
	for _, name := range []string{
		filepath.Join(workspacePath, ".shannon", "workflow.log"),
		filepath.Join(workspacePath, "workflow.log"),
	} {
		raw, err := readTail(name, max)
		if err == nil {
			return c.sanitizeLog(string(raw))
		}
	}
	if c != nil {
		return ""
	}
	return ""
}

var (
	shannonSecretPrefixRE = regexp.MustCompile(`\b(?:oc_sk|inf)_[A-Za-z0-9_-]+`)
	shannonSecretKVRE     = regexp.MustCompile(`(?i)(SHANNON_AI_API_KEY|OPENCODE_API_KEY|password|totp_secret)\s*[:=]\s*\S+`)
	shannonAuthRE         = regexp.MustCompile(`(?i)(authorization\s*[:=]\s*)(?:bearer\s+)?\S+`)
	shannonCookieRE       = regexp.MustCompile(`(?i)((?:set-)?cookie\s*[:=]\s*)[^\r\n]+`)
	shannonTokenKVRE      = regexp.MustCompile(`(?i)((?:api[_-]?key|access[_-]?token|refresh[_-]?token)\s*[:=]\s*)\S+`)
	shannonRepoPathRE     = regexp.MustCompile(`/repos/[A-Za-z0-9._-]+`)
	shannonWorkspaceRE    = regexp.MustCompile(`/app/workspaces/[A-Za-z0-9._-]+`)
	shannonConfigRE       = regexp.MustCompile(`/app/configs/[A-Za-z0-9._-]+`)
)

const defaultShannonReadMax int64 = 4 << 20

func (c *Client) sanitizeLog(value string) string {
	value = c.sanitizeText(value)
	return shannonSecretPrefixRE.ReplaceAllString(value, "[redacted]")
}

// sanitizeText removes backend addresses, server paths, and known credential
// shapes from values that may be stored in last_error or returned to the UI.
func (c *Client) sanitizeText(value string) string {
	replacements := []string{
		"shannon-temporal:7233", "[framework-runtime]",
		"127.0.0.1:7233", "[framework-runtime]",
		"localhost:7233", "[framework-runtime]",
		"http://127.0.0.1:8233", "[framework-admin]",
		"http://localhost:8233", "[framework-admin]",
	}
	if c != nil {
		if base := strings.TrimRight(strings.TrimSpace(c.cfg.BaseURL), "/"); base != "" {
			replacements = append(replacements, base, "[model-gateway]")
			if u, err := url.Parse(base); err == nil && u.Hostname() != "" {
				replacements = append(replacements, u.Hostname(), "[model-gateway]")
			}
		}
		if root, err := filepath.Abs(c.cfg.WorkspaceRoot); err == nil && root != "" {
			replacements = append(replacements, root, "[workspace-root]")
		}
		if root, err := filepath.Abs(c.cfg.RepoRoot); err == nil && root != "" {
			replacements = append(replacements, root, "[repository-root]")
		}
	}
	value = strings.NewReplacer(replacements...).Replace(value)
	value = shannonSecretKVRE.ReplaceAllString(value, "$1=[redacted]")
	value = shannonAuthRE.ReplaceAllString(value, "$1[redacted]")
	value = shannonCookieRE.ReplaceAllString(value, "$1[redacted]")
	value = shannonTokenKVRE.ReplaceAllString(value, "$1[redacted]")
	value = shannonRepoPathRE.ReplaceAllString(value, "[repository]")
	value = shannonWorkspaceRE.ReplaceAllString(value, "[workspace]")
	value = shannonConfigRE.ReplaceAllString(value, "[config]")
	return value
}

// Sanitize removes backend addresses, workspace paths, and credential-shaped
// values from text before it is exported or displayed outside the workspace.
func (c *Client) Sanitize(value string) string {
	if c == nil {
		return value
	}
	return c.sanitizeText(value)
}

// PublicError returns a bounded, credential-free error string suitable for the
// control plane and HTTP responses.
func (c *Client) PublicError(err error) string {
	if err == nil {
		return ""
	}
	value := c.sanitizeText(err.Error())
	if len(value) > 600 {
		value = value[:600]
	}
	return value
}

func readTail(path string, max int64) ([]byte, error) {
	if max <= 0 {
		max = defaultShannonReadMax
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	offset := info.Size() - max
	if offset < 0 {
		offset = 0
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return nil, err
	}
	return io.ReadAll(io.LimitReader(f, max))
}

func readBounded(path string, max int64) ([]byte, error) {
	if max <= 0 {
		max = defaultShannonReadMax
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, max+1))
}

func readJSONMap(path string) (map[string]any, error) {
	raw, err := readBounded(path, 0)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func redactMap(v any) map[string]any {
	m := asMap(v)
	if len(m) == 0 {
		return map[string]any{}
	}
	out := make(map[string]any, len(m))
	for key, value := range m {
		lower := strings.ToLower(key)
		if strings.Contains(lower, "password") || strings.Contains(lower, "secret") ||
			strings.Contains(lower, "token") || strings.Contains(lower, "api_key") ||
			lower == "key" || lower == "totp" {
			if value != nil && str(value) != "" {
				out[key] = "[redacted]"
			} else {
				out[key] = ""
			}
			continue
		}
		out[key] = redactValue(value)
	}
	return out
}

func redactValue(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		return redactMap(typed)
	case []any:
		out := make([]any, 0, len(typed))
		for _, item := range typed {
			out = append(out, redactValue(item))
		}
		return out
	default:
		return value
	}
}

func reverseLines(value string) []string {
	lines := strings.Split(value, "\n")
	for i, j := 0, len(lines)-1; i < j; i, j = i+1, j-1 {
		lines[i], lines[j] = lines[j], lines[i]
	}
	return lines
}

func newWorkspaceName(name string) string {
	slug := strings.ToLower(strings.TrimSpace(name))
	slug = regexp.MustCompile(`[^a-z0-9]+`).ReplaceAllString(slug, "-")
	slug = strings.Trim(slug, "-")
	if slug == "" {
		slug = "task"
	}
	if len(slug) > 42 {
		slug = slug[:42]
	}
	return fmt.Sprintf("orbitscale-%s-%s", slug, randomHex(4))
}

func randomHex(n int) string {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 36)
	}
	return hex.EncodeToString(buf)
}

func parseTime(v string) *time.Time {
	if strings.TrimSpace(v) == "" {
		return nil
	}
	if t, err := time.Parse(time.RFC3339Nano, v); err == nil {
		return &t
	}
	return nil
}

func numberInt64(v any) int64 {
	switch n := v.(type) {
	case float64:
		return int64(n)
	case json.Number:
		i, _ := n.Int64()
		return i
	case int:
		return int64(n)
	case int64:
		return n
	}
	return 0
}

func numberFloat(v any) float64 {
	switch n := v.(type) {
	case float64:
		return n
	case json.Number:
		f, _ := n.Float64()
		return f
	case int:
		return float64(n)
	case int64:
		return float64(n)
	}
	return 0
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

// HostAllowed verifies a task URL stays on the owning Orbitscale scope.
func HostAllowed(scopeDomain, rawURL string) bool {
	scopeHost := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(scopeDomain), "."))
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return false
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	return host == scopeHost || strings.HasSuffix(host, "."+scopeHost)
}

// ResolveIP resolves a URL host for projection into Orbitscale inventory.
func ResolveIP(ctx context.Context, rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	host := u.Hostname()
	if ip := net.ParseIP(host); ip != nil {
		return ip.String()
	}
	lctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupHost(lctx, host)
	if err != nil || len(ips) == 0 {
		return ""
	}
	return ips[0]
}

// MarshalConfigForTest exposes the exact YAML representation to tests.
func MarshalConfigForTest(req TaskRequest) ([]byte, error) {
	return yaml.Marshal(taskConfig(req))
}

// ConfigPath is useful to callers that need to remove a workspace safely.
func (c *Client) ConfigPath(task Task) string { return c.configPath(task) }
