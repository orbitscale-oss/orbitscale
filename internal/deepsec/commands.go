package deepsec

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// CommandOptions is the complete DeepSec CLI flag surface. Every flag from
// `deepsec <command> --help` (2.3.16) is represented here; ExtraArgs can carry
// additional argv tokens for future upstream flags.
type CommandOptions struct {
	ProjectID            string   `json:"project_id,omitempty"`
	ProjectIDs           []string `json:"project_ids,omitempty"`
	Root                 string   `json:"root,omitempty"`
	TargetRoot           string   `json:"target_root,omitempty"`
	Matchers             string   `json:"matchers,omitempty"`
	RunID                string   `json:"run_id,omitempty"`
	Agent                string   `json:"agent,omitempty"`
	Model                string   `json:"model,omitempty"`
	ModelProfile         string   `json:"model_profile,omitempty"`
	ThinkingLevel        string   `json:"thinking_level,omitempty"`
	ModelAuth            string   `json:"model_auth,omitempty"`
	AIProvider           string   `json:"ai_provider,omitempty"`
	AIAPIKeyEnv          string   `json:"ai_api_key_env,omitempty"`
	AIBaseURL            string   `json:"ai_base_url,omitempty"`
	AICredentialHeader   string   `json:"ai_credential_header,omitempty"`
	AIHeader             []string `json:"ai_header,omitempty"`
	CyberAccessProgram   string   `json:"cyber_access_program,omitempty"`
	Reinvestigate        *int     `json:"reinvestigate,omitempty"`
	ReinvestigateAll     bool     `json:"reinvestigate_all,omitempty"`
	Force                bool     `json:"force,omitempty"`
	Plan                 bool     `json:"plan,omitempty"`
	ScaffoldOnly         bool     `json:"scaffold_only,omitempty"`
	SkipInstall          bool     `json:"skip_install,omitempty"`
	PackageManager       string   `json:"package_manager,omitempty"`
	Headless             bool     `json:"headless,omitempty"`
	NonInteractive       bool     `json:"non_interactive,omitempty"`
	Yes                  bool     `json:"yes,omitempty"`
	VercelTeamID         string   `json:"vercel_team_id,omitempty"`
	VercelProjectID      string   `json:"vercel_project_id,omitempty"`
	VercelProjectName    string   `json:"vercel_project_name,omitempty"`
	Concurrency          int      `json:"concurrency,omitempty"`
	Through              string   `json:"through,omitempty"`
	MaxCostUSD           float64  `json:"max_cost_usd,omitempty"`
	MaxDuration          string   `json:"max_duration,omitempty"`
	NoTUI                bool     `json:"no_tui,omitempty"`
	Output               string   `json:"output,omitempty"`
	MaxTurns             int      `json:"max_turns,omitempty"`
	Limit                int      `json:"limit,omitempty"`
	Filter               string   `json:"filter,omitempty"`
	BatchSize            int      `json:"batch_size,omitempty"`
	Manifest             string   `json:"manifest,omitempty"`
	OnlySlugs            string   `json:"only_slugs,omitempty"`
	SkipSlugs            string   `json:"skip_slugs,omitempty"`
	Diff                 string   `json:"diff,omitempty"`
	DiffStaged           bool     `json:"diff_staged,omitempty"`
	DiffWorking          bool     `json:"diff_working,omitempty"`
	Files                string   `json:"files,omitempty"`
	FilesFrom            string   `json:"files_from,omitempty"`
	NoIgnore             bool     `json:"no_ignore,omitempty"`
	CommentOut           string   `json:"comment_out,omitempty"`
	MinSeverity          string   `json:"min_severity,omitempty"`
	Severity             string   `json:"severity,omitempty"`
	Format               string   `json:"format,omitempty"`
	OnlySeverity         string   `json:"only_severity,omitempty"`
	DiscoveredToday      bool     `json:"discovered_today,omitempty"`
	Since                string   `json:"since,omitempty"`
	OnlyTruePositive     bool     `json:"only_true_positive,omitempty"`
	IncludeResolved      bool     `json:"include_resolved,omitempty"`
	ExcludeFalsePositive bool     `json:"exclude_false_positive,omitempty"`
	RequireOwner         bool     `json:"require_owner,omitempty"`
	OnlyAgent            string   `json:"only_agent,omitempty"`
	OnlyMarker           int      `json:"only_marker,omitempty"`
	Out                  string   `json:"out,omitempty"`
	Status               bool     `json:"status,omitempty"`
	Sandboxes            int      `json:"sandboxes,omitempty"`
	VCPUs                int      `json:"vcpus,omitempty"`
	Detach               bool     `json:"detach,omitempty"`
	SnapshotID           string   `json:"snapshot_id,omitempty"`
	SaveSnapshot         bool     `json:"save_snapshot,omitempty"`
	KeepAlive            bool     `json:"keep_alive,omitempty"`
	TimeoutMS            int      `json:"timeout_ms,omitempty"`
	ExtraArgs            []string `json:"args,omitempty"`
}

// RunRequest describes one DeepSec CLI invocation inside a task workspace.
type RunRequest struct {
	TaskID         string         `json:"task_id"`
	Workspace      string         `json:"workspace"`
	RepoPath       string         `json:"repo_path,omitempty"`
	ProjectID      string         `json:"project_id,omitempty"`
	Command        string         `json:"command,omitempty"`
	Subcommand     string         `json:"subcommand,omitempty"`
	Options        CommandOptions `json:"options,omitempty"`
	TimeoutSeconds int            `json:"timeout_seconds,omitempty"`
	LogName        string         `json:"log_name,omitempty"`
}

// CommandRecord is one historical CLI invocation persisted in task metadata.
type CommandRecord struct {
	Command     string   `json:"command"`
	Subcommand  string   `json:"subcommand,omitempty"`
	Args        []string `json:"args,omitempty"`
	StartedAt   string   `json:"started_at,omitempty"`
	CompletedAt string   `json:"completed_at,omitempty"`
	Status      string   `json:"status,omitempty"`
	Log         string   `json:"log,omitempty"`
}

// TaskMeta is persisted in the workspace so resume/retry keeps launch options.
type TaskMeta struct {
	TaskID         string          `json:"task_id"`
	OrgID          string          `json:"org_id,omitempty"`
	Name           string          `json:"name,omitempty"`
	Repository     string          `json:"repository,omitempty"`
	RepoPath       string          `json:"repo_path,omitempty"`
	Goal           string          `json:"goal,omitempty"`
	Command        string          `json:"command"`
	Subcommand     string          `json:"subcommand,omitempty"`
	Options        CommandOptions  `json:"options"`
	TimeoutSeconds int             `json:"timeout_seconds,omitempty"`
	CreatedAt      string          `json:"created_at,omitempty"`
	UpdatedAt      string          `json:"updated_at,omitempty"`
	History        []CommandRecord `json:"history,omitempty"`
}

// Artifact is one report/export/output file produced in a task workspace.
type Artifact struct {
	Name        string `json:"name"`
	Path        string `json:"path"`
	Kind        string `json:"kind"`
	ContentType string `json:"content_type,omitempty"`
	Size        int64  `json:"size"`
	ModifiedAt  string `json:"modified_at,omitempty"`
}

// ConsoleLog is one raw CLI log file in a task workspace.
type ConsoleLog struct {
	Name       string `json:"name"`
	Path       string `json:"path"`
	Size       int64  `json:"size"`
	ModifiedAt string `json:"modified_at,omitempty"`
	Content    string `json:"content,omitempty"`
}

var deepsecCommands = []string{
	"init", "setup", "init-project", "scan", "process", "report",
	"revalidate", "enrich", "triage", "status", "export", "metrics",
	"sandbox", "sandbox-all",
}

// Commands returns the supported DeepSec CLI command names.
func Commands() []string { return append([]string(nil), deepsecCommands...) }

func canonicalCommand(command string) (string, bool) {
	for _, candidate := range deepsecCommands {
		if command == candidate {
			return candidate, true
		}
	}
	return "", false
}

func validCommand(command string) bool {
	_, ok := canonicalCommand(command)
	return ok
}

// BuildArgs translates a RunRequest into the exact CLI argv (excluding binary).
func BuildArgs(req RunRequest) ([]string, error) {
	command := strings.ToLower(strings.TrimSpace(req.Command))
	if command == "" {
		command = "init"
	}
	if !validCommand(command) {
		return nil, fmt.Errorf("unsupported deepsec command %q", command)
	}
	if strings.TrimSpace(req.Workspace) == "" {
		return nil, errors.New("DeepSec workspace is required")
	}
	opts := req.Options
	projectID := strings.TrimSpace(req.ProjectID)
	if projectID == "" {
		projectID = strings.TrimSpace(opts.ProjectID)
	}
	if projectID == "" {
		projectID = strings.TrimSpace(req.TaskID)
	}
	if command == "sandbox" || command == "sandbox-all" {
		return buildSandboxArgs(req, command, projectID)
	}
	args := buildCommandArgs(command, opts, req, projectID)
	if len(opts.ExtraArgs) > 0 {
		args = append(args, opts.ExtraArgs...)
	}
	return args, nil
}

func buildCommandArgs(command string, opts CommandOptions, req RunRequest, projectID string) []string {
	args := []string{command}
	add := func(flag, value string) {
		if strings.TrimSpace(value) != "" {
			args = append(args, flag, value)
		}
	}
	addBool := func(flag string, enabled bool) {
		if enabled {
			args = append(args, flag)
		}
	}
	addInt := func(flag string, value int) {
		if value > 0 {
			args = append(args, flag, strconv.Itoa(value))
		}
	}
	addFloat := func(flag string, value float64) {
		if value > 0 {
			args = append(args, flag, strconv.FormatFloat(value, 'f', -1, 64))
		}
	}
	commonSetup := func(includeProject, includeRoot bool) {
		if includeProject {
			add("--project-id", projectID)
		}
		if includeRoot {
			add("--root", firstNonEmpty(opts.Root, req.RepoPath))
		}
		addBool("--skip-install", opts.SkipInstall)
		add("--package-manager", opts.PackageManager)
		add("--agent", opts.Agent)
		add("--model", opts.Model)
		add("--model-profile", opts.ModelProfile)
		add("--thinking-level", opts.ThinkingLevel)
		add("--model-auth", opts.ModelAuth)
		add("--ai-provider", opts.AIProvider)
		add("--ai-api-key-env", opts.AIAPIKeyEnv)
		add("--ai-base-url", opts.AIBaseURL)
		add("--ai-credential-header", opts.AICredentialHeader)
		addBool("--headless", opts.Headless)
		addBool("--non-interactive", opts.NonInteractive)
		addBool("--yes", opts.Yes)
		add("--vercel-team-id", opts.VercelTeamID)
		add("--vercel-project-id", opts.VercelProjectID)
		add("--vercel-project-name", opts.VercelProjectName)
		addInt("--concurrency", opts.Concurrency)
		add("--through", opts.Through)
		addFloat("--max-cost-usd", opts.MaxCostUSD)
		add("--max-duration", opts.MaxDuration)
		addBool("--no-tui", opts.NoTUI)
		output := opts.Output
		if output == "" && (command == "init" || command == "setup") {
			output = "jsonl"
		}
		add("--output", output)
	}
	commonAgent := func() {
		add("--project-id", projectID)
		add("--run-id", opts.RunID)
		add("--agent", opts.Agent)
		add("--model", opts.Model)
		add("--ai-provider", opts.AIProvider)
		add("--ai-base-url", opts.AIBaseURL)
		add("--ai-api-key-env", opts.AIAPIKeyEnv)
		for _, header := range opts.AIHeader {
			add("--ai-header", header)
		}
		addInt("--max-turns", opts.MaxTurns)
		add("--thinking-level", opts.ThinkingLevel)
		add("--cyber-access-program", opts.CyberAccessProgram)
	}
	commonProcess := func() {
		commonAgent()
		if opts.Reinvestigate != nil {
			args = append(args, "--reinvestigate")
			if *opts.Reinvestigate > 0 {
				args = append(args, strconv.Itoa(*opts.Reinvestigate))
			}
		} else if opts.ReinvestigateAll {
			args = append(args, "--reinvestigate")
		}
		addInt("--limit", opts.Limit)
		addInt("--concurrency", opts.Concurrency)
		add("--filter", opts.Filter)
		addInt("--batch-size", opts.BatchSize)
		add("--root", firstNonEmpty(opts.Root, req.RepoPath))
		add("--manifest", opts.Manifest)
		add("--only-slugs", opts.OnlySlugs)
		add("--skip-slugs", opts.SkipSlugs)
		add("--diff", opts.Diff)
		addBool("--diff-staged", opts.DiffStaged)
		addBool("--diff-working", opts.DiffWorking)
		add("--files", opts.Files)
		add("--files-from", opts.FilesFrom)
		addBool("--no-ignore", opts.NoIgnore)
		add("--comment-out", opts.CommentOut)
	}
	switch command {
	case "init":
		workspace := req.Workspace
		repoPath := firstNonEmpty(req.RepoPath, opts.TargetRoot)
		args = append(args, workspace, repoPath)
		add("--id", firstNonEmpty(opts.ProjectID, projectID))
		addBool("--force", opts.Force)
		addBool("--plan", opts.Plan)
		addBool("--scaffold-only", opts.ScaffoldOnly)
		commonSetup(false, false)
	case "setup":
		commonSetup(true, true)
		addBool("--status", opts.Status)
	case "init-project":
		target := firstNonEmpty(opts.TargetRoot, req.RepoPath)
		if strings.TrimSpace(target) != "" {
			args = append(args, target)
		}
		add("--id", firstNonEmpty(opts.ProjectID, projectID))
		addBool("--force", opts.Force)
	case "scan":
		add("--project-id", projectID)
		add("--root", firstNonEmpty(opts.Root, req.RepoPath))
		add("--matchers", opts.Matchers)
	case "process":
		commonProcess()
	case "report":
		add("--project-id", projectID)
		add("--run-id", opts.RunID)
	case "revalidate":
		commonAgent()
		add("--min-severity", opts.MinSeverity)
		addBool("--force", opts.Force)
		addInt("--limit", opts.Limit)
		addInt("--concurrency", opts.Concurrency)
		addInt("--batch-size", opts.BatchSize)
		add("--filter", opts.Filter)
		add("--root", firstNonEmpty(opts.Root, req.RepoPath))
		add("--manifest", opts.Manifest)
		add("--only-slugs", opts.OnlySlugs)
		add("--skip-slugs", opts.SkipSlugs)
	case "enrich":
		add("--project-id", projectID)
		add("--filter", opts.Filter)
		add("--min-severity", opts.MinSeverity)
		addBool("--force", opts.Force)
		addInt("--concurrency", opts.Concurrency)
	case "triage":
		add("--project-id", projectID)
		add("--severity", opts.Severity)
		add("--model", opts.Model)
		addBool("--force", opts.Force)
		addInt("--limit", opts.Limit)
		addInt("--concurrency", opts.Concurrency)
	case "status":
		add("--project-id", projectID)
	case "export":
		add("--format", opts.Format)
		projectIDs := append([]string(nil), opts.ProjectIDs...)
		if len(projectIDs) == 0 && strings.TrimSpace(opts.ProjectID) != "" {
			projectIDs = []string{opts.ProjectID}
		}
		if len(projectIDs) == 0 && strings.TrimSpace(projectID) != "" {
			projectIDs = []string{projectID}
		}
		if len(projectIDs) > 0 {
			add("--project-id", strings.Join(projectIDs, ","))
		}
		add("--min-severity", opts.MinSeverity)
		add("--only-severity", opts.OnlySeverity)
		addBool("--discovered-today", opts.DiscoveredToday)
		add("--since", opts.Since)
		addBool("--only-true-positive", opts.OnlyTruePositive)
		addBool("--include-resolved", opts.IncludeResolved)
		addBool("--exclude-false-positive", opts.ExcludeFalsePositive)
		add("--only-slugs", opts.OnlySlugs)
		add("--skip-slugs", opts.SkipSlugs)
		addBool("--require-owner", opts.RequireOwner)
		add("--only-agent", opts.OnlyAgent)
		addInt("--only-marker", opts.OnlyMarker)
		add("--out", opts.Out)
	case "metrics":
		add("--project-id", projectID)
		add("--min-severity", opts.MinSeverity)
	}
	return args
}

func buildSandboxArgs(req RunRequest, command, projectID string) ([]string, error) {
	opts := req.Options
	args := []string{command}
	add := func(flag, value string) {
		if strings.TrimSpace(value) != "" {
			args = append(args, flag, value)
		}
	}
	if opts.ProjectID != "" || projectID != "" {
		if command == "sandbox" {
			add("--project-id", firstNonEmpty(opts.ProjectID, projectID))
		}
	}
	if opts.Sandboxes > 0 {
		args = append(args, "--sandboxes", strconv.Itoa(opts.Sandboxes))
	}
	if opts.VCPUs > 0 {
		args = append(args, "--vcpus", strconv.Itoa(opts.VCPUs))
	}
	if command == "sandbox" {
		if opts.Detach {
			args = append(args, "--detach")
		}
		add("--run-id", opts.RunID)
		add("--snapshot-id", opts.SnapshotID)
		if opts.SaveSnapshot {
			args = append(args, "--save-snapshot")
		}
		if opts.KeepAlive {
			args = append(args, "--keep-alive")
		}
	}
	if opts.TimeoutMS > 0 {
		args = append(args, "--timeout", strconv.Itoa(opts.TimeoutMS))
	}
	subcommand := strings.TrimSpace(req.Subcommand)
	if subcommand == "" {
		return nil, errors.New("sandbox requires a subcommand")
	}
	args = append(args, subcommand)
	// Pass the remaining command options through to the sandboxed subcommand.
	subArgs := buildCommandArgs(subcommand, opts, req, projectID)
	if len(subArgs) > 1 {
		args = append(args, subArgs[1:]...)
	}
	if len(opts.ExtraArgs) > 0 {
		args = append(args, opts.ExtraArgs...)
	}
	return args, nil
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func metaPath(workspace string) string { return filepath.Join(workspace, ".deepsec-task.json") }

// SaveMeta atomically persists task launch metadata in the workspace.
func SaveMeta(workspace string, meta *TaskMeta) error {
	if workspace == "" || meta == nil {
		return errors.New("workspace and metadata are required")
	}
	meta.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
	raw, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(workspace, 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(workspace, ".deepsec-meta-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, metaPath(workspace))
}

// LoadMeta reads task launch metadata from a workspace.
func LoadMeta(workspace string) (*TaskMeta, error) {
	raw, err := os.ReadFile(metaPath(workspace))
	if err != nil {
		return nil, err
	}
	var meta TaskMeta
	if err := json.Unmarshal(raw, &meta); err != nil {
		return nil, err
	}
	return &meta, nil
}

func defaultLogName(command string) string {
	canon, ok := canonicalCommand(strings.ToLower(strings.TrimSpace(command)))
	if !ok || canon == "init" {
		return "init.log"
	}
	return canon + ".log"
}

const logFileAlphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-"

func sanitizeLogFileName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	if name == "" || name == "." || name == ".." || len(name) > 120 || strings.Contains(name, "..") {
		return "", errors.New("invalid log filename")
	}
	buf := make([]byte, 0, len(name))
	for i := 0; i < len(name); i++ {
		idx := strings.IndexByte(logFileAlphabet, name[i])
		if idx < 0 {
			return "", errors.New("invalid log filename")
		}
		buf = append(buf, logFileAlphabet[idx])
	}
	return string(buf), nil
}

func commandPhase(command string) string {
	command = strings.ToLower(strings.TrimSpace(command))
	if command == "" {
		command = "init"
	}
	if command == "init" || command == "setup" {
		return "scan"
	}
	return command
}

// IsRunning reports whether a task currently has an active CLI invocation.
func (c *Client) IsRunning(taskID string) bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	_, ok := c.runs[taskID]
	return ok
}

// StartRun launches one CLI invocation asynchronously without wiping state.
func (c *Client) StartRun(req RunRequest, onUpdate func(RunUpdate)) error {
	if c == nil {
		return errors.New("DeepSec is not configured")
	}
	if strings.TrimSpace(req.Workspace) == "" {
		return errors.New("DeepSec workspace is required")
	}
	if req.ProjectID == "" {
		req.ProjectID = req.TaskID
	}
	if req.Command == "" {
		req.Command = "init"
	}
	if req.LogName == "" {
		req.LogName = defaultLogName(strings.ToLower(req.Command))
	}
	model := req.Options.Model
	if model == "" {
		model = c.cfg.Model
	}
	if err := c.ensurePiAgentForModel(model); err != nil {
		return err
	}
	if _, err := BuildArgs(req); err != nil {
		return err
	}
	c.mu.Lock()
	if _, running := c.runs[req.TaskID]; running {
		c.mu.Unlock()
		return errors.New("DeepSec task is already running")
	}
	ctx := context.Background()
	var timeoutCancel context.CancelFunc
	if req.TimeoutSeconds > 0 {
		ctx, timeoutCancel = context.WithTimeout(ctx, time.Duration(req.TimeoutSeconds)*time.Second)
	}
	runCtx, cancel := context.WithCancel(ctx)
	runState := &runningRun{cancel: func() {
		cancel()
		if timeoutCancel != nil {
			timeoutCancel()
		}
	}}
	c.runs[req.TaskID] = runState
	c.mu.Unlock()
	clearRun := func() {
		c.mu.Lock()
		if c.runs[req.TaskID] == runState {
			delete(c.runs, req.TaskID)
		}
		c.mu.Unlock()
	}
	wrappedUpdate := onUpdate
	if onUpdate != nil {
		wrappedUpdate = func(update RunUpdate) {
			switch update.Status {
			case "completed", "failed", "stopped", "timed_out":
				clearRun()
			}
			onUpdate(update)
		}
	}
	go func() {
		err := c.runRun(runCtx, req, wrappedUpdate)
		_ = err
		clearRun()
		cancel()
		if timeoutCancel != nil {
			timeoutCancel()
		}
	}()
	return nil
}

func (c *Client) runRun(ctx context.Context, req RunRequest, onUpdate func(RunUpdate)) error {
	update := func(status, phase, lastError string, summary map[string]any) {
		if onUpdate != nil {
			onUpdate(RunUpdate{Status: status, Phase: phase, LastError: lastError, Summary: summary})
		}
	}
	command := strings.ToLower(strings.TrimSpace(req.Command))
	if command == "" {
		command = "init"
	}
	phase := commandPhase(command)
	update("running", phase, "", map[string]any{"command": command})

	args, err := BuildArgs(req)
	if err != nil {
		update("failed", phase, c.redact(err.Error()), map[string]any{"command": command})
		return err
	}
	bin, err := c.binaryPath()
	if err != nil {
		update("failed", phase, c.redact(err.Error()), map[string]any{"command": command})
		return err
	}
	logName := req.LogName
	if logName == "" {
		logName = defaultLogName(command)
	}
	logName, err = sanitizeLogFileName(logName)
	if err != nil {
		update("failed", phase, c.redact(err.Error()), map[string]any{"command": command})
		return err
	}
	wsRoot, err := os.OpenRoot(req.Workspace)
	if err != nil {
		update("failed", phase, c.redact(err.Error()), map[string]any{"command": command})
		return err
	}
	defer wsRoot.Close()
	logFile, err := wsRoot.OpenFile(logName, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		update("failed", phase, c.redact(err.Error()), map[string]any{"command": command})
		return err
	}
	defer func() { _ = logFile.Close() }()
	if info, statErr := logFile.Stat(); statErr == nil && info.Size() > 0 {
		_, _ = logFile.WriteString("\n")
	}
	header := fmt.Sprintf("# deepsec %s started %s\n", strings.Join(args, " "), time.Now().UTC().Format(time.RFC3339))
	header = c.redact(header)
	_, _ = logFile.WriteString(header)

	// Record command history in task metadata.
	if meta, metaErr := LoadMeta(req.Workspace); metaErr == nil && meta != nil {
		meta.Command = command
		meta.Subcommand = req.Subcommand
		meta.Options = req.Options
		meta.TimeoutSeconds = req.TimeoutSeconds
		meta.History = append(meta.History, CommandRecord{
			Command: command, Subcommand: req.Subcommand, Args: args,
			StartedAt: time.Now().UTC().Format(time.RFC3339), Log: logName,
		})
		_ = SaveMeta(req.Workspace, meta)
	}

	phaseMu := &phaseTracker{current: phase}
	stopWatch := make(chan struct{})
	if command == "init" || command == "setup" {
		go c.watchSetupPhase(ctx, req.Workspace, req.ProjectID, stopWatch, func(next string) {
			if next != "process" {
				return
			}
			if phaseMu.set("process") {
				update("running", "process", "", map[string]any{"command": command})
			}
		})
	}
	var runErr error
	transientRetries := 0
	for {
		if transientRetries > 0 {
			_ = logFile.Close()
			_ = wsRoot.Rename(logName, fmt.Sprintf("%s.attempt-%d", logName, transientRetries))
			var openErr error
			logFile, openErr = wsRoot.OpenFile(logName, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
			if openErr != nil {
				close(stopWatch)
				update("failed", phaseMu.get(), c.redact(openErr.Error()), map[string]any{"command": command})
				return openErr
			}
			retryHeader := fmt.Sprintf("# deepsec %s retry %d started %s\n", strings.Join(args, " "), transientRetries, time.Now().UTC().Format(time.RFC3339))
			_, _ = logFile.WriteString(c.redact(retryHeader))
		}
		cmd := exec.CommandContext(ctx, bin, args...)
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		cmd.Cancel = func() error {
			if cmd.Process == nil {
				return nil
			}
			if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); errors.Is(err, syscall.ESRCH) {
				return os.ErrProcessDone
			} else {
				return err
			}
		}
		cmd.Dir = req.Workspace
		cmd.Env = c.commandEnv()
		cmd.Stdout = logFile
		cmd.Stderr = logFile
		cmd.Stdin = nil
		cmd.WaitDelay = 5 * time.Second
		runErr = cmd.Run()
		if command == "init" || command == "setup" {
			if detected := c.setupErrorPhase(req.Workspace, req.ProjectID); detected == "process" {
				phaseMu.set("process")
			}
		}
		finalPhase := phaseMu.get()
		if runErr == nil {
			break
		}
		if errors.Is(ctx.Err(), context.Canceled) {
			close(stopWatch)
			update("stopped", finalPhase, "DeepSec task stopped", map[string]any{"command": command})
			return ctx.Err()
		}
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			close(stopWatch)
			update("timed_out", finalPhase, "DeepSec task timed out", map[string]any{"command": command})
			return ctx.Err()
		}
		message := c.stageError(req.Workspace, logName, runErr)
		if command == "init" {
			message = c.initFailureMessage(req.Workspace, logName, runErr)
		}
		if !isTransientDeepsecError(message) {
			close(stopWatch)
			update("failed", finalPhase, message, map[string]any{"command": command})
			return runErr
		}
		transientRetries++
		delay := deepsecRetryDelay(transientRetries)
		note := fmt.Sprintf("# deepsec transient provider error (%s); retry %d in %s\n", c.redact(message), transientRetries, delay)
		_, _ = logFile.WriteString(note)
		update("running", finalPhase, "", map[string]any{"command": command})
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			close(stopWatch)
			if errors.Is(ctx.Err(), context.Canceled) {
				update("stopped", finalPhase, "DeepSec task stopped", map[string]any{"command": command})
			} else {
				update("timed_out", finalPhase, "DeepSec task timed out", map[string]any{"command": command})
			}
			return ctx.Err()
		case <-timer.C:
		}
	}
	close(stopWatch)
	summary := map[string]any{"command": command}
	if details, inspectErr := c.Inspect(req.Workspace, req.ProjectID); inspectErr == nil && details != nil {
		summary["findings"] = len(details.Findings)
		summary["runs"] = len(details.Runs)
		summary["usage"] = details.Usage
		summary["artifacts"] = len(details.Artifacts)
	}
	if meta, metaErr := LoadMeta(req.Workspace); metaErr == nil && meta != nil {
		if len(meta.History) > 0 {
			meta.History[len(meta.History)-1].CompletedAt = time.Now().UTC().Format(time.RFC3339)
			meta.History[len(meta.History)-1].Status = "completed"
			_ = SaveMeta(req.Workspace, meta)
		}
	}
	update("completed", "completed", "", summary)
	return nil
}

type phaseTracker struct {
	mu      sync.Mutex
	current string
}

func (p *phaseTracker) set(value string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.current == value {
		return false
	}
	p.current = value
	return true
}

func (p *phaseTracker) get() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.current
}

// Logs returns every raw CLI log file in a workspace without truncation.
func (c *Client) Logs(workspace string) []ConsoleLog {
	entries, err := os.ReadDir(workspace)
	if err != nil {
		return []ConsoleLog{}
	}
	out := []ConsoleLog{}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".log") {
			continue
		}
		path := filepath.Join(workspace, entry.Name())
		info, statErr := entry.Info()
		if statErr != nil {
			continue
		}
		raw, readErr := os.ReadFile(path)
		if readErr != nil {
			continue
		}
		out = append(out, ConsoleLog{
			Name: entry.Name(), Path: entry.Name(), Size: info.Size(),
			ModifiedAt: info.ModTime().UTC().Format(time.RFC3339), Content: c.redact(stripANSI(string(raw))),
		})
	}
	slices.SortStableFunc(out, func(a, b ConsoleLog) int { return cmp.Compare(a.Name, b.Name) })
	return out
}

// Artifacts lists reports, exports, and other workspace outputs.
func (c *Client) Artifacts(workspace, projectID string) (all, reports, exports []Artifact) {
	all, reports, exports = []Artifact{}, []Artifact{}, []Artifact{}
	if workspace == "" {
		return
	}
	skipDirs := map[string]bool{"node_modules": true}
	_ = filepath.WalkDir(workspace, func(path string, entry os.DirEntry, err error) error {
		if err != nil || entry == nil {
			return nil
		}
		rel, relErr := filepath.Rel(workspace, path)
		if relErr != nil || rel == "." {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if entry.IsDir() {
			if skipDirs[entry.Name()] {
				return filepath.SkipDir
			}
			if strings.HasPrefix(rel, "data/"+projectID+"/files") ||
				strings.HasPrefix(rel, "data/"+projectID+"/runs") ||
				strings.HasPrefix(rel, "data/"+projectID+"/setup") {
				return filepath.SkipDir
			}
			return nil
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return nil
		}
		name := entry.Name()
		if strings.HasSuffix(name, ".log") || strings.Contains(name, ".log.attempt-") || strings.HasPrefix(name, ".") || rel == "data/"+projectID+"/config.json" ||
			strings.HasPrefix(rel, "data/"+projectID+"/files/") ||
			strings.HasPrefix(rel, "data/"+projectID+"/runs/") ||
			strings.HasPrefix(rel, "data/"+projectID+"/setup/") ||
			strings.HasPrefix(rel, "data/"+projectID+"/project.json") ||
			strings.HasPrefix(rel, "data/"+projectID+"/INFO.md") {
			return nil
		}
		info, infoErr := entry.Info()
		if infoErr != nil {
			return nil
		}
		kind := "artifact"
		switch {
		case strings.Contains(rel, "/reports/") || strings.HasPrefix(rel, "reports/") || strings.HasPrefix(rel, "data/"+projectID+"/reports/"):
			kind = "report"
		case strings.Contains(rel, "/exports/") || strings.HasPrefix(rel, "exports/") || strings.Contains(rel, "export"):
			kind = "export"
		}
		artifact := Artifact{
			Name: name, Path: rel, Kind: kind,
			ContentType: artifactContentType(name),
			Size:        info.Size(),
			ModifiedAt:  info.ModTime().UTC().Format(time.RFC3339),
		}
		all = append(all, artifact)
		if kind == "report" {
			reports = append(reports, artifact)
		}
		if kind == "export" {
			exports = append(exports, artifact)
		}
		return nil
	})
	slices.SortStableFunc(all, func(a, b Artifact) int { return cmp.Compare(a.Path, b.Path) })
	slices.SortStableFunc(reports, func(a, b Artifact) int { return cmp.Compare(a.Path, b.Path) })
	slices.SortStableFunc(exports, func(a, b Artifact) int { return cmp.Compare(a.Path, b.Path) })
	return
}

func artifactContentType(name string) string {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".json":
		return "application/json"
	case ".md":
		return "text/markdown; charset=utf-8"
	case ".csv":
		return "text/csv; charset=utf-8"
	case ".txt", ".log":
		return "text/plain; charset=utf-8"
	case ".html":
		return "text/html; charset=utf-8"
	case ".yaml", ".yml":
		return "application/yaml"
	case ".xml":
		return "application/xml"
	case ".pdf":
		return "application/pdf"
	case ".zip":
		return "application/zip"
	default:
		return "application/octet-stream"
	}
}

// ReadArtifact safely reads one artifact from a workspace.
func (c *Client) ReadArtifact(workspace, relPath string) ([]byte, string, error) {
	if workspace == "" {
		return nil, "", errors.New("workspace is required")
	}
	clean := filepath.Clean(strings.TrimSpace(relPath))
	if clean == "." || filepath.IsAbs(clean) || strings.HasPrefix(clean, ".."+string(filepath.Separator)) || clean == ".." {
		return nil, "", errors.New("invalid artifact path")
	}
	root, err := filepath.Abs(workspace)
	if err != nil {
		return nil, "", err
	}
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return nil, "", errors.New("workspace is unavailable")
	}
	full, err := filepath.Abs(filepath.Join(realRoot, clean))
	if err != nil {
		return nil, "", err
	}
	rel, err := filepath.Rel(realRoot, full)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return nil, "", errors.New("artifact escapes workspace")
	}
	realFull, err := filepath.EvalSymlinks(full)
	if err != nil {
		return nil, "", err
	}
	rel, err = filepath.Rel(realRoot, realFull)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return nil, "", errors.New("artifact escapes workspace")
	}
	wsRoot, err := os.OpenRoot(realRoot)
	if err != nil {
		return nil, "", errors.New("workspace is unavailable")
	}
	defer wsRoot.Close()
	info, err := wsRoot.Stat(rel)
	if err != nil {
		return nil, "", err
	}
	if !info.Mode().IsRegular() {
		return nil, "", errors.New("artifact is not a regular file")
	}
	raw, err := wsRoot.ReadFile(rel)
	if err != nil {
		return nil, "", err
	}
	return []byte(c.redact(string(raw))), artifactContentType(rel), nil
}

// isTransientDeepsecError identifies provider/network failures that DeepSec
// documents as safe to resume by re-running the same command. Insufficient
// funds (402) is intentionally not transient: retrying cannot fix a zero
// balance without a top-up.
func isTransientDeepsecError(message string) bool {
	lower := strings.ToLower(message)
	if strings.Contains(lower, "insufficient_credit") || strings.Contains(lower, "payment_required") || strings.Contains(lower, "402") {
		return false
	}
	for _, marker := range []string{
		"credit_contention",
		"credit temporarily unavailable",
		"429",
		"too many requests",
		"rate limit",
		"temporarily unavailable",
		"connection reset",
		"broken pipe",
		"i/o timeout",
		"timeout",
		"deadline exceeded",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

var initialDeepsecRetryDelay = 3 * time.Second

func deepsecRetryDelay(attempt int) time.Duration {
	if attempt < 1 {
		attempt = 1
	}
	delay := initialDeepsecRetryDelay
	for i := 1; i < attempt && delay < 30*time.Second; i++ {
		delay *= 2
		if delay > 30*time.Second {
			delay = 30 * time.Second
		}
	}
	return delay
}
