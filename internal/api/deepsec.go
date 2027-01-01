package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/orbitscale-oss/orbitscale/internal/deepsec"
	"github.com/orbitscale-oss/orbitscale/internal/store"
	"github.com/orbitscale-oss/orbitscale/internal/traces"
)

const maxFrameworkJSONBytes = 2 << 20

func decodeDeepsecJSON(r *http.Request, dst any) error {
	defer r.Body.Close()
	return json.NewDecoder(io.LimitReader(r.Body, maxFrameworkJSONBytes)).Decode(dst)
}

func (s *Server) handleDeepsecStatus(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requestOrg(w, r, false); !ok {
		return
	}
	data := map[string]any{
		"configured":              s.deepsec != nil && s.deepsec.Configured(),
		"reachable":               false,
		"error":                   "",
		"commands":                deepsec.Commands(),
		"default_timeout_seconds": 0,
		"no_artificial_limits":    true,
	}
	if s.deepsec != nil && s.deepsec.Configured() {
		key := "deepsec:" + strings.TrimSpace(s.deepsec.Config().Binary)
		_, err := s.fwPerf.healthCheck(r.Context(), key, 12*time.Second, func(ctx context.Context) (any, error) {
			return nil, s.deepsec.Health(ctx)
		})
		if err != nil {
			data["error"] = "DeepSec CLI health check failed"
			if s.log != nil {
				s.log.Warn("DeepSec health check failed", "error", err)
			}
		} else {
			data["reachable"] = true
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": data})
}

func (s *Server) handleDeepsecOptions(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	repositories := []string{}
	model := ""
	if s.deepsec != nil && s.deepsec.Configured() {
		repositories = s.deepsec.Repositories(orgID)
		model = s.deepsec.Config().Model
	}
	if model == "" {
		model = "openai/gpt-4o-mini"
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{
		"repositories":            repositories,
		"model":                   model,
		"models":                  []map[string]any{{"id": model, "label": model, "approved": true}},
		"commands":                deepsec.Commands(),
		"agents":                  []string{"pi", "claude", "codex"},
		"thinking_levels":         []string{"minimal", "low", "medium", "high", "xhigh"},
		"model_profiles":          []string{"best", "value", "budget"},
		"model_auth_modes":        []string{"custom", "direct", "gateway", "local"},
		"package_managers":        []string{"npm", "pnpm"},
		"default_timeout_seconds": 0,
		"no_artificial_limits":    true,
		"context_window":          s.deepsecConfigInt(true),
		"max_tokens":              s.deepsecConfigInt(false),
	}})
}

func (s *Server) deepsecConfigInt(contextWindow bool) int {
	if s.deepsec == nil {
		return 0
	}
	if contextWindow {
		return s.deepsec.Config().ModelContextWindow
	}
	return s.deepsec.Config().ModelMaxTokens
}

func (s *Server) handleAddDeepsecRepository(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	if s.deepsec == nil || !s.deepsec.Configured() {
		writeErr(w, r, http.StatusServiceUnavailable, "deepsec_not_configured",
			"DeepSec is not configured; install the deepsec CLI and set the server-side ORBITSCALE_DEEPSEC_* settings", "")
		return
	}
	var req struct {
		URL    string `json:"url"`
		Branch string `json:"branch"`
	}
	if err := decodeDeepsecJSON(r, &req); err != nil {
		writeDecodeErr(w, r, err)
		return
	}
	name, err := s.deepsec.AddRepository(r.Context(), orgID, req.URL, req.Branch)
	if err != nil {
		writeErr(w, r, http.StatusBadRequest, "deepsec_repository_failed", err.Error(), "")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"data": map[string]any{
		"name": name, "repository": name,
	}})
}

func (s *Server) handleListDeepsecTasks(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	jobs, err := s.store.ListDeepsecJobs(r.Context(), orgID, limit)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": jobs})
}

func (s *Server) deepsecJob(w http.ResponseWriter, r *http.Request, orgID string) (*store.DeepsecJob, bool) {
	job, err := s.store.GetDeepsecJob(r.Context(), orgID, r.PathValue("id"))
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return nil, false
	}
	return job, true
}

type deepsecCreateRequest struct {
	Repository     string `json:"repository"`
	Goal           string `json:"goal"`
	Name           string `json:"name"`
	Command        string `json:"command"`
	Mode           string `json:"mode"`
	Subcommand     string `json:"subcommand"`
	TimeoutSeconds int    `json:"timeout_seconds"`
	deepsec.CommandOptions
}

func normalizeDeepsecCommand(command, mode string) (string, error) {
	value := strings.ToLower(strings.TrimSpace(command))
	if value == "" {
		value = strings.ToLower(strings.TrimSpace(mode))
	}
	switch value {
	case "", "full", "scan-process", "all":
		return "init", nil
	case "init", "scan", "process", "report", "status", "export", "sandbox":
		return value, nil
	}
	return "", errors.New("unsupported deepsec command or mode " + value)
}

func deepsecPhase(command string) string {
	command = strings.ToLower(strings.TrimSpace(command))
	if command == "" {
		command = "init"
	}
	if command == "init" || command == "setup" {
		return "scan"
	}
	return command
}

func validateDeepsecTimeout(seconds int) error {
	if seconds < 0 {
		return errors.New("timeout_seconds cannot be negative (use 0 for unlimited)")
	}
	return nil
}

func sanitizeDeepsecCommandOptions(opts *deepsec.CommandOptions, baseURL string) {
	// Never allow tenant-supplied project IDs, host paths, arbitrary CLI args,
	// or custom AI credential endpoints/env names.
	opts.ProjectID = ""
	opts.ProjectIDs = nil
	opts.VercelTeamID = ""
	opts.VercelProjectID = ""
	opts.VercelProjectName = ""
	opts.Root = ""
	opts.TargetRoot = ""
	opts.FilesFrom = ""
	opts.Manifest = ""
	opts.CommentOut = ""
	opts.ExtraArgs = nil
	opts.AIHeader = nil
	opts.SkipInstall = true
	opts.AIAPIKeyEnv = "DEEPSEC_AI_API_KEY"
	opts.AICredentialHeader = "authorization:bearer"
	if baseURL != "" {
		opts.AIBaseURL = baseURL
	}
}

func (s *Server) applyDeepsecDefaults(opts *deepsec.CommandOptions, forInit bool) {
	if s.deepsec == nil {
		return
	}
	cfg := s.deepsec.Config()
	if strings.TrimSpace(opts.Model) == "" {
		opts.Model = cfg.Model
	}
	if strings.TrimSpace(opts.ThinkingLevel) == "" {
		opts.ThinkingLevel = cfg.ThinkingLevel
	}
	if opts.Concurrency <= 0 {
		opts.Concurrency = cfg.Concurrency
	}
	if strings.TrimSpace(opts.Agent) == "" {
		opts.Agent = "pi"
	}
	sanitizeDeepsecCommandOptions(opts, cfg.BaseURL)
	if !forInit {
		return
	}
	if !opts.Plan && !opts.ScaffoldOnly {
		opts.Headless = true
		opts.Yes = true
		opts.NoTUI = true
	}
	if strings.TrimSpace(opts.PackageManager) == "" {
		opts.PackageManager = "npm"
	}
	if strings.TrimSpace(opts.ModelAuth) == "" {
		opts.ModelAuth = "custom"
	}
	if strings.TrimSpace(opts.AIProvider) == "" {
		opts.AIProvider = deepsec.ProviderForModel(opts.Model, cfg.BaseURL)
	}
	if strings.TrimSpace(opts.Output) == "" {
		opts.Output = "jsonl"
	}
	opts.Force = true
}

func (s *Server) handleCreateDeepsecTask(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	if s.deepsec == nil || !s.deepsec.Configured() {
		writeErr(w, r, http.StatusServiceUnavailable, "deepsec_not_configured",
			"DeepSec is not configured; install the deepsec CLI and set the server-side ORBITSCALE_DEEPSEC_* settings", "")
		return
	}
	var req deepsecCreateRequest
	if err := decodeDeepsecJSON(r, &req); err != nil {
		writeDecodeErr(w, r, err)
		return
	}
	if err := validateDeepsecTimeout(req.TimeoutSeconds); err != nil {
		writeErr(w, r, http.StatusBadRequest, "invalid_timeout", err.Error(), "")
		return
	}
	repository := strings.TrimSpace(req.Repository)
	if repository == "" {
		writeErr(w, r, http.StatusBadRequest, "source_repository_required",
			"DeepSec requires a source repository under the configured repository root", "")
		return
	}
	repoPath, err := s.deepsec.ResolveRepository(orgID, repository)
	if err != nil {
		writeErr(w, r, http.StatusBadRequest, "invalid_repository", err.Error(), "")
		return
	}
	command, err := normalizeDeepsecCommand(req.Command, req.Mode)
	if err != nil {
		writeErr(w, r, http.StatusBadRequest, "invalid_command", err.Error(), "")
		return
	}
	if command == "sandbox" {
		sub, subErr := normalizeDeepsecSandboxSubcommand(req.Subcommand)
		if subErr != nil {
			writeErr(w, r, http.StatusBadRequest, "invalid_subcommand", subErr.Error(), "")
			return
		}
		req.Subcommand = sub
	}
	goal := strings.TrimSpace(req.Goal)
	if goal == "" {
		goal = "Perform a deep, source-backed security review of the repository and report only reproducible, code-confirmed vulnerabilities."
	}
	promptGoal := s.appendFrameworkNoiseFilter(goal)
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = "DeepSec: " + repository
	}
	randPart := strings.ReplaceAll(uuid.NewString(), "-", "")[:6]
	taskID := "deepsec-" + time.Now().UTC().Format("20060102t150405") + "-" + randPart
	workspace, err := s.deepsec.PrepareWorkspace(orgID, taskID, name, repoPath, promptGoal, repository)
	if err != nil {
		s.log.Error("DeepSec workspace preparation failed", "error", err, "org_id", orgID)
		writeErr(w, r, http.StatusInternalServerError, "deepsec_workspace_failed", "DeepSec workspace could not be prepared", "")
		return
	}
	opts := req.CommandOptions
	s.applyDeepsecDefaults(&opts, command == "init")
	if err := validateDeepsecOutPath(command, opts.Out); err != nil {
		writeErr(w, r, http.StatusBadRequest, "invalid_out_path", err.Error(), "")
		return
	}
	if command == "sandbox" {
		if err := validateDeepsecOutPath(req.Subcommand, opts.Out); err != nil {
			writeErr(w, r, http.StatusBadRequest, "invalid_out_path", err.Error(), "")
			return
		}
	}
	meta := &deepsec.TaskMeta{
		TaskID: taskID, OrgID: orgID, Name: name, Repository: repository, RepoPath: repoPath,
		Goal: goal, Command: command, Subcommand: req.Subcommand, Options: opts,
		TimeoutSeconds: req.TimeoutSeconds, CreatedAt: time.Now().UTC().Format(time.RFC3339Nano),
	}
	if err := deepsec.SaveMeta(workspace, meta); err != nil {
		writeErr(w, r, http.StatusInternalServerError, "deepsec_metadata_failed", "DeepSec task metadata could not be saved", "")
		return
	}
	job, err := s.store.CreateDeepsecJob(r.Context(), orgID, "", taskID, workspace, name, repository, goal)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	runReq := deepsec.RunRequest{
		TaskID: taskID, Workspace: workspace, RepoPath: repoPath, ProjectID: taskID,
		Command: command, Subcommand: req.Subcommand, Options: opts, TimeoutSeconds: req.TimeoutSeconds,
	}
	if !s.startDeepsecRun(w, r, orgID, job, runReq) {
		return
	}
	if refreshed, getErr := s.store.GetDeepsecJob(r.Context(), orgID, taskID); getErr == nil {
		job = refreshed
	}
	writeJSON(w, http.StatusCreated, map[string]any{"data": map[string]any{"task": job, "job": job}})
}

func validateDeepsecOutPath(command, out string) error {
	out = strings.TrimSpace(out)
	if command != "export" || out == "" {
		return nil
	}
	if filepath.IsAbs(out) {
		return errors.New("out must be a relative path inside the DeepSec workspace")
	}
	clean := filepath.Clean(out)
	if clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return errors.New("out must stay inside the DeepSec workspace")
	}
	return nil
}

func (s *Server) startDeepsecRun(w http.ResponseWriter, r *http.Request, orgID string, job *store.DeepsecJob, runReq deepsec.RunRequest) bool {
	if s.deepsec == nil || !s.deepsec.Configured() {
		writeErr(w, r, http.StatusServiceUnavailable, "deepsec_not_configured", "DeepSec is not configured", "")
		return false
	}
	if blocked, reason, err := s.store.ExposureBlocked(r.Context(), orgID); err != nil {
		writeStoreErr(w, r, s.log, err)
		return false
	} else if blocked {
		writeErr(w, r, http.StatusLocked, "kill_switch", reason,
			"disable the exposure kill switch before starting a DeepSec task")
		return false
	}
	cfg := s.deepsec.Config()
	sanitizeDeepsecCommandOptions(&runReq.Options, cfg.BaseURL)
	if s.deepsec.IsRunning(job.TaskID) {
		writeErr(w, r, http.StatusConflict, "task_running", "DeepSec task is already running", "")
		return false
	}
	phase := deepsecPhase(runReq.Command)
	summary := map[string]any{}
	for key, value := range job.ResultSummary {
		summary[key] = value
	}
	command := strings.ToLower(strings.TrimSpace(runReq.Command))
	if command == "" {
		command = "init"
	}
	summary["command"] = command
	if err := s.store.UpdateDeepsecJobStatus(r.Context(), orgID, job.TaskID, "running", phase, "", summary); err != nil {
		writeStoreErr(w, r, s.log, err)
		return false
	}
	if err := s.deepsec.StartRun(runReq, func(update deepsec.RunUpdate) {
		updateCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_ = s.store.UpdateDeepsecJobStatus(updateCtx, orgID, job.TaskID, update.Status, update.Phase, update.LastError, update.Summary)
		if terminalDeepsecStatus(update.Status) {
			if refreshed, err := s.store.GetDeepsecJob(updateCtx, orgID, job.TaskID); err == nil && refreshed != nil {
				if details, dErr := s.deepsec.Inspect(refreshed.Workspace, refreshed.TaskID); dErr == nil && details != nil {
					s.recordDeepsecTrace(updateCtx, orgID, refreshed, details, details.Events)
				}
			}
		}
	}); err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "already running") {
			writeErr(w, r, http.StatusConflict, "task_running", "DeepSec task is already running", "")
			return false
		}
		message := s.deepsecPublicError(err)
		_ = s.store.UpdateDeepsecJobStatus(r.Context(), orgID, job.TaskID, "failed", phase, message, summary)
		writeErr(w, r, http.StatusBadGateway, "deepsec_start_failed", message, "")
		return false
	}
	return true
}

func (s *Server) deepsecPublicError(err error) string {
	if err == nil {
		return ""
	}
	if s.deepsec != nil {
		return s.deepsec.Redact(err.Error())
	}
	return err.Error()
}

const deepsecDetailEventLimit = 500

func deepsecTerminalStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "completed", "failed", "stopped", "cancelled", "canceled", "timed_out", "timeout":
		return true
	default:
		return false
	}
}

type cachedDeepsecInspect struct {
	details     *deepsec.WorkspaceDetails
	eventsTotal int
}

func (s *Server) inspectDeepsecCached(job *store.DeepsecJob) (*deepsec.WorkspaceDetails, int) {
	if s.deepsec == nil || job == nil || job.Workspace == "" {
		return nil, 0
	}
	ttl := 2 * time.Second
	if deepsecTerminalStatus(job.Status) {
		ttl = 5 * time.Minute
	}
	val, err := s.fwPerf.getOrInspect("deepsec:"+job.TaskID, job.Workspace, ttl, func() (any, error) {
		parsed, err := s.deepsec.Inspect(job.Workspace, job.TaskID)
		if err != nil || parsed == nil {
			return nil, err
		}
		total := len(parsed.Events)
		if total > deepsecDetailEventLimit {
			trimmed := make([]deepsec.Event, deepsecDetailEventLimit)
			copy(trimmed, parsed.Events[total-deepsecDetailEventLimit:])
			parsed.Events = trimmed
		}
		for i := range parsed.Console {
			parsed.Console[i].Content = ""
		}
		return &cachedDeepsecInspect{details: parsed, eventsTotal: total}, nil
	})
	if err != nil || val == nil {
		return nil, 0
	}
	entry, _ := val.(*cachedDeepsecInspect)
	if entry == nil {
		return nil, 0
	}
	return entry.details, entry.eventsTotal
}

func (s *Server) handleDeepsecTaskDetail(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.deepsecJob(w, r, orgID)
	if !ok {
		return
	}
	ttl := 2 * time.Second
	if deepsecTerminalStatus(job.Status) {
		ttl = 5 * time.Minute
	}
	stamp := job.Status + "|" + job.Phase + "|" + strconv.FormatInt(job.UpdatedAt.UnixNano(), 36) + "|" + strconv.FormatInt(workspaceStamp(job.Workspace), 36)
	raw, err := s.fwPerf.getOrBuildJSON(r.Context(), "deepsec:detail:"+orgID+":"+job.TaskID, stamp, ttl, func(ctx context.Context) (json.RawMessage, bool, error) {
		b, err := json.Marshal(map[string]any{"data": s.deepsecTaskPayload(ctx, orgID, job)})
		return b, err == nil, err
	})
	if err != nil {
		writeErr(w, r, http.StatusInternalServerError, "deepsec_encode_failed", "DeepSec task detail could not be encoded", "")
		return
	}
	writeRawJSON(w, http.StatusOK, raw)
}

func (s *Server) deepsecTaskPayload(ctx context.Context, orgID string, job *store.DeepsecJob) map[string]any {
	details := &deepsec.WorkspaceDetails{Runs: []deepsec.Run{}, Findings: []deepsec.Finding{}, Events: []deepsec.Event{}, Artifacts: []deepsec.Artifact{}, Reports: []deepsec.Artifact{}, Exports: []deepsec.Artifact{}, Console: []deepsec.ConsoleLog{}}
	inspectedEventsTotal := 0
	if parsed, total := s.inspectDeepsecCached(job); parsed != nil {
		details = parsed
		inspectedEventsTotal = total
	}
	totalEvents := max(inspectedEventsTotal, len(details.Events)) + 1
	srcEvents := details.Events
	if len(srcEvents) > deepsecDetailEventLimit {
		srcEvents = srcEvents[len(srcEvents)-deepsecDetailEventLimit:]
	}
	events := make([]deepsec.Event, 0, len(srcEvents)+2)
	events = append(events, deepsec.Event{
		ID: "created-" + job.TaskID, At: job.CreatedAt.UTC().Format(time.RFC3339),
		Session: "scan", Kind: "task_created", Label: "Task created",
		Message: "DeepSec task created for repository " + job.Repository,
	})
	events = append(events, srcEvents...)
	if job.LastError != "" && (job.Status == "failed" || job.Status == "timed_out") {
		errorSession := "scan"
		if job.Phase == "process" {
			errorSession = "process"
		}
		events = append(events, deepsec.Event{
			ID: "error-" + job.TaskID, At: job.UpdatedAt.UTC().Format(time.RFC3339),
			Session: errorSession, Kind: "error", Label: "Error", Message: job.LastError, IsError: true,
		})
		totalEvents++
	}
	model := ""
	if s.deepsec != nil {
		model = strings.TrimSpace(s.deepsec.Config().Model)
	}
	meta := publicDeepsecMeta(details.TaskMeta, job, s.deepsec)
	console := make([]deepsec.ConsoleLog, 0, len(details.Console))
	for _, log := range details.Console {
		log.Content = ""
		console = append(console, log)
	}
	payload := map[string]any{
		"job": job, "task": job, "status": job.Status, "phase": job.Phase,
		"repository": job.Repository, "goal": job.Goal, "model": model,
		"runs": details.Runs, "findings": details.Findings, "events": events,
		"events_total": totalEvents, "events_truncated": totalEvents > len(events),
		"usage": details.Usage, "summary": job.ResultSummary,
		"artifacts": details.Artifacts, "reports": details.Reports, "exports": details.Exports,
		"console": console, "console_logs": console, "meta": meta,
	}
	if meta != nil {
		payload["options"] = meta.Options
		payload["command"] = meta.Command
		payload["timeout_seconds"] = meta.TimeoutSeconds
	}
	return payload
}

func publicDeepsecMeta(meta *deepsec.TaskMeta, job *store.DeepsecJob, clients ...*deepsec.Client) *deepsec.TaskMeta {
	if meta == nil {
		return nil
	}
	var client *deepsec.Client
	if len(clients) > 0 {
		client = clients[0]
	}
	copyMeta := *meta
	copyMeta.RepoPath = ""
	copyMeta.OrgID = ""
	if copyMeta.Repository == "" && job != nil {
		copyMeta.Repository = job.Repository
	}
	if copyMeta.TaskID == "" && job != nil {
		copyMeta.TaskID = job.TaskID
	}
	if client != nil {
		copyMeta.Options.Root = client.Redact(copyMeta.Options.Root)
		if len(copyMeta.History) > 0 {
			history := make([]deepsec.CommandRecord, len(copyMeta.History))
			for i, record := range copyMeta.History {
				history[i] = record
				args := make([]string, len(record.Args))
				for j, arg := range record.Args {
					args[j] = client.Redact(arg)
				}
				history[i].Args = args
			}
			copyMeta.History = history
		}
	}
	return &copyMeta
}

func (s *Server) recordDeepsecTrace(ctx context.Context, orgID string, job *store.DeepsecJob, details *deepsec.WorkspaceDetails, events []deepsec.Event) {
	if s.store == nil || job == nil || details == nil {
		return
	}
	traceEvents := make([]traces.Event, 0, len(events))
	for index, event := range events {
		traceEvents = append(traceEvents, traces.Event{
			Seq: index + 1, Timestamp: event.At, Session: event.Session,
			Worker: event.Session, Role: "deepsec", Kind: event.Kind,
			Tool: event.Tool, Summary: event.Message, Text: event.Message,
			IsError: event.IsError, Raw: map[string]any{
				"label": event.Label, "session": event.Session, "kind": event.Kind,
			},
		})
	}
	doc := &traces.Document{
		SchemaVersion: traces.SchemaVersion, Framework: "deepsec", TaskID: job.TaskID,
		TaskName: job.Name, TaskStatus: job.Status, ScopeID: job.ScopeID,
		Events: traceEvents, Findings: details.Findings,
		Tokens: map[string]any{
			"input_tokens": details.Usage.InputTokens, "output_tokens": details.Usage.OutputTokens,
			"cache_read_tokens": details.Usage.CacheReadTokens, "cache_write_tokens": details.Usage.CacheWriteTokens,
			"total_tokens": details.Usage.TotalTokens, "cost_usd": details.Usage.CostUSD,
		},
		Raw: map[string]any{
			"repository": job.Repository, "goal": job.Goal, "phase": job.Phase,
			"runs": details.Runs, "usage": details.Usage, "artifacts": details.Artifacts,
		},
		Metadata: map[string]any{"repository": job.Repository, "phase": job.Phase},
	}
	recordCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	_, _ = traces.Record(recordCtx, s.store, orgID, job.ScopeID, doc, 0, len(details.Findings))
}

func (s *Server) handleDeepsecTaskStream(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.deepsecJob(w, r, orgID)
	if !ok {
		return
	}
	serveFrameworkStream(w, r, frameworkStreamOptions{
		Event: "snapshot",
		Snapshot: func(ctx context.Context) (any, bool, error) {
			current, err := s.store.GetDeepsecJob(ctx, orgID, job.TaskID)
			if err != nil {
				return nil, false, err
			}
			payload := s.deepsecTaskPayload(ctx, orgID, current)
			return payload, terminalDeepsecStatus(current.Status), nil
		},
		ErrorEvent: func(err error) string {
			if s.deepsec != nil {
				return s.deepsec.Redact(err.Error())
			}
			return "DeepSec task stream error"
		},
		WriteStreamErr: func(w http.ResponseWriter, r *http.Request, _ error) {
			writeErr(w, r, http.StatusBadGateway, "deepsec_stream_failed", "DeepSec task stream could not be loaded", "")
		},
	})
}

func (s *Server) handleDeepsecTaskStop(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.deepsecJob(w, r, orgID)
	if !ok {
		return
	}
	if terminalDeepsecStatus(job.Status) {
		writeErr(w, r, http.StatusConflict, "task_closed", "DeepSec task is already finished", "")
		return
	}
	if s.deepsec != nil {
		if err := s.deepsec.CancelTask(job.TaskID); err != nil && !strings.Contains(err.Error(), "not running") {
			writeErr(w, r, http.StatusBadGateway, "deepsec_stop_failed", "DeepSec task could not be stopped", "")
			return
		}
	}
	if err := s.store.UpdateDeepsecJobStatus(r.Context(), orgID, job.TaskID, "stopped", "stopped", "stopped by user", job.ResultSummary); err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	if refreshed, err := s.store.GetDeepsecJob(r.Context(), orgID, job.TaskID); err == nil {
		job = refreshed
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"job": job, "task": job}})
}

func terminalDeepsecStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "completed", "failed", "stopped", "cancelled", "canceled", "timed_out", "timeout":
		return true
	default:
		return false
	}
}

func mergeCommandOptions(base, override deepsec.CommandOptions) deepsec.CommandOptions {
	baseRaw, _ := json.Marshal(base)
	overrideRaw, _ := json.Marshal(override)
	merged := map[string]any{}
	_ = json.Unmarshal(baseRaw, &merged)
	var overrideMap map[string]any
	_ = json.Unmarshal(overrideRaw, &overrideMap)
	for key, value := range overrideMap {
		merged[key] = value
	}
	raw, _ := json.Marshal(merged)
	var out deepsec.CommandOptions
	_ = json.Unmarshal(raw, &out)
	return out
}

func (s *Server) deepsecRunFromJob(orgID string, job *store.DeepsecJob) (*deepsec.TaskMeta, error) {
	var meta *deepsec.TaskMeta
	if job.Workspace != "" {
		if loaded, err := deepsec.LoadMeta(job.Workspace); err == nil && loaded != nil {
			meta = loaded
		}
	}
	if meta == nil {
		meta = &deepsec.TaskMeta{
			TaskID: job.TaskID, OrgID: orgID, Name: job.Name, Repository: job.Repository,
			Goal: job.Goal, Command: "init", CreatedAt: job.CreatedAt.UTC().Format(time.RFC3339Nano),
		}
	}
	if strings.TrimSpace(meta.TaskID) == "" {
		meta.TaskID = job.TaskID
	}
	if strings.TrimSpace(meta.OrgID) == "" {
		meta.OrgID = orgID
	}
	if strings.TrimSpace(meta.Name) == "" {
		meta.Name = job.Name
	}
	if strings.TrimSpace(meta.Repository) == "" {
		meta.Repository = job.Repository
	}
	if strings.TrimSpace(meta.Goal) == "" {
		meta.Goal = job.Goal
	}
	if strings.TrimSpace(meta.Command) == "" {
		meta.Command = "init"
	}
	if strings.TrimSpace(meta.RepoPath) == "" || !filepath.IsAbs(meta.RepoPath) {
		if s.deepsec != nil && s.deepsec.Configured() && strings.TrimSpace(meta.Repository) != "" {
			resolved, err := s.deepsec.ResolveRepository(orgID, meta.Repository)
			if err != nil {
				return nil, err
			}
			meta.RepoPath = resolved
		} else if strings.TrimSpace(meta.RepoPath) == "" {
			meta.RepoPath = job.Repository
		}
	}
	if s.deepsec != nil && s.deepsec.Configured() {
		s.applyDeepsecDefaults(&meta.Options, meta.Command == "init")
	}
	return meta, nil
}

func (s *Server) handleDeepsecTaskResume(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.deepsecJob(w, r, orgID)
	if !ok {
		return
	}
	if s.deepsec == nil || !s.deepsec.Configured() {
		writeErr(w, r, http.StatusServiceUnavailable, "deepsec_not_configured", "DeepSec is not configured", "")
		return
	}
	if s.deepsec.IsRunning(job.TaskID) {
		writeErr(w, r, http.StatusConflict, "task_running", "DeepSec task is already running", "")
		return
	}
	meta, err := s.deepsecRunFromJob(orgID, job)
	if err != nil {
		writeErr(w, r, http.StatusBadRequest, "deepsec_metadata_unavailable", err.Error(), "")
		return
	}
	if meta.Command == "" {
		meta.Command = "init"
	}
	if err := validateDeepsecTimeout(meta.TimeoutSeconds); err != nil {
		writeErr(w, r, http.StatusBadRequest, "invalid_timeout", err.Error(), "")
		return
	}
	if err := validateDeepsecOutPath(meta.Command, meta.Options.Out); err != nil {
		writeErr(w, r, http.StatusBadRequest, "invalid_out_path", err.Error(), "")
		return
	}
	if meta.Command == "sandbox" {
		if err := validateDeepsecOutPath(meta.Subcommand, meta.Options.Out); err != nil {
			writeErr(w, r, http.StatusBadRequest, "invalid_out_path", err.Error(), "")
			return
		}
	}
	runReq := deepsec.RunRequest{
		TaskID: job.TaskID, Workspace: job.Workspace, RepoPath: meta.RepoPath,
		ProjectID: job.TaskID, Command: meta.Command, Subcommand: meta.Subcommand,
		Options: meta.Options, TimeoutSeconds: meta.TimeoutSeconds,
	}
	if !s.startDeepsecRun(w, r, orgID, job, runReq) {
		return
	}
	if refreshed, err := s.store.GetDeepsecJob(r.Context(), orgID, job.TaskID); err == nil {
		job = refreshed
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"job": job, "task": job}})
}

type deepsecRunOverride struct {
	Command        string                  `json:"command"`
	Subcommand     string                  `json:"subcommand"`
	TimeoutSeconds *int                    `json:"timeout_seconds"`
	Options        *deepsec.CommandOptions `json:"options"`
	deepsec.CommandOptions
}

func decodeOptionalDeepsecOverride(r *http.Request) (deepsecRunOverride, bool, error) {
	var override deepsecRunOverride
	if r.Body == nil || r.ContentLength == 0 {
		return override, false, nil
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxFrameworkJSONBytes+1))
	if err != nil {
		return override, false, err
	}
	if len(raw) > maxFrameworkJSONBytes {
		return override, false, errors.New("request body exceeds 2 MiB")
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return override, false, nil
	}
	if err := json.Unmarshal(raw, &override); err != nil {
		return override, false, err
	}
	return override, true, nil
}

func normalizeDeepsecSandboxSubcommand(subcommand string) (string, error) {
	sub := strings.ToLower(strings.TrimSpace(subcommand))
	switch sub {
	case "init", "scan", "process", "report", "status", "export":
		return sub, nil
	default:
		return "", errors.New("unsupported deepsec sandbox subcommand " + sub)
	}
}

func applyDeepsecOverride(meta *deepsec.TaskMeta, override deepsecRunOverride, baseURL string) error {
	if strings.TrimSpace(override.Command) != "" {
		normalized, err := normalizeDeepsecCommand(override.Command, "")
		if err != nil {
			return err
		}
		meta.Command = normalized
	}
	if strings.TrimSpace(override.Subcommand) != "" {
		meta.Subcommand = strings.TrimSpace(override.Subcommand)
	}
	if meta.Command == "sandbox" {
		sub, err := normalizeDeepsecSandboxSubcommand(meta.Subcommand)
		if err != nil {
			return err
		}
		meta.Subcommand = sub
	}
	if override.TimeoutSeconds != nil {
		meta.TimeoutSeconds = *override.TimeoutSeconds
	}
	merged := meta.Options
	if override.Options != nil {
		merged = mergeCommandOptions(merged, *override.Options)
	}
	merged = mergeCommandOptions(merged, override.CommandOptions)
	sanitizeDeepsecCommandOptions(&merged, baseURL)
	meta.Options = merged
	return nil
}

func (s *Server) handleDeepsecTaskRetry(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.deepsecJob(w, r, orgID)
	if !ok {
		return
	}
	if s.deepsec == nil || !s.deepsec.Configured() {
		writeErr(w, r, http.StatusServiceUnavailable, "deepsec_not_configured", "DeepSec is not configured", "")
		return
	}
	if s.deepsec.IsRunning(job.TaskID) {
		writeErr(w, r, http.StatusConflict, "task_running", "DeepSec task is already running", "")
		return
	}
	if !terminalDeepsecStatus(job.Status) {
		writeErr(w, r, http.StatusConflict, "task_active", "only a terminal task can be retried", "")
		return
	}
	meta, err := s.deepsecRunFromJob(orgID, job)
	if err != nil {
		writeErr(w, r, http.StatusBadRequest, "deepsec_metadata_unavailable", err.Error(), "")
		return
	}
	override, _, decodeErr := decodeOptionalDeepsecOverride(r)
	if decodeErr != nil {
		writeErr(w, r, http.StatusBadRequest, "invalid_json", "request body is not valid JSON", "")
		return
	}
	if blocked, reason, blockErr := s.store.ExposureBlocked(r.Context(), orgID); blockErr != nil {
		writeStoreErr(w, r, s.log, blockErr)
		return
	} else if blocked {
		writeErr(w, r, http.StatusLocked, "kill_switch", reason,
			"disable the exposure kill switch before updating a DeepSec task")
		return
	}
	if err := applyDeepsecOverride(meta, override, s.deepsec.Config().BaseURL); err != nil {
		writeErr(w, r, http.StatusBadRequest, "invalid_command", err.Error(), "")
		return
	}
	if err := validateDeepsecTimeout(meta.TimeoutSeconds); err != nil {
		writeErr(w, r, http.StatusBadRequest, "invalid_timeout", err.Error(), "")
		return
	}
	normalized, normErr := normalizeDeepsecCommand(meta.Command, "")
	if normErr != nil {
		writeErr(w, r, http.StatusBadRequest, "invalid_command", normErr.Error(), "")
		return
	}
	meta.Command = normalized
	if err := validateDeepsecOutPath(meta.Command, meta.Options.Out); err != nil {
		writeErr(w, r, http.StatusBadRequest, "invalid_out_path", err.Error(), "")
		return
	}
	if meta.Command == "sandbox" {
		if err := validateDeepsecOutPath(meta.Subcommand, meta.Options.Out); err != nil {
			writeErr(w, r, http.StatusBadRequest, "invalid_out_path", err.Error(), "")
			return
		}
	}
	if err := deepsec.SaveMeta(job.Workspace, meta); err != nil {
		writeErr(w, r, http.StatusInternalServerError, "deepsec_metadata_failed", "DeepSec task metadata could not be saved", "")
		return
	}
	runReq := deepsec.RunRequest{
		TaskID: job.TaskID, Workspace: job.Workspace, RepoPath: meta.RepoPath,
		ProjectID: job.TaskID, Command: meta.Command, Subcommand: meta.Subcommand,
		Options: meta.Options, TimeoutSeconds: meta.TimeoutSeconds,
	}
	if !s.startDeepsecRun(w, r, orgID, job, runReq) {
		return
	}
	if refreshed, err := s.store.GetDeepsecJob(r.Context(), orgID, job.TaskID); err == nil {
		job = refreshed
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"job": job, "task": job}})
}

func (s *Server) handleDeepsecTaskCommand(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.deepsecJob(w, r, orgID)
	if !ok {
		return
	}
	if s.deepsec == nil || !s.deepsec.Configured() {
		writeErr(w, r, http.StatusServiceUnavailable, "deepsec_not_configured", "DeepSec is not configured", "")
		return
	}
	if s.deepsec.IsRunning(job.TaskID) {
		writeErr(w, r, http.StatusConflict, "task_running", "DeepSec task is already running", "")
		return
	}
	var req deepsecRunOverride
	if err := decodeDeepsecJSON(r, &req); err != nil {
		writeDecodeErr(w, r, err)
		return
	}
	if strings.TrimSpace(req.Command) == "" {
		writeErr(w, r, http.StatusBadRequest, "command_required", "command is required", "")
		return
	}
	meta, err := s.deepsecRunFromJob(orgID, job)
	if err != nil {
		writeErr(w, r, http.StatusBadRequest, "deepsec_metadata_unavailable", err.Error(), "")
		return
	}
	override := req
	if blocked, reason, blockErr := s.store.ExposureBlocked(r.Context(), orgID); blockErr != nil {
		writeStoreErr(w, r, s.log, blockErr)
		return
	} else if blocked {
		writeErr(w, r, http.StatusLocked, "kill_switch", reason,
			"disable the exposure kill switch before updating a DeepSec task")
		return
	}
	if err := applyDeepsecOverride(meta, override, s.deepsec.Config().BaseURL); err != nil {
		writeErr(w, r, http.StatusBadRequest, "invalid_command", err.Error(), "")
		return
	}
	if err := validateDeepsecTimeout(meta.TimeoutSeconds); err != nil {
		writeErr(w, r, http.StatusBadRequest, "invalid_timeout", err.Error(), "")
		return
	}
	normalized, normErr := normalizeDeepsecCommand(meta.Command, "")
	if normErr != nil {
		writeErr(w, r, http.StatusBadRequest, "invalid_command", normErr.Error(), "")
		return
	}
	meta.Command = normalized
	if err := validateDeepsecOutPath(meta.Command, meta.Options.Out); err != nil {
		writeErr(w, r, http.StatusBadRequest, "invalid_out_path", err.Error(), "")
		return
	}
	if meta.Command == "sandbox" {
		if err := validateDeepsecOutPath(meta.Subcommand, meta.Options.Out); err != nil {
			writeErr(w, r, http.StatusBadRequest, "invalid_out_path", err.Error(), "")
			return
		}
	}
	if err := deepsec.SaveMeta(job.Workspace, meta); err != nil {
		writeErr(w, r, http.StatusInternalServerError, "deepsec_metadata_failed", "DeepSec task metadata could not be saved", "")
		return
	}
	runReq := deepsec.RunRequest{
		TaskID: job.TaskID, Workspace: job.Workspace, RepoPath: meta.RepoPath,
		ProjectID: job.TaskID, Command: meta.Command, Subcommand: meta.Subcommand,
		Options: meta.Options, TimeoutSeconds: meta.TimeoutSeconds,
	}
	if !s.startDeepsecRun(w, r, orgID, job, runReq) {
		return
	}
	if refreshed, err := s.store.GetDeepsecJob(r.Context(), orgID, job.TaskID); err == nil {
		job = refreshed
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"job": job, "task": job}})
}

func (s *Server) handleDeepsecTaskExport(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.deepsecJob(w, r, orgID)
	if !ok {
		return
	}
	if s.deepsec == nil || !s.deepsec.Configured() {
		writeErr(w, r, http.StatusServiceUnavailable, "deepsec_not_configured", "DeepSec is not configured", "")
		return
	}
	if s.deepsec.IsRunning(job.TaskID) {
		writeErr(w, r, http.StatusConflict, "task_running", "DeepSec task is already running", "")
		return
	}
	override, _, err := decodeOptionalDeepsecOverride(r)
	if err != nil {
		writeErr(w, r, http.StatusBadRequest, "invalid_json", "request body is not valid JSON", "")
		return
	}
	meta, metaErr := s.deepsecRunFromJob(orgID, job)
	if metaErr != nil {
		writeErr(w, r, http.StatusBadRequest, "deepsec_metadata_unavailable", metaErr.Error(), "")
		return
	}
	meta.Command = "export"
	meta.Subcommand = ""
	if blocked, reason, blockErr := s.store.ExposureBlocked(r.Context(), orgID); blockErr != nil {
		writeStoreErr(w, r, s.log, blockErr)
		return
	} else if blocked {
		writeErr(w, r, http.StatusLocked, "kill_switch", reason,
			"disable the exposure kill switch before updating a DeepSec task")
		return
	}
	if err := applyDeepsecOverride(meta, override, s.deepsec.Config().BaseURL); err != nil {
		writeErr(w, r, http.StatusBadRequest, "invalid_command", err.Error(), "")
		return
	}
	meta.Command = "export"
	if err := validateDeepsecTimeout(meta.TimeoutSeconds); err != nil {
		writeErr(w, r, http.StatusBadRequest, "invalid_timeout", err.Error(), "")
		return
	}
	if strings.TrimSpace(meta.Options.Format) == "" {
		meta.Options.Format = "json"
	}
	if strings.TrimSpace(meta.Options.Out) == "" {
		if meta.Options.Format == "md-dir" {
			meta.Options.Out = "exports/findings"
		} else {
			meta.Options.Out = "exports/" + job.TaskID + "-findings.json"
		}
	}
	if err := validateDeepsecOutPath(meta.Command, meta.Options.Out); err != nil {
		writeErr(w, r, http.StatusBadRequest, "invalid_out_path", err.Error(), "")
		return
	}
	if err := deepsec.SaveMeta(job.Workspace, meta); err != nil {
		writeErr(w, r, http.StatusInternalServerError, "deepsec_metadata_failed", "DeepSec task metadata could not be saved", "")
		return
	}
	runReq := deepsec.RunRequest{
		TaskID: job.TaskID, Workspace: job.Workspace, RepoPath: meta.RepoPath,
		ProjectID: job.TaskID, Command: "export", Options: meta.Options, TimeoutSeconds: meta.TimeoutSeconds,
	}
	if !s.startDeepsecRun(w, r, orgID, job, runReq) {
		return
	}
	if refreshed, err := s.store.GetDeepsecJob(r.Context(), orgID, job.TaskID); err == nil {
		job = refreshed
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"data": map[string]any{"job": job, "task": job}})
}

func (s *Server) handleDeepsecTaskArtifacts(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.deepsecJob(w, r, orgID)
	if !ok {
		return
	}
	payload := s.deepsecTaskPayload(r.Context(), orgID, job)
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{
		"artifacts": payload["artifacts"], "reports": payload["reports"],
		"exports": payload["exports"], "console": payload["console"],
	}})
}

func (s *Server) handleDeepsecTaskArtifact(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.deepsecJob(w, r, orgID)
	if !ok {
		return
	}
	if s.deepsec == nil || !s.deepsec.Configured() {
		writeErr(w, r, http.StatusServiceUnavailable, "deepsec_not_configured", "DeepSec is not configured", "")
		return
	}
	rel := r.PathValue("path")
	if rel == "" {
		rel = strings.TrimPrefix(r.URL.Path, "/v1/frameworks/deepsec/tasks/"+job.TaskID+"/artifacts/")
	}
	raw, contentType, err := s.deepsec.ReadArtifact(job.Workspace, rel)
	if err != nil {
		writeErr(w, r, http.StatusNotFound, "artifact_not_found", "artifact could not be read", "")
		return
	}
	filename := strings.NewReplacer(`"`, "_", `\`, "_", ";", "_", "\r", "", "\n", "").Replace(filepath.Base(rel))
	lowerRel := strings.ToLower(rel)
	activeExt := strings.HasSuffix(lowerRel, ".html") || strings.HasSuffix(lowerRel, ".htm") ||
		strings.HasSuffix(lowerRel, ".xml") || strings.HasSuffix(lowerRel, ".xhtml") ||
		strings.HasSuffix(lowerRel, ".xsl") || strings.HasSuffix(lowerRel, ".xslt") ||
		strings.HasSuffix(lowerRel, ".mht") || strings.HasSuffix(lowerRel, ".mhtml") ||
		strings.HasSuffix(lowerRel, ".hta") || strings.HasSuffix(lowerRel, ".svg") ||
		strings.HasSuffix(lowerRel, ".js") || strings.HasSuffix(lowerRel, ".mjs")
	if r.URL.Query().Get("download") == "1" || activeExt || isActiveBrowserMIME(contentType) {
		w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "sandbox; default-src 'none'")
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

func (s *Server) handleDeepsecTaskReport(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.deepsecJob(w, r, orgID)
	if !ok {
		return
	}
	if s.deepsec == nil {
		writeErr(w, r, http.StatusServiceUnavailable, "deepsec_not_configured", "DeepSec is not configured", "")
		return
	}
	details, _ := s.inspectDeepsecCached(job)
	reports := []deepsec.Artifact{}
	if details != nil {
		reports = details.Reports
	}
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	chosen := ""
	for _, report := range reports {
		lower := strings.ToLower(report.Name)
		if format == "md" && strings.HasSuffix(lower, ".md") {
			chosen = report.Path
			break
		}
		if format == "json" && strings.HasSuffix(lower, ".json") {
			chosen = report.Path
			break
		}
		if chosen == "" && (strings.HasSuffix(lower, ".md") || strings.HasSuffix(lower, ".json")) {
			chosen = report.Path
		}
	}
	var content string
	contentType := "text/plain; charset=utf-8"
	if chosen != "" {
		raw, ct, err := s.deepsec.ReadArtifact(job.Workspace, chosen)
		if err == nil {
			content = string(raw)
			contentType = ct
		}
	}
	if r.URL.Query().Get("raw") == "1" && chosen != "" {
		filename := strings.NewReplacer(`"`, "_", `\`, "_", ";", "_", "\r", "", "\n", "").Replace(filepath.Base(chosen))
		lowerChosen := strings.ToLower(chosen)
		activeExt := strings.HasSuffix(lowerChosen, ".html") || strings.HasSuffix(lowerChosen, ".htm") ||
			strings.HasSuffix(lowerChosen, ".xml") || strings.HasSuffix(lowerChosen, ".xhtml") ||
			strings.HasSuffix(lowerChosen, ".xsl") || strings.HasSuffix(lowerChosen, ".xslt") ||
			strings.HasSuffix(lowerChosen, ".mht") || strings.HasSuffix(lowerChosen, ".mhtml") ||
			strings.HasSuffix(lowerChosen, ".hta") || strings.HasSuffix(lowerChosen, ".svg") ||
			strings.HasSuffix(lowerChosen, ".js") || strings.HasSuffix(lowerChosen, ".mjs")
		if activeExt || isActiveBrowserMIME(contentType) {
			w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "sandbox; default-src 'none'")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", contentType)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, content)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{
		"reports": reports, "name": chosen, "content": content, "content_type": contentType,
	}})
}
