package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"golang.org/x/sync/singleflight"

	"github.com/orbitscale-oss/orbitscale/internal/scanpolicy"
	"github.com/orbitscale-oss/orbitscale/internal/store"
	"github.com/orbitscale-oss/orbitscale/internal/strix"
)

const (
	strixRecentEventLimit  = 300
	strixLogTailBytes      = 128 << 10
	strixUICacheMaxEntries = 64
	strixUICacheTermTTL    = 5 * time.Minute
	strixUICacheActiveTTL  = 1500 * time.Millisecond
)

type strixUICacheEntry struct {
	raw          json.RawMessage
	status       string
	jobUpdatedAt time.Time
	expiresAt    time.Time
}

type strixUICache struct {
	mu      sync.Mutex
	entries map[string]strixUICacheEntry
	group   singleflight.Group
}

func strixUICacheKey(orgID, taskID string) string {
	return orgID + "\x00" + taskID
}

func (s *Server) getCachedStrixUI(orgID string, job *store.StrixJob) (json.RawMessage, bool) {
	if job == nil {
		return nil, false
	}
	key := strixUICacheKey(orgID, job.TaskID)
	now := time.Now()
	s.strixUICache.mu.Lock()
	defer s.strixUICache.mu.Unlock()
	entry, ok := s.strixUICache.entries[key]
	if !ok {
		return nil, false
	}
	if !now.Before(entry.expiresAt) || entry.status != job.Status || !entry.jobUpdatedAt.Equal(job.UpdatedAt) {
		delete(s.strixUICache.entries, key)
		return nil, false
	}
	return entry.raw, true
}

func (s *Server) putCachedStrixUI(orgID string, job *store.StrixJob, effectiveStatus string, raw json.RawMessage) {
	if job == nil || len(raw) == 0 {
		return
	}
	ttl := strixUICacheActiveTTL
	if terminalStrixStatus(effectiveStatus) {
		ttl = strixUICacheTermTTL
	}
	key := strixUICacheKey(orgID, job.TaskID)
	now := time.Now()
	s.strixUICache.mu.Lock()
	defer s.strixUICache.mu.Unlock()
	if s.strixUICache.entries == nil {
		s.strixUICache.entries = map[string]strixUICacheEntry{}
	}
	if _, exists := s.strixUICache.entries[key]; !exists && len(s.strixUICache.entries) >= strixUICacheMaxEntries {
		for k, v := range s.strixUICache.entries {
			if !now.Before(v.expiresAt) {
				delete(s.strixUICache.entries, k)
			}
		}
		for k := range s.strixUICache.entries {
			if len(s.strixUICache.entries) < strixUICacheMaxEntries {
				break
			}
			delete(s.strixUICache.entries, k)
		}
	}
	s.strixUICache.entries[key] = strixUICacheEntry{
		raw:          raw,
		status:       job.Status,
		jobUpdatedAt: job.UpdatedAt,
		expiresAt:    now.Add(ttl),
	}
}

func (s *Server) invalidateStrixUICache(orgID, taskID string) {
	s.strixUICache.mu.Lock()
	defer s.strixUICache.mu.Unlock()
	if len(s.strixUICache.entries) == 0 {
		return
	}
	if taskID != "" {
		delete(s.strixUICache.entries, strixUICacheKey(orgID, taskID))
		return
	}
	prefix := orgID + "\x00"
	for k := range s.strixUICache.entries {
		if strings.HasPrefix(k, prefix) {
			delete(s.strixUICache.entries, k)
		}
	}
}

func (s *Server) strixTaskDetail(ctx context.Context, taskID string) (*strix.TaskDetail, error) {
	return s.strix.GetTaskDetailBounded(ctx, taskID, strixRecentEventLimit, strixLogTailBytes)
}

func (s *Server) handleStrixStatus(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	data := map[string]any{
		"configured": s.strix != nil && s.strix.Configured(),
		"reachable":  false,
		"error":      "",
	}
	if blocked, reason, err := s.store.ExposureBlocked(r.Context(), orgID); err == nil {
		data["kill_switch"] = blocked
		if blocked {
			data["blocked_reason"] = reason
		}
	}
	if s.strix != nil && s.strix.Configured() {
		key := "strix:" + strings.TrimSpace(s.strix.BaseURL())
		val, err := s.fwPerf.healthCheck(r.Context(), key, 5*time.Second, func(ctx context.Context) (any, error) {
			return s.strix.HealthStatus(ctx)
		})
		if err != nil {
			data["error"] = s.redactStrixError(err)
		} else {
			data["reachable"] = true
			if health, _ := val.(*strix.HealthStatus); health != nil {
				if strings.TrimSpace(health.Model) != "" {
					data["model"] = health.Model
				}
				if strings.TrimSpace(health.FallbackModel) != "" {
					data["fallback_model"] = health.FallbackModel
				}
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": data})
}

func (s *Server) handleStrixOptions(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	capabilities := map[string]any{
		"scan_modes":                 []string{"quick", "standard", "deep"},
		"scope_modes":                []string{"auto", "diff", "full"},
		"fail_on":                    []string{"critical", "high", "medium", "low", "info"},
		"approval_modes":             []string{"ask", "auto"},
		"approval_timeouts":          []string{"block", "allow"},
		"source_repo_supported":      true,
		"target_list_supported":      true,
		"instruction_file_supported": true,
		"skills_dirs_supported":      true,
		"workspace_files_unlimited":  true,
		"config_supported":           true,
		"mcp_config_supported":       true,
		"mcp_selector_supported":     true,
		"resume_supported":           true,
		"targets_unlimited":          true,
		"timeout_optional":           true,
		"timeout_unlimited":          true,
		"max_turns_optional":         true,
		"max_turns_unlimited":        true,
		"token_ceiling":              false,
		"cli_flags": []string{
			"--target", "--target-list", "--instruction", "--instruction-file",
			"--skills", "--skills-dir", "--workspace-file", "--scan-mode",
			"--scope-mode", "--diff-base", "--fail-on", "--max-budget",
			"--max-turns", "--config", "--mcp-config", "--mcp-server",
			"--mcp-exclude", "--resume",
		},
	}
	if s.strix == nil || !s.strix.Configured() {
		capabilities["repositories"] = []string{}
		writeJSON(w, http.StatusOK, map[string]any{"data": capabilities})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	repositories, err := s.strix.Repositories(ctx, orgID)
	if err != nil {
		capabilities["repositories"] = []string{}
		capabilities["warning"] = "source repository inventory is unavailable"
		writeJSON(w, http.StatusOK, map[string]any{"data": capabilities})
		return
	}
	capabilities["repositories"] = repositories
	writeJSON(w, http.StatusOK, map[string]any{"data": capabilities})
}

type strixCreateRequest struct {
	ScopeID                 string                `json:"scope_id"`
	Name                    string                `json:"name"`
	Targets                 []string              `json:"targets"`
	TargetList              string                `json:"target_list"`
	TargetLists             []strix.WorkspaceFile `json:"target_lists"`
	Goal                    string                `json:"goal"`
	Instruction             string                `json:"instruction"`
	InstructionFile         string                `json:"instruction_file"`
	ScanMode                string                `json:"scan_mode"`
	ScopeMode               string                `json:"scope_mode"`
	DiffBase                string                `json:"diff_base"`
	MaxBudgetUSD            float64               `json:"max_budget_usd"`
	MaxTurns                int                   `json:"max_turns"`
	MaxTokens               int64                 `json:"max_tokens"` // deprecated: accepted for compatibility and ignored
	FailOn                  string                `json:"fail_on"`
	Skills                  []string              `json:"skills"`
	SkillsDirs              []string              `json:"skills_dirs"`
	SkillsDir               []string              `json:"skills_dir"`
	Config                  string                `json:"config"`
	MCPConfig               string                `json:"mcp_config"`
	MCPServers              []string              `json:"mcp_servers"`
	MCPServer               []string              `json:"mcp_server"`
	MCPExclude              []string              `json:"mcp_exclude"`
	Resume                  string                `json:"resume"`
	TimeoutSeconds          int                   `json:"timeout_seconds"`
	ActionApprovals         bool                  `json:"action_approvals"`
	ActionApprovalMode      string                `json:"action_approval_mode"`
	ActionApprovalTimeout   int                   `json:"action_approval_timeout_seconds"`
	ActionApprovalOnTimeout string                `json:"action_approval_on_timeout"`
	WorkspaceFiles          []strix.WorkspaceFile `json:"workspace_files"`
	SourceRepository        string                `json:"source_repository"`
	Metadata                map[string]any        `json:"metadata"`
}

func (s *Server) handleCreateStrixTask(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	if !s.strixConfigured(w, r) {
		return
	}
	var req strixCreateRequest
	if err := decodeStrixJSON(r, &req); err != nil {
		writeDecodeErr(w, r, err)
		return
	}
	scope, ok := s.requireStrixScope(w, r, orgID, strings.TrimSpace(req.ScopeID))
	if !ok {
		return
	}
	targetListLines := extractStrixTargetListLines(req.TargetList, req.TargetLists)
	// Reject tenant-supplied config overrides, MCP server definitions, and
	// cross-tenant resume paths.
	req.Config = ""
	req.MCPConfig = ""
	req.MCPServers = nil
	req.MCPServer = nil
	req.Resume = ""
	var targets []string
	var err error
	if len(req.Targets) > 0 {
		targets, err = normalizeStrixTargets(scope.Domain, req.Targets)
		if err != nil {
			writeErr(w, r, http.StatusBadRequest, "invalid_target", err.Error(), "Targets must be the authorized scope or one of its subdomains.")
			return
		}
	} else if len(targetListLines) == 0 && strings.TrimSpace(req.Resume) == "" {
		targets = []string{scope.Domain}
	}
	if len(targetListLines) > 0 {
		if _, err := normalizeStrixTargets(scope.Domain, targetListLines); err != nil {
			writeErr(w, r, http.StatusBadRequest, "invalid_target", err.Error(), "Target-list entries must be inside the authorized scope and subdomains.")
			return
		}
	}
	instruction := strings.TrimSpace(req.Instruction)
	if instruction == "" {
		instruction = strings.TrimSpace(req.Goal)
	}
	if instruction == "" && strings.TrimSpace(req.InstructionFile) == "" {
		instruction = "Map the authorized external attack surface, validate exploitable vulnerabilities, and record every asset and finding. Do not test hosts outside the supplied targets."
	}
	if instruction == "" && strings.TrimSpace(req.InstructionFile) != "" {
		req.InstructionFile = s.appendFrameworkEvasion(req.InstructionFile, "strix")
		req.InstructionFile = s.appendFrameworkNoiseFilter(req.InstructionFile)
	} else {
		instruction = s.appendFrameworkEvasion(instruction, "strix")
		if !strings.Contains(req.InstructionFile, scanpolicy.Header) {
			instruction = s.appendFrameworkNoiseFilter(instruction)
		}
	}
	if req.TimeoutSeconds < 0 {
		writeErr(w, r, http.StatusBadRequest, "invalid_timeout", "timeout_seconds cannot be negative", "")
		return
	}
	if req.MaxTurns < 0 {
		writeErr(w, r, http.StatusBadRequest, "invalid_turns", "max_turns cannot be negative", "")
		return
	}
	if req.MaxBudgetUSD < 0 {
		writeErr(w, r, http.StatusBadRequest, "invalid_budget", "max_budget_usd cannot be negative", "")
		return
	}
	if strings.TrimSpace(req.ScanMode) == "" {
		req.ScanMode = "deep"
	}
	if strings.TrimSpace(req.ScopeMode) == "" {
		req.ScopeMode = "auto"
	}
	sourceRepository := strings.TrimSpace(req.SourceRepository)
	if sourceRepository != "" && !validStrixRepository(sourceRepository) {
		writeErr(w, r, http.StatusBadRequest, "invalid_source_repository",
			"source_repository must be a relative repository name", "")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = "Orbitscale: " + scope.Domain
	}
	bridgeReq := strix.CreateTaskRequest{
		Name: name, Targets: targets, TargetList: req.TargetList, TargetLists: req.TargetLists,
		Instruction: instruction, InstructionFile: req.InstructionFile,
		ScanMode: req.ScanMode, ScopeMode: req.ScopeMode, DiffBase: strings.TrimSpace(req.DiffBase),
		MaxBudgetUSD: req.MaxBudgetUSD, MaxTurns: req.MaxTurns,
		FailOn: strings.ToLower(strings.TrimSpace(req.FailOn)),
		Skills: cleanStrings(req.Skills), SkillsDirs: req.SkillsDirs, SkillsDir: req.SkillsDir,
		Config: req.Config, MCPConfig: req.MCPConfig,
		MCPServers: cleanStrings(req.MCPServers), MCPServer: cleanStrings(req.MCPServer),
		MCPExclude: cleanStrings(req.MCPExclude), Resume: strings.TrimSpace(req.Resume),
		TimeoutSeconds:  req.TimeoutSeconds,
		ActionApprovals: req.ActionApprovals, ActionApprovalMode: req.ActionApprovalMode,
		ActionApprovalTimeout:   req.ActionApprovalTimeout,
		ActionApprovalOnTimeout: req.ActionApprovalOnTimeout,
		WorkspaceFiles:          req.WorkspaceFiles,
		SourceRepository:        sourceRepository,
		Metadata:                req.Metadata,
	}
	if sourceRepository != "" {
		bridgeReq.SourceNamespace = orgID
	}
	task, err := s.strix.CreateTask(r.Context(), bridgeReq)
	if err != nil {
		writeErr(w, r, http.StatusBadGateway, "strix_create_failed", s.redactStrixError(err), "check the private Strix bridge and model configuration")
		return
	}
	job, err := s.store.CreateStrixJob(r.Context(), orgID, scope.ID, task, bridgeReq)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	if s.strixSyncer != nil {
		_, _, _ = s.strixSyncer.SyncJob(r.Context(), *job)
		if refreshed, refreshErr := s.store.GetStrixJob(r.Context(), orgID, job.TaskID); refreshErr == nil {
			job = refreshed
		}
	}
	writeJSON(w, http.StatusCreated, map[string]any{"data": s.redactStrixPublicValue(
		map[string]any{"task": task, "job": job},
	)})
}

func (s *Server) handleListStrixTasks(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	jobs, err := s.store.ListStrixJobs(r.Context(), orgID, limit)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	writeJSON(w, http.StatusOK, s.redactStrixPublicValue(map[string]any{"data": jobs}))
}

func (s *Server) strixJob(w http.ResponseWriter, r *http.Request, orgID string) (*store.StrixJob, bool) {
	job, err := s.store.GetStrixJob(r.Context(), orgID, r.PathValue("id"))
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return nil, false
	}
	return job, true
}

func (s *Server) handleStrixTaskDetail(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.strixJob(w, r, orgID)
	if !ok {
		return
	}
	uiView := strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("view")), "ui")
	if !uiView {
		writeJSON(w, http.StatusOK, map[string]any{"data": s.strixTaskBundle(r.Context(), orgID, job, false)})
		return
	}
	if raw, hit := s.getCachedStrixUI(orgID, job); hit {
		writeRawJSON(w, http.StatusOK, raw)
		return
	}
	key := strixUICacheKey(orgID, job.TaskID)
	baseCtx := context.WithoutCancel(r.Context())
	val, err, _ := s.strixUICache.group.Do(key, func() (any, error) {
		if raw, hit := s.getCachedStrixUI(orgID, job); hit {
			return raw, nil
		}
		bundle := s.strixTaskBundle(baseCtx, orgID, job, true)
		raw, err := json.Marshal(map[string]any{"data": bundle})
		if err != nil {
			return nil, err
		}
		if _, hasErr := bundle["detail_error"]; !hasErr {
			if _, hasCfgErr := bundle["error"]; !hasCfgErr {
				effectiveStatus := job.Status
				if task, ok := bundle["task"].(map[string]any); ok {
					if status, ok := task["status"].(string); ok && strings.TrimSpace(status) != "" {
						effectiveStatus = status
					}
				} else if task, ok := bundle["task"].(strix.Task); ok && strings.TrimSpace(task.Status) != "" {
					effectiveStatus = task.Status
				}
				s.putCachedStrixUI(orgID, job, effectiveStatus, raw)
			}
		}
		return json.RawMessage(raw), nil
	})
	if err != nil {
		writeErr(w, r, http.StatusInternalServerError, "strix_encode_failed", "Strix task detail could not be encoded", "")
		return
	}
	writeRawJSON(w, http.StatusOK, val.(json.RawMessage))
}

func writeRawJSON(w http.ResponseWriter, status int, raw json.RawMessage) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(raw)
}

func trimTextTail(text string, limit int) string {
	if limit <= 0 || len(text) <= limit {
		return text
	}
	return text[len(text)-limit:]
}

func (s *Server) strixTaskBundle(ctx context.Context, orgID string, job *store.StrixJob, uiView bool) map[string]any {
	if job == nil {
		return map[string]any{}
	}
	if s.strix == nil {
		return map[string]any{"job": job, "error": "framework bridge is not configured"}
	}
	sctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	var (
		detail *strix.TaskDetail
		err    error
	)
	if uiView {
		detail, err = s.strix.GetTaskUIDetail(sctx, job.TaskID, strixRecentEventLimit, strixLogTailBytes)
	} else {
		detail, err = s.strixTaskDetail(sctx, job.TaskID)
	}
	if err != nil {
		model := ""
		if health, healthErr := s.strix.HealthStatus(sctx); healthErr == nil && health != nil {
			model = strings.TrimSpace(health.Model)
		}
		return map[string]any{"job": job, "model": model, "detail_error": s.redactStrixError(err)}
	}
	usageSummary, _ := s.store.GetStrixUsage(ctx, "strix", orgID, job.TaskID)
	model := strings.TrimSpace(detail.Usage.Model)
	if model == "" && usageSummary != nil {
		model = strings.TrimSpace(usageSummary.Model)
	}
	if model == "" {
		if health, healthErr := s.strix.HealthStatus(sctx); healthErr == nil && health != nil {
			model = strings.TrimSpace(health.Model)
		}
	}
	eventsTotal := max(detail.EventsTotal, len(detail.Events))
	events := detail.Events
	if len(events) > strixRecentEventLimit {
		events = events[len(events)-strixRecentEventLimit:]
	}
	payload := map[string]any{
		"job": job, "task": detail.Task, "agents": detail.Agents,
		"events": events, "events_total": eventsTotal, "events_truncated": eventsTotal > len(events),
		"findings": detail.Findings, "approvals": detail.Approvals,
		"usage": detail.Usage, "usage_summary": usageSummary, "model": model,
	}
	if !uiView {
		payload["run"] = detail.Run
		payload["assets"] = detail.Assets
		payload["coverage"] = detail.Coverage
		payload["report"] = detail.Report
		payload["artifacts"] = detail.Artifacts
	}
	if eventsTotal == 0 && strings.TrimSpace(detail.Logs) != "" {
		payload["logs"] = trimTextTail(detail.Logs, strixLogTailBytes)
	}
	if strings.TrimSpace(detail.Traceback) != "" {
		payload["traceback"] = trimTextTail(detail.Traceback, strixLogTailBytes)
	}
	redacted, ok := s.redactStrixPublicValue(payload).(map[string]any)
	if !ok {
		return payload
	}
	return redacted
}

// strixTaskLiveBundle is the small SSE snapshot payload. It avoids fetching or
// serializing the full run transcript on every poll tick.
func (s *Server) strixTaskLiveBundle(ctx context.Context, orgID string, job *store.StrixJob) map[string]any {
	if job == nil {
		return map[string]any{}
	}
	if s.strix == nil {
		return map[string]any{"job": job, "error": "framework bridge is not configured"}
	}
	sctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	task, err := s.strix.GetTask(sctx, job.TaskID)
	if err != nil {
		return map[string]any{"job": job, "detail_error": s.redactStrixError(err)}
	}
	usageSummary, _ := s.store.GetStrixUsage(ctx, "strix", orgID, job.TaskID)
	taskSummary := map[string]any{
		"id": task.ID, "status": task.Status, "run_name": task.RunName, "name": task.Name,
		"created_at": task.CreatedAt, "updated_at": task.UpdatedAt, "paused": task.Paused,
	}
	for _, field := range []struct {
		key   string
		value any
	}{
		{"started_at", task.StartedAt}, {"finished_at", task.FinishedAt}, {"timeout_at", task.TimeoutAt},
		{"exit_code", task.ExitCode},
	} {
		if field.value != nil {
			taskSummary[field.key] = field.value
		}
	}
	if strings.TrimSpace(task.LastError) != "" {
		taskSummary["last_error"] = s.redactStrixError(errors.New(task.LastError))
	}
	if usageSummary != nil {
		payload := map[string]any{"job": job, "task": taskSummary, "usage_summary": usageSummary}
		if model := strings.TrimSpace(usageSummary.Model); model != "" {
			payload["model"] = model
		}
		return s.redactStrixPublicValue(payload).(map[string]any)
	}
	return s.redactStrixPublicValue(map[string]any{"job": job, "task": taskSummary}).(map[string]any)
}

func (s *Server) handleStrixTaskControl(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.strixJob(w, r, orgID)
	if !ok || !s.strixConfigured(w, r) {
		return
	}
	var req struct {
		Action string `json:"action"`
	}
	if err := decodeStrixJSON(r, &req); err != nil {
		writeDecodeErr(w, r, err)
		return
	}
	action := strings.ToLower(strings.TrimSpace(req.Action))
	switch action {
	case "pause", "resume", "cancel":
	default:
		writeErr(w, r, http.StatusBadRequest, "invalid_action", "action must be pause, resume, or cancel", "")
		return
	}
	if action == "resume" {
		if _, ok := s.requireStrixScope(w, r, orgID, job.ScopeID); !ok {
			return
		}
	}
	out, err := s.strix.Action(r.Context(), job.TaskID, action, nil)
	if err != nil {
		writeErr(w, r, http.StatusBadGateway, "strix_control_failed", s.redactStrixError(err), "")
		return
	}
	s.syncStrixAfterAction(r.Context(), job)
	s.invalidateStrixUICache(orgID, job.TaskID)
	writeJSON(w, http.StatusOK, map[string]any{"data": s.redactStrixPublicValue(out)})
}

func (s *Server) handleStrixTaskExtend(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.strixJob(w, r, orgID)
	if !ok || !s.strixConfigured(w, r) {
		return
	}
	var req struct {
		Seconds int `json:"seconds"`
	}
	if err := decodeStrixJSON(r, &req); err != nil {
		writeDecodeErr(w, r, err)
		return
	}
	if req.Seconds <= 0 {
		writeErr(w, r, http.StatusBadRequest, "invalid_seconds", "seconds must be greater than 0", "")
		return
	}
	if _, ok := s.requireStrixScope(w, r, orgID, job.ScopeID); !ok {
		return
	}
	out, err := s.strix.Action(r.Context(), job.TaskID, "extend", req)
	if err != nil {
		writeErr(w, r, http.StatusBadGateway, "strix_extend_failed", s.redactStrixError(err), "")
		return
	}
	s.syncStrixAfterAction(r.Context(), job)
	s.invalidateStrixUICache(orgID, job.TaskID)
	writeJSON(w, http.StatusOK, map[string]any{"data": s.redactStrixPublicValue(out)})
}

func (s *Server) handleStrixTaskInstruction(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.strixJob(w, r, orgID)
	if !ok || !s.strixConfigured(w, r) {
		return
	}
	var req struct {
		Text string `json:"text"`
		Kind string `json:"kind"`
	}
	if err := decodeStrixJSON(r, &req); err != nil {
		writeDecodeErr(w, r, err)
		return
	}
	if _, ok := s.requireStrixScope(w, r, orgID, job.ScopeID); !ok {
		return
	}
	out, err := s.strix.Action(r.Context(), job.TaskID, "instruction", req)
	if err != nil {
		writeErr(w, r, http.StatusBadGateway, "strix_instruction_failed", s.redactStrixError(err), "pause or cancel the active run before appending a goal, constraint, scope note, or credential instruction.")
		return
	}
	s.syncStrixAfterAction(r.Context(), job)
	s.invalidateStrixUICache(orgID, job.TaskID)
	writeJSON(w, http.StatusAccepted, map[string]any{"data": s.redactStrixPublicValue(out)})
}

func (s *Server) handleStrixTaskApprovals(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.strixJob(w, r, orgID)
	if !ok || !s.strixConfigured(w, r) {
		return
	}
	if terminalStrixStatus(job.Status) {
		detail, err := s.strixTaskDetail(r.Context(), job.TaskID)
		if err == nil {
			writeJSON(w, http.StatusOK, map[string]any{"data": s.redactStrixPublicValue(detail.Approvals)})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{
			"pending": []any{}, "can_decide": false, "history": []any{},
		}})
		return
	}
	out, err := s.strix.Approvals(r.Context(), job.TaskID)
	if err != nil {
		detail, detailErr := s.strixTaskDetail(r.Context(), job.TaskID)
		if detailErr == nil {
			writeJSON(w, http.StatusOK, map[string]any{"data": s.redactStrixPublicValue(detail.Approvals)})
			return
		}
		writeErr(w, r, http.StatusBadGateway, "strix_approvals_unavailable",
			"Strix action approvals are not available for this run", "")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": s.redactStrixPublicValue(out)})
}

func (s *Server) handleStrixTaskApprovalDecision(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.strixJob(w, r, orgID)
	if !ok || !s.strixConfigured(w, r) {
		return
	}
	if _, ok := s.requireStrixScope(w, r, orgID, job.ScopeID); !ok {
		return
	}
	var req struct {
		ApprovalID string `json:"approval_id"`
		Approved   *bool  `json:"approved"`
	}
	if err := decodeStrixJSON(r, &req); err != nil {
		writeDecodeErr(w, r, err)
		return
	}
	if strings.TrimSpace(req.ApprovalID) == "" || req.Approved == nil {
		writeErr(w, r, http.StatusBadRequest, "invalid_approval_decision",
			"approval_id and boolean approved are required", "")
		return
	}
	out, err := s.strix.DecideApproval(r.Context(), job.TaskID,
		strings.TrimSpace(req.ApprovalID), *req.Approved)
	if err != nil {
		writeErr(w, r, http.StatusConflict, "strix_approval_not_settled",
			"approval is unknown, expired, already settled, or the run is no longer active", "")
		return
	}
	s.syncStrixAfterAction(r.Context(), job)
	writeJSON(w, http.StatusOK, map[string]any{"data": s.redactStrixPublicValue(out)})
}

func (s *Server) handleStrixTaskSteer(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.strixJob(w, r, orgID)
	if !ok || !s.strixConfigured(w, r) {
		return
	}
	if _, ok := s.requireStrixScope(w, r, orgID, job.ScopeID); !ok {
		return
	}
	var req struct {
		AgentID string `json:"agent_id"`
		Message string `json:"message"`
	}
	if err := decodeStrixJSON(r, &req); err != nil {
		writeDecodeErr(w, r, err)
		return
	}
	req.AgentID = strings.TrimSpace(req.AgentID)
	req.Message = strings.TrimSpace(req.Message)
	if req.AgentID == "" || req.Message == "" {
		writeErr(w, r, http.StatusBadRequest, "invalid_steer",
			"agent_id and a non-empty message are required", "")
		return
	}
	out, err := s.strix.Steer(r.Context(), job.TaskID, req.AgentID, req.Message)
	if err != nil {
		writeErr(w, r, http.StatusBadGateway, "strix_steer_failed",
			s.redactStrixError(err), "the agent may have finished")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": s.redactStrixPublicValue(out)})
}

// handleStrixTaskExport downloads a tenant-owned, reference-free report export.
// Markdown is the bridge's redacted report; JSON is the same redacted detail
// bundle the console already renders.
func (s *Server) handleStrixTaskExport(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.strixJob(w, r, orgID)
	if !ok || !s.strixConfigured(w, r) {
		return
	}
	format := strings.ToLower(strings.TrimSpace(r.PathValue("format")))
	if format == "" {
		format = frameworkExportFormat(r)
	}
	if format != "markdown" && format != "json" && format != "csv" {
		writeErr(w, r, http.StatusBadRequest, "invalid_export_format",
			"export format must be markdown, json, or csv", "")
		return
	}
	detail, err := s.strixTaskDetail(r.Context(), job.TaskID)
	if err != nil {
		writeErr(w, r, http.StatusBadGateway, "strix_export_failed", s.redactStrixError(err), "")
		return
	}
	filename := safeStrixExportName(job.TaskID) + "-report." + map[string]string{
		"markdown": "md", "json": "json", "csv": "csv",
	}[format]
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if format == "markdown" {
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, s.redactStrixText(detail.Report))
		return
	}
	if format == "json" {
		payload := s.redactStrixPublicValue(map[string]any{
			"task": detail.Task, "run": detail.Run, "agents": detail.Agents,
			"events": detail.Events, "assets": detail.Assets, "findings": detail.Findings,
			"coverage": detail.Coverage, "report": detail.Report,
			"approvals": detail.Approvals, "artifacts": detail.Artifacts,
			"usage": detail.Usage,
		})
		raw, err := json.MarshalIndent(payload, "", "  ")
		if err != nil {
			writeErr(w, r, http.StatusInternalServerError, "strix_export_failed",
				"Strix report could not be encoded", "")
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(append(raw, '\n'))
		return
	}
	rows := make([][]string, 0, len(detail.Findings)+len(detail.Assets))
	for _, finding := range detail.Findings {
		rows = append(rows, []string{
			"finding", finding.Severity, finding.Name, finding.Status,
			firstExportString(finding.Summary, finding.Evidence), finding.VulnClass,
		})
	}
	for _, asset := range detail.Assets {
		rows = append(rows, []string{
			"asset", asset.Type, firstExportString(asset.Value, asset.URL, asset.Domain, asset.IP),
			asset.Service, asset.URL, frameworkIntCell(asset.Port),
		})
	}
	body, contentType, err := frameworkCSVDownload([]string{
		"kind", "type_or_severity", "name_or_value", "status_or_service",
		"evidence_or_url", "detail",
	}, rows)
	if err != nil {
		writeErr(w, r, http.StatusInternalServerError, "strix_export_failed",
			"Strix report could not be encoded", "")
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(s.redactStrixText(string(body))))
}

func safeStrixExportName(taskID string) string {
	name := regexp.MustCompile(`[^a-zA-Z0-9._-]+`).ReplaceAllString(taskID, "-")
	name = strings.Trim(name, "-.")
	if name == "" {
		return "strix-task"
	}
	return name
}

func (s *Server) handleStrixTaskStream(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.strixJob(w, r, orgID)
	if !ok {
		return
	}
	if !s.strixConfigured(w, r) {
		return
	}
	serveFrameworkStream(w, r, frameworkStreamOptions{
		Event: "snapshot",
		Snapshot: func(ctx context.Context) (any, bool, error) {
			current, err := s.store.GetStrixJob(ctx, orgID, job.TaskID)
			if err != nil {
				return nil, false, err
			}
			bundle := s.strixTaskLiveBundle(ctx, orgID, current)
			return bundle, strixBundleTerminal(current, bundle), nil
		},
		ErrorEvent: func(err error) string {
			return s.redactStrixError(err)
		},
		WriteStreamErr: func(w http.ResponseWriter, r *http.Request, _ error) {
			writeErr(w, r, http.StatusBadGateway, "strix_stream_failed",
				"Strix task stream could not be loaded", "")
		},
	})
}

func strixBundleTerminal(job *store.StrixJob, bundle map[string]any) bool {
	if job != nil && terminalStrixStatus(job.Status) {
		return true
	}
	for _, key := range []string{"task", "job"} {
		row, _ := bundle[key].(map[string]any)
		if row == nil {
			continue
		}
		if status, ok := row["status"].(string); ok && terminalStrixStatus(status) {
			return true
		}
	}
	return false
}

func (s *Server) handleStrixTaskLogs(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.strixJob(w, r, orgID)
	if !ok || !s.strixConfigured(w, r) {
		return
	}
	var logs string
	var events []any
	var agents []any
	logsErr := s.strix.GetTaskSubresource(r.Context(), job.TaskID, "logs", "", &logs)
	eventsErr := s.strix.GetTaskSubresource(r.Context(), job.TaskID, "events", fmt.Sprintf("tail=%d", strixRecentEventLimit), &events)
	agentsErr := s.strix.GetTaskSubresource(r.Context(), job.TaskID, "agents", "", &agents)
	if logsErr != nil || eventsErr != nil || agentsErr != nil {
		detail, err := s.strixTaskDetail(r.Context(), job.TaskID)
		if err != nil {
			writeErr(w, r, http.StatusBadGateway, "strix_logs_failed", s.redactStrixError(err), "")
			return
		}
		ev := detail.Events
		if len(ev) > strixRecentEventLimit {
			ev = ev[len(ev)-strixRecentEventLimit:]
		}
		writeJSON(w, http.StatusOK, map[string]any{"data": s.redactStrixPublicValue(map[string]any{
			"logs": trimTextTail(detail.Logs, strixLogTailBytes), "events": ev,
			"events_total": max(detail.EventsTotal, len(detail.Events)), "agents": detail.Agents,
		})})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": s.redactStrixPublicValue(map[string]any{
		"logs": trimTextTail(logs, strixLogTailBytes), "events": events,
		"events_total": len(events), "agents": agents,
	})})
}

func (s *Server) handleStrixTaskRetry(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.strixJob(w, r, orgID)
	if !ok || !s.strixConfigured(w, r) {
		return
	}
	var req struct {
		Instruction string   `json:"instruction"`
		Targets     []string `json:"targets"`
	}
	if err := decodeStrixJSON(r, &req); err != nil {
		writeDecodeErr(w, r, err)
		return
	}
	scope, ok := s.requireStrixScope(w, r, orgID, job.ScopeID)
	if !ok {
		return
	}
	if !terminalStrixStatus(job.Status) {
		writeErr(w, r, http.StatusConflict, "task_active", "only a terminal task can be retried", "")
		return
	}
	var err error
	if len(req.Targets) > 0 {
		req.Targets, err = normalizeStrixTargets(scope.Domain, req.Targets)
		if err != nil {
			writeErr(w, r, http.StatusBadRequest, "invalid_target", err.Error(), "")
			return
		}
	}
	out, err := s.strix.Action(r.Context(), job.TaskID, "retry", req)
	if err != nil {
		writeErr(w, r, http.StatusBadGateway, "strix_retry_failed", s.redactStrixError(err), "")
		return
	}
	task := decodeStrixTask(out)
	if task == nil || task.ID == "" {
		writeErr(w, r, http.StatusBadGateway, "strix_retry_failed", "bridge returned no retry task", "")
		return
	}
	var createReq strix.CreateTaskRequest
	if len(job.Request) > 0 {
		_ = json.Unmarshal(job.Request, &createReq)
	}
	if len(req.Targets) > 0 {
		createReq.Targets = req.Targets
	}
	if strings.TrimSpace(req.Instruction) != "" {
		createReq.Instruction = strings.TrimSpace(createReq.Instruction + "\n\nFollow-up: " + req.Instruction)
	}
	createReq.Instruction = task.Instruction
	if len(task.Targets) > 0 {
		createReq.Targets = task.Targets
	}
	next, err := s.store.CreateStrixJob(r.Context(), orgID, job.ScopeID, task, createReq)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	s.invalidateStrixUICache(orgID, job.TaskID)
	writeJSON(w, http.StatusCreated, map[string]any{"data": s.redactStrixPublicValue(
		map[string]any{"task": task, "job": next},
	)})
}

func (s *Server) handleStrixTaskSync(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.strixJob(w, r, orgID)
	if !ok {
		return
	}
	if s.strixSyncer == nil {
		writeErr(w, r, http.StatusServiceUnavailable, "strix_not_configured", "Strix sync is not configured", "")
		return
	}
	assets, findings, err := s.strixSyncer.SyncJob(r.Context(), *job)
	if err != nil {
		writeErr(w, r, http.StatusBadGateway, "strix_sync_failed", s.redactStrixError(err), "")
		return
	}
	s.invalidateStrixUICache(orgID, job.TaskID)
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"assets": assets, "findings": findings}})
}

func (s *Server) handleSyncStrix(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	if s.strixSyncer == nil {
		writeErr(w, r, http.StatusServiceUnavailable, "strix_not_configured", "Strix sync is not configured", "")
		return
	}
	jobs, assets, findings, err := s.strixSyncer.SyncOrg(r.Context(), orgID)
	if err != nil {
		writeErr(w, r, http.StatusBadGateway, "strix_sync_failed", s.redactStrixError(err), "")
		return
	}
	s.invalidateStrixUICache(orgID, "")
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{
		"jobs": jobs, "assets": assets, "findings": findings,
	}})
}

func (s *Server) handleListStrixAssets(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	scopeID := strings.TrimSpace(r.URL.Query().Get("scope_id"))
	if !validateStrixScopeFilter(w, r, scopeID) {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	items, total, err := s.store.ListStrixAssets(r.Context(), orgID, store.StrixAssetFilter{
		TaskID: r.URL.Query().Get("task_id"), ScopeID: scopeID,
		Type: r.URL.Query().Get("type"), Query: r.URL.Query().Get("q"),
		Limit: limit, Offset: offset,
	})
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	writeJSON(w, http.StatusOK, s.redactStrixPublicValue(map[string]any{"data": items, "total": total}))
}

func (s *Server) handleListStrixFindings(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	scopeID := strings.TrimSpace(r.URL.Query().Get("scope_id"))
	if !validateStrixScopeFilter(w, r, scopeID) {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	items, total, err := s.store.ListStrixFindings(r.Context(), orgID, store.StrixFindingFilter{
		TaskID: r.URL.Query().Get("task_id"), ScopeID: scopeID,
		Severity: r.URL.Query().Get("severity"), Query: r.URL.Query().Get("q"),
		Limit: limit, Offset: offset,
	})
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	writeJSON(w, http.StatusOK, s.redactStrixPublicValue(map[string]any{"data": items, "total": total}))
}

func (s *Server) handleStrixUsage(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	scopeID := strings.TrimSpace(r.URL.Query().Get("scope_id"))
	if !validateStrixScopeFilter(w, r, scopeID) {
		return
	}
	taskID := strings.TrimSpace(r.URL.Query().Get("task_id"))
	if taskID != "" {
		usage, err := s.store.GetStrixUsage(r.Context(), "strix", orgID, taskID)
		if err != nil {
			writeStoreErr(w, r, s.log, err)
			return
		}
		writeJSON(w, http.StatusOK, s.redactStrixPublicValue(map[string]any{
			"data": []store.StrixUsage{*usage}, "summary": summarizeStrixUsage([]store.StrixUsage{*usage}),
		}))
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	rows, err := s.store.ListStrixUsage(r.Context(), "strix", orgID, scopeID, limit)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	writeJSON(w, http.StatusOK, s.redactStrixPublicValue(map[string]any{
		"data": rows, "summary": summarizeStrixUsage(rows), "total": len(rows),
	}))
}

func summarizeStrixUsage(rows []store.StrixUsage) map[string]any {
	var requests, input, output, cacheRead, cacheWrite, reasoning, total int64
	var cost float64
	byModel := map[string]map[string]any{}
	for _, row := range rows {
		requests += row.Requests
		input += row.InputTokens
		output += row.OutputTokens
		cacheRead += row.CacheReadTokens
		cacheWrite += row.CacheWriteTokens
		reasoning += row.ReasoningTokens
		total += row.TotalTokens
		cost += row.CostUSD
		model := row.Model
		if model == "" {
			model = "unknown"
		}
		bucket := byModel[model]
		if bucket == nil {
			bucket = map[string]any{
				"model": model, "provider": row.Provider, "requests": int64(0),
				"input_tokens": int64(0), "output_tokens": int64(0),
				"cache_read_tokens": int64(0), "total_tokens": int64(0), "cost_usd": float64(0),
			}
			byModel[model] = bucket
		}
		bucket["requests"] = bucket["requests"].(int64) + row.Requests
		bucket["input_tokens"] = bucket["input_tokens"].(int64) + row.InputTokens
		bucket["output_tokens"] = bucket["output_tokens"].(int64) + row.OutputTokens
		bucket["cache_read_tokens"] = bucket["cache_read_tokens"].(int64) + row.CacheReadTokens
		bucket["total_tokens"] = bucket["total_tokens"].(int64) + row.TotalTokens
		bucket["cost_usd"] = bucket["cost_usd"].(float64) + row.CostUSD
	}
	models := make([]map[string]any, 0, len(byModel))
	for _, bucket := range byModel {
		models = append(models, bucket)
	}
	return map[string]any{
		"tasks": len(rows), "requests": requests, "input_tokens": input,
		"output_tokens": output, "cache_read_tokens": cacheRead,
		"cache_write_tokens": cacheWrite, "reasoning_tokens": reasoning,
		"total_tokens": total, "cost_usd": cost, "by_model": models,
	}
}

const maxStrixJSONBytes = 16 << 20

func decodeStrixJSON(r *http.Request, dst any) error {
	defer r.Body.Close()
	dec := json.NewDecoder(io.LimitReader(r.Body, maxStrixJSONBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("invalid JSON body: %w", err)
	}
	return nil
}

func extractStrixTargetListLines(targetList string, targetLists []strix.WorkspaceFile) []string {
	var lines []string
	addContent := func(content string) {
		for _, line := range strings.Split(content, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			lines = append(lines, line)
		}
	}
	addContent(targetList)
	for _, file := range targetLists {
		addContent(file.Content)
	}
	return lines
}

func (s *Server) strixSubresourceHandler(
	w http.ResponseWriter, r *http.Request,
	resource, query string,
	fetchDirect func(context.Context, string) (any, error),
	pickFallback func(*strix.TaskDetail) any,
) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.strixJob(w, r, orgID)
	if !ok || !s.strixConfigured(w, r) {
		return
	}
	if fetchDirect != nil {
		if out, err := fetchDirect(r.Context(), job.TaskID); err == nil {
			writeJSON(w, http.StatusOK, map[string]any{"data": s.redactStrixPublicValue(out)})
			return
		}
	} else if resource != "" {
		var out any
		if err := s.strix.GetTaskSubresource(r.Context(), job.TaskID, resource, query, &out); err == nil {
			writeJSON(w, http.StatusOK, map[string]any{"data": s.redactStrixPublicValue(out)})
			return
		}
	}
	detail, err := s.strixTaskDetail(r.Context(), job.TaskID)
	if err != nil {
		writeErr(w, r, http.StatusBadGateway, "strix_task_load_failed", s.redactStrixError(err), "")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": s.redactStrixPublicValue(pickFallback(detail))})
}

func (s *Server) handleStrixTaskAssets(w http.ResponseWriter, r *http.Request) {
	s.strixSubresourceHandler(w, r, "assets", "", func(ctx context.Context, id string) (any, error) {
		var out []strix.Asset
		err := s.strix.GetTaskSubresource(ctx, id, "assets", "", &out)
		return out, err
	}, func(detail *strix.TaskDetail) any { return detail.Assets })
}

func (s *Server) handleStrixTaskCoverage(w http.ResponseWriter, r *http.Request) {
	s.strixSubresourceHandler(w, r, "coverage", "", nil, func(detail *strix.TaskDetail) any { return detail.Coverage })
}

func (s *Server) handleStrixTaskReport(w http.ResponseWriter, r *http.Request) {
	s.strixSubresourceHandler(w, r, "report", "", func(ctx context.Context, id string) (any, error) {
		var report string
		if err := s.strix.GetTaskSubresource(ctx, id, "report", "", &report); err != nil {
			return nil, err
		}
		return map[string]any{"report": report}, nil
	}, func(detail *strix.TaskDetail) any {
		return map[string]any{"report": detail.Report}
	})
}

func (s *Server) handleStrixTaskArtifacts(w http.ResponseWriter, r *http.Request) {
	s.strixSubresourceHandler(w, r, "artifacts", "", nil, func(detail *strix.TaskDetail) any { return detail.Artifacts })
}

func (s *Server) handleStrixTaskRun(w http.ResponseWriter, r *http.Request) {
	s.strixSubresourceHandler(w, r, "run", "", nil, func(detail *strix.TaskDetail) any { return detail.Run })
}

func (s *Server) handleStrixTaskFindings(w http.ResponseWriter, r *http.Request) {
	s.strixSubresourceHandler(w, r, "findings", "", func(ctx context.Context, id string) (any, error) {
		var out []strix.Finding
		err := s.strix.GetTaskSubresource(ctx, id, "findings", "", &out)
		return out, err
	}, func(detail *strix.TaskDetail) any { return detail.Findings })
}

func (s *Server) handleStrixTaskEvents(w http.ResponseWriter, r *http.Request) {
	s.strixSubresourceHandler(w, r, "events", fmt.Sprintf("tail=%d", strixRecentEventLimit), nil, func(detail *strix.TaskDetail) any { return detail.Events })
}

func (s *Server) handleStrixTaskAgents(w http.ResponseWriter, r *http.Request) {
	s.strixSubresourceHandler(w, r, "agents", "", nil, func(detail *strix.TaskDetail) any { return detail.Agents })
}

func (s *Server) handleStrixTaskApprovalHistory(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.strixJob(w, r, orgID)
	if !ok || !s.strixConfigured(w, r) {
		return
	}
	out, err := s.strix.ApprovalHistory(r.Context(), job.TaskID)
	if err != nil {
		detail, detailErr := s.strixTaskDetail(r.Context(), job.TaskID)
		if detailErr == nil {
			writeJSON(w, http.StatusOK, map[string]any{"data": s.redactStrixPublicValue(detail.Approvals)})
			return
		}
		writeErr(w, r, http.StatusBadGateway, "strix_approvals_unavailable",
			"Strix approval history is not available for this run", "")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": s.redactStrixPublicValue(out)})
}

func (s *Server) handleStrixTaskUsage(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.strixJob(w, r, orgID)
	if !ok || !s.strixConfigured(w, r) {
		return
	}
	usage, err := s.strix.GetTaskUsage(r.Context(), job.TaskID)
	if err != nil {
		detail, detailErr := s.strixTaskDetail(r.Context(), job.TaskID)
		if detailErr != nil {
			writeErr(w, r, http.StatusBadGateway, "strix_usage_unavailable",
				s.redactStrixError(err), "")
			return
		}
		usage = &detail.Usage
	}
	usageSummary, _ := s.store.GetStrixUsage(r.Context(), "strix", orgID, job.TaskID)
	writeJSON(w, http.StatusOK, map[string]any{"data": s.redactStrixPublicValue(map[string]any{
		"usage": usage, "usage_summary": usageSummary,
	})})
}

func (s *Server) requireStrixScope(w http.ResponseWriter, r *http.Request, orgID, scopeID string) (*store.CheckupScope, bool) {
	scopeID = strings.TrimSpace(scopeID)
	if !requireStrixScopeID(w, r, scopeID) {
		return nil, false
	}
	scope, err := s.store.GetCheckupScope(r.Context(), orgID, scopeID)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return nil, false
	}
	if reason := scope.ValidationBlockReason(); reason != "" {
		writeErr(w, r, http.StatusForbidden, "scope_not_ready", reason,
			"verify control of the scope before running or resuming an offensive framework task")
		return nil, false
	}
	if blocked, reason, err := s.store.ExposureBlocked(r.Context(), orgID); err != nil {
		writeStoreErr(w, r, s.log, err)
		return nil, false
	} else if blocked {
		writeErr(w, r, http.StatusLocked, "kill_switch", reason,
			"disable the exposure kill switch before running or resuming a task")
		return nil, false
	}
	return scope, true
}

func validateStrixScopeFilter(w http.ResponseWriter, r *http.Request, scopeID string) bool {
	if strings.TrimSpace(scopeID) == "" {
		return true
	}
	if _, err := uuid.Parse(scopeID); err != nil {
		writeErr(w, r, http.StatusBadRequest, "invalid_scope_id", "scope_id must be a UUID", "")
		return false
	}
	return true
}

func requireStrixScopeID(w http.ResponseWriter, r *http.Request, scopeID string) bool {
	if strings.TrimSpace(scopeID) == "" {
		writeErr(w, r, http.StatusBadRequest, "scope_required", "scope_id is required", "select a verified scope")
		return false
	}
	return validateStrixScopeFilter(w, r, scopeID)
}

func (s *Server) strixConfigured(w http.ResponseWriter, r *http.Request) bool {
	if s.strix != nil && s.strix.Configured() {
		return true
	}
	writeErr(w, r, http.StatusServiceUnavailable, "strix_not_configured", "Strix is not configured on this Orbitscale instance", "")
	return false
}

func (s *Server) redactStrixError(err error) string {
	if err == nil {
		return ""
	}
	text := err.Error()
	if s.strix != nil {
		base := strings.TrimSpace(s.strix.BaseURL())
		if base != "" {
			text = strings.ReplaceAll(text, base, "[private strix bridge]")
			if u, parseErr := url.Parse(base); parseErr == nil && u.Host != "" {
				text = strings.ReplaceAll(text, u.Host, "private-strix-bridge")
			}
		}
		text = s.redactStrixText(text)
	}
	return strixErrorAddressPattern.ReplaceAllString(text, "[private address]")
}

var strixErrorAddressPattern = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b`)

type strixRedactor struct {
	base    string
	host    string
	secrets []string
}

func newStrixRedactor(s *Server) strixRedactor {
	if s == nil || s.strix == nil {
		return strixRedactor{}
	}
	r := strixRedactor{base: strings.TrimSpace(s.strix.BaseURL()), secrets: s.strix.SensitiveValues()}
	if r.base != "" {
		if u, err := url.Parse(r.base); err == nil {
			r.host = u.Host
		}
	}
	return r
}

func (r strixRedactor) text(text string) string {
	if text == "" {
		return text
	}
	changed := false
	if r.base != "" && strings.Contains(text, r.base) {
		text = strings.ReplaceAll(text, r.base, "[private strix bridge]")
		changed = true
	}
	if r.host != "" && strings.Contains(text, r.host) {
		text = strings.ReplaceAll(text, r.host, "private-strix-bridge")
		changed = true
	}
	for _, secret := range r.secrets {
		if secret != "" && strings.Contains(text, secret) {
			text = strings.ReplaceAll(text, secret, "[redacted]")
			changed = true
		}
	}
	if strix.NeedsTextRedaction(text) {
		text = strix.RedactURLSecretsInText(strix.RedactRuntimeHostsInText(text))
		changed = true
	}
	if !changed {
		return text
	}
	return text
}

func (s *Server) redactStrixText(text string) string {
	return newStrixRedactor(s).text(text)
}

func (r strixRedactor) stringSlice(in []string) []string {
	if in == nil {
		return nil
	}
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = r.text(s)
	}
	return out
}

func (r strixRedactor) mapAny(in map[string]any) map[string]any {
	if in == nil {
		return nil
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = r.value(v)
	}
	return out
}

func (r strixRedactor) workspaceFiles(in []strix.WorkspaceFile) []strix.WorkspaceFile {
	if in == nil {
		return nil
	}
	out := make([]strix.WorkspaceFile, len(in))
	for i, f := range in {
		out[i] = strix.WorkspaceFile{Path: r.text(f.Path), Content: r.text(f.Content)}
	}
	return out
}

func (r strixRedactor) job(v store.StrixJob) store.StrixJob {
	v.RunName = r.text(v.RunName)
	v.Name = r.text(v.Name)
	v.Targets = r.stringSlice(v.Targets)
	v.Instruction = r.text(v.Instruction)
	v.LastError = r.text(v.LastError)
	return v
}

func (r strixRedactor) usage(v store.StrixUsage) store.StrixUsage {
	v.RunID = r.text(v.RunID)
	v.Provider = r.text(v.Provider)
	v.Model = r.text(v.Model)
	v.Data = r.mapAny(v.Data)
	return v
}

func (r strixRedactor) storeAsset(v store.StrixAsset) store.StrixAsset {
	v.Value = r.text(v.Value)
	v.Domain = r.text(v.Domain)
	v.IP = r.text(v.IP)
	v.URL = r.text(v.URL)
	v.Service = r.text(v.Service)
	v.Data = r.mapAny(v.Data)
	return v
}

func (r strixRedactor) strixAsset(v strix.Asset) strix.Asset {
	v.Value = r.text(v.Value)
	v.Domain = r.text(v.Domain)
	v.IP = r.text(v.IP)
	v.URL = r.text(v.URL)
	v.Service = r.text(v.Service)
	v.Data = r.mapAny(v.Data)
	return v
}

func (r strixRedactor) storeFinding(v store.StrixFinding) store.StrixFinding {
	v.VulnClass = r.text(v.VulnClass)
	v.Name = r.text(v.Name)
	v.Summary = r.text(v.Summary)
	v.Evidence = r.text(v.Evidence)
	v.Verification = r.text(v.Verification)
	v.Data = r.mapAny(v.Data)
	return v
}

func (r strixRedactor) strixFinding(v strix.Finding) strix.Finding {
	v.Name = r.text(v.Name)
	v.VulnClass = r.text(v.VulnClass)
	v.Summary = r.text(v.Summary)
	v.Evidence = r.text(v.Evidence)
	v.Verification = r.text(v.Verification)
	v.Data = r.mapAny(v.Data)
	return v
}

func (r strixRedactor) strixTask(v strix.Task) strix.Task {
	v.RunName = r.text(v.RunName)
	v.Name = r.text(v.Name)
	v.Targets = r.stringSlice(v.Targets)
	v.TargetList = r.text(v.TargetList)
	v.TargetLists = r.workspaceFiles(v.TargetLists)
	v.Instruction = r.text(v.Instruction)
	v.InstructionFile = r.text(v.InstructionFile)
	v.Config = r.text(v.Config)
	v.MCPConfig = r.text(v.MCPConfig)
	v.MCPServers = r.stringSlice(v.MCPServers)
	v.MCPServer = r.stringSlice(v.MCPServer)
	v.MCPExclude = r.stringSlice(v.MCPExclude)
	v.Skills = r.stringSlice(v.Skills)
	v.SkillsDirs = r.stringSlice(v.SkillsDirs)
	v.SkillsDir = r.stringSlice(v.SkillsDir)
	v.Resume = r.text(v.Resume)
	v.LastError = r.text(v.LastError)
	v.WorkspaceFiles = r.workspaceFiles(v.WorkspaceFiles)
	v.SourceRepository = r.text(v.SourceRepository)
	v.SourceNamespace = r.text(v.SourceNamespace)
	v.Metadata = r.mapAny(v.Metadata)
	return v
}

func (r strixRedactor) strixUsage(v strix.Usage) strix.Usage {
	v.Model = r.text(v.Model)
	v.Provider = r.text(v.Provider)
	v.Data = r.mapAny(v.Data)
	if v.Models != nil {
		models := make([]strix.ModelUsage, len(v.Models))
		for i, m := range v.Models {
			m.Model = r.text(m.Model)
			m.Provider = r.text(m.Provider)
			models[i] = m
		}
		v.Models = models
	}
	return v
}

func (r strixRedactor) value(value any) any {
	switch v := value.(type) {
	case string:
		return r.text(v)
	case map[string]any:
		for key, item := range v {
			v[key] = r.value(item)
		}
		return v
	case []any:
		for i, item := range v {
			v[i] = r.value(item)
		}
		return v
	case store.StrixJob:
		return r.job(v)
	case *store.StrixJob:
		if v == nil {
			return v
		}
		out := r.job(*v)
		return &out
	case []store.StrixJob:
		if v == nil {
			return v
		}
		out := make([]store.StrixJob, len(v))
		for i, item := range v {
			out[i] = r.job(item)
		}
		return out
	case store.StrixUsage:
		return r.usage(v)
	case *store.StrixUsage:
		if v == nil {
			return v
		}
		out := r.usage(*v)
		return &out
	case []store.StrixUsage:
		if v == nil {
			return v
		}
		out := make([]store.StrixUsage, len(v))
		for i, item := range v {
			out[i] = r.usage(item)
		}
		return out
	case store.StrixAsset:
		return r.storeAsset(v)
	case []store.StrixAsset:
		if v == nil {
			return v
		}
		out := make([]store.StrixAsset, len(v))
		for i, item := range v {
			out[i] = r.storeAsset(item)
		}
		return out
	case strix.Asset:
		return r.strixAsset(v)
	case []strix.Asset:
		if v == nil {
			return v
		}
		out := make([]strix.Asset, len(v))
		for i, item := range v {
			out[i] = r.strixAsset(item)
		}
		return out
	case store.StrixFinding:
		return r.storeFinding(v)
	case []store.StrixFinding:
		if v == nil {
			return v
		}
		out := make([]store.StrixFinding, len(v))
		for i, item := range v {
			out[i] = r.storeFinding(item)
		}
		return out
	case strix.Finding:
		return r.strixFinding(v)
	case []strix.Finding:
		if v == nil {
			return v
		}
		out := make([]strix.Finding, len(v))
		for i, item := range v {
			out[i] = r.strixFinding(item)
		}
		return out
	case strix.Task:
		return r.strixTask(v)
	case *strix.Task:
		if v == nil {
			return v
		}
		out := r.strixTask(*v)
		return &out
	case strix.Usage:
		return r.strixUsage(v)
	case *strix.Usage:
		if v == nil {
			return v
		}
		out := r.strixUsage(*v)
		return &out
	case nil, bool, int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64,
		float32, float64, json.Number:
		return v
	default:
		raw, err := json.Marshal(value)
		if err != nil {
			return value
		}
		var decoded any
		if err := json.Unmarshal(raw, &decoded); err != nil {
			return value
		}
		switch decoded.(type) {
		case map[string]any, []any, string:
			return r.value(decoded)
		default:
			return decoded
		}
	}
}

func (s *Server) redactStrixPublicValue(value any) any {
	return newStrixRedactor(s).value(value)
}

func terminalStrixStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "completed", "failed", "cancelled", "stopped", "interrupted", "timed_out", "token_budget_exceeded":
		return true
	default:
		return false
	}
}

func (s *Server) syncStrixAfterAction(ctx context.Context, job *store.StrixJob) {
	if s.strixSyncer == nil || job == nil {
		return
	}
	syncCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	_, _, _ = s.strixSyncer.SyncJob(syncCtx, *job)
}

func normalizeStrixTargets(scopeDomain string, targets []string) ([]string, error) {
	scopeDomain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(scopeDomain), "."))
	if scopeDomain == "" {
		return nil, errors.New("authorized scope has no domain")
	}
	if len(targets) == 0 {
		targets = []string{scopeDomain}
	}
	out := make([]string, 0, len(targets))
	seen := map[string]struct{}{}
	for _, raw := range targets {
		target := strings.TrimSpace(raw)
		if target == "" {
			continue
		}
		parseValue := target
		if !strings.Contains(parseValue, "://") {
			parseValue = "//" + parseValue
		}
		u, err := url.Parse(parseValue)
		if err != nil {
			return nil, fmt.Errorf("target %q is invalid", target)
		}
		if u.Scheme != "" && u.Scheme != "http" && u.Scheme != "https" {
			return nil, fmt.Errorf("target %q must use http or https", target)
		}
		if u.User != nil {
			return nil, fmt.Errorf("target %q must not contain embedded credentials", target)
		}
		host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
		if host == "" {
			return nil, fmt.Errorf("target %q has no hostname", target)
		}
		if host != scopeDomain && !strings.HasSuffix(host, "."+scopeDomain) {
			return nil, fmt.Errorf("target %q is outside scope %s", target, scopeDomain)
		}
		if _, ok := seen[target]; ok {
			continue
		}
		seen[target] = struct{}{}
		out = append(out, target)
	}
	if len(out) == 0 {
		return nil, errors.New("at least one target is required")
	}
	return out, nil
}

func cleanStrings(values []string) []string {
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

func validStrixRepository(value string) bool {
	value = strings.TrimSpace(strings.ReplaceAll(value, `\`, "/"))
	if value == "" || strings.HasPrefix(value, "/") || strings.ContainsRune(value, 0) {
		return false
	}
	for _, part := range strings.Split(value, "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return true
}

func decodeStrixTask(v any) *strix.Task {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	var task strix.Task
	if json.Unmarshal(raw, &task) != nil {
		return nil
	}
	return &task
}
