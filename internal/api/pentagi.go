package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/orbitscale-oss/orbitscale/internal/pentagi"
	"github.com/orbitscale-oss/orbitscale/internal/store"
)

type pentagiCreateRequest struct {
	ScopeID          string           `json:"scope_id"`
	Name             string           `json:"name"`
	Goal             string           `json:"goal"`
	Instruction      string           `json:"instruction"`
	Provider         string           `json:"provider"`
	Mode             string           `json:"mode"`
	UseAgents        bool             `json:"use_agents"`
	TimeoutSeconds   int              `json:"timeout_seconds"`
	MaxToolCalls     int              `json:"max_tool_calls"`
	ResourceIDs      []uint64         `json:"resource_ids"`
	Functions        map[string]any   `json:"functions"`
	ScopeRules       []string         `json:"scope_rules"`
	AllowRules       []string         `json:"allow_rules"`
	DenyRules        []string         `json:"deny_rules"`
	ApprovalRules    []string         `json:"approval_rules"`
	ApprovalRequired bool             `json:"approval_required"`
	Credentials      []map[string]any `json:"credentials"`
}

func (s *Server) handlePentagiStatus(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requestOrg(w, r, false); !ok {
		return
	}
	data := map[string]any{
		"configured":     s.pentagi != nil && s.pentagi.Configured(),
		"reachable":      false,
		"provider":       s.pentagiProvider,
		"default_model":  s.pentagiModel,
		"fallback_model": s.pentagiFallback,
		"error":          "",
	}
	if s.pentagi != nil && s.pentagi.Configured() {
		_, err := s.fwPerf.healthCheck(r.Context(), "pentagi:"+strings.TrimSpace(s.cfg.PentagiURL), 5*time.Second, func(ctx context.Context) (any, error) {
			return nil, s.pentagi.Health(ctx)
		})
		if err != nil {
			data["error"] = "unreachable"
		} else {
			data["reachable"] = true
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": data})
}

func (s *Server) handleCreatePentagiTask(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	if s.pentagi == nil || !s.pentagi.Configured() {
		writeErr(w, r, http.StatusServiceUnavailable, "pentagi_not_configured",
			"PentAGI is not configured", "set the server-side PentAGI connector configuration")
		return
	}
	var req pentagiCreateRequest
	if err := decodeJSON(w, r, &req, 2<<20); err != nil {
		writeDecodeErr(w, r, err)
		return
	}
	scope, err := s.store.GetCheckupScope(r.Context(), orgID, req.ScopeID)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	if reason := scope.ValidationBlockReason(); reason != "" {
		writeErr(w, r, http.StatusForbidden, "scope_not_ready", reason,
			"verify control of the scope before starting an offensive framework task")
		return
	}
	if blocked, reason, err := s.store.ExposureBlocked(r.Context(), orgID); err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	} else if blocked {
		writeErr(w, r, http.StatusLocked, "kill_switch", reason, "disable the exposure kill switch before starting a task")
		return
	}
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode == "" {
		mode = "automation"
	}
	if mode != "automation" && mode != "assistant" {
		writeErr(w, r, http.StatusBadRequest, "invalid_mode", "mode must be automation or assistant", "")
		return
	}
	if req.TimeoutSeconds < 0 {
		writeErr(w, r, http.StatusBadRequest, "invalid_timeout",
			"timeout_seconds must be 0 (unlimited) or a positive number of seconds", "")
		return
	}
	if req.MaxToolCalls < 0 {
		writeErr(w, r, http.StatusBadRequest, "invalid_budget", "budgets cannot be negative", "")
		return
	}
	provider := strings.TrimSpace(req.Provider)
	if provider == "" {
		provider = s.pentagiProvider
	}
	if provider == "" {
		provider = "custom"
	}
	target := pentagiScopeTarget(scope)
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = "Orbitscale PentAGI: " + target
	}
	goal := strings.TrimSpace(req.Goal)
	if goal == "" {
		goal = strings.TrimSpace(req.Instruction)
	}
	if goal == "" {
		goal = "Assess the authorized external attack surface of " + target +
			". Discover real assets, services, endpoints, and security-relevant findings."
	}
	goal = s.appendFrameworkEvasion(goal, "pentagi")
	goal = s.appendFrameworkNoiseFilter(goal)
	input, storedInstruction, options := composePentagiInput(req, goal, target, scope.ID, provider)
	options["mode"] = mode
	options["use_agents"] = req.UseAgents
	taskID := "pending-" + uuid.NewString()
	status := "pending_approval"
	var deadline *time.Time
	var startedAt *time.Time
	if !req.ApprovalRequired {
		taskID, status, err = s.createPentagiUpstream(r.Context(), input, provider, mode,
			req.UseAgents, req.Functions, req.ResourceIDs)
		if err != nil {
			writeErr(w, r, http.StatusBadGateway, "pentagi_create_failed", pentagiSafeError(err, input),
				"check the server-side PentAGI connector and configured model provider")
			return
		}
		createdAt := time.Now().UTC()
		startedAt = &createdAt
		if req.TimeoutSeconds > 0 {
			createdDeadline := createdAt.Add(time.Duration(req.TimeoutSeconds) * time.Second)
			deadline = &createdDeadline
		}
	}
	job, err := s.store.CreatePentagiJob(r.Context(), store.PentagiJob{
		OrgID: orgID, ScopeID: scope.ID, TaskID: taskID, Name: name,
		Instruction: storedInstruction, FrameworkInput: input, Provider: provider,
		Status: status, Options: options, DeadlineAt: deadline, StartedAt: startedAt,
		MaxToolCalls: req.MaxToolCalls,
	})
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	if !req.ApprovalRequired && s.pentagiSyncer != nil {
		_, _, _ = s.pentagiSyncer.SyncJob(r.Context(), *job)
		if refreshed, err := s.store.GetPentagiJob(r.Context(), orgID, taskID); err == nil {
			job = refreshed
		}
	}
	writeJSON(w, http.StatusCreated, map[string]any{"data": map[string]any{"job": job}})
}

func composePentagiInput(req pentagiCreateRequest, goal, target, scopeID, provider string) (string, string, map[string]any) {
	labels := make([]string, 0, len(req.Credentials))
	for i, credential := range req.Credentials {
		label := firstPentagiText(credential, "label", "name", "domain", "host", "username")
		if label == "" {
			label = fmt.Sprintf("credential-%d", i+1)
		}
		labels = append(labels, label)
	}
	rules := []string{
		"Target: " + target,
		"Authorized Orbitscale scope ID: " + scopeID,
		"Stay strictly inside the target and any allow rules. Never access Orbitscale, its control plane, or other tenant resources.",
	}
	for _, rule := range req.ScopeRules {
		if strings.TrimSpace(rule) != "" {
			rules = append(rules, "Scope rule: "+strings.TrimSpace(rule))
		}
	}
	for _, rule := range req.AllowRules {
		if strings.TrimSpace(rule) != "" {
			rules = append(rules, "Allow: "+strings.TrimSpace(rule))
		}
	}
	for _, rule := range req.DenyRules {
		if strings.TrimSpace(rule) != "" {
			rules = append(rules, "Deny: "+strings.TrimSpace(rule))
		}
	}
	for _, rule := range req.ApprovalRules {
		if strings.TrimSpace(rule) != "" {
			rules = append(rules, "Approval rule: "+strings.TrimSpace(rule))
		}
	}
	outputContract := `Finish with one fenced JSON object in this shape:
{"assets":[{"type":"url|domain|ip|service","value":"string","ip":"optional","port":0,"service":"optional","evidence":"optional"}],"findings":[{"name":"string","severity":"info|low|medium|high|critical","summary":"string","evidence":"string"}]}
Only include confirmed observations. Use findings only for genuine security-relevant observations.`

	stored := strings.Join([]string{
		goal, "Rules:", strings.Join(rules, "\n"), outputContract,
	}, "\n\n")
	full := stored
	if len(req.Credentials) > 0 {
		credentials, _ := json.Marshal(req.Credentials)
		full += pentagi.CredentialsMarker + string(credentials)
	}
	options := map[string]any{
		"mode":              "automation",
		"provider":          provider,
		"scope_rules":       req.ScopeRules,
		"allow_rules":       req.AllowRules,
		"deny_rules":        req.DenyRules,
		"approval_rules":    req.ApprovalRules,
		"approval_required": req.ApprovalRequired,
		"credential_labels": labels,
		"credential_count":  len(req.Credentials),
		"resource_ids":      req.ResourceIDs,
		"functions":         req.Functions,
		"timeout_seconds":   req.TimeoutSeconds,
		"max_tool_calls":    req.MaxToolCalls,
	}
	return full, stored, options
}

func (s *Server) createPentagiUpstream(
	ctx context.Context,
	input, provider, mode string,
	useAgents bool,
	functions map[string]any,
	resourceIDs []uint64,
) (string, string, error) {
	if strings.EqualFold(strings.TrimSpace(mode), "assistant") {
		result, err := s.pentagi.CreateAssistant(ctx, "0", pentagi.CreateAssistantRequest{
			Input: input, Provider: provider, UseAgents: useAgents,
			Functions: functions, ResourceIDs: resourceIDs,
		})
		if err != nil {
			return "", "", err
		}
		flow, _ := result["flow"].(map[string]any)
		id := pentagiAnyID(flow["id"])
		if id == "" {
			return "", "", errors.New("PentAGI created an assistant without a flow id")
		}
		status := strings.TrimSpace(pentagiAnyText(flow["status"]))
		if status == "" {
			status = "created"
		}
		return id, status, nil
	}
	task, err := s.pentagi.CreateFlow(ctx, pentagi.CreateFlowRequest{
		Input: input, Provider: provider, Functions: functions, ResourceIDs: resourceIDs,
	})
	if err != nil {
		return "", "", err
	}
	return strconv.FormatInt(task.ID, 10), task.Status, nil
}

func firstPentagiText(values map[string]any, keys ...string) string {
	for _, key := range keys {
		if value, ok := values[key]; ok {
			if text, ok := value.(string); ok && strings.TrimSpace(text) != "" {
				return strings.TrimSpace(text)
			}
		}
	}
	return ""
}

func pentagiScopeTarget(scope *store.CheckupScope) string {
	if scope == nil {
		return ""
	}
	if strings.TrimSpace(scope.Domain) != "" {
		return strings.TrimSpace(scope.Domain)
	}
	if strings.TrimSpace(scope.Value) != "" {
		return strings.TrimSpace(scope.Value)
	}
	return scope.ID
}

func (s *Server) handleListPentagiTasks(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	jobs, total, err := s.store.ListPentagiJobs(r.Context(), orgID, limit, offset)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	for index := range jobs {
		jobs[index].LastError = pentagi.RedactText(jobs[index].LastError, jobs[index].FrameworkInput)
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": jobs, "total": total})
}

func (s *Server) pentagiJob(w http.ResponseWriter, r *http.Request, orgID string) (*store.PentagiJob, bool) {
	job, err := s.store.GetPentagiJob(r.Context(), orgID, r.PathValue("id"))
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return nil, false
	}
	return job, true
}

func (s *Server) requirePentagiClient(w http.ResponseWriter, r *http.Request) bool {
	if s.pentagi != nil && s.pentagi.Configured() {
		return true
	}
	writeErr(w, r, http.StatusServiceUnavailable, "pentagi_not_configured", "PentAGI is not configured", "")
	return false
}

func (s *Server) handleApprovePentagiTask(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.pentagiJob(w, r, orgID)
	if !ok {
		return
	}
	if (job.Status != "pending_approval" && job.Status != "approving") || !strings.HasPrefix(job.TaskID, "pending-") {
		writeErr(w, r, http.StatusConflict, "not_pending", "task is not awaiting approval", "")
		return
	}
	if !s.requirePentagiClient(w, r) {
		return
	}
	scope, err := s.store.GetCheckupScope(r.Context(), orgID, job.ScopeID)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	if reason := scope.ValidationBlockReason(); reason != "" {
		writeErr(w, r, http.StatusForbidden, "scope_not_ready", reason, "")
		return
	}
	if blocked, reason, err := s.store.ExposureBlocked(r.Context(), orgID); err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	} else if blocked {
		writeErr(w, r, http.StatusLocked, "kill_switch", reason, "disable the exposure kill switch before approving a task")
		return
	}
	job, claimed, err := s.store.ClaimPentagiJobForApproval(r.Context(), orgID, job.TaskID)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	if !claimed {
		writeErr(w, r, http.StatusConflict, "not_pending", "task is not awaiting approval", "")
		return
	}
	newID, upstreamStatus, err := s.createPentagiUpstream(r.Context(), job.FrameworkInput,
		job.Provider, pentagiMode(job.Options), pentagiUseAgents(job.Options),
		pentagiFunctions(job.Options), pentagiResourceIDs(job.Options))
	if err != nil {
		message := pentagiSafeError(err, job.FrameworkInput)
		_ = s.store.UpdatePentagiJob(r.Context(), orgID, job.TaskID, "pending_approval", message, false)
		writeErr(w, r, http.StatusBadGateway, "pentagi_create_failed", message, "")
		return
	}
	var deadline *time.Time
	if timeout := pentagiTimeout(job.Options); timeout > 0 {
		value := time.Now().UTC().Add(timeout)
		deadline = &value
	}
	updated, err := s.store.ActivatePentagiJob(r.Context(), orgID, job.TaskID, newID, upstreamStatus, deadline)
	if err != nil {
		_ = s.store.UpdatePentagiJob(r.Context(), orgID, job.TaskID, "failed",
			"PentAGI created the flow but Orbitscale could not activate the task record; contact an operator", false)
		writeStoreErr(w, r, s.log, err)
		return
	}
	if s.pentagiSyncer != nil {
		_, _, _ = s.pentagiSyncer.SyncJob(r.Context(), *updated)
		if refreshed, refreshErr := s.store.GetPentagiJob(r.Context(), orgID, newID); refreshErr == nil {
			updated = refreshed
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": updated})
}

func (s *Server) handleDenyPentagiTask(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.pentagiJob(w, r, orgID)
	if !ok {
		return
	}
	denied, err := s.store.DenyPentagiJob(r.Context(), orgID, job.TaskID, "approval denied")
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	if !denied {
		writeErr(w, r, http.StatusConflict, "not_pending", "task is not awaiting approval", "")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"status": "cancelled"}})
}

func (s *Server) handlePentagiTaskControl(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.pentagiJob(w, r, orgID)
	if !ok {
		return
	}
	if strings.HasPrefix(job.TaskID, "pending-") {
		writeErr(w, r, http.StatusConflict, "not_approved", "approve the task before controlling it", "")
		return
	}
	if pentagiTerminalStatus(job.Status) {
		writeErr(w, r, http.StatusConflict, "task_closed", "task is already closed", "retry the task to start a new flow")
		return
	}
	if !s.requirePentagiClient(w, r) {
		return
	}
	var req struct {
		Action      string   `json:"action"`
		Text        string   `json:"text"`
		Name        string   `json:"name"`
		Provider    string   `json:"provider"`
		ResourceIDs []uint64 `json:"resource_ids"`
		Timeout     uint64   `json:"timeout"`
	}
	if err := decodeJSON(w, r, &req, 2<<20); err != nil {
		writeDecodeErr(w, r, err)
		return
	}
	action := strings.ToLower(strings.TrimSpace(req.Action))
	control := pentagi.ControlRequest{}
	switch action {
	case "stop":
		control.Action = "stop"
	case "finish":
		control.Action = "finish"
	case "input":
		if strings.TrimSpace(req.Text) == "" {
			writeErr(w, r, http.StatusBadRequest, "input_required", "text is required", "")
			return
		}
		control.Action = "input"
		control.Input = &req.Text
		if req.Provider != "" {
			control.Provider = &req.Provider
		}
		control.ResourceIDs = req.ResourceIDs
	case "report":
		control.Action = "report"
		if req.Timeout > 0 {
			control.Timeout = &req.Timeout
		}
	case "rename":
		if strings.TrimSpace(req.Name) == "" {
			writeErr(w, r, http.StatusBadRequest, "name_required", "name is required", "")
			return
		}
		control.Action = "rename"
		control.Name = &req.Name
	default:
		writeErr(w, r, http.StatusBadRequest, "invalid_action",
			"action must be stop, finish, input, report, or rename", "")
		return
	}
	if action == "input" || action == "report" {
		if blocked, reason, err := s.store.ExposureBlocked(r.Context(), orgID); err != nil {
			writeStoreErr(w, r, s.log, err)
			return
		} else if blocked {
			writeErr(w, r, http.StatusLocked, "kill_switch", reason,
				"disable the exposure kill switch before extending or reporting on the task")
			return
		}
	}
	out, err := s.pentagi.ControlFlow(r.Context(), job.TaskID, control)
	if err != nil {
		writeErr(w, r, http.StatusBadGateway, "pentagi_control_failed", pentagiSafeError(err, job.FrameworkInput), "")
		return
	}
	if action == "rename" {
		_ = s.store.RenamePentagiJob(r.Context(), orgID, job.TaskID, req.Name)
	}
	if action != "input" && action != "report" {
		status := pentagiControlStatus(out, job.Status)
		_ = s.store.UpdatePentagiJob(r.Context(), orgID, job.TaskID, status, "", false)
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": out})
}

func (s *Server) handleExtendPentagiTask(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.pentagiJob(w, r, orgID)
	if !ok {
		return
	}
	if pentagiTerminalStatus(job.Status) {
		writeErr(w, r, http.StatusConflict, "task_closed", "task is already closed", "")
		return
	}
	var req struct {
		Seconds int `json:"seconds"`
	}
	if err := decodeJSON(w, r, &req, 1<<20); err != nil {
		writeDecodeErr(w, r, err)
		return
	}
	if req.Seconds <= 0 {
		req.Seconds = 900
	}
	deadline, err := s.store.ExtendPentagiJob(r.Context(), orgID, job.TaskID, req.Seconds)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"deadline_at": deadline}})
}

func (s *Server) handleRetryPentagiTask(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.pentagiJob(w, r, orgID)
	if !ok {
		return
	}
	if strings.HasPrefix(job.TaskID, "pending-") || job.Status == "pending_approval" || job.Status == "approving" {
		writeErr(w, r, http.StatusConflict, "not_approved", "approve the task before retrying it", "")
		return
	}
	if !s.requirePentagiClient(w, r) {
		return
	}
	scope, err := s.store.GetCheckupScope(r.Context(), orgID, job.ScopeID)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	if reason := scope.ValidationBlockReason(); reason != "" {
		writeErr(w, r, http.StatusForbidden, "scope_not_ready", reason, "re-verify control of the scope before retrying")
		return
	}
	if blocked, reason, err := s.store.ExposureBlocked(r.Context(), orgID); err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	} else if blocked {
		writeErr(w, r, http.StatusLocked, "kill_switch", reason, "disable the exposure kill switch before retrying a task")
		return
	}
	options := clonePentagiOptions(job.Options)
	options["retry_of"] = job.TaskID
	approvalRequired, _ := options["approval_required"].(bool)
	taskID := "pending-" + uuid.NewString()
	status := "pending_approval"
	var deadline, startedAt *time.Time
	if !approvalRequired {
		newID, upstreamStatus, err := s.createPentagiUpstream(r.Context(), job.FrameworkInput,
			job.Provider, pentagiMode(job.Options), pentagiUseAgents(job.Options),
			pentagiFunctions(job.Options), pentagiResourceIDs(job.Options))
		if err != nil {
			writeErr(w, r, http.StatusBadGateway, "pentagi_retry_failed", pentagiSafeError(err, job.FrameworkInput), "")
			return
		}
		taskID = newID
		status = upstreamStatus
		createdAt := time.Now().UTC()
		startedAt = &createdAt
		if timeout := pentagiTimeout(job.Options); timeout > 0 {
			retryDeadline := createdAt.Add(timeout)
			deadline = &retryDeadline
		}
	}
	created, err := s.store.CreatePentagiJob(r.Context(), store.PentagiJob{
		OrgID: orgID, ScopeID: job.ScopeID, TaskID: taskID,
		Name: job.Name + " (retry)", Instruction: job.Instruction,
		FrameworkInput: job.FrameworkInput, Provider: job.Provider, Status: status,
		Options: options, DeadlineAt: deadline, StartedAt: startedAt,
		MaxToolCalls: job.MaxToolCalls,
	})
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	if !approvalRequired && s.pentagiSyncer != nil {
		_, _, _ = s.pentagiSyncer.SyncJob(r.Context(), *created)
	}
	writeJSON(w, http.StatusCreated, map[string]any{"data": created})
}

func (s *Server) handleSyncPentagiTask(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.pentagiJob(w, r, orgID)
	if !ok {
		return
	}
	if s.pentagiSyncer == nil {
		writeErr(w, r, http.StatusServiceUnavailable, "pentagi_not_configured", "PentAGI sync is not configured", "")
		return
	}
	assets, findings, err := s.pentagiSyncer.SyncJob(r.Context(), *job)
	if err != nil {
		writeErr(w, r, http.StatusBadGateway, "pentagi_sync_failed", pentagiSafeError(err, job.FrameworkInput), "")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"assets": assets, "findings": findings}})
}

func (s *Server) handleSyncPentagi(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	if s.pentagiSyncer == nil {
		writeErr(w, r, http.StatusServiceUnavailable, "pentagi_not_configured", "PentAGI sync is not configured", "")
		return
	}
	jobs, assets, findings, err := s.pentagiSyncer.SyncOrg(r.Context(), orgID)
	if err != nil {
		writeErr(w, r, http.StatusBadGateway, "pentagi_sync_failed", pentagi.PublicError(err), "")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{
		"jobs": jobs, "assets": assets, "findings": findings,
	}})
}

func (s *Server) handlePentagiTaskDetail(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.pentagiJob(w, r, orgID)
	if !ok {
		return
	}
	uiView := strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("view")), "ui")
	if !uiView {
		writeJSON(w, http.StatusOK, map[string]any{"data": s.pentagiTaskBundleView(r.Context(), orgID, job, false)})
		return
	}
	ttl := 2 * time.Second
	if pentagiTerminalStatus(job.Status) || strings.EqualFold(strings.TrimSpace(job.Status), "waiting") {
		ttl = 60 * time.Second
	}
	stamp := job.Status + "|" + strconv.FormatInt(job.UpdatedAt.UnixNano(), 36)
	raw, err := s.fwPerf.getOrBuildJSON(r.Context(), "pentagi:ui:"+orgID+":"+job.TaskID, stamp, ttl, func(ctx context.Context) (json.RawMessage, bool, error) {
		bundle := s.pentagiTaskBundleView(ctx, orgID, job, true)
		b, err := json.Marshal(map[string]any{"data": bundle})
		_, hasErr := bundle["error"]
		return b, err == nil && !hasErr, err
	})
	if err != nil {
		writeErr(w, r, http.StatusInternalServerError, "pentagi_encode_failed", "PentAGI task detail could not be encoded", "")
		return
	}
	writeRawJSON(w, http.StatusOK, raw)
}

func (s *Server) pentagiTaskBundle(ctx context.Context, orgID string, job *store.PentagiJob) map[string]any {
	return s.pentagiTaskBundleView(ctx, orgID, job, false)
}

func (s *Server) pentagiTaskBundleView(ctx context.Context, orgID string, job *store.PentagiJob, uiView bool) map[string]any {
	model := strings.TrimSpace(s.pentagiModel)
	bundle := map[string]any{"job": job, "model": model}
	if job == nil {
		return bundle
	}
	if strings.HasPrefix(job.TaskID, "pending-") {
		bundle["approval"] = map[string]any{"required": true, "status": job.Status}
		bundle["constraints"] = job.Options
		return pentagiRedactedMap(bundle, job.FrameworkInput)
	}
	if s.pentagi == nil || !s.pentagi.Configured() {
		bundle["error"] = "framework backend is not configured"
		return pentagiRedactedMap(bundle, job.FrameworkInput)
	}
	detail, err := s.pentagi.DetailBounded(ctx, job.TaskID)
	if err != nil {
		bundle["error"] = pentagiSafeError(err, job.FrameworkInput)
		return pentagiRedactedMap(bundle, job.FrameworkInput)
	}
	scope, _ := s.store.GetCheckupScope(ctx, orgID, job.ScopeID)
	scopeDomain := ""
	if scope != nil {
		scopeDomain = pentagiScopeTarget(scope)
	}
	assets, liveFindings := pentagi.ExtractScoped(detail, scopeDomain)
	findings := s.mergePentagiFindings(ctx, orgID, job, liveFindings)
	activity := make([]map[string]any, 0,
		len(detail.TermLogs)+len(detail.AgentLogs)+len(detail.AssistantLogs)+
			len(detail.MsgLogs)+len(detail.SearchLogs)+len(detail.Toolcalls))
	for _, row := range detail.TermLogs {
		activity = append(activity, withPentagiKind("terminal", row, uiView))
	}
	for _, row := range detail.AgentLogs {
		activity = append(activity, withPentagiKind("agent", row, uiView))
	}
	for _, row := range detail.AssistantLogs {
		activity = append(activity, withPentagiKind("assistant", row, uiView))
	}
	for _, row := range detail.MsgLogs {
		activity = append(activity, withPentagiKind("message", row, uiView))
	}
	for _, row := range detail.SearchLogs {
		activity = append(activity, withPentagiKind("search", row, uiView))
	}
	for _, row := range detail.Toolcalls {
		activity = append(activity, withPentagiKind("toolcall", row, uiView))
	}
	sortedTasks := slices.Clone(detail.Tasks)
	slices.SortStableFunc(sortedTasks, func(a, b pentagi.Task) int {
		if a.ID < b.ID {
			return -1
		}
		if a.ID > b.ID {
			return 1
		}
		return 0
	})
	sortedRuns := slices.Clone(detail.Subtasks)
	slices.SortStableFunc(sortedRuns, func(a, b pentagi.Subtask) int {
		if a.ID < b.ID {
			return -1
		}
		if a.ID > b.ID {
			return 1
		}
		return 0
	})
	bundle["task"] = detail.Flow
	if flowModel := strings.TrimSpace(detail.Flow.Model); flowModel != "" {
		bundle["model"] = flowModel
	}
	bundle["tasks"] = sortedTasks
	bundle["runs"] = sortedRuns
	bundle["assistants"] = detail.Assistants
	bundle["goals"] = pentagiGoals(sortedTasks)
	bundle["objectives"] = []map[string]any{{"instruction": job.Instruction, "name": job.Name}}
	bundle["assets"] = assets
	bundle["findings"] = findings
	bundle["scope"] = scope
	bundle["constraints"] = job.Options
	bundle["credentials"] = map[string]any{
		"redacted": true,
		"labels":   job.Options["credential_labels"],
		"count":    job.Options["credential_count"],
	}
	bundle["approval"] = map[string]any{
		"required": job.Options["approval_required"],
		"status":   job.Status,
		"rules":    job.Options["approval_rules"],
	}
	bundle["coverage"] = map[string]any{
		"tasks": len(detail.Tasks), "subtasks": len(detail.Subtasks),
		"toolcalls": len(detail.Toolcalls), "files": len(detail.Files),
		"screenshots": len(detail.Screenshots), "usage": detail.Usage,
	}
	slices.SortStableFunc(activity, func(a, b map[string]any) int {
		return strings.Compare(pentagiAnyText(a["created_at"]), pentagiAnyText(b["created_at"]))
	})
	bundle["activity"] = activity
	if usage, _, usageErr := s.store.ListFrameworkUsage(ctx, orgID, "pentagi", job.TaskID, 1); usageErr == nil && len(usage) > 0 {
		bundle["usage"] = usage[0]
	}
	if !uiView {
		bundle["raw"] = detail.Raw
	}
	safeErrors := make(map[string]string, len(detail.Errors))
	for section := range detail.Errors {
		safeErrors[section] = "section unavailable"
	}
	bundle["errors"] = safeErrors
	return pentagiRedactedMap(bundle, job.FrameworkInput)
}

func pentagiRedactedMap(value map[string]any, frameworkInput string) map[string]any {
	redacted, ok := pentagi.Redact(value, frameworkInput).(map[string]any)
	if !ok {
		return value
	}
	return redacted
}

func (s *Server) handlePentagiUsage(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	usage, aggregate, err := s.store.ListFrameworkUsage(r.Context(), orgID, "pentagi",
		r.URL.Query().Get("task_id"), limit)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": usage, "aggregate": aggregate})
}

const pentagiUIMaxFieldLen = 24 * 1024

func withPentagiKind(kind string, row map[string]any, uiView bool) map[string]any {
	out := clonePentagiOptions(row)
	out["kind"] = kind
	if uiView {
		for _, field := range []string{"text", "result", "args", "thinking", "message", "task", "output"} {
			if s, ok := out[field].(string); ok && len(s) > pentagiUIMaxFieldLen {
				out[field] = s[:pentagiUIMaxFieldLen] + "\n… [truncated]"
			}
		}
	}
	return out
}

func (s *Server) mergePentagiFindings(
	ctx context.Context, orgID string, job *store.PentagiJob, live []pentagi.Finding,
) []pentagi.Finding {
	byID := make(map[string]pentagi.Finding, len(live))
	if s.store != nil && job != nil {
		if persisted, _, err := s.store.ListPentagiFindings(ctx, orgID, job.TaskID, "", 500, 0); err == nil {
			for _, item := range persisted {
				item = redactPentagiFinding(item, job.FrameworkInput)
				f := pentagi.HydrateFinding(pentagi.Finding{
					ExternalID: item.ExternalID,
					Name:       item.Name,
					Severity:   item.Severity,
					Status:     item.Status,
					Summary:    item.Summary,
					Evidence:   item.Evidence,
					Data:       item.Data,
				})
				if !pentagi.IsValidFinding(f) {
					continue
				}
				byID[f.ExternalID] = f
			}
		}
	}
	for _, f := range live {
		if !pentagi.IsValidFinding(f) {
			continue
		}
		byID[f.ExternalID] = f
	}
	out := make([]pentagi.Finding, 0, len(byID))
	for _, f := range byID {
		out = append(out, f)
	}
	slices.SortStableFunc(out, func(a, b pentagi.Finding) int {
		if ra, rb := pentagiSeverityRank(a.Severity), pentagiSeverityRank(b.Severity); ra != rb {
			return ra - rb
		}
		return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
	})
	return out
}

func pentagiSeverityRank(sev string) int {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical":
		return 0
	case "high":
		return 1
	case "medium":
		return 2
	case "low":
		return 3
	case "info":
		return 4
	default:
		return 5
	}
}

func pentagiGoals(tasks []pentagi.Task) []map[string]any {
	out := make([]map[string]any, 0, len(tasks))
	for _, task := range tasks {
		out = append(out, map[string]any{
			"id": task.ID, "title": task.Title, "input": task.Input,
			"status": task.Status, "result": task.Result,
		})
	}
	return out
}

func (s *Server) handlePentagiTaskAssets(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.pentagiJob(w, r, orgID)
	if !ok {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	items, total, err := s.store.ListPentagiAssets(r.Context(), orgID, job.TaskID,
		r.URL.Query().Get("type"), limit, offset)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	for index := range items {
		items[index] = redactPentagiAsset(items[index], job.FrameworkInput)
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": items, "total": total})
}

func (s *Server) handlePentagiTaskFindings(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.pentagiJob(w, r, orgID)
	if !ok {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	items, total, err := s.store.ListPentagiFindings(r.Context(), orgID, job.TaskID,
		r.URL.Query().Get("severity"), limit, offset)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	for index := range items {
		items[index] = hydratePentagiStoreFinding(redactPentagiFinding(items[index], job.FrameworkInput))
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": items, "total": total})
}

func (s *Server) handleListPentagiAssets(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	items, total, err := s.store.ListPentagiAssets(r.Context(), orgID,
		r.URL.Query().Get("task_id"), r.URL.Query().Get("type"), limit, offset)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	inputs, err := s.store.PentagiJobInputs(r.Context(), orgID, pentagiAssetTaskIDs(items))
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	for index := range items {
		items[index] = redactPentagiAsset(items[index], inputs[items[index].TaskID])
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": items, "total": total})
}

func (s *Server) handleListPentagiFindings(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	items, total, err := s.store.ListPentagiFindings(r.Context(), orgID,
		r.URL.Query().Get("task_id"), r.URL.Query().Get("severity"), limit, offset)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	taskIDs := make([]string, 0, len(items))
	for _, item := range items {
		taskIDs = append(taskIDs, item.TaskID)
	}
	inputs, err := s.store.PentagiJobInputs(r.Context(), orgID, taskIDs)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	for index := range items {
		items[index] = redactPentagiFinding(items[index], inputs[items[index].TaskID])
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": items, "total": total})
}

func pentagiFunctions(options map[string]any) map[string]any {
	if options == nil {
		return nil
	}
	functions, _ := options["functions"].(map[string]any)
	return functions
}

func pentagiMode(options map[string]any) string {
	if options == nil {
		return "automation"
	}
	if mode := strings.ToLower(strings.TrimSpace(pentagiAnyText(options["mode"]))); mode == "assistant" {
		return mode
	}
	return "automation"
}

func pentagiUseAgents(options map[string]any) bool {
	if options == nil {
		return false
	}
	value, _ := options["use_agents"].(bool)
	return value
}

func pentagiResourceIDs(options map[string]any) []uint64 {
	if options == nil {
		return nil
	}
	switch values := options["resource_ids"].(type) {
	case []uint64:
		return values
	case []any:
		out := make([]uint64, 0, len(values))
		for _, value := range values {
			switch n := value.(type) {
			case float64:
				out = append(out, uint64(n))
			case json.Number:
				v, _ := n.Int64()
				out = append(out, uint64(v))
			}
		}
		return out
	default:
		return nil
	}
}

func pentagiControlStatus(out map[string]any, fallback string) string {
	status := strings.ToLower(strings.TrimSpace(firstPentagiText(out, "status")))
	switch status {
	case "created", "running", "waiting", "finished", "failed", "cancelled", "budget_exceeded":
		return status
	default:
		return fallback
	}
}

func pentagiTerminalStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "finished", "failed", "cancelled", "budget_exceeded":
		return true
	default:
		return false
	}
}

func pentagiTimeout(options map[string]any) time.Duration {
	var seconds int64
	switch value := options["timeout_seconds"].(type) {
	case float64:
		seconds = int64(value)
	case json.Number:
		seconds, _ = value.Int64()
	case int:
		seconds = int64(value)
	case int64:
		seconds = value
	}
	if seconds <= 0 {
		return 0
	}
	return time.Duration(seconds) * time.Second
}

func pentagiSafeError(err error, frameworkInput string) string {
	return pentagi.RedactText(pentagi.PublicError(err), frameworkInput)
}

func pentagiAssetTaskIDs(items []store.PentagiAsset) []string {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(items))
	for _, item := range items {
		if _, ok := seen[item.TaskID]; ok {
			continue
		}
		seen[item.TaskID] = struct{}{}
		out = append(out, item.TaskID)
	}
	return out
}

func redactPentagiAsset(asset store.PentagiAsset, frameworkInput string) store.PentagiAsset {
	asset.ExternalID = pentagi.RedactText(asset.ExternalID, frameworkInput)
	asset.Type = pentagi.RedactText(asset.Type, frameworkInput)
	asset.Value = pentagi.RedactText(asset.Value, frameworkInput)
	asset.IP = pentagi.RedactText(asset.IP, frameworkInput)
	asset.Domain = pentagi.RedactText(asset.Domain, frameworkInput)
	asset.Data = redactPentagiData(asset.Data, frameworkInput)
	return asset
}

func hydratePentagiStoreFinding(finding store.PentagiFinding) store.PentagiFinding {
	hydrated := pentagi.HydrateFinding(pentagi.Finding{
		ExternalID: finding.ExternalID,
		Name:       finding.Name,
		Severity:   finding.Severity,
		Status:     finding.Status,
		Summary:    finding.Summary,
		Evidence:   finding.Evidence,
		Data:       finding.Data,
	})
	finding.Summary = hydrated.Summary
	finding.Evidence = hydrated.Evidence
	return finding
}

func redactPentagiFinding(finding store.PentagiFinding, frameworkInput string) store.PentagiFinding {
	finding.ExternalID = pentagi.RedactText(finding.ExternalID, frameworkInput)
	finding.Name = pentagi.RedactText(finding.Name, frameworkInput)
	finding.Severity = pentagi.RedactText(finding.Severity, frameworkInput)
	finding.Status = pentagi.RedactText(finding.Status, frameworkInput)
	finding.Summary = pentagi.RedactText(finding.Summary, frameworkInput)
	finding.Evidence = pentagi.RedactText(finding.Evidence, frameworkInput)
	finding.Data = redactPentagiData(finding.Data, frameworkInput)
	return finding
}

func redactPentagiData(data map[string]any, frameworkInput string) map[string]any {
	value := pentagi.Redact(data, frameworkInput)
	redacted, ok := value.(map[string]any)
	if !ok {
		return data
	}
	return redacted
}

func clonePentagiOptions(in map[string]any) map[string]any {
	if in == nil {
		return map[string]any{}
	}
	raw, _ := json.Marshal(in)
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return out
}

func (s *Server) handleDeletePentagiTask(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.pentagiJob(w, r, orgID)
	if !ok {
		return
	}
	if !strings.HasPrefix(job.TaskID, "pending-") {
		if !s.requirePentagiClient(w, r) {
			return
		}
		if err := s.pentagi.DeleteFlow(r.Context(), job.TaskID); err != nil {
			writeErr(w, r, http.StatusBadGateway, "pentagi_delete_failed",
				pentagiSafeError(err, job.FrameworkInput), "")
			return
		}
	}
	if err := s.store.UpdatePentagiJob(r.Context(), orgID, job.TaskID, "cancelled",
		"deleted by operator", true); err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"status": "cancelled"}})
}

func (s *Server) handlePentagiTaskAnalytics(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.pentagiJob(w, r, orgID)
	if !ok {
		return
	}
	if strings.HasPrefix(job.TaskID, "pending-") {
		writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"pending": true}})
		return
	}
	if !s.requirePentagiClient(w, r) {
		return
	}
	analytics, err := s.pentagi.Analytics(r.Context(), job.TaskID)
	if err != nil {
		writeErr(w, r, http.StatusBadGateway, "pentagi_analytics_failed",
			pentagiSafeError(err, job.FrameworkInput), "")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": pentagi.Redact(analytics, job.FrameworkInput)})
}

func (s *Server) handlePentagiTaskAssistants(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.pentagiJob(w, r, orgID)
	if !ok {
		return
	}
	if strings.HasPrefix(job.TaskID, "pending-") {
		writeErr(w, r, http.StatusConflict, "not_approved", "approve the task before using assistants", "")
		return
	}
	if !s.requirePentagiClient(w, r) {
		return
	}
	if r.Method == http.MethodGet {
		assistants, err := s.pentagi.ListAssistants(r.Context(), job.TaskID)
		if err != nil {
			writeErr(w, r, http.StatusBadGateway, "pentagi_assistants_failed",
				pentagiSafeError(err, job.FrameworkInput), "")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"data": pentagi.Redact(assistants, job.FrameworkInput)})
		return
	}
	if blocked, reason, err := s.store.ExposureBlocked(r.Context(), orgID); err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	} else if blocked {
		writeErr(w, r, http.StatusLocked, "kill_switch", reason, "")
		return
	}
	var req struct {
		Input       string         `json:"input"`
		Provider    string         `json:"provider"`
		UseAgents   bool           `json:"use_agents"`
		ResourceIDs []uint64       `json:"resource_ids"`
		Functions   map[string]any `json:"functions"`
	}
	if err := decodeJSON(w, r, &req, 2<<20); err != nil {
		writeDecodeErr(w, r, err)
		return
	}
	if strings.TrimSpace(req.Input) == "" {
		writeErr(w, r, http.StatusBadRequest, "input_required", "input is required", "")
		return
	}
	provider := strings.TrimSpace(req.Provider)
	if provider == "" {
		provider = job.Provider
	}
	result, err := s.pentagi.CreateAssistant(r.Context(), job.TaskID, pentagi.CreateAssistantRequest{
		Input: req.Input, Provider: provider, UseAgents: req.UseAgents,
		Functions: req.Functions, ResourceIDs: req.ResourceIDs,
	})
	if err != nil {
		writeErr(w, r, http.StatusBadGateway, "pentagi_assistant_create_failed",
			pentagiSafeError(err, job.FrameworkInput), "")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"data": pentagi.Redact(result, job.FrameworkInput)})
}

func (s *Server) handlePentagiTaskAssistantAction(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.pentagiJob(w, r, orgID)
	if !ok || !s.requirePentagiClient(w, r) {
		return
	}
	assistantID := strings.TrimSpace(r.PathValue("assistantId"))
	if assistantID == "" {
		writeErr(w, r, http.StatusBadRequest, "assistant_required", "assistant id is required", "")
		return
	}
	switch r.Method {
	case http.MethodDelete:
		if err := s.pentagi.DeleteAssistant(r.Context(), job.TaskID, assistantID); err != nil {
			writeErr(w, r, http.StatusBadGateway, "pentagi_assistant_delete_failed",
				pentagiSafeError(err, job.FrameworkInput), "")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"deleted": true}})
	case http.MethodPut:
		if blocked, reason, err := s.store.ExposureBlocked(r.Context(), orgID); err != nil {
			writeStoreErr(w, r, s.log, err)
			return
		} else if blocked {
			writeErr(w, r, http.StatusLocked, "kill_switch", reason, "")
			return
		}
		var req struct {
			Action      string   `json:"action"`
			Input       string   `json:"input"`
			UseAgents   bool     `json:"use_agents"`
			ResourceIDs []uint64 `json:"resource_ids"`
		}
		if err := decodeJSON(w, r, &req, 2<<20); err != nil {
			writeDecodeErr(w, r, err)
			return
		}
		action := strings.ToLower(strings.TrimSpace(req.Action))
		if action != "stop" && action != "input" {
			writeErr(w, r, http.StatusBadRequest, "invalid_action", "action must be stop or input", "")
			return
		}
		control := pentagi.ControlAssistantRequest{
			Action: action, UseAgents: req.UseAgents, ResourceIDs: req.ResourceIDs,
		}
		if action == "input" {
			if strings.TrimSpace(req.Input) == "" {
				writeErr(w, r, http.StatusBadRequest, "input_required", "input is required", "")
				return
			}
			control.Input = &req.Input
		}
		result, err := s.pentagi.ControlAssistant(r.Context(), job.TaskID, assistantID, control)
		if err != nil {
			writeErr(w, r, http.StatusBadGateway, "pentagi_assistant_control_failed",
				pentagiSafeError(err, job.FrameworkInput), "")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"data": pentagi.Redact(result, job.FrameworkInput)})
	default:
		writeErr(w, r, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed", "")
	}
}

func (s *Server) handlePentagiTaskExport(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.pentagiJob(w, r, orgID)
	if !ok {
		return
	}
	if strings.HasPrefix(job.TaskID, "pending-") || !s.requirePentagiClient(w, r) {
		return
	}
	detail, err := s.pentagi.DetailBounded(r.Context(), job.TaskID)
	if err != nil {
		writeErr(w, r, http.StatusBadGateway, "pentagi_export_failed",
			pentagiSafeError(err, job.FrameworkInput), "")
		return
	}
	scope, _ := s.store.GetCheckupScope(r.Context(), orgID, job.ScopeID)
	scopeDomain := ""
	if scope != nil {
		scopeDomain = pentagiScopeTarget(scope)
	}
	assets, findings := pentagi.ExtractScoped(detail, scopeDomain)
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "markdown"
	}
	filename := pentagiExportFilename(job)
	switch format {
	case "json":
		payload := map[string]any{
			"task": job, "flow": detail.Flow, "tasks": detail.Tasks,
			"subtasks": detail.Subtasks, "assistants": detail.Assistants,
			"termlogs": detail.TermLogs, "agentlogs": detail.AgentLogs,
			"assistantlogs": detail.AssistantLogs, "msglogs": detail.MsgLogs,
			"searchlogs": detail.SearchLogs, "vecstorelogs": detail.VecstoreLogs,
			"toolcalls": detail.Toolcalls, "containers": detail.Containers,
			"files": detail.Files, "screenshots": detail.Screenshots,
			"assets": assets, "findings": findings, "usage": detail.Usage,
			"raw": detail.Raw, "errors": detail.Errors,
		}
		payload = pentagiRedactedMap(payload, job.FrameworkInput)
		body, contentType, encodeErr := frameworkJSONDownload(payload)
		if encodeErr != nil {
			writeErr(w, r, http.StatusInternalServerError, "pentagi_export_failed",
				"report could not be encoded", "")
			return
		}
		writeFrameworkDownload(w, filename+".json", contentType, body)
	case "csv":
		rows := make([][]string, 0, len(findings)+len(assets))
		for _, finding := range findings {
			rows = append(rows, []string{
				"finding", finding.Severity, finding.Name, finding.Status,
				finding.Summary, finding.Evidence,
			})
		}
		for _, asset := range assets {
			port := ""
			if asset.Port != nil {
				port = strconv.Itoa(*asset.Port)
			}
			rows = append(rows, []string{
				"asset", asset.Type, asset.Value, asset.Service, asset.Evidence,
				firstExportString(asset.IP, asset.Domain, port),
			})
		}
		body, contentType, encodeErr := frameworkCSVDownload([]string{
			"kind", "type_or_severity", "name_or_value", "status_or_service",
			"summary_or_evidence", "evidence_or_address",
		}, rows)
		if encodeErr != nil {
			writeErr(w, r, http.StatusInternalServerError, "pentagi_export_failed",
				"report could not be encoded", "")
			return
		}
		body = []byte(pentagi.RedactText(string(body), job.FrameworkInput))
		writeFrameworkDownload(w, filename+".csv", contentType, body)
	case "markdown", "md":
		text := pentagiMarkdownReport(job, detail, assets, findings)
		text = pentagi.RedactText(text, job.FrameworkInput)
		writeDownload(w, filename+".md", "text/markdown; charset=utf-8")
		_, _ = io.WriteString(w, text)
	default:
		writeErr(w, r, http.StatusBadRequest, "invalid_format", "format must be markdown, json, or csv", "")
	}
}

func writeDownload(w http.ResponseWriter, filename, contentType string) {
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
}

func pentagiExportFilename(job *store.PentagiJob) string {
	value := strings.ToLower(strings.TrimSpace(job.Name))
	var builder strings.Builder
	for _, char := range value {
		if (char >= 'a' && char <= 'z') || (char >= '0' && char <= '9') {
			builder.WriteRune(char)
		} else if builder.Len() > 0 && !strings.HasSuffix(builder.String(), "-") {
			builder.WriteByte('-')
		}
		if builder.Len() >= 80 {
			break
		}
	}
	name := strings.Trim(builder.String(), "-")
	if name == "" {
		name = "pentagi-report"
	}
	return name + "-" + job.TaskID
}

func pentagiMarkdownReport(
	job *store.PentagiJob,
	detail *pentagi.Detail,
	assets []pentagi.Asset,
	findings []pentagi.Finding,
) string {
	var out strings.Builder
	fmt.Fprintf(&out, "# PentAGI report: %s\n\n", job.Name)
	fmt.Fprintf(&out, "- Flow: `%d`\n- Status: `%s`\n- Provider: `%s`\n- Created: %s\n",
		detail.Flow.ID, detail.Flow.Status, job.Provider, job.CreatedAt.UTC().Format(time.RFC3339))
	if detail.Flow.Title != "" {
		fmt.Fprintf(&out, "- Upstream title: %s\n", detail.Flow.Title)
	}
	out.WriteString("\n## Objective\n\n")
	out.WriteString(job.Instruction)
	out.WriteString("\n\n## Tasks\n\n")
	if len(detail.Tasks) == 0 {
		out.WriteString("No PentAGI tasks were recorded.\n")
	}
	for _, task := range detail.Tasks {
		fmt.Fprintf(&out, "### %d. %s\n\nStatus: `%s`\n\n", task.ID, task.Title, task.Status)
		if strings.TrimSpace(task.Input) != "" {
			out.WriteString(task.Input)
			out.WriteString("\n\n")
		}
		if strings.TrimSpace(task.Result) != "" {
			out.WriteString("Result:\n\n")
			out.WriteString(task.Result)
			out.WriteString("\n\n")
		}
		for _, subtask := range task.Subtasks {
			fmt.Fprintf(&out, "#### Run %d: %s\n\nStatus: `%s`\n\n",
				subtask.ID, subtask.Title, subtask.Status)
			if strings.TrimSpace(subtask.Result) != "" {
				out.WriteString(subtask.Result)
				out.WriteString("\n\n")
			}
		}
	}
	out.WriteString("## Imported assets\n\n")
	if len(assets) == 0 {
		out.WriteString("No confirmed assets were imported.\n")
	} else {
		out.WriteString("| Type | Value | Evidence |\n|---|---|---|\n")
		for _, asset := range assets {
			fmt.Fprintf(&out, "| %s | %s | %s |\n",
				pentagiMarkdownCell(asset.Type), pentagiMarkdownCell(asset.Value),
				pentagiMarkdownCell(asset.Evidence))
		}
	}
	out.WriteString("\n## Imported findings\n\n")
	if len(findings) == 0 {
		out.WriteString("No confirmed findings were imported.\n")
	} else {
		out.WriteString("| Severity | Finding | Summary | Evidence |\n|---|---|---|---|\n")
		for _, finding := range findings {
			fmt.Fprintf(&out, "| %s | %s | %s | %s |\n",
				pentagiMarkdownCell(finding.Severity), pentagiMarkdownCell(finding.Name),
				pentagiMarkdownCell(finding.Summary), pentagiMarkdownCell(finding.Evidence))
		}
	}
	out.WriteString("\n")
	return out.String()
}

func pentagiMarkdownCell(value string) string {
	value = strings.ReplaceAll(strings.TrimSpace(value), "|", `\|`)
	value = strings.ReplaceAll(value, "\n", "<br>")
	if value == "" {
		return "-"
	}
	return value
}

func pentagiAnySlice(value any) []any {
	if values, ok := value.([]any); ok {
		return values
	}
	return nil
}

func pentagiAnyID(value any) string {
	switch typed := value.(type) {
	case string:
		return strings.TrimSpace(typed)
	case json.Number:
		return typed.String()
	case float64:
		return strconv.FormatInt(int64(typed), 10)
	case int64:
		return strconv.FormatInt(typed, 10)
	case int:
		return strconv.Itoa(typed)
	default:
		return ""
	}
}

func pentagiAnyText(value any) string {
	switch typed := value.(type) {
	case string:
		return typed
	case fmt.Stringer:
		return typed.String()
	default:
		return ""
	}
}
