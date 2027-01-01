package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/orbitscale-oss/orbitscale/internal/shannon"
	"github.com/orbitscale-oss/orbitscale/internal/store"
)

func (s *Server) handleShannonStatus(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requestOrg(w, r, false); !ok {
		return
	}
	data := map[string]any{
		"configured": s.shannon != nil && s.shannon.Configured(),
		"reachable":  false,
		"error":      "",
	}
	if s.shannon != nil && s.shannon.Configured() {
		_, err := s.fwPerf.healthCheck(r.Context(), "shannon", 15*time.Second, func(ctx context.Context) (any, error) {
			return nil, s.shannon.Health(ctx)
		})
		if err != nil {
			s.log.Warn("Shannon health check failed", "error", err)
			data["error"] = "Shannon runtime is not reachable"
		} else {
			data["reachable"] = true
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": data})
}

func (s *Server) handleShannonOptions(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	if s.shannon == nil || !s.shannon.Configured() {
		writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{}})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": s.shannon.Options(r.Context(), orgID)})
}

func (s *Server) handleCreateShannonTask(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	if s.shannon == nil || !s.shannon.Configured() {
		writeErr(w, r, http.StatusServiceUnavailable, "shannon_not_configured",
			"Shannon is not configured; set the server-side ORBITSCALE_SHANNON_* settings", "")
		return
	}
	var req struct {
		ScopeID string `json:"scope_id"`
		shannon.TaskRequest
	}
	if err := decodeJSON(w, r, &req, 2<<20); err != nil {
		writeDecodeErr(w, r, err)
		return
	}
	req.SourceNamespace = orgID
	scope, err := s.store.GetCheckupScope(r.Context(), orgID, req.ScopeID)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	if !shannonScopeReady(w, r, s, orgID, scope) {
		return
	}
	if strings.TrimSpace(req.TargetURL) == "" {
		req.TargetURL = "https://" + scope.Domain
	}
	if !shannon.HostAllowed(scope.Domain, req.TargetURL) {
		writeErr(w, r, http.StatusBadRequest, "target_outside_scope",
			"target_url must be the authorized scope domain or one of its subdomains", "")
		return
	}
	if req.Authentication != nil && strings.TrimSpace(req.Authentication.LoginURL) != "" &&
		!shannon.HostAllowed(scope.Domain, req.Authentication.LoginURL) {
		writeErr(w, r, http.StatusBadRequest, "login_outside_scope",
			"authentication.login_url must stay on the authorized scope", "")
		return
	}
	if err := validateShannonRulesInScope(scope.Domain, req.Rules); err != nil {
		writeErr(w, r, http.StatusBadRequest, "rule_outside_scope", err.Error(), "")
		return
	}
	shannon.ApplyTaskDefaults(&req.TaskRequest)
	if strings.TrimSpace(req.Repository) == "" {
		writeErr(w, r, http.StatusBadRequest, "source_repository_required",
			"Shannon OSS requires the target source repository; it cannot black-box a URL-only target",
			"provide a repository path under the configured Shannon repository root")
		return
	}
	if strings.TrimSpace(req.Goal) == "" {
		req.Goal = "Assess " + scope.Domain + " for exploitable web application and API vulnerabilities. " +
			"Stay inside the authorized scope, record reproducible evidence, and report only demonstrated impact."
	}
	req.RulesOfEngagement = s.appendBoundedFrameworkEvasion(
		req.RulesOfEngagement, "shannon", shannon.MaxRulesOfEngagementChars,
	)
	req.Report.Guidance = s.appendBoundedFrameworkNoiseFilter(
		req.Report.Guidance, shannon.MaxReportGuidanceChars,
	)
	if err := s.shannon.ValidateTask(req.TaskRequest); err != nil {
		writeErr(w, r, http.StatusBadRequest, "shannon_invalid_request", s.shannon.PublicError(err), "")
		return
	}
	task, err := s.shannon.CreateTask(r.Context(), req.TaskRequest)
	if err != nil {
		s.log.Error("Shannon task creation failed", "error", err, "org_id", orgID, "scope_id", scope.ID)
		writeErr(w, r, http.StatusBadGateway, "shannon_create_failed",
			"Shannon task could not be started; check the server-side runtime configuration",
			"check the Shannon images, Docker network, repository root, and model credentials")
		return
	}
	options := map[string]any{
		"name": req.Name, "target_url": req.TargetURL, "repository": req.Repository,
		"description": req.Description, "goal": req.Goal,
		"model":   task.Model,
		"exploit": req.Exploit, "agentic_sast": req.AgenticSAST,
		"agent_timeout_hours": req.AgentTimeoutHours, "max_concurrency": req.MaxConcurrency,
		"source_namespace":    orgID,
		"rules":               req.Rules,
		"rules_of_engagement": req.RulesOfEngagement,
		"has_authentication":  req.Authentication != nil,
		"report":              req.Report,
		"validation_mode":     shannonRequestValidationMode(req.ValidateAuth, req.ValidateModel),
	}
	job, err := s.store.CreateShannonJob(r.Context(), orgID, scope.ID, *task, options)
	if err != nil {
		if _, cleanupErr := s.shannon.Cancel(r.Context(), *task); cleanupErr != nil {
			s.log.Warn("failed to clean up unrecorded Shannon task", "error", cleanupErr, "task_id", task.ID)
		}
		writeStoreErr(w, r, s.log, err)
		return
	}
	if s.shannonSyncer != nil {
		_, _, _ = s.shannonSyncer.SyncJob(r.Context(), *job)
	}
	writeJSON(w, http.StatusCreated, map[string]any{"data": map[string]any{
		"task": task,
		"job":  safeShannonJob(s.shannon, *job),
	}})
}

func (s *Server) handleListShannonTasks(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	jobs, err := s.store.ListShannonJobs(r.Context(), orgID, limit)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	safe := make([]store.ShannonJob, 0, len(jobs))
	for _, job := range jobs {
		safe = append(safe, safeShannonJob(s.shannon, job))
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": safe})
}

func (s *Server) shannonJob(w http.ResponseWriter, r *http.Request, orgID string) (*store.ShannonJob, bool) {
	job, err := s.store.GetShannonJob(r.Context(), orgID, r.PathValue("id"))
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return nil, false
	}
	return job, true
}

func (s *Server) handleShannonTaskDetail(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.shannonJob(w, r, orgID)
	if !ok {
		return
	}
	bundle, err := s.shannonTaskBundle(r.Context(), orgID, job, false, "")
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": bundle})
}

func (s *Server) shannonTaskBundle(
	ctx context.Context, orgID string, job *store.ShannonJob, includeLogs bool, agent string,
) (map[string]any, error) {
	if job == nil {
		return nil, errors.New("task is required")
	}
	if s.shannon == nil || !s.shannon.Configured() {
		usage, err := s.store.GetShannonUsage(ctx, "shannon", orgID, job.TaskID)
		if err != nil {
			return nil, err
		}
		assets, assetTotal, err := s.store.ListShannonAssets(ctx, orgID, job.TaskID, "", 0, 0)
		if err != nil {
			return nil, err
		}
		findings, findingTotal, err := s.store.ListShannonFindings(ctx, orgID, job.TaskID, "", 0, 0)
		if err != nil {
			return nil, err
		}
		data := persistedShannonDetail(*job, usage)
		data["assets"], data["asset_total"] = assets, assetTotal
		data["findings"], data["finding_total"] = findings, findingTotal
		data["actions_available"] = false
		return data, nil
	}
	task := shannonTaskFromJob(*job)
	task.LastError = s.shannon.PublicError(errors.New(job.LastError))
	detail, err := s.shannon.Detail(ctx, task)
	if err != nil {
		s.log.Warn("Shannon task detail failed", "error", err, "task_id", task.ID, "org_id", orgID)
		usage, usageErr := s.store.GetShannonUsage(ctx, "shannon", orgID, job.TaskID)
		if usageErr != nil {
			return nil, usageErr
		}
		assets, assetTotal, assetErr := s.store.ListShannonAssets(ctx, orgID, job.TaskID, "", 0, 0)
		if assetErr != nil {
			return nil, assetErr
		}
		findings, findingTotal, findingErr := s.store.ListShannonFindings(ctx, orgID, job.TaskID, "", 0, 0)
		if findingErr != nil {
			return nil, findingErr
		}
		fallback := *job
		if !isShannonTerminalStatus(fallback.Status) {
			fallback.Status = "failed"
		}
		fallback.LastError = "Shannon workspace is unavailable; persisted task output is still shown"
		data := persistedShannonDetail(fallback, usage)
		data["assets"], data["asset_total"] = assets, assetTotal
		data["findings"], data["finding_total"] = findings, findingTotal
		data["actions_available"] = false
		return data, nil
	}
	usage, err := s.store.GetShannonUsage(ctx, "shannon", orgID, job.TaskID)
	if err != nil {
		return nil, err
	}
	assets, assetTotal, err := s.store.ListShannonAssets(ctx, orgID, job.TaskID, "", 0, 0)
	if err != nil {
		return nil, err
	}
	findings, findingTotal, err := s.store.ListShannonFindings(ctx, orgID, job.TaskID, "", 0, 0)
	if err != nil {
		return nil, err
	}
	bundle := map[string]any{
		"job": safeShannonJob(s.shannon, *job), "detail": detail, "usage": usage, "model": task.Model,
		"assets": assets, "asset_total": assetTotal,
		"findings": findings, "finding_total": findingTotal,
		"actions_available": s.shannon.Configured(),
	}
	if includeLogs {
		if logs, logErr := s.shannon.Logs(task, agent); logErr == nil {
			bundle["logs"] = logs
		}
	}
	return bundle, nil
}

func (s *Server) handleShannonTaskControl(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.shannonJob(w, r, orgID)
	if !ok {
		return
	}
	var req struct {
		Action string `json:"action"`
	}
	if err := decodeJSON(w, r, &req, 1<<20); err != nil {
		writeDecodeErr(w, r, err)
		return
	}
	if s.shannon == nil || !s.shannon.Configured() {
		writeErr(w, r, http.StatusServiceUnavailable, "shannon_not_configured", "Shannon is not configured", "")
		return
	}
	task := shannonTaskFromJob(*job)
	action := strings.ToLower(strings.TrimSpace(req.Action))
	switch action {
	case "validate_auth", "validate_model", "validate-auth", "validate-model":
		mode := strings.TrimPrefix(strings.TrimPrefix(action, "validate_"), "validate-")
		s.performShannonValidation(w, r, orgID, job, mode)
		return
	case "cancel", "stop":
		out, err := s.shannon.Cancel(r.Context(), task)
		if err != nil {
			s.log.Warn("Shannon cancellation failed", "error", err, "task_id", task.ID, "org_id", orgID)
			writeErr(w, r, http.StatusBadGateway, "shannon_cancel_failed", "Shannon task could not be cancelled", "")
			return
		}
		job.Status = "cancelled"
		if err := s.store.UpdateShannonTask(r.Context(), orgID, job.TaskID, task,
			shannon.Status{Status: "cancelled"}, "", false); err != nil {
			writeStoreErr(w, r, s.log, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"data": out})
	case "resume", "retry", "fallback", "resume_fallback":
		scope, err := s.store.GetCheckupScope(r.Context(), orgID, job.ScopeID)
		if err != nil {
			writeStoreErr(w, r, s.log, err)
			return
		}
		if !shannonScopeReady(w, r, s, orgID, scope) {
			return
		}
		status, err := s.shannon.Status(r.Context(), task)
		if err != nil {
			s.log.Warn("Shannon task status check failed before resume", "error", err, "task_id", task.ID, "org_id", orgID)
			writeErr(w, r, http.StatusBadGateway, "shannon_status_unavailable",
				"Shannon task state could not be verified; resume was not started", "")
			return
		}
		if status.Running {
			writeErr(w, r, http.StatusConflict, "shannon_task_running",
				"cancel the running task before resuming it", "")
			return
		}
		switch action {
		case "retry":
			if !shannonStatusRetryable(status.Status) {
				writeErr(w, r, http.StatusConflict, "shannon_task_not_retryable",
					"retry resumes Shannon's checkpointed workspace for failed, partial, timed-out, or stopped work",
					"use resume for a cancelled task, or start a new task")
				return
			}
		case "resume":
			if !shannonStatusResumable(status.Status) {
				writeErr(w, r, http.StatusConflict, "shannon_task_not_resumable",
					"resume continues a cancelled or completed Shannon workspace",
					"use retry for failed, partial, timed-out, or stopped work")
				return
			}
		}
		if strings.Contains(action, "fallback") {
			task.Model = s.shannon.AlternateModel(task.Model)
		}
		updated, err := s.shannon.Resume(r.Context(), task)
		if err != nil {
			s.log.Warn("Shannon resume failed", "error", err, "task_id", task.ID, "org_id", orgID)
			writeErr(w, r, http.StatusBadGateway, "shannon_resume_failed", "Shannon task could not be resumed", "")
			return
		}
		if err := s.store.UpdateShannonLaunch(r.Context(), orgID, job.TaskID, *updated); err != nil {
			writeStoreErr(w, r, s.log, err)
			return
		}
		if err := s.store.UpdateShannonModel(r.Context(), orgID, job.TaskID, updated.Model); err != nil {
			writeStoreErr(w, r, s.log, err)
			return
		}
		_ = s.store.UpdateShannonOptions(r.Context(), orgID, job.TaskID, map[string]any{"validation_mode": ""})
		writeJSON(w, http.StatusOK, map[string]any{"data": updated})
	case "pause", "extend":
		writeErr(w, r, http.StatusConflict, "shannon_unsupported_control",
			"Shannon does not support pause or per-task timeout extension; cancel and resume with a new launch option instead", "")
	default:
		writeErr(w, r, http.StatusBadRequest, "invalid_action",
			"action must be cancel, resume, retry, or fallback", "")
	}
}

func (s *Server) handleShannonTaskValidate(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.shannonJob(w, r, orgID)
	if !ok {
		return
	}
	var req struct {
		Mode string `json:"mode"`
	}
	if err := decodeJSON(w, r, &req, 1<<20); err != nil {
		writeDecodeErr(w, r, err)
		return
	}
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	switch mode {
	case "auth", "validate-auth", "validate_auth":
		mode = "auth"
	case "model", "validate-model", "validate_model":
		mode = "model"
	default:
		writeErr(w, r, http.StatusBadRequest, "invalid_validation_mode", "mode must be auth or model", "")
		return
	}
	s.performShannonValidation(w, r, orgID, job, mode)
}

func (s *Server) performShannonValidation(
	w http.ResponseWriter, r *http.Request, orgID string, job *store.ShannonJob, mode string,
) {
	if s.shannon == nil || !s.shannon.Configured() {
		writeErr(w, r, http.StatusServiceUnavailable, "shannon_not_configured", "Shannon is not configured", "")
		return
	}
	scope, err := s.store.GetCheckupScope(r.Context(), orgID, job.ScopeID)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	if !shannonScopeReady(w, r, s, orgID, scope) {
		return
	}
	task := shannonTaskFromJob(*job)
	status, err := s.shannon.Status(r.Context(), task)
	if err != nil {
		writeErr(w, r, http.StatusBadGateway, "shannon_status_unavailable",
			"Shannon task state could not be verified; validation was not started", "")
		return
	}
	if status.Running {
		writeErr(w, r, http.StatusConflict, "shannon_task_running",
			"cancel the running task before starting a validation run", "")
		return
	}
	updated, err := s.shannon.StartValidation(r.Context(), task, mode)
	if err != nil {
		message := s.shannon.PublicError(err)
		code := "shannon_validation_failed"
		status := http.StatusBadGateway
		if strings.Contains(strings.ToLower(message), "authentication block") {
			code = "shannon_validation_requires_auth"
			status = http.StatusBadRequest
		}
		writeErr(w, r, status, code, message, "")
		return
	}
	if err := s.store.UpdateShannonLaunch(r.Context(), orgID, job.TaskID, *updated); err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	_ = s.store.UpdateShannonOptions(r.Context(), orgID, job.TaskID, map[string]any{"validation_mode": mode})
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{
		"task": updated, "validation_mode": mode,
	}})
}

func shannonRequestValidationMode(validateAuth, validateModel bool) string {
	if validateAuth {
		return "auth"
	}
	if validateModel {
		return "model"
	}
	return ""
}

// handleShannonConfig updates the server-side config for a terminal task. It
// never returns credential values and does not alter a running workflow.
func (s *Server) handleShannonConfig(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.shannonJob(w, r, orgID)
	if !ok {
		return
	}
	var req shannon.TaskRequest
	if err := decodeJSON(w, r, &req, 2<<20); err != nil {
		writeDecodeErr(w, r, err)
		return
	}
	task := shannonTaskFromJob(*job)
	if req.SourceNamespace == "" {
		req.SourceNamespace = task.SourceNamespace
	}
	if req.SourceNamespace == "" {
		req.SourceNamespace = orgID
	}
	if strings.TrimSpace(req.TargetURL) == "" {
		req.TargetURL = task.TargetURL
	}
	if strings.TrimSpace(req.Repository) == "" {
		req.Repository = task.Repository
	}
	scope, err := s.store.GetCheckupScope(r.Context(), orgID, job.ScopeID)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	if !shannon.HostAllowed(scope.Domain, req.TargetURL) {
		writeErr(w, r, http.StatusBadRequest, "target_outside_scope",
			"target_url must be the authorized scope domain or one of its subdomains", "")
		return
	}
	if req.Authentication != nil && strings.TrimSpace(req.Authentication.LoginURL) != "" &&
		!shannon.HostAllowed(scope.Domain, req.Authentication.LoginURL) {
		writeErr(w, r, http.StatusBadRequest, "login_outside_scope",
			"authentication.login_url must stay on the authorized scope", "")
		return
	}
	if err := validateShannonRulesInScope(scope.Domain, req.Rules); err != nil {
		writeErr(w, r, http.StatusBadRequest, "rule_outside_scope", err.Error(), "")
		return
	}
	if s.shannon == nil || !s.shannon.Configured() {
		writeErr(w, r, http.StatusServiceUnavailable, "shannon_not_configured", "Shannon is not configured", "")
		return
	}
	if !req.ClearRulesOfEngagement && strings.TrimSpace(req.RulesOfEngagement) != "" {
		req.RulesOfEngagement = s.appendBoundedFrameworkEvasion(
			req.RulesOfEngagement, "shannon", shannon.MaxRulesOfEngagementChars,
		)
	}
	if !req.ClearReport && strings.TrimSpace(req.Report.Guidance) != "" {
		req.Report.Guidance = s.appendBoundedFrameworkNoiseFilter(
			req.Report.Guidance, shannon.MaxReportGuidanceChars,
		)
	}
	if err := s.shannon.ValidateTask(req); err != nil {
		writeErr(w, r, http.StatusBadRequest, "shannon_config_invalid", s.shannon.PublicError(err), "")
		return
	}
	if err := s.shannon.UpdateConfig(&task, req); err != nil {
		writeErr(w, r, http.StatusBadRequest, "shannon_config_invalid", s.shannon.PublicError(err), "")
		return
	}
	if err := s.store.UpdateShannonTaskFields(r.Context(), orgID, job.TaskID,
		task.TargetURL, task.Repository, task.Description, task.Goal); err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	optionPatch := map[string]any{}
	if strings.TrimSpace(req.Model) != "" {
		optionPatch["model"] = task.Model
	}
	if req.ClearAgentTimeout {
		optionPatch["agent_timeout_hours"] = 0
	} else if req.AgentTimeoutHours != 0 {
		optionPatch["agent_timeout_hours"] = req.AgentTimeoutHours
	}
	if req.ClearMaxConcurrency {
		optionPatch["max_concurrency"] = 0
	} else if req.MaxConcurrency != 0 {
		optionPatch["max_concurrency"] = req.MaxConcurrency
	}
	if req.Exploit != nil {
		optionPatch["exploit"] = *req.Exploit
	}
	if req.AgenticSAST != nil {
		optionPatch["agentic_sast"] = *req.AgenticSAST
	}
	if req.Rules.Avoid != nil || req.Rules.Focus != nil || req.ClearRules {
		optionPatch["rules"] = req.Rules
	}
	if req.ClearRulesOfEngagement {
		optionPatch["rules_of_engagement"] = ""
	} else if strings.TrimSpace(req.RulesOfEngagement) != "" {
		optionPatch["rules_of_engagement"] = strings.TrimSpace(req.RulesOfEngagement)
	}
	if req.ClearReport {
		optionPatch["report"] = shannon.ReportOptions{}
	} else if req.Report != (shannon.ReportOptions{}) {
		optionPatch["report"] = req.Report
	}
	if req.ValidateAuth || req.ValidateModel {
		optionPatch["validation_mode"] = shannonRequestValidationMode(req.ValidateAuth, req.ValidateModel)
	}
	if err := s.store.UpdateShannonOptions(r.Context(), orgID, job.TaskID, optionPatch); err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{
		"updated": true, "resume_required": true, "config": s.shannon.SafeConfig(task),
		"model": task.Model, "agent_timeout_hours": task.AgentTimeoutHours,
		"max_concurrency": task.MaxConcurrency,
	}})
}

func (s *Server) handleShannonTaskStream(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.shannonJob(w, r, orgID)
	if !ok {
		return
	}
	agent := strings.TrimSpace(r.URL.Query().Get("agent"))
	serveFrameworkStream(w, r, frameworkStreamOptions{
		Event: "snapshot",
		Snapshot: func(ctx context.Context) (any, bool, error) {
			current, err := s.store.GetShannonJob(ctx, orgID, job.TaskID)
			if err != nil {
				return nil, false, err
			}
			bundle, err := s.shannonTaskBundle(ctx, orgID, current, true, agent)
			if err != nil {
				return nil, false, err
			}
			done := isShannonTerminalStatus(current.Status)
			if detail, ok := bundle["detail"].(shannon.Detail); ok &&
				isShannonTerminalStatus(detail.Status.Status) {
				done = true
			}
			return bundle, done, nil
		},
		ErrorEvent: func(err error) string {
			if s.shannon != nil {
				return s.shannon.PublicError(err)
			}
			return "Shannon stream is unavailable"
		},
		WriteStreamErr: func(w http.ResponseWriter, r *http.Request, _ error) {
			writeErr(w, r, http.StatusBadGateway, "shannon_stream_failed",
				"Shannon task stream could not be loaded", "")
		},
	})
}

func (s *Server) handleShannonTaskExport(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.shannonJob(w, r, orgID)
	if !ok {
		return
	}
	format := frameworkExportFormat(r)
	if format != "json" && format != "csv" {
		writeErr(w, r, http.StatusBadRequest, "invalid_export_format",
			"format must be json or csv", "")
		return
	}
	bundle, err := s.shannonTaskBundle(r.Context(), orgID, job, false, "")
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	base := "shannon-" + frameworkFilenamePart(job.TaskID)
	if format == "json" {
		payload := map[string]any{
			"job": bundle["job"], "task": shannonTaskFromJob(*job),
			"status": shannonTaskStatusField(bundle),
			"config": shannonConfigField(bundle),
			"assets": bundle["assets"], "findings": bundle["findings"],
			"assets_total": bundle["asset_total"], "findings_total": bundle["finding_total"],
			"usage": bundle["usage"], "coverage": shannonCoverageField(bundle),
		}
		body, contentType, err := frameworkJSONDownload(payload)
		if err != nil {
			writeErr(w, r, http.StatusInternalServerError, "shannon_export_failed", "export could not be encoded", "")
			return
		}
		if s.shannon != nil {
			body = []byte(s.shannon.Sanitize(string(body)))
		}
		writeFrameworkDownload(w, base+".json", contentType, body)
		return
	}
	rows := make([][]string, 0)
	for _, raw := range shannonRowsField(bundle["findings"]) {
		rows = append(rows, []string{
			"finding", job.TaskID,
			firstExportString(stringField(raw, "external_id"), stringField(raw, "id")),
			firstExportString(stringField(raw, "severity"), stringField(raw, "category")),
			firstExportString(stringField(raw, "title"), stringField(raw, "category")),
			stringField(raw, "status"),
			firstExportString(stringField(raw, "location"), stringField(raw, "summary"), stringField(raw, "evidence")),
		})
	}
	for _, raw := range shannonRowsField(bundle["assets"]) {
		rows = append(rows, []string{
			"asset", job.TaskID,
			firstExportString(stringField(raw, "external_id"), stringField(raw, "id")),
			stringField(raw, "type"),
			firstExportString(stringField(raw, "value"), stringField(raw, "url")),
			stringField(raw, "method"),
			firstExportString(stringField(raw, "value"), stringField(raw, "url")),
		})
	}
	body, contentType, err := frameworkCSVDownload([]string{
		"kind", "task_id", "external_id", "type_or_severity", "title_or_value",
		"status", "summary_or_evidence",
	}, rows)
	if err != nil {
		writeErr(w, r, http.StatusInternalServerError, "shannon_export_failed", "export could not be encoded", "")
		return
	}
	if s.shannon != nil {
		body = []byte(s.shannon.Sanitize(string(body)))
	}
	writeFrameworkDownload(w, base+".csv", contentType, body)
}

func shannonTaskStatusField(bundle map[string]any) any {
	if detail, ok := bundle["detail"].(shannon.Detail); ok {
		return detail.Status
	}
	return bundle["detail"]
}

func shannonConfigField(bundle map[string]any) any {
	if detail, ok := bundle["detail"].(shannon.Detail); ok {
		return detail.Config
	}
	return map[string]any{}
}

func shannonCoverageField(bundle map[string]any) any {
	if detail, ok := bundle["detail"].(shannon.Detail); ok {
		return map[string]any{"coverage": detail.Coverage, "not_assessed": detail.Raw.NotAssessed}
	}
	return map[string]any{}
}

func shannonRowsField(value any) []map[string]any {
	raw, err := json.Marshal(value)
	if err != nil {
		return nil
	}
	var rows []map[string]any
	if json.Unmarshal(raw, &rows) != nil {
		return nil
	}
	return rows
}

func stringField(row map[string]any, key string) string {
	if value, ok := row[key]; ok {
		if text, ok := value.(string); ok {
			return text
		}
	}
	return ""
}

func (s *Server) handleSyncShannonTask(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.shannonJob(w, r, orgID)
	if !ok {
		return
	}
	if s.shannonSyncer == nil {
		writeErr(w, r, http.StatusServiceUnavailable, "shannon_not_configured", "Shannon sync is not configured", "")
		return
	}
	assets, findings, err := s.shannonSyncer.SyncJob(r.Context(), *job)
	if err != nil {
		s.log.Warn("Shannon task sync failed", "error", err, "task_id", job.TaskID, "org_id", orgID)
		writeErr(w, r, http.StatusBadGateway, "shannon_sync_failed", "Shannon task output could not be imported", "")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"assets": assets, "findings": findings}})
}

func (s *Server) handleSyncShannon(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	if s.shannonSyncer == nil {
		writeErr(w, r, http.StatusServiceUnavailable, "shannon_not_configured", "Shannon sync is not configured", "")
		return
	}
	jobs, assets, findings, err := s.shannonSyncer.SyncOrg(r.Context(), orgID)
	if err != nil {
		s.log.Warn("Shannon sync failed", "error", err)
		writeErr(w, r, http.StatusBadGateway, "shannon_sync_failed", "Shannon output could not be imported", "")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{
		"jobs": jobs, "assets": assets, "findings": findings,
	}})
}

func (s *Server) handleListShannonAssets(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	taskID := r.URL.Query().Get("task_id")
	if value := r.PathValue("id"); value != "" {
		if _, ok := s.shannonJob(w, r, orgID); !ok {
			return
		}
		taskID = value
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	items, total, err := s.store.ListShannonAssets(r.Context(), orgID, taskID,
		r.URL.Query().Get("type"), limit, offset)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": items, "total": total})
}

func (s *Server) handleListShannonFindings(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	taskID := r.URL.Query().Get("task_id")
	if value := r.PathValue("id"); value != "" {
		if _, ok := s.shannonJob(w, r, orgID); !ok {
			return
		}
		taskID = value
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	items, total, err := s.store.ListShannonFindings(r.Context(), orgID, taskID,
		r.URL.Query().Get("severity"), limit, offset)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": items, "total": total})
}

// handleShannonUsage returns per-task rows plus an aggregate for the caller's org.
func (s *Server) handleShannonUsage(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	rows, err := s.store.ListShannonUsage(r.Context(), "shannon", orgID, limit)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	total, err := s.store.ShannonUsageTotals(r.Context(), "shannon", orgID)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": rows, "total": total})
}

func (s *Server) handleShannonLogs(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.shannonJob(w, r, orgID)
	if !ok {
		return
	}
	if s.shannon == nil || !s.shannon.Configured() {
		writeErr(w, r, http.StatusServiceUnavailable, "shannon_not_configured",
			"Shannon logs are unavailable because the runtime is not configured", "")
		return
	}
	out, err := s.shannon.Logs(shannonTaskFromJob(*job), r.URL.Query().Get("agent"))
	if err != nil {
		message := "Shannon logs could not be read"
		if strings.Contains(err.Error(), "invalid") || strings.Contains(err.Error(), "unavailable") {
			message = s.shannon.PublicError(err)
		}
		writeErr(w, r, http.StatusBadRequest, "shannon_log_unavailable", message, "")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": out})
}

func (s *Server) handleShannonArtifacts(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.shannonJob(w, r, orgID)
	if !ok {
		return
	}
	if s.shannon == nil || !s.shannon.Configured() {
		writeJSON(w, http.StatusOK, map[string]any{"data": []shannon.ArtifactFile{}})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"data": s.shannon.ArtifactCatalog(shannonTaskFromJob(*job)),
	})
}

func (s *Server) handleShannonArtifactDownload(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.shannonJob(w, r, orgID)
	if !ok {
		return
	}
	if s.shannon == nil || !s.shannon.Configured() {
		writeErr(w, r, http.StatusServiceUnavailable, "shannon_not_configured",
			"Shannon artifacts are unavailable because the runtime is not configured", "")
		return
	}
	artifact, err := s.shannon.ReadArtifact(shannonTaskFromJob(*job), r.PathValue("name"))
	if err != nil {
		code := "shannon_artifact_unavailable"
		status := http.StatusNotFound
		if strings.Contains(err.Error(), "unsupported") {
			code = "invalid_artifact"
			status = http.StatusBadRequest
		}
		writeErr(w, r, status, code, s.shannon.PublicError(err), "")
		return
	}
	filename := strings.NewReplacer(`"`, "", "\r", "", "\n", "").Replace(artifact.Filename)
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	w.Header().Set("Content-Type", artifact.ContentType)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(artifact.Data)
}

func shannonTaskFromJob(job store.ShannonJob) shannon.Task {
	model, _ := job.Options["model"].(string)
	timeoutHours := intOption(job.Options, "agent_timeout_hours")
	maxConcurrency := intOption(job.Options, "max_concurrency")
	sourceNamespace, _ := job.Options["source_namespace"].(string)
	validationMode, _ := job.Options["validation_mode"].(string)
	return shannon.Task{
		ID: job.TaskID, Workspace: job.Workspace, WorkflowID: job.WorkflowID,
		TaskQueue: job.TaskQueue, ContainerID: job.ContainerID,
		TargetURL: job.TargetURL, Repository: job.Repository, Name: job.Name,
		Description: job.Description, Goal: job.Goal, Status: job.Status,
		Phase: job.Phase, StartedAt: job.CreatedAt, UpdatedAt: job.UpdatedAt,
		Model: model, AgentTimeoutHours: timeoutHours, MaxConcurrency: maxConcurrency,
		SourceNamespace: sourceNamespace,
		ValidateAuth:    validationMode == "auth", ValidateModel: validationMode == "model",
		LastError: job.LastError,
	}
}

func shannonScopeReady(w http.ResponseWriter, r *http.Request, s *Server, orgID string, scope *store.CheckupScope) bool {
	if scope == nil {
		writeErr(w, r, http.StatusForbidden, "proof_required", store.ErrScopeProofRequired.Error(),
			"add a domain scope and verify control before an active framework task")
		return false
	}
	if kind := strings.ToLower(strings.TrimSpace(scope.Kind)); kind != "" && kind != "domain" {
		writeErr(w, r, http.StatusBadRequest, "unsupported_scope",
			"Shannon requires an authorized web domain scope", "")
		return false
	}
	if strings.TrimSpace(scope.Domain) == "" {
		writeErr(w, r, http.StatusBadRequest, "unsupported_scope",
			"Shannon requires a scope with an authorized domain", "")
		return false
	}
	if reason := scope.ValidationBlockReason(); reason != "" {
		writeErr(w, r, http.StatusForbidden, "scope_not_ready", reason,
			"verify control of the scope before starting or resuming an offensive framework task")
		return false
	}
	if blocked, reason, err := s.store.ExposureBlocked(r.Context(), orgID); err != nil {
		writeStoreErr(w, r, s.log, err)
		return false
	} else if blocked {
		writeErr(w, r, http.StatusLocked, "kill_switch", reason,
			"disable the exposure kill switch before starting an offensive framework task")
		return false
	}
	return true
}

func safeShannonJob(client *shannon.Client, job store.ShannonJob) store.ShannonJob {
	if strings.TrimSpace(job.LastError) == "" {
		return job
	}
	if client == nil {
		job.LastError = "Shannon task error; see server logs"
		return job
	}
	job.LastError = client.PublicError(errors.New(job.LastError))
	return job
}

func persistedShannonDetail(job store.ShannonJob, usage *store.ShannonUsage) map[string]any {
	task := shannonTaskFromJob(job)
	if task.LastError != "" {
		task.LastError = "Shannon task error; see server logs"
	}
	status := shannon.Status{
		Status: job.Status, TemporalStatus: job.TemporalStatus, Phase: job.Phase,
		FailureMessage: task.LastError, Running: job.Status == "running" || job.Status == "queued",
		Runs: []shannon.AgentRun{},
	}
	request := map[string]any{
		"name": job.Name, "target_url": job.TargetURL, "repository": job.Repository,
		"description": job.Description, "goal": job.Goal,
	}
	detail := shannon.Detail{
		Task: task, Status: status, Request: request, Config: map[string]any{},
		Scope:       map[string]any{"target_url": job.TargetURL, "repository": job.Repository},
		Constraints: map[string]any{}, Credentials: map[string]any{},
		Coverage: map[string]any{}, Intents: []shannon.AgentRun{}, Goals: []map[string]any{{
			"objective": job.Goal, "status": job.Status,
		}}, Runs: []shannon.AgentRun{}, Assets: []shannon.Asset{}, Findings: []shannon.Finding{},
		Raw: shannon.ArtifactBundle{Assets: []shannon.Asset{}, Findings: []shannon.Finding{}, Coverage: map[string]any{}},
	}
	return map[string]any{
		"job": safeShannonJob(nil, job), "detail": detail, "usage": usage, "model": task.Model,
	}
}

func isShannonTerminalStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "completed", "partial", "failed", "cancelled", "stopped", "timed_out", "budget_exceeded":
		return true
	default:
		return false
	}
}

func shannonStatusRetryable(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "failed", "partial", "timed_out", "stopped":
		return true
	default:
		return false
	}
}

func shannonStatusResumable(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "completed", "cancelled":
		return true
	default:
		return false
	}
}

func intOption(options map[string]any, key string) int {
	switch value := options[key].(type) {
	case float64:
		return int(value)
	case int:
		return value
	case json.Number:
		n, _ := value.Int64()
		return int(n)
	}
	return 0
}

func validateShannonRulesInScope(scopeDomain string, rules shannon.Rules) error {
	for _, rule := range rules.Focus {
		if rule.Type != "domain" && rule.Type != "subdomain" {
			continue
		}
		value := strings.TrimSpace(rule.Value)
		if !shannon.HostAllowed(scopeDomain, "https://"+strings.TrimPrefix(strings.TrimPrefix(value, "https://"), "http://")) {
			return fmt.Errorf("focus %s rule %q is outside the authorized scope", rule.Type, value)
		}
	}
	return nil
}
