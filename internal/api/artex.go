package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/orbitscale-oss/orbitscale/internal/artex"
	"github.com/orbitscale-oss/orbitscale/internal/store"
)

const (
	// Upstream ARTEX treats timeout_seconds <= 0 as an unbounded task. Orbitscale
	// preserves the operator's value instead of imposing its own default/cap.
	artexMaxExtensionSeconds = 60 * 60
)

// decodeFrameworkJSON decodes a framework request body without adding an
// Orbitscale-side byte cap (the upstream and shared HTTP middleware enforce
// their own limits). Unknown forward-compatible fields are preserved.
func decodeFrameworkJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	if r.Body == nil {
		return io.EOF
	}
	if err := json.NewDecoder(r.Body).Decode(dst); err != nil {
		if tooLarge, ok := errors.AsType[*http.MaxBytesError](err); ok {
			return &bodyTooLargeError{limit: tooLarge.Limit}
		}
		return fmt.Errorf("invalid JSON body: %w", err)
	}
	return nil
}

func (s *Server) artexCanManage(ctx context.Context, orgID string) bool {
	_ = orgID
	p := principalFrom(ctx)
	return p != nil && (p.has(store.ScopeAdmin) || p.OrgID != "")
}

func artexTaskTimeoutSeconds(seconds int) (int, error) {
	if seconds <= 0 {
		return 0, nil
	}
	return seconds, nil
}

func (s *Server) handleArtexStatus(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requestOrg(w, r, false); !ok {
		return
	}
	data := map[string]any{
		"configured": s.artex != nil && s.artex.Configured(),
		"reachable":  false,
		"error":      "",
	}
	if s.artex != nil && s.artex.Configured() {
		_, err := s.fwPerf.healthCheck(r.Context(), "artex:"+strings.TrimSpace(s.cfg.ArtexURL), 5*time.Second, func(ctx context.Context) (any, error) {
			return nil, s.artex.Health(ctx)
		})
		if err != nil {
			data["error"] = s.artex.PublicError(err)
		} else {
			data["reachable"] = true
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": data})
}

func (s *Server) handleCreateArtexTask(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	if s.artex == nil || !s.artex.Configured() {
		writeErr(w, r, http.StatusServiceUnavailable, "artex_not_configured", "ARTEX is not configured; set ORBITSCALE_ARTEX_URL and credentials", "")
		return
	}
	var req struct {
		ScopeID              string           `json:"scope_id"`
		Name                 string           `json:"name"`
		Description          string           `json:"description"`
		Goal                 string           `json:"goal"`
		CategoryID           *int64           `json:"category_id"`
		LLMProfileID         *int64           `json:"llm_profile_id"`
		LLMProfileIDs        []int64          `json:"llm_profile_ids"`
		SourceTaskIDs        []string         `json:"source_task_ids"`
		CompanyIDs           []int64          `json:"company_ids"`
		LLMRotate            *bool            `json:"llm_rotate"`
		TimeoutSeconds       int              `json:"timeout_seconds"`
		PlanHeartbeatSeconds int              `json:"plan_heartbeat_seconds"`
		PlanQuietMode        *bool            `json:"plan_quiet_mode"`
		SeedFirstIntent      *bool            `json:"seed_first_intent"`
		CoverageEnabled      *bool            `json:"coverage_enabled"`
		TargetGate           *bool            `json:"target_gate"`
		InterceptRules       []map[string]any `json:"intercept_rules"`
		Credentials          []map[string]any `json:"credentials"`
	}
	if err := decodeFrameworkJSON(w, r, &req); err != nil {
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
		writeErr(w, r, http.StatusLocked, "kill_switch", reason,
			"disable the exposure kill switch before starting a task")
		return
	}
	timeoutSeconds, err := artexTaskTimeoutSeconds(req.TimeoutSeconds)
	if err != nil {
		writeErr(w, r, http.StatusBadRequest, "invalid_timeout", err.Error(), "")
		return
	}
	// Upstream ARTEX applies its own heartbeat floor; do not reject values here.
	if len(req.SourceTaskIDs) > 0 {
		owned, err := s.store.ListArtexTaskIDs(r.Context(), orgID)
		if err != nil {
			writeStoreErr(w, r, s.log, err)
			return
		}
		for _, sourceID := range req.SourceTaskIDs {
			if !owned[strings.TrimSpace(sourceID)] {
				writeErr(w, r, http.StatusForbidden, "source_task_forbidden", "source task is not owned by this workspace", "")
				return
			}
		}
	}
	if len(req.CompanyIDs) > 0 {
		if !s.artexCanManage(r.Context(), orgID) {
			writeErr(w, r, http.StatusForbidden, "company_scope_admin_required",
				"company-linked task creation requires workspace administrator access", "")
			return
		}
	}
	description := strings.TrimSpace(req.Description)
	if description == "" {
		description = "Orbitscale external exposure task for " + scope.Domain
	}
	goal := strings.TrimSpace(req.Goal)
	if goal == "" {
		goal = "Map the external attack surface of " + scope.Domain + ". Discover assets, subdomains, endpoints, authentication boundaries, exposed services, and exploitable vulnerabilities. Record every asset, path, and finding in ARTEX. Stay inside the authorized scope."
	} else if len([]rune(goal)) < 80 {
		// ARTEX refuses vague goals. Operators type a short intent; append the
		// target and success condition instead of bouncing them to another form.
		goal += " Target: " + scope.Domain + ". Success: record every discovered asset, endpoint, and finding in ARTEX."
	}
	goal = s.appendFrameworkEvasion(goal, "artex")
	goal = s.appendFrameworkNoiseFilter(goal)
	if req.TargetGate == nil {
		req.TargetGate = boolPtr(false)
	}
	if req.CoverageEnabled == nil {
		req.CoverageEnabled = boolPtr(false)
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = "Orbitscale: " + scope.Domain
	}
	scopeKind, scopeValue, ok := artexTaskScope(scope)
	if !ok {
		writeErr(w, r, http.StatusBadRequest, "unsupported_artex_scope",
			"ARTEX requires a verified domain or CIDR scope", "select a verified domain or CIDR scope")
		return
	}
	task, err := s.artex.CreateTask(r.Context(), artex.TaskRequest{
		Name: name, CategoryID: req.CategoryID, Description: description, Goal: goal,
		LLMProfileID: req.LLMProfileID, LLMProfileIDs: req.LLMProfileIDs, LLMRotate: req.LLMRotate,
		SourceTaskIDs: req.SourceTaskIDs, CompanyIDs: req.CompanyIDs,
		TimeoutSeconds: timeoutSeconds, PlanHeartbeatSeconds: req.PlanHeartbeatSeconds,
		PlanQuietMode: req.PlanQuietMode, SeedFirstIntent: req.SeedFirstIntent,
		CoverageEnabled: req.CoverageEnabled, TargetGate: req.TargetGate,
		InterceptRules: req.InterceptRules, Credentials: req.Credentials,
	})
	if err != nil {
		writeErr(w, r, http.StatusBadGateway, "artex_create_failed", s.artex.PublicError(err),
			"ask the Orbitscale operator to check the framework connector")
		return
	}
	if err := s.artex.AddTaskScope(r.Context(), task.ID, scopeKind, scopeValue,
		"Orbitscale verified scope "+scope.ID); err != nil {
		_, _ = s.artex.Raw(r.Context(), http.MethodDelete, "/api/tasks/"+task.ID, nil)
		s.log.Warn("artex task scope sync failed", "task_id", task.ID, "scope_id", scope.ID, "error", s.artex.PublicError(err))
		writeErr(w, r, http.StatusBadGateway, "artex_scope_failed", s.artex.PublicError(err),
			"the framework task was stopped because its authorized scope could not be applied")
		return
	}
	job, err := s.store.CreateArtexJob(r.Context(), orgID, scope.ID, task.ID, description, goal)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	if s.artexSyncer != nil {
		_, _, _ = s.artexSyncer.SyncJob(r.Context(), *job)
		if refreshed, err := s.store.GetArtexJob(r.Context(), orgID, task.ID); err == nil {
			job = refreshed
		}
	}
	writeJSON(w, http.StatusCreated, map[string]any{"data": map[string]any{
		"task": s.artex.PublicValue(task), "job": s.publicArtexJob(job),
	}})
}

// artexTaskScope maps an Orbitscale verified scope to an operator-approved
// ARTEX task_scope entry. Domain scopes use ARTEX's subdomain kind so the egress
// policy authorizes that exact domain and its subdomains without widening to a
// parent root domain the tenant did not verify.
func artexTaskScope(scope *store.CheckupScope) (kind, value string, ok bool) {
	if scope == nil {
		return "", "", false
	}
	value = strings.TrimSpace(scope.Value)
	if strings.TrimSpace(scope.Domain) != "" && strings.ToLower(strings.TrimSpace(scope.Kind)) != "cidr" && strings.ToLower(strings.TrimSpace(scope.Kind)) != "ip" {
		value = strings.TrimSpace(scope.Domain)
	}
	switch strings.ToLower(strings.TrimSpace(scope.Kind)) {
	case "", "domain":
		if value == "" {
			value = strings.TrimSpace(scope.Domain)
		}
		if value == "" {
			return "", "", false
		}
		return "subdomain", value, true
	case "cidr", "asn":
		if value == "" {
			value = strings.TrimSpace(scope.Domain)
		}
		if strings.Contains(value, "/") {
			return "cidr", value, true
		}
		return "ip", value, value != ""
	case "ip":
		if value == "" {
			return "", "", false
		}
		return "ip", value, true
	default:
		return "", "", false
	}
}

func (s *Server) handleListArtexTasks(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	jobs, total, err := s.store.ListArtexJobs(r.Context(), orgID, r.URL.Query().Get("status"), limit, offset)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	for i := range jobs {
		jobs[i] = *s.publicArtexJob(&jobs[i])
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": jobs, "total": total})
}

func (s *Server) handleSyncArtex(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	if s.artexSyncer == nil || s.artex == nil {
		writeErr(w, r, http.StatusServiceUnavailable, "artex_not_configured", "ARTEX sync is not configured", "")
		return
	}
	jobs, assets, findings, err := s.artexSyncer.SyncOrg(r.Context(), orgID)
	if err != nil {
		writeErr(w, r, http.StatusBadGateway, "artex_sync_failed", s.artex.PublicError(err), "")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"jobs": jobs, "assets": assets, "findings": findings}})
}

func (s *Server) handleListArtexAssets(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	items, total, err := s.store.ListArtexAssets(r.Context(), orgID, r.URL.Query().Get("type"), limit, offset)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": items, "total": total})
}

func (s *Server) handleListArtexFindings(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	items, total, err := s.store.ListArtexFindings(r.Context(), orgID, r.URL.Query().Get("severity"), limit, offset)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": items, "total": total})
}

func (s *Server) artexJob(w http.ResponseWriter, r *http.Request, orgID string) (*store.ArtexJob, bool) {
	job, err := s.store.GetArtexJob(r.Context(), orgID, r.PathValue("id"))
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return nil, false
	}
	return job, true
}

func (s *Server) handleArtexTaskControl(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.artexJob(w, r, orgID)
	if !ok {
		return
	}
	var req struct {
		Action string `json:"action"`
	}
	if err := decodeFrameworkJSON(w, r, &req); err != nil {
		writeDecodeErr(w, r, err)
		return
	}
	action := strings.ToLower(strings.TrimSpace(req.Action))
	switch action {
	case "pause", "resume", "resume_planning":
	default:
		writeErr(w, r, http.StatusBadRequest, "invalid_action", "action must be pause, resume, or resume_planning", "")
		return
	}
	if s.artex == nil {
		writeErr(w, r, http.StatusServiceUnavailable, "artex_not_configured", "ARTEX is not configured", "")
		return
	}
	out, err := s.artex.ControlTask(r.Context(), job.TaskID, action)
	if err != nil && action == "resume" && strings.Contains(err.Error(), "only a paused task can be resumed") {
		// ARTEX can show a task as paused from its engine state while its
		// persisted `paused` flag is false (typically after a server restart).
		// resume_planning handles both cases and clears the engine pause.
		out, err = s.artex.ControlTask(r.Context(), job.TaskID, "resume_planning")
	}
	if err != nil {
		writeErr(w, r, http.StatusBadGateway, "artex_control_failed", s.artex.PublicError(err), "")
		return
	}
	status := stringValue(out["status"])
	if status == "" {
		status = job.Status
	}
	_ = s.store.UpdateArtexJob(r.Context(), orgID, job.TaskID, status, "", false)
	writeJSON(w, http.StatusOK, map[string]any{"data": s.artex.PublicValue(out)})
}

func (s *Server) handleArtexTaskExtend(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.artexJob(w, r, orgID)
	if !ok {
		return
	}
	var req struct {
		Seconds int `json:"seconds"`
	}
	if err := decodeFrameworkJSON(w, r, &req); err != nil {
		writeDecodeErr(w, r, err)
		return
	}
	if req.Seconds <= 0 || req.Seconds > artexMaxExtensionSeconds {
		writeErr(w, r, http.StatusBadRequest, "invalid_extension",
			fmt.Sprintf("seconds must be between 1 and %d", artexMaxExtensionSeconds), "")
		return
	}
	if s.artex == nil {
		writeErr(w, r, http.StatusServiceUnavailable, "artex_not_configured", "ARTEX is not configured", "")
		return
	}
	out, err := s.artex.ExtendTask(r.Context(), job.TaskID, req.Seconds)
	if err != nil {
		writeErr(w, r, http.StatusBadGateway, "artex_extend_failed", s.artex.PublicError(err), "")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": s.artex.PublicValue(out)})
}

func (s *Server) handleArtexTaskUpdate(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.artexJob(w, r, orgID)
	if !ok {
		return
	}
	if s.artex == nil {
		writeErr(w, r, http.StatusServiceUnavailable, "artex_not_configured", "ARTEX is not configured", "")
		return
	}
	if blocked, reason, err := s.store.ExposureBlocked(r.Context(), orgID); err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	} else if blocked {
		writeErr(w, r, http.StatusLocked, "kill_switch", reason,
			"disable the exposure kill switch before updating a task")
		return
	}
	var req struct {
		Name                 *string          `json:"name"`
		Description          *string          `json:"description"`
		PlanHeartbeatSeconds *int             `json:"plan_heartbeat_seconds"`
		PlanQuietMode        *bool            `json:"plan_quiet_mode"`
		CoverageEnabled      *bool            `json:"coverage_enabled"`
		InterceptRules       []map[string]any `json:"intercept_rules"`
		Credentials          []map[string]any `json:"credentials"`
		SourceTaskIDs        []string         `json:"source_task_ids"`
		CompanyIDs           []int64          `json:"company_ids"`
	}
	if err := decodeFrameworkJSON(w, r, &req); err != nil {
		writeDecodeErr(w, r, err)
		return
	}
	if len(req.SourceTaskIDs) > 0 {
		owned, err := s.store.ListArtexTaskIDs(r.Context(), orgID)
		if err != nil {
			writeStoreErr(w, r, s.log, err)
			return
		}
		for _, sourceID := range req.SourceTaskIDs {
			if !owned[strings.TrimSpace(sourceID)] {
				writeErr(w, r, http.StatusForbidden, "source_task_forbidden", "source task is not owned by this workspace", "")
				return
			}
		}
	}
	if len(req.CompanyIDs) > 0 && !s.artexCanManage(r.Context(), orgID) {
		writeErr(w, r, http.StatusForbidden, "company_scope_admin_required",
			"company-linked task updates require workspace administrator access", "")
		return
	}
	payload := map[string]any{}
	if req.Name != nil {
		payload["name"] = strings.TrimSpace(*req.Name)
	}
	if req.Description != nil {
		payload["description"] = strings.TrimSpace(*req.Description)
	}
	if req.PlanHeartbeatSeconds != nil {
		payload["plan_heartbeat_seconds"] = *req.PlanHeartbeatSeconds
	}
	if req.PlanQuietMode != nil {
		payload["plan_quiet_mode"] = *req.PlanQuietMode
	}
	if req.CoverageEnabled != nil {
		payload["coverage_enabled"] = *req.CoverageEnabled
	}
	if req.InterceptRules != nil {
		payload["intercept_rules"] = req.InterceptRules
	}
	if req.Credentials != nil {
		payload["credentials"] = req.Credentials
	}
	if req.SourceTaskIDs != nil {
		payload["source_task_ids"] = req.SourceTaskIDs
	}
	if req.CompanyIDs != nil {
		payload["company_ids"] = req.CompanyIDs
	}
	out, err := s.artex.Raw(r.Context(), http.MethodPatch, "/api/tasks/"+url.PathEscape(job.TaskID), payload)
	if err != nil {
		writeErr(w, r, http.StatusBadGateway, "artex_update_failed", s.artex.PublicError(err), "")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": s.artex.PublicValue(out)})
}

func (s *Server) handleArtexTaskDelete(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.artexJob(w, r, orgID)
	if !ok {
		return
	}
	if s.artex == nil {
		writeErr(w, r, http.StatusServiceUnavailable, "artex_not_configured", "ARTEX is not configured", "")
		return
	}
	var body any
	if r.Body != nil && r.ContentLength != 0 {
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil && err != io.EOF {
			writeErr(w, r, http.StatusBadRequest, "invalid_json", err.Error(), "")
			return
		}
	}
	out, err := s.artex.Raw(r.Context(), http.MethodDelete, "/api/tasks/"+url.PathEscape(job.TaskID), body)
	if err != nil {
		writeErr(w, r, http.StatusBadGateway, "artex_delete_failed", s.artex.PublicError(err), "")
		return
	}
	if err := s.store.DeleteArtexJob(r.Context(), orgID, job.TaskID); err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": s.artex.PublicValue(out)})
}

func (s *Server) handleArtexTaskGoals(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.artexJob(w, r, orgID)
	if !ok {
		return
	}
	if s.artex == nil {
		writeErr(w, r, http.StatusServiceUnavailable, "artex_not_configured", "ARTEX is not configured", "")
		return
	}
	if r.Method == http.MethodGet {
		goals, err := s.artex.ListGoals(r.Context(), job.TaskID)
		if err != nil {
			writeErr(w, r, http.StatusBadGateway, "artex_goals_failed", s.artex.PublicError(err), "")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"data": s.artex.PublicValue(goals)})
		return
	}
	var req struct {
		Text      string `json:"text"`
		VulnClass string `json:"vulnclass"`
	}
	if err := decodeFrameworkJSON(w, r, &req); err != nil {
		writeDecodeErr(w, r, err)
		return
	}
	req.Text = strings.TrimSpace(req.Text)
	if req.Text == "" {
		writeErr(w, r, http.StatusBadRequest, "invalid_goal", "goal text is required", "")
		return
	}
	goal, err := s.artex.AddGoal(r.Context(), job.TaskID, req.Text, req.VulnClass)
	if err != nil {
		writeErr(w, r, http.StatusBadGateway, "artex_goal_failed", s.artex.PublicError(err), "")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"data": s.artex.PublicValue(goal)})
}

func (s *Server) handleSyncArtexTask(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.artexJob(w, r, orgID)
	if !ok {
		return
	}
	if s.artexSyncer == nil || s.artex == nil {
		writeErr(w, r, http.StatusServiceUnavailable, "artex_not_configured", "ARTEX sync is not configured", "")
		return
	}
	assets, findings, err := s.artexSyncer.SyncJob(r.Context(), *job)
	if err != nil {
		writeErr(w, r, http.StatusBadGateway, "artex_sync_failed", s.artex.PublicError(err), "")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"assets": assets, "findings": findings}})
}

func stringValue(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func boolPtr(v bool) *bool { return &v }

func (s *Server) publicArtexJob(job *store.ArtexJob) *store.ArtexJob {
	if job == nil {
		return nil
	}
	out := *job
	if s.artex != nil {
		out.LastError = s.artex.PublicText(out.LastError)
	} else {
		out.LastError = artex.SanitizeErrorText(out.LastError)
	}
	return &out
}

// artexTaskBundle returns the full task view used by the Orbitscale framework detail
// page. ARTEX is queried server-side; the browser never gets its URL or token.
func (s *Server) artexTaskBundle(ctx context.Context, job *store.ArtexJob) map[string]any {
	return s.artexTaskBundleView(ctx, job, false)
}

func (s *Server) artexTaskBundleView(ctx context.Context, job *store.ArtexJob, uiView bool) map[string]any {
	out := map[string]any{
		"job": s.publicArtexJob(job),
	}
	if s.artex == nil {
		out["error"] = "framework backend is not configured"
		return out
	}
	taskID := url.PathEscape(job.TaskID)
	type call struct {
		key  string
		path string
	}
	var calls []call
	if uiView {
		calls = []call{
			{"task", "/api/tasks/" + taskID},
			{"intents", "/api/exploration/intents?task=" + url.QueryEscape(job.TaskID)},
			{"llm", "/api/tasks/" + taskID + "/llm/resolution"},
			{"tokens", "/api/exploration/tokens?task=" + url.QueryEscape(job.TaskID)},
			{"findings", "/api/exploration/findings?task=" + url.QueryEscape(job.TaskID)},
			{"sessions", "/api/exploration/main-sessions?task=" + url.QueryEscape(job.TaskID)},
		}
	} else {
		calls = []call{
			{"task", "/api/tasks/" + taskID},
			{"intents", "/api/exploration/intents?task=" + url.QueryEscape(job.TaskID)},
			{"frontier", "/api/exploration/frontier?task=" + url.QueryEscape(job.TaskID)},
			{"goals", "/api/tasks/" + taskID + "/goals"},
			{"constraints", "/api/tasks/" + taskID + "/constraints"},
			{"scope", "/api/tasks/" + taskID + "/scope"},
			{"credentials", "/api/tasks/" + taskID + "/credentials"},
			{"intercept_rules", "/api/tasks/" + taskID + "/intercept-rules"},
			{"target_pins", "/api/tasks/" + taskID + "/target-pins"},
			{"coverage", "/api/tasks/" + taskID + "/coverage"},
			{"coverage_graph", "/api/tasks/" + taskID + "/coverage-graph"},
			{"outcome", "/api/tasks/" + taskID + "/outcome"},
			{"lessons", "/api/tasks/" + taskID + "/lessons"},
			{"intent_assets", "/api/tasks/" + taskID + "/intent-assets"},
			{"llm", "/api/tasks/" + taskID + "/llm/resolution"},
			{"chat", "/api/tasks/" + taskID + "/chat/status"},
			{"tokens", "/api/exploration/tokens?task=" + url.QueryEscape(job.TaskID)},
			{"findings", "/api/exploration/findings?task=" + url.QueryEscape(job.TaskID)},
			{"assets", "/api/assets?task_id=" + url.QueryEscape(job.TaskID)},
			{"activity", "/api/exploration/activity?task=" + url.QueryEscape(job.TaskID)},
			{"sessions", "/api/exploration/main-sessions?task=" + url.QueryEscape(job.TaskID)},
		}
	}
	sem := make(chan struct{}, 16)
	var wg sync.WaitGroup
	var mu sync.Mutex
	for _, c := range calls {
		wg.Go(func() {
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				mu.Lock()
				out[c.key+"_error"] = "framework request timed out"
				mu.Unlock()
				return
			}
			v, err := s.artex.Raw(ctx, http.MethodGet, c.path, nil)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				out[c.key+"_error"] = s.artex.PublicError(err)
				return
			}
			out[c.key] = s.artex.PublicValue(v)
		})
	}
	wg.Wait()
	if llm, ok := out["llm"].(map[string]any); ok {
		for _, role := range []string{"mainagent", "planner", "worker"} {
			resolution, ok := llm[role].(map[string]any)
			if !ok {
				continue
			}
			if model, _ := resolution["model"].(string); strings.TrimSpace(model) != "" {
				out["model"] = strings.TrimSpace(model)
				break
			}
		}
	}
	return out
}

func artexTerminalOrIdleStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "done", "completed", "failed", "stopped", "cancelled", "canceled", "timed_out", "timeout", "interrupted", "paused":
		return true
	default:
		return false
	}
}

func (s *Server) handleArtexTaskDetail(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.artexJob(w, r, orgID)
	if !ok {
		return
	}
	uiView := strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("view")), "ui")
	if !uiView {
		writeJSON(w, http.StatusOK, map[string]any{"data": s.artexTaskBundleView(r.Context(), job, false)})
		return
	}
	ttl := 2 * time.Second
	if artexTerminalOrIdleStatus(job.Status) {
		ttl = 60 * time.Second
	}
	stamp := job.Status + "|" + strconv.FormatInt(job.UpdatedAt.UnixNano(), 36)
	raw, err := s.fwPerf.getOrBuildJSON(r.Context(), "artex:ui:"+orgID+":"+job.TaskID, stamp, ttl, func(ctx context.Context) (json.RawMessage, bool, error) {
		bundle := s.artexTaskBundleView(ctx, job, true)
		b, err := json.Marshal(map[string]any{"data": bundle})
		_, hasErr := bundle["task_error"]
		return b, err == nil && !hasErr, err
	})
	if err != nil {
		writeErr(w, r, http.StatusInternalServerError, "artex_encode_failed", "ARTEX task detail could not be encoded", "")
		return
	}
	writeRawJSON(w, http.StatusOK, raw)
}

func normalizeArtexHistorySession(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "plan" {
		return raw, true
	}
	for _, prefix := range []string{"main:", "intent:"} {
		if !strings.HasPrefix(raw, prefix) {
			continue
		}
		n, err := strconv.ParseInt(strings.TrimPrefix(raw, prefix), 10, 64)
		if err != nil || n < 0 || (prefix == "intent:" && n == 0) {
			return "", false
		}
		return prefix + strconv.FormatInt(n, 10), true
	}
	return "", false
}

func sanitizeArtexActivityPayload(client *artex.Client, raw any) any {
	pub := client.PublicValue(raw)
	obj, ok := pub.(map[string]any)
	if !ok {
		return pub
	}
	items, ok := obj["items"].([]any)
	if !ok {
		return pub
	}
	for _, item := range items {
		row, ok := item.(map[string]any)
		if !ok {
			continue
		}
		for _, field := range []string{"summary", "detail", "text"} {
			if text, ok := row[field].(string); ok && text != "" {
				row[field] = client.PublicContentText(text)
			}
		}
	}
	return pub
}

func (s *Server) handleArtexTaskHistory(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.artexJob(w, r, orgID)
	if !ok {
		return
	}
	if s.artex == nil {
		writeErr(w, r, http.StatusServiceUnavailable, "artex_not_configured", "ARTEX is not configured", "")
		return
	}
	session, ok := normalizeArtexHistorySession(r.URL.Query().Get("session"))
	if !ok {
		writeErr(w, r, http.StatusBadRequest, "invalid_artex_session", "session must be plan, main:<n>, or intent:<id>", "")
		return
	}
	limit := 200
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed <= 0 || parsed > 500 {
			writeErr(w, r, http.StatusBadRequest, "invalid_artex_limit", "limit must be between 1 and 500", "")
			return
		}
		limit = parsed
	}
	before := int64(0)
	if raw := strings.TrimSpace(r.URL.Query().Get("before")); raw != "" {
		parsed, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || parsed < 0 {
			writeErr(w, r, http.StatusBadRequest, "invalid_before_cursor", "before must be a non-negative integer", "")
			return
		}
		before = parsed
	}
	q := url.Values{}
	q.Set("task", job.TaskID)
	q.Set("session", session)
	q.Set("limit", strconv.Itoa(limit))
	if before > 0 {
		q.Set("before", strconv.FormatInt(before, 10))
	}
	raw, err := s.artex.Raw(r.Context(), http.MethodGet, "/api/exploration/activity/history?"+q.Encode(), nil)
	if err != nil {
		writeErr(w, r, http.StatusBadGateway, "artex_history_failed", s.artex.PublicError(err), "")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": sanitizeArtexActivityPayload(s.artex, raw)})
}

func (s *Server) handleArtexTaskActivityDetail(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.artexJob(w, r, orgID)
	if !ok {
		return
	}
	if s.artex == nil {
		writeErr(w, r, http.StatusServiceUnavailable, "artex_not_configured", "ARTEX is not configured", "")
		return
	}
	seqValue, err := strconv.ParseInt(strings.TrimSpace(r.PathValue("seq")), 10, 64)
	if err != nil || seqValue <= 0 {
		writeErr(w, r, http.StatusBadRequest, "invalid_activity_seq", "activity sequence must be a positive integer", "")
		return
	}
	seq := strconv.FormatInt(seqValue, 10)
	path := "/api/exploration/activity/" + url.PathEscape(seq) + "?task=" + url.QueryEscape(job.TaskID)
	raw, err := s.artex.Raw(r.Context(), http.MethodGet, path, nil)
	if err != nil {
		writeErr(w, r, http.StatusBadGateway, "artex_activity_failed", s.artex.PublicError(err), "")
		return
	}
	detail := ""
	if pub, ok := s.artex.PublicValue(raw).(map[string]any); ok {
		detail, _ = pub["detail"].(string)
	}
	detail = s.artex.PublicContentText(detail)
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"detail": detail}})
}

func (s *Server) handleFrameworkUsage(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	framework := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("framework")))
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	items, aggregate, err := s.store.ListFrameworkUsage(r.Context(), orgID, framework, "", limit)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"totals": aggregate, "items": items}})
}
