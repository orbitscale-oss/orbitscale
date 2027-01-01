package api

import (
	"cmp"
	"context"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/orbitscale-oss/orbitscale/internal/cairn"
	"github.com/orbitscale-oss/orbitscale/internal/scanpolicy"
	"github.com/orbitscale-oss/orbitscale/internal/store"
)

func (s *Server) handleCairnSettings(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requestOrg(w, r, false); !ok {
		return
	}
	if !s.cairnConfigured(w, r) {
		return
	}
	settings, err := s.cairn.GetSettings(r.Context())
	if err != nil {
		writeErr(w, r, http.StatusBadGateway, "cairn_settings_failed", s.cairn.PublicError(err), "")
		return
	}
	s.writeCairnJSON(w, http.StatusOK, map[string]any{"data": settings})
}

func (s *Server) handleUpdateCairnSettings(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requestOrg(w, r, false); !ok {
		return
	}
	if !s.cairnConfigured(w, r) {
		return
	}
	var settings cairn.Settings
	if err := decodeFrameworkJSON(w, r, &settings); err != nil {
		writeDecodeErr(w, r, err)
		return
	}
	updated, err := s.cairn.UpdateSettings(r.Context(), settings)
	if err != nil {
		writeErr(w, r, http.StatusBadGateway, "cairn_settings_failed", s.cairn.PublicError(err), "")
		return
	}
	s.writeCairnJSON(w, http.StatusOK, map[string]any{"data": updated})
}

func (s *Server) handleCairnStatus(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	data := map[string]any{
		"configured": s.cairn != nil && s.cairn.Configured(),
		"reachable":  false,
		"error":      "",
		"model":      strings.TrimSpace(s.cfg.CairnModel),
	}
	if blocked, reason, err := s.store.ExposureBlocked(r.Context(), orgID); err == nil {
		data["kill_switch"] = blocked
		if blocked {
			data["blocked_reason"] = reason
		}
	}
	if s.cairn != nil && s.cairn.Configured() {
		_, err := s.fwPerf.healthCheck(r.Context(), "cairn:"+strings.TrimSpace(s.cfg.CairnURL), 5*time.Second, func(ctx context.Context) (any, error) {
			return nil, s.cairn.Health(ctx)
		})
		if err != nil {
			data["error"] = s.cairn.PublicError(err)
		} else {
			data["reachable"] = true
		}
	}
	s.writeCairnJSON(w, http.StatusOK, map[string]any{"data": data})
}

type cairnCreateRequest struct {
	ScopeID          string `json:"scope_id"`
	Name             string `json:"name"`
	Goal             string `json:"goal"`
	BootstrapEnabled *bool  `json:"bootstrap_enabled"`
	Hints            []struct {
		Content string `json:"content"`
	} `json:"hints"`
}

func (s *Server) handleCreateCairnTask(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	if !s.cairnConfigured(w, r) {
		return
	}
	var req cairnCreateRequest
	if err := decodeFrameworkJSON(w, r, &req); err != nil {
		writeDecodeErr(w, r, err)
		return
	}
	scope, ok := s.requireCairnScope(w, r, orgID, strings.TrimSpace(req.ScopeID))
	if !ok {
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = "Orbitscale: " + scope.Domain
	}
	goal := strings.TrimSpace(req.Goal)
	if goal == "" {
		goal = "Map the authorized external attack surface of " + scope.Domain +
			", confirm exposure results, and preserve each confirmed fact in the Cairn graph. Stay inside the authorized scope."
	}
	hints := make([]cairn.HintInput, 0, len(req.Hints)+4)
	hints = append(hints,
		cairn.HintInput{Content: "Authorized scope is limited to " + scope.Domain + " and its subdomains.", Creator: "orbitscale"},
		cairn.HintInput{Content: "Record only objective, reproducible facts. Do not claim a vulnerability without evidence.", Creator: "orbitscale"},
	)
	if s.cfg.FrameworkEvasion {
		hints = append(hints, cairn.HintInput{
			Content: s.appendFrameworkEvasion("", "cairn"), Creator: "orbitscale",
		})
	}
	hasNoiseFilterHint := false
	for _, hint := range req.Hints {
		if strings.Contains(hint.Content, scanpolicy.Header) {
			hasNoiseFilterHint = true
			break
		}
	}
	if s.cfg.FrameworkNoiseFilter && !hasNoiseFilterHint {
		hints = append(hints, cairn.HintInput{
			Content: s.appendFrameworkNoiseFilter(""), Creator: "orbitscale",
		})
	}
	for _, hint := range req.Hints {
		content := strings.TrimSpace(hint.Content)
		if content == "" {
			continue
		}
		hints = append(hints, cairn.HintInput{Content: content, Creator: "orbitscale"})
	}
	projectReq := cairn.CreateProjectRequest{
		Title: name, Origin: "Authorized origin: " + scope.Domain, Goal: goal,
		BootstrapEnabled: req.BootstrapEnabled, Hints: hints,
	}
	detail, err := s.cairn.CreateProject(r.Context(), projectReq)
	if err != nil {
		writeErr(w, r, http.StatusBadGateway, "cairn_create_failed", s.cairn.PublicError(err),
			"ask the Orbitscale operator to check the private Cairn connector")
		return
	}
	job, err := s.store.CreateCairnJob(r.Context(), orgID, scope.ID, detail, projectReq)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	if s.cairnSyncer != nil {
		_, _, _ = s.cairnSyncer.SyncJob(r.Context(), *job)
		if refreshed, refreshErr := s.store.GetCairnJob(r.Context(), orgID, job.TaskID); refreshErr == nil {
			job = refreshed
		}
	}
	s.writeCairnJSON(w, http.StatusCreated, map[string]any{"data": map[string]any{
		"job": job, "project": cairn.PublicProjectDetail(detail),
	}})
}

func (s *Server) handleListCairnTasks(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	jobs, total, err := s.store.ListCairnJobs(r.Context(), orgID, r.URL.Query().Get("status"), limit, offset)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	s.writeCairnJSON(w, http.StatusOK, map[string]any{"data": jobs, "total": total})
}

func (s *Server) cairnJob(w http.ResponseWriter, r *http.Request, orgID string) (*store.CairnJob, bool) {
	job, err := s.store.GetCairnJob(r.Context(), orgID, r.PathValue("id"))
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return nil, false
	}
	return job, true
}

func (s *Server) handleCairnTaskDetail(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.cairnJob(w, r, orgID)
	if !ok {
		return
	}
	payload, err := s.cairnTaskPayload(r.Context(), orgID, job)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	s.writeCairnJSON(w, http.StatusOK, map[string]any{"data": payload})
}

func (s *Server) cairnTaskPayload(ctx context.Context, orgID string, job *store.CairnJob) (map[string]any, error) {
	assets, assetTotal, err := s.store.ListCairnAssets(ctx, orgID, store.CairnAssetFilter{
		TaskID: job.TaskID, Limit: -1,
	})
	if err != nil {
		return nil, err
	}
	findings, findingTotal, err := s.store.ListCairnFindings(ctx, orgID, store.CairnFindingFilter{
		TaskID: job.TaskID, Limit: -1,
	})
	if err != nil {
		return nil, err
	}
	payload := map[string]any{
		"job": job, "assets": assets, "asset_total": assetTotal,
		"findings": findings, "finding_total": findingTotal, "events": []cairnEvent{},
		"model": strings.TrimSpace(s.cfg.CairnModel),
	}
	if usage, usageErr := s.store.GetCairnUsage(ctx, orgID, job.TaskID); usageErr == nil {
		payload["usage"] = usage
	}
	if s.cairn == nil || !s.cairn.Configured() {
		payload["detail_error"] = "Cairn connector is not configured"
		return payload, nil
	}
	project, err := s.cairn.GetProject(ctx, job.TaskID)
	if err != nil {
		payload["detail_error"] = s.cairn.PublicError(err)
		return payload, nil
	}
	public := cairn.PublicProjectDetail(project)
	payload["project"] = public
	payload["events"] = cairnProjectEvents(public)
	return payload, nil
}

func (s *Server) handleCairnTaskStream(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.cairnJob(w, r, orgID)
	if !ok {
		return
	}
	serveFrameworkStream(w, r, frameworkStreamOptions{
		Event: "snapshot",
		Snapshot: func(ctx context.Context) (any, bool, error) {
			current, err := s.store.GetCairnJob(ctx, orgID, job.TaskID)
			if err != nil {
				return nil, false, err
			}
			payload, err := s.cairnTaskPayload(ctx, orgID, current)
			if err != nil {
				return nil, false, err
			}
			return s.redactCairnPublicValue(payload), terminalCairnStatus(current.Status), nil
		},
		ErrorEvent: func(err error) string {
			if s.cairn != nil {
				return s.cairn.PublicError(err)
			}
			return "Cairn stream is unavailable"
		},
		WriteStreamErr: func(w http.ResponseWriter, r *http.Request, _ error) {
			writeErr(w, r, http.StatusBadGateway, "cairn_stream_failed", "Cairn task stream could not be loaded", "")
		},
	})
}

func terminalCairnStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "completed", "failed", "cancelled", "canceled", "stopped", "deleted":
		return true
	default:
		return false
	}
}

func (s *Server) handleCairnTaskControl(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.cairnJob(w, r, orgID)
	if !ok || !s.cairnConfigured(w, r) {
		return
	}
	var req struct {
		Action      string   `json:"action"`
		From        []string `json:"from"`
		Description string   `json:"description"`
		Worker      string   `json:"worker"`
		Trigger     string   `json:"trigger"`
		Creator     string   `json:"creator"`
		IntentID    string   `json:"intent_id"`
		IntentWork  *string  `json:"intent_worker"`
	}
	if err := decodeFrameworkJSON(w, r, &req); err != nil {
		writeDecodeErr(w, r, err)
		return
	}
	action := strings.ToLower(strings.TrimSpace(req.Action))
	var status string
	switch action {
	case "stop":
		status = "stopped"
	case "resume":
		status = "active"
		if _, ok := s.requireCairnScope(w, r, orgID, job.ScopeID); !ok {
			return
		}
	case "complete":
		if _, ok := s.requireCairnScope(w, r, orgID, job.ScopeID); !ok {
			return
		}
		from := cleanStrings(req.From)
		description := strings.TrimSpace(req.Description)
		if len(from) == 0 || description == "" {
			writeErr(w, r, http.StatusBadRequest, "invalid_completion",
				"from must contain one or more confirmed fact IDs and description is required", "")
			return
		}
		project, err := s.cairn.GetProject(r.Context(), job.TaskID)
		if err != nil {
			writeErr(w, r, http.StatusBadGateway, "cairn_complete_failed", s.cairn.PublicError(err), "")
			return
		}
		facts := map[string]bool{}
		for _, fact := range project.Facts {
			facts[fact.ID] = true
		}
		for _, factID := range from {
			if factID == "goal" || !facts[factID] {
				writeErr(w, r, http.StatusBadRequest, "invalid_completion",
					"completion facts must be existing project facts and cannot include goal", "")
				return
			}
		}
		intent, err := s.cairn.CompleteProject(r.Context(), job.TaskID, cairn.CompleteProjectRequest{
			From: from, Description: description, Worker: "orbitscale",
		})
		if err != nil {
			writeErr(w, r, http.StatusBadGateway, "cairn_complete_failed", s.cairn.PublicError(err), "")
			return
		}
		s.syncCairnAfterAction(r.Context(), job)
		publicIntent := cairn.PublicProjectDetail(&cairn.ProjectDetail{
			Project: cairn.ProjectMeta{ID: job.TaskID, Status: "completed"},
			Intents: []cairn.Intent{*intent},
		}).Intents
		s.writeCairnJSON(w, http.StatusOK, map[string]any{"data": map[string]any{
			"id": job.TaskID, "status": "completed",
			"intent": publicIntent[0],
		}})
		return
	case "reopen":
		if _, ok := s.requireCairnScope(w, r, orgID, job.ScopeID); !ok {
			return
		}
		description := strings.TrimSpace(req.Description)
		if description == "" {
			writeErr(w, r, http.StatusBadRequest, "invalid_reopen",
				"description is required", "")
			return
		}
		result, err := s.cairn.ReopenProject(r.Context(), job.TaskID, cairn.ReopenProjectRequest{
			Description: description, Creator: "orbitscale",
		})
		if err != nil {
			writeErr(w, r, http.StatusBadGateway, "cairn_reopen_failed", s.cairn.PublicError(err), "")
			return
		}
		s.syncCairnAfterAction(r.Context(), job)
		publicIntent := cairn.PublicProjectDetail(&cairn.ProjectDetail{
			Project: result.Project, Intents: []cairn.Intent{result.Intent},
		}).Intents
		s.writeCairnJSON(w, http.StatusOK, map[string]any{"data": map[string]any{
			"id": result.Project.ID, "status": result.Project.Status,
			"fact": result.Fact, "intent": publicIntent[0],
		}})
		return
	case "reason_claim":
		worker, trigger := strings.TrimSpace(req.Worker), strings.TrimSpace(req.Trigger)
		if worker == "" || trigger == "" {
			writeErr(w, r, http.StatusBadRequest, "invalid_reason", "worker and trigger are required", "")
			return
		}
		meta, err := s.cairn.ClaimReason(r.Context(), job.TaskID, worker, trigger)
		if err != nil {
			writeErr(w, r, http.StatusBadGateway, "cairn_reason_failed", s.cairn.PublicError(err), "")
			return
		}
		s.syncCairnAfterAction(r.Context(), job)
		s.writeCairnJSON(w, http.StatusOK, map[string]any{"data": cairnPublicMeta(meta)})
		return
	case "reason_heartbeat", "reason_release":
		worker := strings.TrimSpace(req.Worker)
		if worker == "" {
			writeErr(w, r, http.StatusBadRequest, "invalid_reason", "worker is required", "")
			return
		}
		var meta *cairn.ProjectMeta
		var err error
		if action == "reason_claim" {
			// unreachable; kept for clarity
		} else if action == "reason_heartbeat" {
			meta, err = s.cairn.HeartbeatReason(r.Context(), job.TaskID, worker)
		} else {
			meta, err = s.cairn.ReleaseReason(r.Context(), job.TaskID, worker)
		}
		if err != nil {
			writeErr(w, r, http.StatusBadGateway, "cairn_reason_failed", s.cairn.PublicError(err), "")
			return
		}
		s.syncCairnAfterAction(r.Context(), job)
		s.writeCairnJSON(w, http.StatusOK, map[string]any{"data": cairnPublicMeta(meta)})
		return
	case "intent_create":
		from := cleanStrings(req.From)
		description := strings.TrimSpace(req.Description)
		creator := strings.TrimSpace(req.Creator)
		if creator == "" {
			creator = "orbitscale"
		}
		if len(from) == 0 || description == "" {
			writeErr(w, r, http.StatusBadRequest, "invalid_intent", "from must list existing fact IDs and description is required", "")
			return
		}
		intent, err := s.cairn.CreateIntent(r.Context(), job.TaskID, cairn.CreateIntentRequest{
			From: from, Description: description, Creator: creator, Worker: req.IntentWork,
		})
		if err != nil {
			writeErr(w, r, http.StatusBadGateway, "cairn_intent_failed", s.cairn.PublicError(err), "")
			return
		}
		s.syncCairnAfterAction(r.Context(), job)
		s.writeCairnJSON(w, http.StatusCreated, map[string]any{"data": cairnPublicIntent(job.TaskID, *intent)})
		return
	case "intent_heartbeat", "intent_release":
		intentID := strings.TrimSpace(req.IntentID)
		worker := strings.TrimSpace(req.Worker)
		if intentID == "" || worker == "" {
			writeErr(w, r, http.StatusBadRequest, "invalid_intent", "intent_id and worker are required", "")
			return
		}
		var intent *cairn.Intent
		var err error
		if action == "intent_heartbeat" {
			intent, err = s.cairn.HeartbeatIntent(r.Context(), job.TaskID, intentID, worker)
		} else {
			intent, err = s.cairn.ReleaseIntent(r.Context(), job.TaskID, intentID, worker)
		}
		if err != nil {
			writeErr(w, r, http.StatusBadGateway, "cairn_intent_failed", s.cairn.PublicError(err), "")
			return
		}
		s.syncCairnAfterAction(r.Context(), job)
		s.writeCairnJSON(w, http.StatusOK, map[string]any{"data": cairnPublicIntent(job.TaskID, *intent)})
		return
	case "intent_conclude":
		intentID := strings.TrimSpace(req.IntentID)
		worker := strings.TrimSpace(req.Worker)
		description := strings.TrimSpace(req.Description)
		if intentID == "" || worker == "" || description == "" {
			writeErr(w, r, http.StatusBadRequest, "invalid_intent", "intent_id, worker, and description are required", "")
			return
		}
		result, err := s.cairn.ConcludeIntent(r.Context(), job.TaskID, intentID, worker, description)
		if err != nil {
			writeErr(w, r, http.StatusBadGateway, "cairn_intent_failed", s.cairn.PublicError(err), "")
			return
		}
		s.syncCairnAfterAction(r.Context(), job)
		s.writeCairnJSON(w, http.StatusOK, map[string]any{"data": map[string]any{
			"fact": result.Fact, "intent": cairnPublicIntent(job.TaskID, result.Intent),
		}})
		return
	default:
		writeErr(w, r, http.StatusBadRequest, "invalid_action", "action must be stop, resume, complete, reopen, reason_claim, reason_heartbeat, reason_release, intent_create, intent_heartbeat, intent_release, or intent_conclude", "")
		return
	}
	project, err := s.cairn.UpdateStatus(r.Context(), job.TaskID, status)
	if err != nil {
		writeErr(w, r, http.StatusBadGateway, "cairn_control_failed", s.cairn.PublicError(err), "")
		return
	}
	s.syncCairnAfterAction(r.Context(), job)
	s.writeCairnJSON(w, http.StatusOK, map[string]any{"data": map[string]any{
		"id": project.ID, "status": project.Status,
	}})
}

func (s *Server) handleCairnTaskHint(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.cairnJob(w, r, orgID)
	if !ok || !s.cairnConfigured(w, r) {
		return
	}
	if _, ok := s.requireCairnScope(w, r, orgID, job.ScopeID); !ok {
		return
	}
	var req struct {
		Content string `json:"content"`
	}
	if err := decodeFrameworkJSON(w, r, &req); err != nil {
		writeDecodeErr(w, r, err)
		return
	}
	content := strings.TrimSpace(req.Content)
	if content == "" {
		writeErr(w, r, http.StatusBadRequest, "invalid_hint", "content is required", "")
		return
	}
	hint, err := s.cairn.AddHint(r.Context(), job.TaskID, cairn.CreateHintRequest{Content: content, Creator: "orbitscale"})
	if err != nil {
		writeErr(w, r, http.StatusBadGateway, "cairn_hint_failed", s.cairn.PublicError(err), "")
		return
	}
	s.syncCairnAfterAction(r.Context(), job)
	s.writeCairnJSON(w, http.StatusCreated, map[string]any{"data": map[string]any{
		"id": hint.ID, "created_at": hint.CreatedAt,
	}})
}

func (s *Server) handleCairnTaskTitle(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.cairnJob(w, r, orgID)
	if !ok || !s.cairnConfigured(w, r) {
		return
	}
	if _, ok := s.requireCairnScope(w, r, orgID, job.ScopeID); !ok {
		return
	}
	var req struct {
		Title string `json:"title"`
	}
	if err := decodeFrameworkJSON(w, r, &req); err != nil {
		writeDecodeErr(w, r, err)
		return
	}
	title := strings.TrimSpace(req.Title)
	if title == "" {
		writeErr(w, r, http.StatusBadRequest, "invalid_title", "title is required", "")
		return
	}
	project, err := s.cairn.UpdateTitle(r.Context(), job.TaskID, title)
	if err != nil {
		writeErr(w, r, http.StatusBadGateway, "cairn_title_failed", s.cairn.PublicError(err), "")
		return
	}
	s.syncCairnAfterAction(r.Context(), job)
	s.writeCairnJSON(w, http.StatusOK, map[string]any{"data": map[string]any{
		"id": project.ID, "title": project.Title, "status": project.Status,
	}})
}

func (s *Server) handleDeleteCairnTask(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.cairnJob(w, r, orgID)
	if !ok || !s.cairnConfigured(w, r) {
		return
	}
	if err := s.cairn.DeleteProject(r.Context(), job.TaskID); err != nil {
		writeErr(w, r, http.StatusBadGateway, "cairn_delete_failed", s.cairn.PublicError(err), "")
		return
	}
	if err := s.store.DeleteCairnJob(r.Context(), orgID, job.TaskID); err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

type cairnEvent struct {
	ID       string `json:"id"`
	At       string `json:"at"`
	Kind     string `json:"kind"`
	Status   string `json:"status,omitempty"`
	Message  string `json:"message,omitempty"`
	FactID   string `json:"fact_id,omitempty"`
	IntentID string `json:"intent_id,omitempty"`
	HintID   string `json:"hint_id,omitempty"`
}

func cairnProjectEvents(project cairn.PublicProject) []cairnEvent {
	events := []cairnEvent{{
		ID: "project-created-" + project.ID, At: project.CreatedAt, Kind: "project_created",
		Status: project.Status, Message: project.Title,
	}}
	for _, fact := range project.Facts {
		switch fact.ID {
		case "origin":
			events = append(events, cairnEvent{ID: "origin-" + project.ID, At: project.CreatedAt,
				Kind: "origin_recorded", FactID: fact.ID, Message: fact.Description})
		case "goal":
			events = append(events, cairnEvent{ID: "goal-" + project.ID, At: project.CreatedAt,
				Kind: "goal_recorded", FactID: fact.ID, Message: fact.Description})
		}
	}
	for _, hint := range project.Hints {
		events = append(events, cairnEvent{ID: "hint-" + hint.ID, At: hint.CreatedAt,
			Kind: "hint_added", HintID: hint.ID, Message: hint.Content})
	}
	for _, intent := range project.Intents {
		events = append(events, cairnEvent{
			ID: "intent-declared-" + intent.ID, At: intent.CreatedAt, Kind: "intent_declared",
			Status: intent.State, IntentID: intent.ID, Message: intent.Description,
		})
		if intent.ConcludedAt == nil {
			continue
		}
		kind := "intent_concluded"
		if intent.To != nil && *intent.To == "goal" {
			kind = "project_completed"
		}
		events = append(events, cairnEvent{
			ID: "intent-concluded-" + intent.ID, At: *intent.ConcludedAt, Kind: kind,
			Status: "concluded", IntentID: intent.ID, FactID: valueOrEmpty(intent.To),
			Message: intent.Description,
		})
	}
	slices.SortStableFunc(events, func(a, b cairnEvent) int { return cmp.Compare(a.At, b.At) })
	return events
}

func cairnPublicMeta(meta *cairn.ProjectMeta) map[string]any {
	if meta == nil {
		return map[string]any{}
	}
	return map[string]any{
		"id": meta.ID, "title": meta.Title, "status": meta.Status,
		"bootstrap_enabled": meta.BootstrapEnabled, "created_at": meta.CreatedAt,
		"reasoning": meta.Reason != nil,
	}
}

func cairnPublicIntent(taskID string, intent cairn.Intent) map[string]any {
	publicIntent := cairn.PublicProjectDetail(&cairn.ProjectDetail{
		Project: cairn.ProjectMeta{ID: taskID, Status: "active"},
		Intents: []cairn.Intent{intent},
	}).Intents
	if len(publicIntent) == 0 {
		return map[string]any{}
	}
	return map[string]any{
		"id": publicIntent[0].ID, "from": publicIntent[0].From, "to": publicIntent[0].To,
		"description": publicIntent[0].Description, "state": publicIntent[0].State,
		"created_at": publicIntent[0].CreatedAt, "concluded_at": publicIntent[0].ConcludedAt,
	}
}

func valueOrEmpty(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}

func (s *Server) handleCairnTaskEvents(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.cairnJob(w, r, orgID)
	if !ok {
		return
	}
	events := []cairnEvent{{
		ID: "status-" + job.TaskID, At: job.UpdatedAt.Format(time.RFC3339),
		Kind: "task_status", Status: job.Status, Message: "Current project status",
	}}
	if s.cairn != nil && s.cairn.Configured() {
		if project, err := s.cairn.GetProject(r.Context(), job.TaskID); err == nil {
			events = cairnProjectEvents(cairn.PublicProjectDetail(project))
		}
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	if offset < 0 {
		offset = 0
	}
	total := len(events)
	if offset > total {
		offset = total
	}
	if limit <= 0 || offset+limit > total {
		limit = total - offset
	}
	end := offset + limit
	if end > total {
		end = total
	}
	s.writeCairnJSON(w, http.StatusOK, map[string]any{"data": events[offset:end], "total": total})
}

func (s *Server) handleCairnTaskExport(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.cairnJob(w, r, orgID)
	if !ok || !s.cairnConfigured(w, r) {
		return
	}
	ctx := r.Context()
	detail, err := s.cairn.GetProject(ctx, job.TaskID)
	if err != nil {
		writeErr(w, r, http.StatusBadGateway, "cairn_export_failed", s.cairn.PublicError(err), "")
		return
	}
	project := cairn.PublicProjectDetail(detail)
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "yaml"
	}
	filename := "cairn-" + frameworkFilenamePart(job.TaskID)
	switch format {
	case "yaml":
		raw, err := s.cairn.ExportProject(ctx, job.TaskID, "yaml")
		if err != nil {
			writeErr(w, r, http.StatusBadGateway, "cairn_export_failed", s.cairn.PublicError(err), "")
			return
		}
		writeFrameworkDownload(w, filename+".yaml", "application/yaml; charset=utf-8",
			[]byte(sanitizeCairnNativeExport(raw, detail, s.cairn)))
	case "timeline":
		raw, err := s.cairn.ExportProject(ctx, job.TaskID, "timeline")
		if err != nil {
			writeErr(w, r, http.StatusBadGateway, "cairn_export_failed", s.cairn.PublicError(err), "")
			return
		}
		writeFrameworkDownload(w, filename+"-timeline.txt", "text/plain; charset=utf-8",
			[]byte(sanitizeCairnNativeExport(raw, detail, s.cairn)))
	case "json":
		payload := s.cairn.PublicValue(map[string]any{
			"export_version": "1", "framework": "cairn",
			"job": job, "project": project, "events": cairnProjectEvents(project),
		})
		body, contentType, err := frameworkJSONDownload(payload)
		if err != nil {
			writeErr(w, r, http.StatusInternalServerError, "export_failed", "export could not be generated", "")
			return
		}
		writeFrameworkDownload(w, filename+".json", contentType, body)
	default:
		writeErr(w, r, http.StatusBadRequest, "invalid_export_format", "format must be yaml, timeline, or json", "")
	}
}

var cairnActorFieldPattern = regexp.MustCompile(`(?mi)^\s*(?:creator|worker|dispatcher_profile):[^\n]*(?:\n|$)`)

func sanitizeCairnNativeExport(text string, detail *cairn.ProjectDetail, client *cairn.Client) string {
	text = cairnActorFieldPattern.ReplaceAllString(text, "")
	actors := map[string]struct{}{}
	if detail != nil {
		if detail.Project.Reason != nil {
			actors[detail.Project.Reason.Worker] = struct{}{}
		}
		for _, intent := range detail.Intents {
			actors[intent.Creator] = struct{}{}
			if intent.Worker != nil {
				actors[*intent.Worker] = struct{}{}
			}
		}
		for _, hint := range detail.Hints {
			actors[hint.Creator] = struct{}{}
		}
	}
	for actor := range actors {
		if strings.TrimSpace(actor) != "" {
			text = strings.ReplaceAll(text, actor, "orbitscale")
		}
	}
	text = client.PublicContentText(text)
	if text != "" && !strings.HasSuffix(text, "\n") {
		text += "\n"
	}
	return text
}

func (s *Server) handleSyncCairnTask(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.cairnJob(w, r, orgID)
	if !ok {
		return
	}
	if s.cairnSyncer == nil {
		writeErr(w, r, http.StatusServiceUnavailable, "cairn_not_configured", "Cairn sync is not configured", "")
		return
	}
	assets, findings, err := s.cairnSyncer.SyncJob(r.Context(), *job)
	if err != nil {
		writeErr(w, r, http.StatusBadGateway, "cairn_sync_failed", s.redactCairnError(err), "")
		return
	}
	s.writeCairnJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"assets": assets, "findings": findings}})
}

func (s *Server) handleSyncCairn(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	if s.cairnSyncer == nil {
		writeErr(w, r, http.StatusServiceUnavailable, "cairn_not_configured", "Cairn sync is not configured", "")
		return
	}
	jobs, assets, findings, err := s.cairnSyncer.SyncOrg(r.Context(), orgID)
	if err != nil {
		writeErr(w, r, http.StatusBadGateway, "cairn_sync_failed", s.redactCairnError(err), "")
		return
	}
	s.writeCairnJSON(w, http.StatusOK, map[string]any{"data": map[string]any{
		"jobs": jobs, "assets": assets, "findings": findings,
	}})
}

func (s *Server) handleListCairnAssets(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	scopeID := strings.TrimSpace(r.URL.Query().Get("scope_id"))
	if !validateCairnScopeFilter(w, r, scopeID) {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	items, total, err := s.store.ListCairnAssets(r.Context(), orgID, store.CairnAssetFilter{
		TaskID: r.URL.Query().Get("task_id"), ScopeID: scopeID,
		Type: r.URL.Query().Get("type"), Query: r.URL.Query().Get("q"),
		Limit: limit, Offset: offset,
	})
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	s.writeCairnJSON(w, http.StatusOK, map[string]any{"data": items, "total": total})
}

func (s *Server) handleListCairnFindings(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	scopeID := strings.TrimSpace(r.URL.Query().Get("scope_id"))
	if !validateCairnScopeFilter(w, r, scopeID) {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	items, total, err := s.store.ListCairnFindings(r.Context(), orgID, store.CairnFindingFilter{
		TaskID: r.URL.Query().Get("task_id"), ScopeID: scopeID,
		Severity: r.URL.Query().Get("severity"), Query: r.URL.Query().Get("q"),
		Limit: limit, Offset: offset,
	})
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	s.writeCairnJSON(w, http.StatusOK, map[string]any{"data": items, "total": total})
}

func (s *Server) handleCairnUsage(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	scopeID := strings.TrimSpace(r.URL.Query().Get("scope_id"))
	if !validateCairnScopeFilter(w, r, scopeID) {
		return
	}
	taskID := strings.TrimSpace(r.URL.Query().Get("task_id"))
	if taskID != "" {
		usage, err := s.store.GetCairnUsage(r.Context(), orgID, taskID)
		if err != nil {
			writeStoreErr(w, r, s.log, err)
			return
		}
		s.writeCairnJSON(w, http.StatusOK, map[string]any{"data": []store.CairnUsage{*usage}})
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	rows, err := s.store.ListCairnUsage(r.Context(), orgID, scopeID, limit)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	s.writeCairnJSON(w, http.StatusOK, map[string]any{"data": rows, "total": len(rows)})
}

func (s *Server) requireCairnScope(w http.ResponseWriter, r *http.Request, orgID, scopeID string) (*store.CheckupScope, bool) {
	scopeID = strings.TrimSpace(scopeID)
	if scopeID == "" {
		writeErr(w, r, http.StatusBadRequest, "scope_required", "scope_id is required", "select a verified scope")
		return nil, false
	}
	if !validateCairnScopeFilter(w, r, scopeID) {
		return nil, false
	}
	scope, err := s.store.GetCheckupScope(r.Context(), orgID, scopeID)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return nil, false
	}
	if reason := scope.ValidationBlockReason(); reason != "" {
		writeErr(w, r, http.StatusForbidden, "scope_not_ready", reason,
			"verify control of the scope before running or resuming a Cairn project")
		return nil, false
	}
	if blocked, reason, err := s.store.ExposureBlocked(r.Context(), orgID); err != nil {
		writeStoreErr(w, r, s.log, err)
		return nil, false
	} else if blocked {
		writeErr(w, r, http.StatusLocked, "kill_switch", reason,
			"disable the exposure kill switch before running a Cairn project")
		return nil, false
	}
	return scope, true
}

func validateCairnScopeFilter(w http.ResponseWriter, r *http.Request, scopeID string) bool {
	if strings.TrimSpace(scopeID) == "" {
		return true
	}
	if _, err := uuid.Parse(scopeID); err != nil {
		writeErr(w, r, http.StatusBadRequest, "invalid_scope_id", "scope_id must be a UUID", "")
		return false
	}
	return true
}

func (s *Server) cairnConfigured(w http.ResponseWriter, r *http.Request) bool {
	if s.cairn != nil && s.cairn.Configured() {
		return true
	}
	writeErr(w, r, http.StatusServiceUnavailable, "cairn_not_configured", "Cairn is not configured on this Orbitscale instance", "")
	return false
}

func (s *Server) redactCairnError(err error) string {
	if err == nil {
		return ""
	}
	if s.cairn != nil {
		return s.cairn.PublicError(err)
	}
	return cairn.SanitizeErrorText(err.Error())
}

// redactCairnPublicValue preserves target URLs in confirmed evidence while
// removing the private Cairn origin, token, and credential-like values.
func (s *Server) redactCairnPublicValue(value any) any {
	if s.cairn != nil {
		return s.cairn.PublicValue(value)
	}
	return cairn.New(cairn.Config{}).PublicValue(value)
}

func (s *Server) writeCairnJSON(w http.ResponseWriter, status int, value any) {
	writeJSON(w, status, s.redactCairnPublicValue(value))
}

func (s *Server) syncCairnAfterAction(ctx context.Context, job *store.CairnJob) {
	if s.cairnSyncer == nil || job == nil {
		return
	}
	_, _, _ = s.cairnSyncer.SyncJob(ctx, *job)
}

// handleCairnTaskReason exposes the reasoning-lease protocol for a tenant-owned
// project. Optional route wiring:
//
//	POST /v1/frameworks/cairn/tasks/{id}/reason/{action}
//
// where action is claim, heartbeat, or release.
func (s *Server) handleCairnTaskReason(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.cairnJob(w, r, orgID)
	if !ok || !s.cairnConfigured(w, r) {
		return
	}
	var req struct {
		Worker  string `json:"worker"`
		Trigger string `json:"trigger"`
	}
	if r.Body != nil {
		if err := decodeFrameworkJSON(w, r, &req); err != nil {
			if r.ContentLength != 0 {
				writeDecodeErr(w, r, err)
				return
			}
		}
	}
	worker := strings.TrimSpace(req.Worker)
	if worker == "" {
		writeErr(w, r, http.StatusBadRequest, "invalid_reason", "worker is required", "")
		return
	}
	action := strings.ToLower(strings.TrimSpace(r.PathValue("action")))
	var (
		meta *cairn.ProjectMeta
		err  error
	)
	switch action {
	case "claim":
		trigger := strings.TrimSpace(req.Trigger)
		if trigger == "" {
			writeErr(w, r, http.StatusBadRequest, "invalid_reason", "trigger is required", "")
			return
		}
		meta, err = s.cairn.ClaimReason(r.Context(), job.TaskID, worker, trigger)
	case "heartbeat":
		meta, err = s.cairn.HeartbeatReason(r.Context(), job.TaskID, worker)
	case "release":
		meta, err = s.cairn.ReleaseReason(r.Context(), job.TaskID, worker)
	default:
		writeErr(w, r, http.StatusBadRequest, "invalid_action", "action must be claim, heartbeat, or release", "")
		return
	}
	if err != nil {
		writeErr(w, r, http.StatusBadGateway, "cairn_reason_failed", s.cairn.PublicError(err), "")
		return
	}
	s.syncCairnAfterAction(r.Context(), job)
	s.writeCairnJSON(w, http.StatusOK, map[string]any{"data": cairnPublicMeta(meta)})
}

// handleCairnTaskIntents lists or declares project intents. Optional route
// wiring: GET/POST /v1/frameworks/cairn/tasks/{id}/intents.
func (s *Server) handleCairnTaskIntents(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.cairnJob(w, r, orgID)
	if !ok || !s.cairnConfigured(w, r) {
		return
	}
	if r.Method == http.MethodGet {
		detail, err := s.cairn.GetProject(r.Context(), job.TaskID)
		if err != nil {
			writeErr(w, r, http.StatusBadGateway, "cairn_intents_failed", s.cairn.PublicError(err), "")
			return
		}
		public := cairn.PublicProjectDetail(detail)
		s.writeCairnJSON(w, http.StatusOK, map[string]any{"data": public.Intents, "total": len(public.Intents)})
		return
	}
	var req struct {
		From        []string `json:"from"`
		Description string   `json:"description"`
		Creator     string   `json:"creator"`
		Worker      *string  `json:"worker"`
	}
	if err := decodeFrameworkJSON(w, r, &req); err != nil {
		writeDecodeErr(w, r, err)
		return
	}
	from := cleanStrings(req.From)
	description := strings.TrimSpace(req.Description)
	creator := strings.TrimSpace(req.Creator)
	if creator == "" {
		creator = "orbitscale"
	}
	if len(from) == 0 || description == "" {
		writeErr(w, r, http.StatusBadRequest, "invalid_intent", "from must list existing fact IDs and description is required", "")
		return
	}
	intent, err := s.cairn.CreateIntent(r.Context(), job.TaskID, cairn.CreateIntentRequest{
		From: from, Description: description, Creator: creator, Worker: req.Worker,
	})
	if err != nil {
		writeErr(w, r, http.StatusBadGateway, "cairn_intent_failed", s.cairn.PublicError(err), "")
		return
	}
	s.syncCairnAfterAction(r.Context(), job)
	s.writeCairnJSON(w, http.StatusCreated, map[string]any{"data": cairnPublicIntent(job.TaskID, *intent)})
}

// handleCairnTaskIntentAction runs heartbeat/release/conclude for one intent.
// Optional route wiring:
//
//	POST /v1/frameworks/cairn/tasks/{id}/intents/{intentId}/{action}
func (s *Server) handleCairnTaskIntentAction(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.cairnJob(w, r, orgID)
	if !ok || !s.cairnConfigured(w, r) {
		return
	}
	var req struct {
		Worker      string `json:"worker"`
		Description string `json:"description"`
	}
	if err := decodeFrameworkJSON(w, r, &req); err != nil {
		writeDecodeErr(w, r, err)
		return
	}
	worker := strings.TrimSpace(req.Worker)
	intentID := strings.TrimSpace(r.PathValue("intentId"))
	action := strings.ToLower(strings.TrimSpace(r.PathValue("action")))
	if intentID == "" || worker == "" {
		writeErr(w, r, http.StatusBadRequest, "invalid_intent", "intent id and worker are required", "")
		return
	}
	switch action {
	case "heartbeat", "release":
		var intent *cairn.Intent
		var err error
		if action == "heartbeat" {
			intent, err = s.cairn.HeartbeatIntent(r.Context(), job.TaskID, intentID, worker)
		} else {
			intent, err = s.cairn.ReleaseIntent(r.Context(), job.TaskID, intentID, worker)
		}
		if err != nil {
			writeErr(w, r, http.StatusBadGateway, "cairn_intent_failed", s.cairn.PublicError(err), "")
			return
		}
		s.syncCairnAfterAction(r.Context(), job)
		s.writeCairnJSON(w, http.StatusOK, map[string]any{"data": cairnPublicIntent(job.TaskID, *intent)})
	case "conclude":
		description := strings.TrimSpace(req.Description)
		if description == "" {
			writeErr(w, r, http.StatusBadRequest, "invalid_intent", "description is required", "")
			return
		}
		result, err := s.cairn.ConcludeIntent(r.Context(), job.TaskID, intentID, worker, description)
		if err != nil {
			writeErr(w, r, http.StatusBadGateway, "cairn_intent_failed", s.cairn.PublicError(err), "")
			return
		}
		s.syncCairnAfterAction(r.Context(), job)
		s.writeCairnJSON(w, http.StatusOK, map[string]any{"data": map[string]any{
			"fact": result.Fact, "intent": cairnPublicIntent(job.TaskID, result.Intent),
		}})
	default:
		writeErr(w, r, http.StatusBadRequest, "invalid_action", "action must be heartbeat, release, or conclude", "")
	}
}
