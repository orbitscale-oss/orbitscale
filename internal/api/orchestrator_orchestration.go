package api

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/orbitscale-oss/orbitscale/internal/store"
)

const (
	orchestrationStatusWaiting    = "waiting"
	orchestrationStatusValidating = "validating"
	orchestrationStatusCompleted  = "completed"
	orchestrationStatusFailed     = "failed"
)

var orchestrationFrameworks = map[string]bool{
	"artex": true, "pentagi": true, "strix": true, "shannon": true,
	"cairn": true, "deepsec": true, "deepaudit": true, "metis": true,
}

type orchestrationTaskState struct {
	Framework string `json:"framework"`
	TaskID    string `json:"task_id"`
	Title     string `json:"title,omitempty"`
	Status    string `json:"status"`
	Terminal  bool   `json:"terminal"`
	Error     string `json:"error,omitempty"`
}

type orchestrationView struct {
	store.OrchestratorOrchestration
	TaskStates          []orchestrationTaskState `json:"task_states"`
	ValidationRunStatus string                   `json:"validation_run_status,omitempty"`
}

func orchestrationTerminalStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "completed", "complete", "done", "finished", "success", "failed", "error",
		"cancelled", "canceled", "stopped", "timeout", "timed_out", "timedout",
		"interrupted", "budget_exceeded", "token_budget_exceeded", "partial", "deleted":
		return true
	default:
		return false
	}
}

func (s *Server) orchestrationTaskStatus(ctx context.Context, orgID, framework, taskID string) (string, error) {
	if s == nil || s.store == nil {
		return "", errors.New("store unavailable")
	}
	switch strings.ToLower(strings.TrimSpace(framework)) {
	case "artex":
		job, err := s.store.GetArtexJob(ctx, orgID, taskID)
		if err != nil {
			return "", err
		}
		if job == nil {
			return "", pgx.ErrNoRows
		}
		return job.Status, nil
	case "pentagi":
		job, err := s.store.GetPentagiJob(ctx, orgID, taskID)
		if err != nil {
			return "", err
		}
		if job == nil {
			return "", pgx.ErrNoRows
		}
		return job.Status, nil
	case "strix":
		job, err := s.store.GetStrixJob(ctx, orgID, taskID)
		if err != nil {
			return "", err
		}
		if job == nil {
			return "", pgx.ErrNoRows
		}
		return job.Status, nil
	case "shannon":
		job, err := s.store.GetShannonJob(ctx, orgID, taskID)
		if err != nil {
			return "", err
		}
		if job == nil {
			return "", pgx.ErrNoRows
		}
		return job.Status, nil
	case "cairn":
		job, err := s.store.GetCairnJob(ctx, orgID, taskID)
		if err != nil {
			return "", err
		}
		if job == nil {
			return "", pgx.ErrNoRows
		}
		return job.Status, nil
	case "deepsec":
		job, err := s.store.GetDeepsecJob(ctx, orgID, taskID)
		if err != nil {
			return "", err
		}
		if job == nil {
			return "", pgx.ErrNoRows
		}
		return job.Status, nil
	case "deepaudit":
		job, err := s.store.GetDeepauditJob(ctx, orgID, taskID)
		if err != nil {
			return "", err
		}
		if job == nil {
			return "", pgx.ErrNoRows
		}
		return job.Status, nil
	case "metis":
		job, err := s.store.GetMetisJob(ctx, orgID, taskID)
		if err != nil {
			return "", err
		}
		if job == nil {
			return "", pgx.ErrNoRows
		}
		return job.Status, nil
	default:
		return "", errors.New("unsupported framework " + framework)
	}
}

func (s *Server) orchestrationTaskStates(ctx context.Context, orgID string, o *store.OrchestratorOrchestration) ([]orchestrationTaskState, bool) {
	states := make([]orchestrationTaskState, 0, len(o.Tasks))
	allDone := true
	for _, task := range o.Tasks {
		st := orchestrationTaskState{Framework: strings.ToLower(strings.TrimSpace(task.Framework)), TaskID: task.TaskID, Title: task.Title}
		status, err := s.orchestrationTaskStatus(ctx, orgID, st.Framework, st.TaskID)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				st.Status = "missing"
				st.Terminal = true
				st.Error = "task not found"
			} else {
				st.Status = "unknown"
				st.Error = err.Error()
				allDone = false
			}
		} else {
			st.Status = status
			st.Terminal = orchestrationTerminalStatus(status)
			if !st.Terminal {
				allDone = false
			}
		}
		states = append(states, st)
	}
	return states, allDone
}

func (s *Server) orchestrationView(ctx context.Context, orgID string, o *store.OrchestratorOrchestration) orchestrationView {
	states, _ := s.orchestrationTaskStates(ctx, orgID, o)
	view := orchestrationView{OrchestratorOrchestration: *o, TaskStates: states}
	if strings.TrimSpace(o.ValidationRunID) != "" {
		if run, err := s.store.GetOrchestratorRun(ctx, orgID, o.ValidationRunID); err == nil {
			view.ValidationRunStatus = run.Status
		}
	}
	return view
}

func (s *Server) handleCreateOrchestratorOrchestration(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	var req struct {
		ScopeID           string `json:"scope_id"`
		ValidateAfterScan bool   `json:"validate_after_scan"`
		Tasks             []struct {
			Framework string `json:"framework"`
			TaskID    string `json:"task_id"`
			Title     string `json:"title,omitempty"`
		} `json:"tasks"`
	}
	if err := decodeJSON(w, r, &req, 1<<20); err != nil {
		writeDecodeErr(w, r, err)
		return
	}
	req.ScopeID = strings.TrimSpace(req.ScopeID)
	if req.ScopeID == "" {
		writeErr(w, r, http.StatusBadRequest, "scope_required", "scope_id is required", "")
		return
	}
	scope, err := s.store.GetCheckupScope(r.Context(), orgID, req.ScopeID)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	if req.ValidateAfterScan {
		if reason := scope.ValidationBlockReason(); reason != "" {
			writeErr(w, r, http.StatusForbidden, "scope_not_ready", reason,
				"verify the scope before scheduling post-scan validation")
			return
		}
	}
	if len(req.Tasks) == 0 {
		writeErr(w, r, http.StatusBadRequest, "tasks_required", "at least one framework task is required", "")
		return
	}
	seen := map[string]bool{}
	tasks := make([]store.OrchestratorOrchestrationTask, 0, len(req.Tasks))
	for _, item := range req.Tasks {
		framework := strings.ToLower(strings.TrimSpace(item.Framework))
		taskID := strings.TrimSpace(item.TaskID)
		if !orchestrationFrameworks[framework] {
			writeErr(w, r, http.StatusBadRequest, "unsupported_framework", "unsupported framework "+framework, "")
			return
		}
		if taskID == "" {
			writeErr(w, r, http.StatusBadRequest, "task_required", "task_id is required for "+framework, "")
			return
		}
		key := framework + "|" + taskID
		if seen[key] {
			continue
		}
		seen[key] = true
		if _, err := s.orchestrationTaskStatus(r.Context(), orgID, framework, taskID); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				writeErr(w, r, http.StatusNotFound, "task_not_found", framework+" task "+taskID+" was not found in this workspace", "")
				return
			}
			writeErr(w, r, http.StatusBadRequest, "task_lookup_failed", err.Error(), "")
			return
		}
		tasks = append(tasks, store.OrchestratorOrchestrationTask{
			Framework: framework, TaskID: taskID, Title: strings.TrimSpace(item.Title),
		})
	}
	o, err := s.store.CreateOrchestratorOrchestration(r.Context(), orgID, req.ScopeID,
		req.ValidateAfterScan, tasks, actorFrom(r.Context()))
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	s.store.Audit(r.Context(), actorFrom(r.Context()), "orchestrator.orchestration.create", o.ID, map[string]any{
		"org_id": orgID, "scope_id": o.ScopeID, "tasks": len(o.Tasks),
		"validate_after_scan": o.ValidateAfterScan,
	})
	go s.monitorOrchestratorOrchestration(context.WithoutCancel(r.Context()), orgID, o.ID)
	writeJSON(w, http.StatusCreated, map[string]any{"data": s.orchestrationView(r.Context(), orgID, o)})
}

func (s *Server) handleListOrchestratorOrchestrations(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	items, err := s.store.ListOrchestratorOrchestrations(r.Context(), orgID, 25)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	views := make([]orchestrationView, 0, len(items))
	for i := range items {
		views = append(views, s.orchestrationView(r.Context(), orgID, &items[i]))
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": views})
}

func (s *Server) handleGetOrchestratorOrchestration(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	o, err := s.store.GetOrchestratorOrchestration(r.Context(), orgID, r.PathValue("id"))
	if err != nil {
		if errors.Is(err, store.ErrOrchestratorOrchestrationNotFound) {
			writeErr(w, r, http.StatusNotFound, "not_found", "orchestration not found", "")
			return
		}
		writeStoreErr(w, r, s.log, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": s.orchestrationView(r.Context(), orgID, o)})
}

func (s *Server) resumeOrchestratorOrchestrations() {
	if s == nil || s.store == nil {
		return
	}
	baseCtx := s.bgCtx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	items, err := s.store.ListActiveOrchestratorOrchestrations(baseCtx)
	if err != nil {
		if s.log != nil {
			s.log.Warn("orchestrator orchestration recovery failed", "error", err)
		}
		return
	}
	for i := range items {
		go s.monitorOrchestratorOrchestration(baseCtx, items[i].OrgID, items[i].ID)
	}
}

func (s *Server) monitorOrchestratorOrchestration(ctx context.Context, orgID, id string) {
	if s == nil || s.store == nil || s.orchestrator == nil {
		return
	}
	ticker := time.NewTicker(4 * time.Second)
	defer ticker.Stop()
	var deadline time.Time
	for {
		o, err := s.store.GetOrchestratorOrchestration(ctx, orgID, id)
		if err != nil {
			return
		}
		if deadline.IsZero() {
			if !o.CreatedAt.IsZero() {
				deadline = o.CreatedAt.Add(7 * 24 * time.Hour)
			} else {
				deadline = time.Now().Add(24 * time.Hour)
			}
		}
		if o.Status == orchestrationStatusCompleted || o.Status == orchestrationStatusFailed {
			return
		}
		if strings.TrimSpace(o.ValidationRunID) != "" {
			run, err := s.store.GetOrchestratorRun(ctx, orgID, o.ValidationRunID)
			if err == nil {
				switch strings.ToLower(strings.TrimSpace(run.Status)) {
				case "completed":
					_ = s.store.UpdateOrchestratorOrchestrationStatus(ctx, orgID, id, orchestrationStatusCompleted, "", "", true)
					return
				case "failed", "cancelled", "stopped":
					msg := strings.TrimSpace(run.Error)
					if msg == "" {
						msg = "validation run " + run.Status
					}
					_ = s.store.UpdateOrchestratorOrchestrationStatus(ctx, orgID, id, orchestrationStatusFailed, "", msg, true)
					return
				}
			}
		} else {
			_, allDone := s.orchestrationTaskStates(ctx, orgID, o)
			if allDone {
				if o.ValidateAfterScan && strings.TrimSpace(o.ScopeID) != "" {
					run, createErr := s.store.CreateOrchestratorRun(ctx, store.OrchestratorRunInput{
						OrgID: orgID, ScopeID: o.ScopeID, Mode: "analyze",
						RequestedBy: firstText(o.CreatedBy, "orchestrator"),
						Options: map[string]any{
							"goal":             "Auto-validation after orchestrated framework scans",
							"orchestration_id": o.ID,
						},
					})
					if createErr != nil {
						if errors.Is(createErr, store.ErrOrchestratorActive) {
							// Another validation run is already active; retry shortly.
						} else {
							_ = s.store.UpdateOrchestratorOrchestrationStatus(ctx, orgID, id, orchestrationStatusFailed, "", createErr.Error(), true)
							return
						}
					} else {
						if updateErr := s.store.UpdateOrchestratorOrchestrationStatus(ctx, orgID, id, orchestrationStatusValidating, run.ID, "", false); updateErr != nil {
							s.log.Error("orchestration validation linkage failed", "orchestration_id", id, "run_id", run.ID, "error", updateErr)
						}
						runID := run.ID
						baseCtx := s.bgCtx
						if baseCtx == nil {
							baseCtx = context.WithoutCancel(ctx)
						}
						go func() {
							rctx, cancel := context.WithTimeout(baseCtx, 30*time.Minute)
							s.registerRunCancel(runID, cancel)
							defer func() {
								s.unregisterRunCancel(runID)
								cancel()
							}()
							if runErr := s.orchestrator.Run(rctx, orgID, runID); runErr != nil {
								s.log.Error("orchestrated validation run failed", "org_id", orgID, "run_id", runID, "error", runErr)
							}
						}()
						continue
					}
				} else {
					_ = s.store.UpdateOrchestratorOrchestrationStatus(ctx, orgID, id, orchestrationStatusCompleted, "", "", true)
					return
				}
			}
		}
		if time.Now().After(deadline) {
			_ = s.store.UpdateOrchestratorOrchestrationStatus(ctx, orgID, id, orchestrationStatusFailed, "", "timed out waiting for framework tasks", true)
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
