package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/orbitscale-oss/orbitscale/internal/orbverify"
	"github.com/orbitscale-oss/orbitscale/internal/store"
	"github.com/orbitscale-oss/orbitscale/internal/traces"
)

func orbverifyFirstNonEmpty(values ...string) string {
	for _, value := range values {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func parseOrbverifyPage(r *http.Request) (int, int) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit < 0 {
		limit = 0
	}
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	if offset < 0 {
		offset = 0
	}
	return limit, offset
}

// SetOrbverify attaches the built-in verification harness client.
func (s *Server) SetOrbverify(client *orbverify.Client) {
	if s == nil {
		return
	}
	if client != nil && s.store != nil {
		client.SetStore(s.store)
	}
	s.mu.Lock()
	s.orbverifyClient = client
	s.mu.Unlock()
}

func (s *Server) OrbverifyClient() *orbverify.Client {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.orbverifyClient
}

func (s *Server) orbverifyLogger() *slog.Logger {
	if s != nil && s.log != nil {
		return s.log
	}
	return slog.New(slog.DiscardHandler)
}

func (s *Server) registerOrbverifyRoutes() {
	if s == nil || s.mux == nil {
		return
	}
	s.orbverifyOnce.Do(func() {
		search := func(h http.HandlerFunc) http.Handler { return s.authSession(store.ScopeSearch, h) }
		scan := func(h http.HandlerFunc) http.Handler { return s.authSession(store.ScopeScan, h) }
		base := "/v1/frameworks/orbverify"
		s.mux.Handle("GET "+base+"/status", search(s.handleOrbverifyStatus))
		s.mux.Handle("GET "+base+"/options", search(s.handleOrbverifyOptions))
		s.mux.Handle("GET "+base+"/tasks", search(s.handleListOrbverifyTasks))
		s.mux.Handle("POST "+base+"/tasks", scan(s.handleCreateOrbverifyTask))
		s.mux.Handle("POST "+base+"/sync", scan(s.handleSyncOrbverify))
		s.mux.Handle("GET "+base+"/tasks/{id}", search(s.handleOrbverifyTaskDetail))
		s.mux.Handle("GET "+base+"/tasks/{id}/detail", search(s.handleOrbverifyTaskDetail))
		s.mux.Handle("DELETE "+base+"/tasks/{id}", scan(s.handleDeleteOrbverifyTask))
		s.mux.Handle("POST "+base+"/tasks/{id}/control", scan(s.handleOrbverifyTaskControl))
		s.mux.Handle("POST "+base+"/tasks/{id}/stop", scan(s.handleOrbverifyTaskStop))
		s.mux.Handle("POST "+base+"/tasks/{id}/cancel", scan(s.handleOrbverifyTaskCancel))
		s.mux.Handle("POST "+base+"/tasks/{id}/resume", scan(s.handleOrbverifyTaskResume))
		s.mux.Handle("POST "+base+"/tasks/{id}/retry", scan(s.handleOrbverifyTaskRetry))
		s.mux.Handle("POST "+base+"/tasks/{id}/sync", scan(s.handleOrbverifyTaskSync))
		s.mux.Handle("POST "+base+"/tasks/{id}/promote", scan(s.handleOrbverifyTaskPromote))
		s.mux.Handle("GET "+base+"/tasks/{id}/events", search(s.handleOrbverifyTaskEvents))
		s.mux.Handle("GET "+base+"/tasks/{id}/stream", search(s.handleOrbverifyTaskStream))
		s.mux.Handle("GET "+base+"/tasks/{id}/findings", search(s.handleOrbverifyTaskFindings))
		s.mux.Handle("GET "+base+"/tasks/{id}/findings/{findingId}", search(s.handleOrbverifyFinding))
		s.mux.Handle("POST "+base+"/tasks/{id}/findings/{findingId}/adjudicate", scan(s.handleOrbverifyAdjudicate))
	})
}

func orbverifyConfigured(w http.ResponseWriter, r *http.Request, s *Server) (*orbverify.Client, bool) {
	client := s.OrbverifyClient()
	if client == nil || !client.Configured() {
		writeErr(w, r, http.StatusServiceUnavailable, "orbverify_not_configured",
			"Orbitscale Verify is not configured; set server-side ORBITSCALE_ORBVERIFY_* settings and the Pi runtime", "")
		return nil, false
	}
	return client, true
}

func (s *Server) orbverifyJob(w http.ResponseWriter, r *http.Request, orgID string) (*store.OrbverifyJob, bool) {
	job, err := s.store.GetOrbverifyJob(r.Context(), orgID, strings.TrimSpace(r.PathValue("id")))
	if err != nil {
		writeStoreErr(w, r, s.orbverifyLogger(), err)
		return nil, false
	}
	if job == nil {
		writeErr(w, r, http.StatusNotFound, "not_found", "verification task not found", "")
		return nil, false
	}
	return job, true
}

func (s *Server) handleOrbverifyStatus(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requestOrg(w, r, false); !ok {
		return
	}
	client := s.OrbverifyClient()
	data := map[string]any{
		"configured": client != nil && client.Configured(),
		"reachable":  false, "error": "", "model": "", "frameworks": orbverify.AvailableFrameworks,
		"built_in": true, "evidence_gate": true, "trace_hydration": true, "canonical_write_back": true,
	}
	if client != nil {
		cfg := client.Config()
		data["model"] = cfg.Model
		_, err := s.fwPerf.healthCheck(r.Context(), "orbverify:"+strings.TrimSpace(cfg.Model), 8*time.Second, func(ctx context.Context) (any, error) {
			return nil, client.Health(ctx)
		})
		if err != nil {
			data["error"] = "Orbitscale Verify health check failed"
			if s.log != nil {
				s.log.Warn("Orbitscale Verify health check failed", "error", err)
			}
		} else {
			data["reachable"] = true
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": data})
}

func (s *Server) handleOrbverifyOptions(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requestOrg(w, r, false); !ok {
		return
	}
	client := s.OrbverifyClient()
	model := "openai/gpt-4o-mini"
	provider := "openai"
	defaultConcurrency := 4
	defaultMaxCost := 0.0
	if client != nil {
		cfg := client.Config()
		if cfg.Model != "" {
			model = cfg.Model
		}
		if cfg.Concurrency > 0 {
			defaultConcurrency = cfg.Concurrency
		}
		defaultMaxCost = cfg.MaxCostUSD
	}
	if p, _, ok := strings.Cut(model, "/"); ok && p != "" {
		provider = p
	} else if p, _, ok := strings.Cut(model, ":"); ok && p != "" {
		provider = p
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{
		"frameworks": orbverify.AvailableFrameworks,
		"models": []map[string]any{{
			"id": model, "label": model, "approved": true, "provider": provider,
		}},
		"model": model,
		"defaults": map[string]any{
			"concurrency":       defaultConcurrency,
			"timeout_seconds":   0,
			"max_cost_usd":      defaultMaxCost,
			"min_severity":      "",
			"active_checks":     true,
			"write_back":        true,
			"include_exposures": false,
			"frameworks":        []string{},
		},
		"verdicts":       []string{"confirmed", "likely", "false_positive", "inconclusive"},
		"evidence_tiers": []string{"live_repro", "source_verified", "trace_verified", "summary_only"},
		"stages":         []string{"collecting", "preparing", "triage", "verify", "evaluate"},
		"built_in":       true, "source_mode": "framework_traces",
	}})
}

func (s *Server) handleListOrbverifyTasks(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	limit, offset := parseOrbverifyPage(r)
	jobs, total, err := s.store.ListOrbverifyJobs(r.Context(), orgID, r.URL.Query().Get("status"), limit, offset)
	if err != nil {
		writeStoreErr(w, r, s.orbverifyLogger(), err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": jobs, "total": total})
}

func orbverifyValidFrameworks(input []string) ([]string, error) {
	allowed := map[string]bool{}
	for _, fw := range orbverify.AvailableFrameworks {
		allowed[fw] = true
	}
	out := make([]string, 0, len(input))
	seen := map[string]bool{}
	for _, raw := range input {
		fw := strings.ToLower(strings.TrimSpace(raw))
		if fw == "" {
			continue
		}
		if !allowed[fw] {
			return nil, errors.New("unsupported source framework " + fw)
		}
		if !seen[fw] {
			seen[fw] = true
			out = append(out, fw)
		}
	}
	return out, nil
}

func optionBool(opts map[string]any, key string, fallback bool) bool {
	if opts == nil {
		return fallback
	}
	if v, ok := opts[key].(bool); ok {
		return v
	}
	return fallback
}

func optionFloat(opts map[string]any, key string) float64 {
	if opts == nil {
		return 0
	}
	if v, ok := opts[key].(float64); ok && v > 0 {
		return v
	}
	return 0
}

func optionString(opts map[string]any, key string) string {
	if opts == nil {
		return ""
	}
	if v, ok := opts[key].(string); ok {
		return strings.TrimSpace(v)
	}
	return ""
}

func optionStrings(opts map[string]any, key string) []string {
	if opts == nil {
		return nil
	}
	raw, ok := opts[key].([]any)
	if !ok {
		if ss, ok := opts[key].([]string); ok {
			return ss
		}
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
			out = append(out, strings.TrimSpace(s))
		}
	}
	return out
}

func (s *Server) startOrbverifyRun(w http.ResponseWriter, r *http.Request, orgID string, job *store.OrbverifyJob, resume bool) bool {
	client := s.OrbverifyClient()
	if client == nil || !client.Configured() {
		writeErr(w, r, http.StatusServiceUnavailable, "orbverify_not_configured", "Orbitscale Verify is not configured", "")
		return false
	}
	if client.IsRunning(job.TaskID) {
		writeErr(w, r, http.StatusConflict, "task_running", "Orbitscale Verify task is already running", "")
		return false
	}
	req := orbverify.RunRequest{
		TaskID:           job.TaskID,
		OrgID:            orgID,
		ScopeID:          job.ScopeID,
		Name:             job.Name,
		Goal:             job.Goal,
		Frameworks:       job.Frameworks,
		SourceTaskIDs:    optionStrings(job.Options, "source_task_ids"),
		MinSeverity:      optionString(job.Options, "min_severity"),
		IncludeExposures: optionBool(job.Options, "include_exposures", false),
		ActiveChecks:     optionBool(job.Options, "active_checks", true),
		WriteBack:        optionBool(job.Options, "write_back", true),
		Resume:           resume,
		MaxCostUSD:       optionFloat(job.Options, "max_cost_usd"),
		Options:          job.Options,
		Workspace:        job.Workspace,
	}
	if v := optionFloat(job.Options, "concurrency"); v > 0 {
		req.Concurrency = int(v)
	}
	if v := optionFloat(job.Options, "timeout_seconds"); v > 0 {
		req.Timeout = time.Duration(v) * time.Second
	}
	taskID := job.TaskID
	scopeID := job.ScopeID
	writeBack := req.WriteBack
	callbacks := orbverify.Callbacks{
		OnStatus: func(update orbverify.RunUpdate) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			summary := update.Summary
			if summary == nil {
				summary = map[string]any{}
			}
			summary["model"] = client.Config().Model
			if err := s.store.UpdateOrbverifyJobStatus(ctx, orgID, taskID, update.Status, update.Phase, update.LastError, summary); err != nil {
				s.orbverifyLogger().Warn("Orbitscale Verify status update failed", "task_id", taskID, "error", err)
			}
			if update.Status == "completed" {
				s.recordOrbverifyTrace(ctx, orgID, scopeID, taskID, true)
			}
		},
		OnEvent: func(event orbverify.Event) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_ = s.store.AppendOrbverifyEvent(ctx, store.OrbverifyEvent{
				OrgID: orgID, ScopeID: scopeID, TaskID: taskID, EventID: uuid.NewString(),
				At: event.At, Session: event.Session, Worker: event.Worker, Kind: event.Kind,
				Label: event.Label, Tool: event.Tool, Message: event.Message,
				IsError: event.IsError, Data: event.Data,
			})
		},
		OnFindings: func(findings []orbverify.FinalFinding, usage orbverify.Usage) {
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			stored := make([]store.OrbverifyFinding, 0, len(findings))
			for _, item := range findings {
				item = orbverifyFinalClean(item)
				rubricAny := make([]any, 0, len(item.Rubric))
				for _, chk := range item.Rubric {
					rubricAny = append(rubricAny, chk)
				}
				stored = append(stored, store.OrbverifyFinding{
					ExternalID:        item.ExternalID,
					CandidateIDs:      item.CandidateIDs,
					Fingerprint:       item.Fingerprint,
					Title:             item.Title,
					Severity:          item.Severity,
					VulnClass:         item.VulnClass,
					CWE:               item.CWE,
					CVE:               item.CVE,
					Repository:        item.Repository,
					FilePath:          item.FilePath,
					Symbol:            item.Symbol,
					Asset:             item.Asset,
					URL:               item.URL,
					Target:            item.Target,
					Route:             item.Route,
					Verdict:           item.Verdict,
					Confidence:        item.Confidence,
					EvidenceTier:      item.EvidenceTier,
					CitationsVerified: item.CitationsVerified,
					CitationsTotal:    item.CitationsTotal,
					DowngradedReason:  item.DowngradedReason,
					Rubric:            rubricAny,
					Summary:           item.Summary,
					AttackerPath:      item.AttackerPath,
					Falsification:     item.Falsification,
					MissingEvidence:   item.MissingEvidence,
					Remediation:       item.Remediation,
					ReportMarkdown:    item.Report,
					PocMarkdown:       item.PoC,
					Sources:           item.Sources,
					Evidence:          map[string]any{"evidence_refs": item.EvidenceRefs, "exploitability": item.Exploitability},
					Data:              item.Data,
				})
			}
			if _, err := s.store.UpsertOrbverifyFindings(ctx, orgID, scopeID, taskID, stored); err != nil {
				s.orbverifyLogger().Warn("Orbitscale Verify findings persist failed", "task_id", taskID, "error", err)
			}
			_ = s.store.UpsertOrbverifyUsage(ctx, store.OrbverifyUsage{
				OrgID: orgID, ScopeID: scopeID, TaskID: taskID, Model: client.Config().Model,
				Requests: usage.Requests, Turns: usage.Turns,
				InputTokens: usage.InputTokens, OutputTokens: usage.OutputTokens,
				CacheReadTokens: usage.CacheReadTokens, CacheWriteTokens: usage.CacheWriteTokens,
				TotalTokens: usage.TotalTokens, CostUSD: usage.CostUSD,
				Data: map[string]any{"workers": len(findings)},
			})
			if writeBack {
				if promoted, err := s.promoteOrbverifyFindings(ctx, orgID, scopeID, taskID); err != nil {
					s.orbverifyLogger().Warn("Orbitscale Verify canonical write-back failed", "task_id", taskID, "error", err)
				} else if promoted > 0 {
					s.orbverifyLogger().Info("Orbitscale Verify promoted verdicts to canonical findings", "task_id", taskID, "promoted", promoted)
				}
			}
		},
	}
	if err := client.StartRun(req, callbacks); err != nil {
		writeErr(w, r, http.StatusBadRequest, "orbverify_start_failed", err.Error(), "")
		return false
	}
	return true
}

func orbverifyFinalClean(item orbverify.FinalFinding) orbverify.FinalFinding {
	clean := func(v string) string { return strings.ReplaceAll(v, "\x00", "") }
	item.ExternalID = clean(strings.TrimSpace(item.ExternalID))
	if item.ExternalID == "" && len(item.CandidateIDs) > 0 {
		item.ExternalID = item.CandidateIDs[0]
	}
	item.Fingerprint = clean(item.Fingerprint)
	item.Title = clean(item.Title)
	item.Summary = clean(item.Summary)
	item.VulnClass = clean(item.VulnClass)
	item.CWE = clean(item.CWE)
	item.CVE = clean(item.CVE)
	item.Repository = clean(item.Repository)
	item.FilePath = clean(item.FilePath)
	item.Symbol = clean(item.Symbol)
	item.Asset = clean(item.Asset)
	item.URL = clean(item.URL)
	item.Target = clean(item.Target)
	item.Route = clean(item.Route)
	item.Verdict = clean(item.Verdict)
	item.EvidenceTier = clean(item.EvidenceTier)
	item.DowngradedReason = clean(item.DowngradedReason)
	item.AttackerPath = clean(item.AttackerPath)
	item.Falsification = clean(item.Falsification)
	item.MissingEvidence = clean(item.MissingEvidence)
	item.Remediation = clean(item.Remediation)
	item.Report = clean(item.Report)
	item.PoC = clean(item.PoC)
	if item.Confidence < 0 {
		item.Confidence = 0
	}
	if item.Confidence > 100 {
		item.Confidence = 100
	}
	if len(item.CandidateIDs) == 0 && item.CandidateID != "" {
		item.CandidateIDs = []string{item.CandidateID}
	}
	return item
}

func effectiveVerdict(f store.OrbverifyFinding) string {
	if v := strings.TrimSpace(f.HumanVerdict); v != "" {
		return v
	}
	return f.Verdict
}

func verdictToValidationState(verdict string) (string, string) {
	switch strings.ToLower(strings.TrimSpace(verdict)) {
	case "confirmed":
		return "confirmed", "open"
	case "false_positive":
		return "false_positive", "false_positive"
	case "likely":
		return "likely", "open"
	default:
		return "candidate", "open"
	}
}

func (s *Server) promoteOrbverifyFinding(ctx context.Context, orgID, scopeID string, f store.OrbverifyFinding) (string, error) {
	eff := effectiveVerdict(f)
	valState, status := verdictToValidationState(eff)
	fp := strings.TrimSpace(f.Fingerprint)
	if fp == "" {
		fp = "orbverify:" + f.TaskID + ":" + f.ExternalID
	}
	target := orbverifyFirstNonEmpty(f.URL, f.Target, f.Asset, strings.Trim(f.Repository+"/"+f.FilePath, "/"))
	asset := orbverifyFirstNonEmpty(f.Asset, f.Repository, target)
	kind := "web"
	if f.Repository != "" || f.FilePath != "" {
		kind = "code"
	}
	evidence := map[string]any{
		"orbverify": map[string]any{
			"task_id":            f.TaskID,
			"finding_id":         f.ID,
			"external_id":        f.ExternalID,
			"verdict":            f.Verdict,
			"effective_verdict":  eff,
			"human_verdict":      f.HumanVerdict,
			"human_note":         f.HumanNote,
			"confidence":         f.Confidence,
			"evidence_tier":      f.EvidenceTier,
			"citations_verified": f.CitationsVerified,
			"citations_total":    f.CitationsTotal,
			"downgraded_reason":  f.DowngradedReason,
			"attacker_path":      f.AttackerPath,
			"falsification":      f.Falsification,
			"missing_evidence":   f.MissingEvidence,
			"remediation":        f.Remediation,
			"rubric":             f.Rubric,
			"evidence_refs":      f.Evidence["evidence_refs"],
		},
	}
	sources := []string{"orbverify"}
	out, _, err := s.store.UpsertExposureFinding(ctx, orgID, store.ExposureFinding{
		OrgID:           orgID,
		ScopeID:         orbverifyFirstNonEmpty(f.ScopeID, scopeID),
		Fingerprint:     fp,
		Title:           f.Title,
		Summary:         f.Summary,
		Severity:        f.Severity,
		CVEID:           f.CVE,
		CWE:             f.CWE,
		Kind:            kind,
		Asset:           asset,
		Target:          target,
		URL:             f.URL,
		Status:          status,
		ValidationState: valState,
		Confidence:      f.Confidence,
		Evidence:        evidence,
		Sources:         sources,
		Source:          "orbverify",
		SourceFindingID: f.ID,
	})
	if err != nil {
		return "", err
	}
	if err := s.store.SetOrbverifyFindingExposureID(ctx, orgID, f.ID, out.ID); err != nil {
		return out.ID, err
	}
	return out.ID, nil
}

func (s *Server) promoteOrbverifyFindings(ctx context.Context, orgID, scopeID, taskID string) (int, error) {
	findings, _, err := s.store.ListOrbverifyFindings(ctx, orgID, taskID, 0, 0)
	if err != nil {
		return 0, err
	}
	promoted := 0
	for _, f := range findings {
		if _, err := s.promoteOrbverifyFinding(ctx, orgID, scopeID, f); err != nil {
			return promoted, err
		}
		promoted++
	}
	return promoted, nil
}

func (s *Server) handleCreateOrbverifyTask(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	if _, ok := orbverifyConfigured(w, r, s); !ok {
		return
	}
	var req struct {
		ScopeID          string         `json:"scope_id"`
		Name             string         `json:"name"`
		Goal             string         `json:"goal"`
		Frameworks       []string       `json:"frameworks"`
		SourceTaskIDs    []string       `json:"source_task_ids"`
		MinSeverity      string         `json:"min_severity"`
		Concurrency      *int           `json:"concurrency"`
		TimeoutSeconds   *int           `json:"timeout_seconds"`
		MaxCostUSD       *float64       `json:"max_cost_usd"`
		IncludeExposures *bool          `json:"include_exposures"`
		ActiveChecks     *bool          `json:"active_checks"`
		WriteBack        *bool          `json:"write_back"`
		Options          map[string]any `json:"options"`
	}
	if err := decodeJSON(w, r, &req, 1<<20); err != nil {
		writeDecodeErr(w, r, err)
		return
	}
	scopeID := strings.TrimSpace(req.ScopeID)
	if scopeID == "" {
		writeErr(w, r, http.StatusBadRequest, "scope_required", "scope_id is required", "select a verified scope so the verification is tied to authorized work")
		return
	}
	scope, err := s.store.GetCheckupScope(r.Context(), orgID, scopeID)
	if err != nil {
		writeStoreErr(w, r, s.orbverifyLogger(), err)
		return
	}
	if scope == nil {
		writeErr(w, r, http.StatusNotFound, "scope_not_found", "scope not found", "")
		return
	}
	if reason := scope.ValidationBlockReason(); reason != "" {
		writeErr(w, r, http.StatusForbidden, "scope_not_ready", reason, "")
		return
	}
	if blocked, reason, err := s.store.ExposureBlocked(r.Context(), orgID); err != nil {
		writeStoreErr(w, r, s.orbverifyLogger(), err)
		return
	} else if blocked {
		writeErr(w, r, http.StatusLocked, "kill_switch", reason, "disable the exposure kill switch before starting a verification task")
		return
	}
	frameworks, err := orbverifyValidFrameworks(req.Frameworks)
	if err != nil {
		writeErr(w, r, http.StatusBadRequest, "invalid_frameworks", err.Error(), "")
		return
	}
	concurrency := 0
	if req.Concurrency != nil {
		concurrency = *req.Concurrency
		if concurrency < 0 {
			writeErr(w, r, http.StatusBadRequest, "invalid_concurrency", "concurrency cannot be negative", "")
			return
		}
	}
	timeoutSeconds := 0
	if req.TimeoutSeconds != nil {
		timeoutSeconds = *req.TimeoutSeconds
		if timeoutSeconds < 0 {
			writeErr(w, r, http.StatusBadRequest, "invalid_timeout", "timeout_seconds cannot be negative", "")
			return
		}
	}
	maxCostUSD := 0.0
	if req.MaxCostUSD != nil {
		maxCostUSD = *req.MaxCostUSD
		if maxCostUSD < 0 {
			writeErr(w, r, http.StatusBadRequest, "invalid_budget", "max_cost_usd cannot be negative", "")
			return
		}
	}
	minSeverity := strings.ToLower(strings.TrimSpace(req.MinSeverity))
	switch minSeverity {
	case "", "critical", "high", "medium", "low", "info":
	default:
		writeErr(w, r, http.StatusBadRequest, "invalid_severity", "unsupported min_severity", "use critical, high, medium, low, or empty")
		return
	}

	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = "Orbitscale Verify: " + orbverifyFirstNonEmpty(scope.Domain, scope.Value, scopeID)
	}
	client := s.OrbverifyClient()
	randPart := strings.ReplaceAll(uuid.NewString(), "-", "")
	if len(randPart) > 8 {
		randPart = randPart[:8]
	}
	taskID := "orbverify-" + time.Now().UTC().Format("20060102t150405") + "-" + randPart
	workspace := filepath.Join(client.Config().WorkspaceRoot, orgID, taskID)
	options := map[string]any{}
	for k, v := range req.Options {
		options[k] = v
	}
	options["concurrency"] = concurrency
	options["timeout_seconds"] = timeoutSeconds
	options["max_cost_usd"] = maxCostUSD
	options["min_severity"] = minSeverity
	options["active_checks"] = true
	if req.ActiveChecks != nil {
		options["active_checks"] = *req.ActiveChecks
	}
	options["write_back"] = true
	if req.WriteBack != nil {
		options["write_back"] = *req.WriteBack
	}
	options["include_exposures"] = false
	if req.IncludeExposures != nil {
		options["include_exposures"] = *req.IncludeExposures
	}
	if len(req.SourceTaskIDs) > 0 {
		options["source_task_ids"] = req.SourceTaskIDs
	}
	if strings.TrimSpace(req.Goal) != "" {
		options["goal"] = strings.TrimSpace(req.Goal)
	}
	job, err := s.store.CreateOrbverifyJob(r.Context(), orgID, scopeID, taskID, workspace, name, strings.TrimSpace(req.Goal), frameworks, options)
	if err != nil {
		writeStoreErr(w, r, s.orbverifyLogger(), err)
		return
	}
	if !s.startOrbverifyRun(w, r, orgID, job, false) {
		_ = s.store.DeleteOrbverifyJob(context.WithoutCancel(r.Context()), orgID, taskID)
		return
	}
	if refreshed, getErr := s.store.GetOrbverifyJob(r.Context(), orgID, taskID); getErr == nil {
		job = refreshed
	}
	writeJSON(w, http.StatusCreated, map[string]any{"data": map[string]any{"task": job, "job": job}})
}

func orbverifyTaskBundle(ctx context.Context, s *Server, orgID string, job *store.OrbverifyJob, compact bool) map[string]any {
	findings, findingTotal, _ := s.store.ListOrbverifyFindings(ctx, orgID, job.TaskID, 0, 0)
	if compact {
		// Omit multi-kilobyte report/poc markdown bodies in SSE snapshots; full
		// markdown loads on the finding detail route.
		for i := range findings {
			findings[i].ReportMarkdown = ""
			findings[i].PocMarkdown = ""
		}
	}
	eventLimit := 0
	if compact {
		eventLimit = 250
	}
	events, eventTotal, _ := s.store.ListOrbverifyEvents(ctx, orgID, job.TaskID, eventLimit, 0)
	usage, _ := s.store.GetOrbverifyUsage(ctx, orgID, job.TaskID)
	summary := job.Summary
	if summary == nil {
		summary = map[string]any{}
	}
	return map[string]any{
		"job": job, "task": job, "status": job.Status, "phase": job.Phase,
		"findings": findings, "findings_total": findingTotal,
		"events": events, "events_total": eventTotal, "usage": usage, "summary": summary,
		"model": summary["model"], "running": s.OrbverifyClient() != nil && s.OrbverifyClient().IsRunning(job.TaskID),
		"workspace_preserved": true,
	}
}

func (s *Server) handleOrbverifyTaskDetail(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.orbverifyJob(w, r, orgID)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": orbverifyTaskBundle(r.Context(), s, orgID, job, false)})
}

func (s *Server) handleOrbverifyTaskEvents(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.orbverifyJob(w, r, orgID)
	if !ok {
		return
	}
	limit, offset := parseOrbverifyPage(r)
	events, total, err := s.store.ListOrbverifyEvents(r.Context(), orgID, job.TaskID, limit, offset)
	if err != nil {
		writeStoreErr(w, r, s.orbverifyLogger(), err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": events, "total": total})
}

func (s *Server) handleOrbverifyTaskStream(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.orbverifyJob(w, r, orgID)
	if !ok {
		return
	}
	serveFrameworkStream(w, r, frameworkStreamOptions{
		Event: "snapshot",
		Snapshot: func(ctx context.Context) (any, bool, error) {
			current, err := s.store.GetOrbverifyJob(ctx, orgID, job.TaskID)
			if err != nil {
				return nil, false, err
			}
			return orbverifyTaskBundle(ctx, s, orgID, current, true), orbverifyTerminal(current.Status), nil
		},
		ErrorEvent: func(err error) string { return "stream snapshot unavailable" },
		WriteStreamErr: func(w http.ResponseWriter, r *http.Request, _ error) {
			writeErr(w, r, http.StatusBadGateway, "orbverify_stream_failed", "Orbitscale Verify task stream could not be loaded", "")
		},
	})
}

func orbverifyTerminal(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "completed", "complete", "done", "success", "failed", "error", "stopped", "cancelled", "canceled", "timed_out", "timeout":
		return true
	}
	return false
}

func (s *Server) handleOrbverifyTaskFindings(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.orbverifyJob(w, r, orgID)
	if !ok {
		return
	}
	limit, offset := parseOrbverifyPage(r)
	findings, total, err := s.store.ListOrbverifyFindings(r.Context(), orgID, job.TaskID, limit, offset)
	if err != nil {
		writeStoreErr(w, r, s.orbverifyLogger(), err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": findings, "total": total})
}

func (s *Server) handleOrbverifyFinding(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.orbverifyJob(w, r, orgID)
	if !ok {
		return
	}
	finding, err := s.store.GetOrbverifyFinding(r.Context(), orgID, job.TaskID, strings.TrimSpace(r.PathValue("findingId")))
	if err != nil {
		writeStoreErr(w, r, s.orbverifyLogger(), err)
		return
	}
	if finding == nil {
		writeErr(w, r, http.StatusNotFound, "not_found", "verification finding not found", "")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": finding})
}

func (s *Server) handleOrbverifyAdjudicate(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.orbverifyJob(w, r, orgID)
	if !ok {
		return
	}
	var req struct {
		Verdict string `json:"verdict"`
		Note    string `json:"note"`
	}
	if err := decodeJSON(w, r, &req, 1<<20); err != nil {
		writeDecodeErr(w, r, err)
		return
	}
	verdict := strings.ToLower(strings.TrimSpace(req.Verdict))
	switch verdict {
	case "", "confirmed", "likely", "false_positive", "inconclusive":
	default:
		writeErr(w, r, http.StatusBadRequest, "invalid_verdict", "unsupported verdict", "use confirmed, likely, false_positive, inconclusive, or empty to clear")
		return
	}
	updated, err := s.store.AdjudicateOrbverifyFinding(r.Context(), orgID, job.TaskID, strings.TrimSpace(r.PathValue("findingId")), verdict, req.Note)
	if err != nil {
		writeStoreErr(w, r, s.orbverifyLogger(), err)
		return
	}
	if expID, err := s.promoteOrbverifyFinding(r.Context(), orgID, job.ScopeID, *updated); err == nil && expID != "" {
		updated.ExposureFindingID = expID
	}
	s.recordOrbverifyTrace(r.Context(), orgID, job.ScopeID, job.TaskID, true)
	writeJSON(w, http.StatusOK, map[string]any{"data": updated})
}

func (s *Server) handleOrbverifyTaskPromote(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.orbverifyJob(w, r, orgID)
	if !ok {
		return
	}
	promoted, err := s.promoteOrbverifyFindings(r.Context(), orgID, job.ScopeID, job.TaskID)
	if err != nil {
		writeStoreErr(w, r, s.orbverifyLogger(), err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"promoted": promoted, "task_id": job.TaskID}})
}

func (s *Server) handleOrbverifyTaskControl(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Action string `json:"action"`
	}
	if err := decodeJSON(w, r, &req, 1<<20); err != nil {
		writeDecodeErr(w, r, err)
		return
	}
	switch strings.ToLower(strings.TrimSpace(req.Action)) {
	case "stop", "cancel":
		s.stopOrbverifyTask(w, r, strings.ToLower(strings.TrimSpace(req.Action)))
	case "resume":
		s.handleOrbverifyTaskResume(w, r)
	case "retry":
		s.handleOrbverifyTaskRetry(w, r)
	case "sync":
		s.handleOrbverifyTaskSync(w, r)
	case "promote":
		s.handleOrbverifyTaskPromote(w, r)
	default:
		writeErr(w, r, http.StatusBadRequest, "invalid_action", "unsupported control action", "use stop, cancel, resume, retry, sync, or promote")
	}
}

func (s *Server) stopOrbverifyTask(w http.ResponseWriter, r *http.Request, action string) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.orbverifyJob(w, r, orgID)
	if !ok {
		return
	}
	status := "stopped"
	message := "stopped by user"
	if action == "cancel" {
		status = "cancelled"
		message = "cancelled by user"
	}
	if orbverifyTerminal(job.Status) {
		writeErr(w, r, http.StatusConflict, "task_closed", "Orbitscale Verify task is already finished", "")
		return
	}
	if client := s.OrbverifyClient(); client != nil {
		_ = client.Cancel(job.TaskID)
	}
	if err := s.store.UpdateOrbverifyJobStatus(r.Context(), orgID, job.TaskID, status, status, message, job.Summary); err != nil {
		writeStoreErr(w, r, s.orbverifyLogger(), err)
		return
	}
	refreshed, _ := s.store.GetOrbverifyJob(r.Context(), orgID, job.TaskID)
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"status": status, "job": refreshed, "task": refreshed}})
}

func (s *Server) handleOrbverifyTaskStop(w http.ResponseWriter, r *http.Request) {
	s.stopOrbverifyTask(w, r, "stop")
}
func (s *Server) handleOrbverifyTaskCancel(w http.ResponseWriter, r *http.Request) {
	s.stopOrbverifyTask(w, r, "cancel")
}

func (s *Server) orbverifyRestart(w http.ResponseWriter, r *http.Request, retry bool) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.orbverifyJob(w, r, orgID)
	if !ok {
		return
	}
	if client := s.OrbverifyClient(); client != nil && client.IsRunning(job.TaskID) {
		writeErr(w, r, http.StatusConflict, "task_running", "Orbitscale Verify task is already running", "")
		return
	}
	if blocked, reason, err := s.store.ExposureBlocked(r.Context(), orgID); err != nil {
		writeStoreErr(w, r, s.orbverifyLogger(), err)
		return
	} else if blocked {
		writeErr(w, r, http.StatusLocked, "kill_switch", reason, "disable the exposure kill switch before restarting a verification task")
		return
	}
	if strings.TrimSpace(job.ScopeID) != "" {
		if scope, err := s.store.GetCheckupScope(r.Context(), orgID, job.ScopeID); err != nil {
			writeStoreErr(w, r, s.orbverifyLogger(), err)
			return
		} else if reason := scope.ValidationBlockReason(); reason != "" {
			writeErr(w, r, http.StatusForbidden, "scope_not_ready", reason, "")
			return
		}
	}
	if retry && !orbverifyTerminal(job.Status) {
		writeErr(w, r, http.StatusConflict, "task_active", "only a terminal verification task can be retried", "")
		return
	}
	if err := s.store.UpdateOrbverifyJobStatus(r.Context(), orgID, job.TaskID, "queued", "queued", "", job.Summary); err != nil {
		writeStoreErr(w, r, s.orbverifyLogger(), err)
		return
	}
	refreshed, _ := s.store.GetOrbverifyJob(r.Context(), orgID, job.TaskID)
	if refreshed == nil {
		refreshed = job
	}
	// Resume preserves completed cached workers; Retry starts fresh.
	if !s.startOrbverifyRun(w, r, orgID, refreshed, !retry) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"job": refreshed, "task": refreshed}})
}

func (s *Server) handleOrbverifyTaskResume(w http.ResponseWriter, r *http.Request) {
	s.orbverifyRestart(w, r, false)
}
func (s *Server) handleOrbverifyTaskRetry(w http.ResponseWriter, r *http.Request) {
	s.orbverifyRestart(w, r, true)
}

func (s *Server) handleOrbverifyTaskSync(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.orbverifyJob(w, r, orgID)
	if !ok {
		return
	}
	s.recordOrbverifyTrace(r.Context(), orgID, job.ScopeID, job.TaskID, true)
	refreshed, _ := s.store.GetOrbverifyJob(r.Context(), orgID, job.TaskID)
	if refreshed == nil {
		refreshed = job
	}
	payload := orbverifyTaskBundle(r.Context(), s, orgID, refreshed, false)
	writeJSON(w, http.StatusOK, map[string]any{"data": payload})
}

func (s *Server) handleSyncOrbverify(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	jobs, _, err := s.store.ListOrbverifyJobs(r.Context(), orgID, "", 0, 0)
	if err != nil {
		writeStoreErr(w, r, s.orbverifyLogger(), err)
		return
	}
	synced := 0
	for _, job := range jobs {
		s.recordOrbverifyTrace(r.Context(), orgID, job.ScopeID, job.TaskID, true)
		synced++
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"synced": synced}})
}

func (s *Server) handleDeleteOrbverifyTask(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.orbverifyJob(w, r, orgID)
	if !ok {
		return
	}
	if client := s.OrbverifyClient(); client != nil && client.IsRunning(job.TaskID) {
		_ = client.Cancel(job.TaskID)
	}
	if err := s.store.DeleteOrbverifyJob(r.Context(), orgID, job.TaskID); err != nil {
		writeStoreErr(w, r, s.orbverifyLogger(), err)
		return
	}
	if client := s.OrbverifyClient(); client != nil && job.Workspace != "" && r.URL.Query().Get("keep_workspace") != "1" {
		base := filepath.Clean(client.Config().WorkspaceRoot)
		orgBase := filepath.Join(base, orgID)
		ws := filepath.Clean(job.Workspace)
		if rel, err := filepath.Rel(orgBase, ws); err == nil &&
			rel != "." && rel != ".." &&
			!strings.HasPrefix(rel, ".."+string(filepath.Separator)) &&
			!filepath.IsAbs(rel) &&
			job.TaskID != "" &&
			filepath.Base(ws) == job.TaskID {
			_ = os.RemoveAll(ws)
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) recordOrbverifyTrace(ctx context.Context, orgID, scopeID, taskID string, force bool) {
	if s == nil || s.store == nil {
		return
	}
	job, err := s.store.GetOrbverifyJob(ctx, orgID, taskID)
	if err != nil || job == nil {
		return
	}
	findings, _, _ := s.store.ListOrbverifyFindings(ctx, orgID, taskID, 0, 0)
	traceFindings := make([]map[string]any, 0, len(findings))
	for _, f := range findings {
		eff := effectiveVerdict(f)
		valState, _ := verdictToValidationState(eff)
		traceFindings = append(traceFindings, map[string]any{
			"external_id": f.ExternalID, "fingerprint": f.Fingerprint,
			"title": f.Title, "summary": f.Summary, "severity": f.Severity,
			"vuln_class": f.VulnClass, "cwe": f.CWE, "cve_id": f.CVE,
			"repository": f.Repository, "file_path": f.FilePath, "symbol": f.Symbol,
			"asset": f.Asset, "url": f.URL, "target": f.Target, "route": f.Route,
			"status": valState, "verification": eff, "confidence": f.Confidence,
			"evidence_tier": f.EvidenceTier,
			"evidence": strings.TrimSpace(strings.Join([]string{
				"Verification verdict: " + eff, fmt.Sprintf("Confidence: %d%% (%s)", f.Confidence, f.EvidenceTier),
				f.Summary, f.AttackerPath, f.Falsification, f.MissingEvidence,
			}, "\n")),
			"data": map[string]any{
				"verdict": f.Verdict, "effective_verdict": eff,
				"human_verdict": f.HumanVerdict, "human_note": f.HumanNote,
				"confidence": f.Confidence, "evidence_tier": f.EvidenceTier,
				"citations_verified": f.CitationsVerified, "citations_total": f.CitationsTotal,
				"downgraded_reason": f.DowngradedReason, "rubric": f.Rubric,
				"attacker_path": f.AttackerPath, "falsification": f.Falsification,
				"missing_evidence": f.MissingEvidence, "remediation": f.Remediation,
				"report": f.ReportMarkdown, "poc": f.PocMarkdown, "sources": f.Sources,
				"evidence_refs": f.Evidence["evidence_refs"],
			},
		})
	}
	events, _, _ := s.store.ListOrbverifyEvents(ctx, orgID, taskID, 0, 0)
	traceEvents := make([]traces.Event, 0, len(events))
	for i, ev := range events {
		traceEvents = append(traceEvents, traces.Event{
			Seq: i + 1, Timestamp: ev.At.UTC().Format(time.RFC3339Nano), Session: ev.Session,
			Worker: ev.Worker, Role: ev.Worker, Kind: ev.Kind, Tool: ev.Tool,
			Summary: ev.Label, Text: ev.Message, IsError: ev.IsError, Raw: ev.Data,
		})
	}
	usage, _ := s.store.GetOrbverifyUsage(ctx, orgID, taskID)
	tokens := map[string]any{}
	if usage != nil {
		tokens = map[string]any{
			"requests": usage.Requests, "turns": usage.Turns,
			"input_tokens": usage.InputTokens, "output_tokens": usage.OutputTokens,
			"cache_read_tokens": usage.CacheReadTokens, "cache_write_tokens": usage.CacheWriteTokens,
			"total_tokens": usage.TotalTokens, "cost_usd": usage.CostUSD,
		}
	}
	doc := &traces.Document{
		Framework: "orbverify", TaskID: job.TaskID, TaskName: job.Name, TaskStatus: job.Status,
		ScopeID: orbverifyFirstNonEmpty(job.ScopeID, scopeID), Tokens: tokens, Findings: traceFindings,
		Events: traceEvents,
		Raw: map[string]any{
			"task_id": job.TaskID, "goal": job.Goal, "frameworks": job.Frameworks,
			"summary": job.Summary, "verdict_source": "orbverify",
		},
		Metadata: map[string]any{"built_in": true, "source_mode": "framework_traces"},
	}
	recordCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	var recErr error
	if force {
		_, recErr = traces.RecordForce(recordCtx, s.store, orgID, doc.ScopeID, doc, 0, len(findings))
	} else {
		_, recErr = traces.Record(recordCtx, s.store, orgID, doc.ScopeID, doc, 0, len(findings))
	}
	if recErr != nil {
		s.orbverifyLogger().Warn("Orbitscale Verify trace capture failed", "task_id", job.TaskID, "error", recErr)
	}
}

// Ensure json package is linked for future response helpers.
var _ = json.Marshal
