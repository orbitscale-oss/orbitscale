package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/orbitscale-oss/orbitscale/internal/metis"
	"github.com/orbitscale-oss/orbitscale/internal/store"
	"github.com/orbitscale-oss/orbitscale/internal/traces"
)

func metisFirstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

func metisCommandUsesCustomPrompt(command string) bool {
	switch strings.ToLower(strings.TrimSpace(command)) {
	case "review_code", "review_dir", "review_file", "review_patch", "triage", "ask":
		return true
	default:
		return false
	}
}

// readMetisRepoPrompt reads an optional repository-local .metis.md file (capped
// at 64 KiB and confined to repoPath via os.OpenRoot) so passing --custom-prompt
// for Orbitscale's noise filter never silently drops repository guidance.
func readMetisRepoPrompt(repoPath string) string {
	repoPath = strings.TrimSpace(repoPath)
	if repoPath == "" {
		return ""
	}
	root, err := os.OpenRoot(repoPath)
	if err != nil {
		return ""
	}
	defer root.Close()
	file, err := root.Open(".metis.md")
	if err != nil {
		return ""
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, 64<<10))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

func (s *Server) applyMetisNoiseFilter(command, repoPath, goal string, opts *metis.CommandOptions) {
	if s == nil || !s.cfg.FrameworkNoiseFilter || opts == nil || !metisCommandUsesCustomPrompt(command) {
		return
	}
	customPath := strings.TrimSpace(opts.CustomPrompt)
	// Skip when the caller pinned a separate workspace custom prompt file path.
	if customPath != "" && customPath != "prompts/custom.md" {
		return
	}
	parts := make([]string, 0, 3)
	existing := strings.TrimSpace(opts.CustomPromptContent)
	if existing != "" {
		parts = append(parts, existing)
	} else {
		if repoPrompt := readMetisRepoPrompt(repoPath); repoPrompt != "" {
			parts = append(parts, repoPrompt)
		}
		if g := strings.TrimSpace(goal); g != "" {
			parts = append(parts, g)
		}
	}
	opts.CustomPromptContent = s.appendFrameworkNoiseFilter(strings.Join(parts, "\n\n"))
}

func decodeMetisJSON(r *http.Request, dst any) error {
	defer r.Body.Close()
	return json.NewDecoder(io.LimitReader(r.Body, maxFrameworkJSONBytes)).Decode(dst)
}

func decodeOptionalMetisBody(r *http.Request, dst any) (bool, error) {
	if r.Body == nil {
		return false, nil
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxFrameworkJSONBytes+1))
	if err != nil {
		return false, err
	}
	if len(raw) > maxFrameworkJSONBytes {
		return false, errors.New("request body exceeds 2 MiB")
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return false, nil
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return false, err
	}
	return true, nil
}

func metisTerminalStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "completed", "failed", "stopped", "cancelled", "canceled", "timed_out", "timeout":
		return true
	default:
		return false
	}
}

func (s *Server) handleMetisStatus(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	client := s.metis()
	data := map[string]any{
		"configured":              client != nil,
		"reachable":               false,
		"error":                   "",
		"commands":                metis.Commands(),
		"default_timeout_seconds": 0,
		"no_artificial_limits":    true,
		"formats":                 []string{"json", "sarif", "html", "csv"},
		"vector_backends":         []string{"chroma", "postgres", "qdrant"},
	}
	if client != nil {
		cfg := client.Config()
		data["model"] = cfg.Model
		data["embedding_model"] = cfg.EmbeddingModel
		data["backend"] = cfg.Backend
		key := "metis:" + strings.TrimSpace(cfg.Binary)
		_, err := s.fwPerf.healthCheck(r.Context(), key, 12*time.Second, func(ctx context.Context) (any, error) {
			return nil, client.Health(ctx)
		})
		if err != nil {
			data["error"] = client.Redact(err.Error())
		} else {
			data["reachable"] = true
		}
	}
	if orgID != "" {
		if blocked, reason, err := s.store.ExposureBlocked(r.Context(), orgID); err == nil {
			data["kill_switch"] = blocked
			if blocked {
				data["blocked_reason"] = reason
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": data})
}

func (s *Server) handleMetisOptions(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	client := s.metis()
	repositories := []string{}
	model := "gpt-4o-mini"
	embedding := "text-embedding-3-large"
	backend := "chroma"
	checkpoints := true
	formats := []string{"json", "sarif", "html", "csv"}
	if client != nil {
		cfg := client.Config()
		repositories = client.Repositories(orgID)
		if strings.TrimSpace(cfg.Model) != "" {
			model = cfg.Model
		}
		if strings.TrimSpace(cfg.EmbeddingModel) != "" {
			embedding = cfg.EmbeddingModel
		}
		if strings.TrimSpace(cfg.Backend) != "" {
			backend = cfg.Backend
		}
		checkpoints = cfg.Checkpoints
		if len(cfg.Formats) > 0 {
			formats = append([]string(nil), cfg.Formats...)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{
		"repositories":              repositories,
		"model":                     model,
		"models":                    []map[string]any{{"id": model, "label": model, "approved": true}},
		"embedding_model":           embedding,
		"backend":                   backend,
		"vector_backends":           []string{"chroma", "postgres", "qdrant"},
		"checkpoints":               checkpoints,
		"formats":                   formats,
		"commands":                  metis.Commands(),
		"default_timeout_seconds":   0,
		"no_artificial_limits":      true,
		"concurrency_optional":      true,
		"triage_supported":          true,
		"include_triaged_supported": true,
		"workflow_trace_supported":  true,
		"artifacts_unlimited":       true,
	}})
}

func (s *Server) handleListMetisRepositories(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	client := s.metis()
	repositories := []string{}
	if client != nil {
		repositories = client.Repositories(orgID)
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": repositories, "total": len(repositories)})
}

func (s *Server) handleAddMetisRepository(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	client := s.metis()
	if client == nil {
		writeErr(w, r, http.StatusServiceUnavailable, "metis_not_configured",
			"Metis is not configured; install the metis CLI and set server-side ORBITSCALE_METIS_* settings", "")
		return
	}
	var req metis.RepositoryRequest
	if err := decodeMetisJSON(r, &req); err != nil {
		writeDecodeErr(w, r, err)
		return
	}
	name, err := client.AddRepository(r.Context(), orgID, req)
	if err != nil {
		writeErr(w, r, http.StatusBadRequest, "metis_repository_failed", client.Redact(err.Error()), "")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"data": map[string]any{
		"name": name, "repository": name,
	}})
}

type metisCreateRequest struct {
	ScopeID        string               `json:"scope_id"`
	Repository     string               `json:"repository"`
	Name           string               `json:"name"`
	Goal           string               `json:"goal"`
	Command        string               `json:"command"`
	Mode           string               `json:"mode"`
	Target         string               `json:"target"`
	Path           string               `json:"path"`
	Question       string               `json:"question"`
	TimeoutSeconds int                  `json:"timeout_seconds"`
	Patch          string               `json:"patch"`
	PatchName      string               `json:"patch_name"`
	Options        metis.CommandOptions `json:"options"`
	metis.CommandOptions
}

func mergeMetisOptions(base, override metis.CommandOptions) metis.CommandOptions {
	baseRaw, _ := json.Marshal(base)
	overrideRaw, _ := json.Marshal(override)
	merged := map[string]any{}
	_ = json.Unmarshal(baseRaw, &merged)
	var overlay map[string]any
	_ = json.Unmarshal(overrideRaw, &overlay)
	for key, value := range overlay {
		merged[key] = value
	}
	raw, _ := json.Marshal(merged)
	var out metis.CommandOptions
	_ = json.Unmarshal(raw, &out)
	return out
}

func metisOptionsMap(opts metis.CommandOptions) map[string]any {
	raw, _ := json.Marshal(opts)
	out := map[string]any{}
	_ = json.Unmarshal(raw, &out)
	return out
}

func sanitizeMetisOptions(opts *metis.CommandOptions) {
	if opts == nil {
		return
	}
	opts.Config = ""
	opts.Backend = ""
	opts.QdrantURL = ""
	opts.ChromaDir = ""
	opts.Args = nil
}

func metisOptionsFromMap(values map[string]any) metis.CommandOptions {
	raw, _ := json.Marshal(values)
	var out metis.CommandOptions
	_ = json.Unmarshal(raw, &out)
	return out
}

func (s *Server) metisJob(w http.ResponseWriter, r *http.Request, orgID string) (*store.MetisJob, bool) {
	job, err := s.store.GetMetisJob(r.Context(), orgID, r.PathValue("id"))
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return nil, false
	}
	return job, true
}

func (s *Server) handleCreateMetisTask(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	client := s.metis()
	if client == nil {
		writeErr(w, r, http.StatusServiceUnavailable, "metis_not_configured",
			"Metis is not configured; install the metis CLI and set server-side ORBITSCALE_METIS_* settings", "")
		return
	}
	var req metisCreateRequest
	if err := decodeMetisJSON(r, &req); err != nil {
		writeDecodeErr(w, r, err)
		return
	}
	repository := strings.TrimSpace(req.Repository)
	if repository == "" {
		writeErr(w, r, http.StatusBadRequest, "source_repository_required",
			"Metis requires a source repository under the configured repository root", "")
		return
	}
	repoPath, err := client.ResolveRepository(orgID, repository)
	if err != nil {
		writeErr(w, r, http.StatusBadRequest, "invalid_repository", err.Error(), "")
		return
	}
	if req.TimeoutSeconds < 0 {
		writeErr(w, r, http.StatusBadRequest, "invalid_timeout", "timeout_seconds cannot be negative", "")
		return
	}
	scopeID := strings.TrimSpace(req.ScopeID)
	if scopeID != "" {
		if _, err := s.store.GetCheckupScope(r.Context(), orgID, scopeID); err != nil {
			writeStoreErr(w, r, s.log, err)
			return
		}
	}
	command, err := metis.NormalizeCommand(metisFirstNonEmpty(req.Command, req.Mode))
	if err != nil {
		writeErr(w, r, http.StatusBadRequest, "invalid_command", err.Error(), "")
		return
	}
	opts := mergeMetisOptions(req.Options, req.CommandOptions)
	sanitizeMetisOptions(&opts)
	if strings.TrimSpace(opts.Target) == "" {
		opts.Target = metisFirstNonEmpty(req.Target, req.Path)
	}
	if strings.TrimSpace(opts.Question) == "" {
		opts.Question = strings.TrimSpace(req.Question)
	}
	if strings.TrimSpace(opts.Patch) == "" {
		opts.Patch = req.Patch
	}
	if strings.TrimSpace(opts.PatchName) == "" {
		opts.PatchName = strings.TrimSpace(req.PatchName)
	}
	if strings.TrimSpace(req.Target) != "" && strings.TrimSpace(opts.Target) == "" {
		opts.Target = strings.TrimSpace(req.Target)
	}
	s.applyMetisNoiseFilter(command, repoPath, req.Goal, &opts)
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = "Metis: " + repository
	}
	randPart := strings.ReplaceAll(uuid.NewString(), "-", "")
	if len(randPart) > 6 {
		randPart = randPart[:6]
	}
	taskID := "metis-" + time.Now().UTC().Format("20060102t150405") + "-" + randPart
	workspace, err := client.PrepareWorkspace(orgID, taskID, name, repoPath, repository)
	if err != nil {
		s.log.Error("Metis workspace preparation failed", "error", err, "org_id", orgID)
		writeErr(w, r, http.StatusInternalServerError, "metis_workspace_failed", "Metis workspace could not be prepared", "")
		return
	}
	meta := &metis.TaskMeta{
		TaskID: taskID, OrgID: orgID, Name: name, Repository: repository,
		RepoPath: workspace + "/repo", Goal: strings.TrimSpace(req.Goal),
		Command: command, Target: opts.Target, Question: opts.Question,
		Options: opts, TimeoutSeconds: req.TimeoutSeconds,
		CreatedAt: time.Now().UTC().Format(time.RFC3339Nano),
	}
	if err := metis.SaveMeta(workspace, meta); err != nil {
		writeErr(w, r, http.StatusInternalServerError, "metis_metadata_failed", "Metis task metadata could not be saved", "")
		return
	}
	job, err := s.store.CreateMetisJob(r.Context(), orgID, scopeID, taskID, workspace,
		name, repository, meta.Goal, command, metisOptionsMap(opts))
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	runReq := metis.RunRequest{
		TaskID: taskID, OrgID: orgID, Workspace: workspace, RepoPath: workspace + "/repo",
		Command: command, Target: opts.Target, Question: opts.Question,
		Options: opts, TimeoutSeconds: req.TimeoutSeconds,
	}
	if !s.startMetisRun(w, r, orgID, job, runReq) {
		_ = s.store.DeleteMetisJob(context.WithoutCancel(r.Context()), orgID, taskID)
		_ = client.RemoveWorkspace(orgID, taskID)
		return
	}
	if refreshed, getErr := s.store.GetMetisJob(r.Context(), orgID, taskID); getErr == nil {
		job = refreshed
	}
	writeJSON(w, http.StatusCreated, map[string]any{"data": map[string]any{"task": job, "job": job}})
}

func (s *Server) startMetisRun(w http.ResponseWriter, r *http.Request, orgID string, job *store.MetisJob, runReq metis.RunRequest) bool {
	client := s.metis()
	if client == nil {
		writeErr(w, r, http.StatusServiceUnavailable, "metis_not_configured", "Metis is not configured", "")
		return false
	}
	if blocked, reason, err := s.store.ExposureBlocked(r.Context(), orgID); err != nil {
		writeStoreErr(w, r, s.log, err)
		return false
	} else if blocked {
		writeErr(w, r, http.StatusLocked, "kill_switch", reason,
			"disable the exposure kill switch before starting a Metis task")
		return false
	}
	if client.IsRunning(job.TaskID) {
		writeErr(w, r, http.StatusConflict, "task_running", "Metis task is already running", "")
		return false
	}
	onUpdate := func(update metis.RunUpdate) {
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()
		summary := update.Summary
		if summary == nil {
			summary = map[string]any{}
		}
		if metisTerminalStatus(update.Status) && update.Details != nil {
			counts, syncErr := s.syncMetisDetailsStore(ctx, orgID, job.ScopeID, job.TaskID, update.Details, job.Options)
			if syncErr != nil {
				s.log.Warn("Metis task sync failed", "task_id", job.TaskID, "error", syncErr)
				summary["sync_error"] = client.Redact(syncErr.Error())
			} else {
				summary["synced"] = counts
			}
		}
		if err := s.store.UpdateMetisJobStatus(ctx, orgID, job.TaskID, update.Status, update.Phase, update.LastError, summary); err != nil {
			s.log.Warn("Metis job status update failed", "task_id", job.TaskID, "error", err)
		}
		if metisTerminalStatus(update.Status) && update.Details != nil {
			if refreshed, getErr := s.store.GetMetisJob(ctx, orgID, job.TaskID); getErr == nil {
				s.recordMetisTrace(ctx, orgID, refreshed, update.Details)
			}
		}
	}
	if err := client.StartRun(runReq, onUpdate); err != nil {
		message := client.Redact(err.Error())
		if strings.Contains(strings.ToLower(message), "already running") {
			writeErr(w, r, http.StatusConflict, "task_running", "Metis task is already running", "")
			return false
		}
		writeErr(w, r, http.StatusBadRequest, "metis_start_failed", message, "")
		return false
	}
	return true
}

func (s *Server) syncMetisDetailsStore(ctx context.Context, orgID, scopeID, taskID string, details *metis.WorkspaceDetails, optionsMap map[string]any) (map[string]any, error) {
	counts := map[string]any{}
	if details == nil {
		return counts, nil
	}
	if n, err := s.store.UpsertMetisFindings(ctx, orgID, scopeID, taskID, details.Findings); err != nil {
		return counts, err
	} else {
		counts["findings"] = n
	}
	if n, err := s.store.UpsertMetisAssets(ctx, orgID, scopeID, taskID, details.Assets); err != nil {
		return counts, err
	} else {
		counts["assets"] = n
	}
	model := ""
	if details.TaskMeta != nil {
		model = strings.TrimSpace(details.TaskMeta.Options.Model)
	}
	if model == "" {
		for key := range details.Usage.Models {
			model = key
			break
		}
	}
	if model == "" {
		if raw, ok := optionsMap["model"].(string); ok {
			model = raw
		}
	}
	if err := s.store.UpsertMetisUsage(ctx, orgID, scopeID, taskID, model, details.Usage); err != nil {
		return counts, err
	}
	counts["usage"] = 1
	if n, err := s.store.UpsertMetisEvents(ctx, orgID, scopeID, taskID, details.Events); err != nil {
		return counts, err
	} else {
		counts["events"] = n
	}
	if n, err := s.store.UpsertMetisArtifacts(ctx, orgID, scopeID, taskID, details.Artifacts); err != nil {
		return counts, err
	} else {
		counts["artifacts"] = n
	}
	if n, err := s.store.UpsertMetisReports(ctx, orgID, scopeID, taskID, details.Reports); err != nil {
		return counts, err
	} else {
		counts["reports"] = n
	}
	return counts, nil
}

func (s *Server) metisMetaFromJob(job *store.MetisJob) *metis.TaskMeta {
	if job == nil {
		return &metis.TaskMeta{Options: metis.CommandOptions{}}
	}
	opts := metisOptionsFromMap(job.Options)
	meta := &metis.TaskMeta{
		TaskID: job.TaskID, OrgID: job.OrgID, Name: job.Name,
		Repository: job.Repository, RepoPath: job.Workspace + "/repo",
		Goal: job.Goal, Command: job.Command, Target: opts.Target,
		Question: opts.Question, Options: opts,
		CreatedAt: job.CreatedAt.UTC().Format(time.RFC3339Nano),
		UpdatedAt: job.UpdatedAt.UTC().Format(time.RFC3339Nano),
	}
	return meta
}

func (s *Server) metisWorkspaceMeta(job *store.MetisJob) *metis.TaskMeta {
	if job != nil && job.Workspace != "" {
		if meta, err := metis.LoadMeta(job.Workspace); err == nil && meta != nil {
			if meta.Repository == "" {
				meta.Repository = job.Repository
			}
			if meta.RepoPath == "" {
				meta.RepoPath = job.Workspace + "/repo"
			}
			return meta
		}
	}
	return s.metisMetaFromJob(job)
}

func (s *Server) recordMetisTrace(ctx context.Context, orgID string, job *store.MetisJob, details *metis.WorkspaceDetails) {
	if s == nil || s.store == nil || job == nil || details == nil {
		return
	}
	events := make([]traces.Event, 0, len(details.Events))
	for i, event := range details.Events {
		row := map[string]any{
			"kind": event.Kind, "label": event.Label, "message": event.Message,
			"session": event.Session, "tool": event.Tool, "is_error": event.IsError, "at": event.At,
		}
		ev := traces.EventsFromMaps([]map[string]any{row}, "metis", "event")
		if len(ev) > 0 {
			ev[0].Seq = i + 1
			events = append(events, ev[0])
		}
	}
	doc := &traces.Document{
		Framework: "metis", TaskID: job.TaskID, TaskName: job.Name, TaskStatus: job.Status,
		ScopeID: job.ScopeID, Tokens: traces.ToMap(details.Usage), Events: events,
		Findings: details.Findings, Assets: details.Assets,
		Raw: map[string]any{
			"repository": job.Repository, "command": job.Command, "goal": job.Goal,
			"summary": job.ResultSummary, "options": job.Options,
		},
		Metadata: map[string]any{"repository": job.Repository, "command": job.Command},
	}
	recordCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	if _, err := traces.Record(recordCtx, s.store, orgID, job.ScopeID, doc, len(details.Assets), len(details.Findings)); err != nil && s.log != nil {
		s.log.Warn("Metis trace capture failed", "task_id", job.TaskID, "error", err)
	}
}

func metisFindingFromStore(row store.MetisFinding) metis.Finding {
	return metis.Finding{
		ID: row.ID, ExternalID: row.ExternalID, Title: row.Title, Name: row.Name,
		VulnClass: row.VulnClass, CWE: row.CWE, Severity: row.Severity,
		Status: row.Status, Confidence: row.Confidence, Summary: row.Summary,
		Evidence: row.Evidence, Recommendation: row.Recommendation,
		FilePath: row.FilePath, LineNumbers: row.LineNumbers,
		Verification: row.Verification, Data: row.Data,
	}
}

func metisAssetFromStore(row store.MetisAsset) metis.Asset {
	return metis.Asset{
		ID: row.ID, ExternalID: row.ExternalID, Type: row.Type,
		Value: row.Value, Path: row.Path, Data: row.Data,
	}
}

func metisEventFromStore(row store.MetisEvent) metis.Event {
	at := ""
	if row.At != nil {
		at = row.At.UTC().Format(time.RFC3339Nano)
	}
	return metis.Event{
		ID: row.ExternalID, At: at, Session: row.Session, Kind: row.Kind,
		Label: row.Label, Tool: row.Tool, Message: row.Message,
		IsError: row.IsError, Data: row.Data,
	}
}

func metisArtifactFromStore(row store.MetisArtifact) metis.Artifact {
	modified := ""
	if row.ModifiedAt != nil {
		modified = row.ModifiedAt.UTC().Format(time.RFC3339Nano)
	}
	return metis.Artifact{
		Name: row.Name, Path: row.Path, Kind: row.Kind,
		ContentType: row.ContentType, Size: row.SizeBytes, ModifiedAt: modified,
	}
}

func (s *Server) metisStoredDetails(ctx context.Context, orgID string, job *store.MetisJob) *metis.WorkspaceDetails {
	details := &metis.WorkspaceDetails{
		Runs: []metis.CommandRecord{}, Findings: []metis.Finding{}, Assets: []metis.Asset{},
		Events: []metis.Event{}, Artifacts: []metis.Artifact{}, Reports: []metis.Artifact{},
		Exports: []metis.Artifact{}, Console: []metis.ConsoleLog{}, Traces: []metis.Artifact{},
		Usage: metis.Usage{Models: map[string]any{}},
	}
	if s == nil || s.store == nil || job == nil {
		return details
	}
	if rows, _, err := s.store.ListMetisFindings(ctx, orgID, job.TaskID, "", 0, 0); err == nil {
		for _, row := range rows {
			details.Findings = append(details.Findings, metisFindingFromStore(row))
		}
	}
	if rows, _, err := s.store.ListMetisAssets(ctx, orgID, job.TaskID, "", 0, 0); err == nil {
		for _, row := range rows {
			details.Assets = append(details.Assets, metisAssetFromStore(row))
		}
	}
	if rows, _, err := s.store.ListMetisEvents(ctx, orgID, job.TaskID, 0, 0); err == nil {
		for _, row := range rows {
			details.Events = append(details.Events, metisEventFromStore(row))
		}
	}
	if rows, _, err := s.store.ListMetisArtifacts(ctx, orgID, job.TaskID, "", 0, 0); err == nil {
		for _, row := range rows {
			artifact := metisArtifactFromStore(row)
			details.Artifacts = append(details.Artifacts, artifact)
			switch row.Kind {
			case "console":
				details.Console = append(details.Console, metis.ConsoleLog{
					Name: row.Name, Path: row.Path, Size: row.SizeBytes,
					ModifiedAt: artifact.ModifiedAt,
				})
			case "trace":
				details.Traces = append(details.Traces, artifact)
			case "export":
				details.Exports = append(details.Exports, artifact)
			case "report":
				details.Reports = append(details.Reports, artifact)
			}
		}
	}
	if rows, _, err := s.store.ListMetisReports(ctx, orgID, job.TaskID, 0, 0); err == nil {
		seen := map[string]bool{}
		for _, report := range details.Reports {
			seen[report.Path] = true
		}
		for _, row := range rows {
			if seen[row.Path] {
				continue
			}
			modified := ""
			if row.ModifiedAt != nil {
				modified = row.ModifiedAt.UTC().Format(time.RFC3339Nano)
			}
			details.Reports = append(details.Reports, metis.Artifact{
				Name: row.Name, Path: row.Path, Kind: "report",
				ContentType: row.ContentType, Size: row.SizeBytes, ModifiedAt: modified,
			})
		}
	}
	if usage, err := s.store.GetMetisUsage(ctx, orgID, job.TaskID); err == nil && usage != nil {
		details.Usage = metis.Usage{
			InputTokens: usage.InputTokens, OutputTokens: usage.OutputTokens,
			CacheReadTokens: usage.CacheReadTokens, CacheWriteTokens: usage.CacheWriteTokens,
			TotalTokens: usage.TotalTokens, Requests: usage.Requests, Turns: usage.Turns,
			CostUSD: usage.CostUSD, FilesAnalyzed: usage.FilesAnalyzed,
			Candidates: usage.Candidates, Models: map[string]any{},
		}
		if models, ok := usage.Data["models"].(map[string]any); ok {
			details.Usage.Models = models
		}
	}
	return details
}

func metisEventsForJob(job *store.MetisJob, details *metis.WorkspaceDetails) []metis.Event {
	events := make([]metis.Event, 0)
	if job == nil {
		if details != nil {
			return append(events, details.Events...)
		}
		return events
	}
	events = append(events, metis.Event{
		ID: "created-" + job.TaskID, At: job.CreatedAt.UTC().Format(time.RFC3339), Session: "task",
		Kind: "task_created", Label: "Task created",
		Message: "Metis task created for repository " + job.Repository,
	})
	if details != nil {
		events = append(events, details.Events...)
	}
	if job.LastError != "" && (job.Status == "failed" || job.Status == "timed_out") {
		events = append(events, metis.Event{
			ID: "error-" + job.TaskID, At: job.UpdatedAt.UTC().Format(time.RFC3339), Session: "task",
			Kind: "error", Label: "Error", Message: job.LastError, IsError: true,
		})
	}
	return events
}

func sliceMetisEvents(events []metis.Event, limit, offset, after int) ([]metis.Event, int) {
	total := len(events)
	if after > 0 && offset == 0 {
		offset = after
	}
	if offset < 0 {
		offset = 0
	}
	if offset > total {
		offset = total
	}
	out := events[offset:]
	if limit > 0 && limit < len(out) {
		out = out[:limit]
	}
	return out, total
}

const metisDetailEventLimit = 500

func (s *Server) inspectMetisCached(client *metis.Client, job *store.MetisJob) *metis.WorkspaceDetails {
	if client == nil || job == nil || job.Workspace == "" {
		return nil
	}
	ttl := 2 * time.Second
	if metisTerminalStatus(job.Status) {
		ttl = 5 * time.Minute
	}
	val, err := s.fwPerf.getOrInspect("metis:"+job.TaskID, job.Workspace, ttl, func() (any, error) {
		return client.Inspect(job.Workspace, job.TaskID)
	})
	if err != nil || val == nil {
		return nil
	}
	details, _ := val.(*metis.WorkspaceDetails)
	return details
}

func (s *Server) metisTaskPayload(ctx context.Context, orgID string, job *store.MetisJob) map[string]any {
	return s.metisTaskPayloadBounded(ctx, orgID, job, metisDetailEventLimit)
}

func (s *Server) metisTaskPayloadRaw(ctx context.Context, orgID string, job *store.MetisJob, eventLimit int) (json.RawMessage, error) {
	payload := s.metisTaskPayloadUnredacted(ctx, orgID, job, eventLimit)
	raw, err := json.Marshal(map[string]any{"data": payload})
	if err != nil {
		return nil, err
	}
	if client := s.MetisClient(); client != nil && job != nil {
		raw = []byte(client.RedactWorkspace(job.Workspace, string(raw)))
	}
	return json.RawMessage(raw), nil
}

func (s *Server) metisTaskPayloadBounded(ctx context.Context, orgID string, job *store.MetisJob, eventLimit int) map[string]any {
	payload := s.metisTaskPayloadUnredacted(ctx, orgID, job, eventLimit)
	return s.redactMetisDetail(job, payload)
}

func (s *Server) metisTaskPayloadUnredacted(ctx context.Context, orgID string, job *store.MetisJob, eventLimit int) map[string]any {
	client := s.metis()
	details := s.inspectMetisCached(client, job)
	if details == nil {
		details = s.metisStoredDetails(ctx, orgID, job)
	}
	meta := details.TaskMeta
	if meta == nil {
		meta = s.metisMetaFromJob(job)
	}
	publicMeta := *meta
	publicMeta.OrgID = ""
	publicMeta.RepoPath = ""
	if publicMeta.Repository == "" {
		publicMeta.Repository = job.Repository
	}
	if publicMeta.TaskID == "" {
		publicMeta.TaskID = job.TaskID
	}
	allEvents := metisEventsForJob(job, details)
	totalEvents := len(allEvents)
	events := allEvents
	if eventLimit > 0 && len(events) > eventLimit {
		events = events[len(events)-eventLimit:]
	}
	console := make([]metis.ConsoleLog, len(details.Console))
	copy(console, details.Console)
	for i := range console {
		console[i].Content = ""
	}
	model := ""
	if client != nil {
		model = client.Config().Model
	}
	if strings.TrimSpace(publicMeta.Options.Model) != "" {
		model = strings.TrimSpace(publicMeta.Options.Model)
	}
	summary := job.ResultSummary
	if summary == nil {
		summary = map[string]any{}
	}
	return map[string]any{
		"job": job, "task": job, "status": job.Status, "phase": job.Phase,
		"repository": metisFirstNonEmpty(job.Repository, publicMeta.Repository),
		"goal":       job.Goal, "model": model, "command": metisFirstNonEmpty(publicMeta.Command, job.Command),
		"target": publicMeta.Target, "question": publicMeta.Question,
		"timeout_seconds": publicMeta.TimeoutSeconds,
		"runs":            details.Runs, "findings": details.Findings, "assets": details.Assets,
		"events": events, "events_total": totalEvents, "events_truncated": totalEvents > len(events),
		"usage": details.Usage, "summary": summary,
		"artifacts": details.Artifacts, "reports": details.Reports,
		"exports": details.Exports, "console": console, "console_logs": console,
		"traces": details.Traces, "meta": &publicMeta, "options": publicMeta.Options,
		"workspace_preserved": true, "no_artificial_limits": true,
	}
}

// redactMetisDetail strips server-side workspace/repository paths and the
// provider key from every nested detail field before the payload is rendered.
func (s *Server) redactMetisDetail(job *store.MetisJob, payload map[string]any) map[string]any {
	client := s.MetisClient()
	if client == nil || job == nil || payload == nil {
		return payload
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return payload
	}
	redacted := client.RedactWorkspace(job.Workspace, string(raw))
	var out map[string]any
	if err := json.Unmarshal([]byte(redacted), &out); err != nil {
		return payload
	}
	return out
}

func (s *Server) handleListMetisTasks(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	status := strings.TrimSpace(r.URL.Query().Get("status"))
	jobs, total, err := s.store.ListMetisJobs(r.Context(), orgID, status, limit, offset)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": jobs, "total": total})
}

func (s *Server) handleMetisTaskDetail(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.metisJob(w, r, orgID)
	if !ok {
		return
	}
	ttl := 2 * time.Second
	if metisTerminalStatus(job.Status) {
		ttl = 5 * time.Minute
	}
	stamp := job.Status + "|" + job.Phase + "|" + strconv.FormatInt(job.UpdatedAt.UnixNano(), 36) + "|" + strconv.FormatInt(workspaceStamp(job.Workspace), 36)
	raw, err := s.fwPerf.getOrBuildJSON(r.Context(), "metis:detail:"+orgID+":"+job.TaskID, stamp, ttl, func(ctx context.Context) (json.RawMessage, bool, error) {
		b, err := s.metisTaskPayloadRaw(ctx, orgID, job, metisDetailEventLimit)
		return b, err == nil, err
	})
	if err != nil {
		writeErr(w, r, http.StatusInternalServerError, "metis_encode_failed", "Metis task detail could not be encoded", "")
		return
	}
	writeRawJSON(w, http.StatusOK, raw)
}

func (s *Server) handleMetisTaskStream(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.metisJob(w, r, orgID)
	if !ok {
		return
	}
	serveFrameworkStream(w, r, frameworkStreamOptions{
		Event: "snapshot",
		Snapshot: func(ctx context.Context) (any, bool, error) {
			current, err := s.store.GetMetisJob(ctx, orgID, job.TaskID)
			if err != nil {
				return nil, false, err
			}
			return s.metisTaskPayload(ctx, orgID, current), metisTerminalStatus(current.Status), nil
		},
		ErrorEvent: func(err error) string { return err.Error() },
		WriteStreamErr: func(w http.ResponseWriter, r *http.Request, _ error) {
			writeErr(w, r, http.StatusBadGateway, "metis_stream_failed", "Metis task stream could not be loaded", "")
		},
	})
}

func (s *Server) handleMetisTaskEvents(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.metisJob(w, r, orgID)
	if !ok {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	after, _ := strconv.Atoi(r.URL.Query().Get("after"))
	client := s.metis()
	details := s.inspectMetisCached(client, job)
	if details == nil {
		details = s.metisStoredDetails(r.Context(), orgID, job)
	}
	all := metisEventsForJob(job, details)
	if limit <= 0 && offset == 0 && after == 0 {
		limit = metisDetailEventLimit
	}
	events, total := sliceMetisEvents(all, limit, offset, after)
	writeJSON(w, http.StatusOK, map[string]any{"data": events, "total": total})
}

func (s *Server) handleMetisTaskControl(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.metisJob(w, r, orgID)
	if !ok {
		return
	}
	var req struct {
		Action string `json:"action"`
	}
	if err := decodeMetisJSON(r, &req); err != nil {
		writeDecodeErr(w, r, err)
		return
	}
	switch strings.ToLower(strings.TrimSpace(req.Action)) {
	case "stop", "cancel":
		s.metisStopTask(w, r, orgID, job)
	case "resume":
		s.metisResumeTask(w, r, orgID, job)
	case "retry":
		s.metisRetryTask(w, r, orgID, job, nil)
	case "sync":
		s.metisSyncTask(w, r, orgID, job)
	default:
		writeErr(w, r, http.StatusBadRequest, "invalid_action", "unsupported control action", "use stop, cancel, resume, retry, or sync")
	}
}

func (s *Server) handleMetisTaskStop(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.metisJob(w, r, orgID)
	if !ok {
		return
	}
	s.metisStopTask(w, r, orgID, job)
}

func (s *Server) metisStopTask(w http.ResponseWriter, r *http.Request, orgID string, job *store.MetisJob) {
	client := s.metis()
	if client == nil {
		writeErr(w, r, http.StatusServiceUnavailable, "metis_not_configured", "Metis is not configured", "")
		return
	}
	if metisTerminalStatus(job.Status) {
		writeErr(w, r, http.StatusConflict, "task_closed", "Metis task is already finished", "")
		return
	}
	if cancelErr := client.CancelTask(job.TaskID); cancelErr != nil {
		if !strings.Contains(strings.ToLower(cancelErr.Error()), "not running") {
			writeErr(w, r, http.StatusBadGateway, "metis_stop_failed", client.Redact(cancelErr.Error()), "")
			return
		}
		if latest, getErr := s.store.GetMetisJob(r.Context(), orgID, job.TaskID); getErr == nil && metisTerminalStatus(latest.Status) {
			writeErr(w, r, http.StatusConflict, "task_closed", "Metis task is already finished", "")
			return
		}
	}
	if err := s.store.UpdateMetisJobStatus(r.Context(), orgID, job.TaskID, "stopped", "stopped", "stopped by user", job.ResultSummary); err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	refreshed, err := s.store.GetMetisJob(r.Context(), orgID, job.TaskID)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{
		"job": refreshed, "task": refreshed, "status": refreshed.Status,
		"phase": refreshed.Phase, "task_id": refreshed.TaskID,
	}})
}

func (s *Server) handleMetisTaskResume(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.metisJob(w, r, orgID)
	if !ok {
		return
	}
	s.metisResumeTask(w, r, orgID, job)
}

func (s *Server) metisResumeTask(w http.ResponseWriter, r *http.Request, orgID string, job *store.MetisJob) {
	client := s.metis()
	if client == nil {
		writeErr(w, r, http.StatusServiceUnavailable, "metis_not_configured", "Metis is not configured", "")
		return
	}
	if client.IsRunning(job.TaskID) {
		writeErr(w, r, http.StatusConflict, "task_running", "Metis task is already running", "")
		return
	}
	if job.Workspace == "" {
		writeErr(w, r, http.StatusBadRequest, "metis_workspace_unavailable", "Metis workspace is unavailable", "")
		return
	}
	meta := s.metisWorkspaceMeta(job)
	command, err := metis.NormalizeCommand(metisFirstNonEmpty(meta.Command, job.Command, "review_code"))
	if err != nil {
		writeErr(w, r, http.StatusBadRequest, "invalid_command", err.Error(), "")
		return
	}
	runReq := metis.RunRequest{
		TaskID: job.TaskID, OrgID: orgID, Workspace: job.Workspace, RepoPath: meta.RepoPath,
		Command: command, Target: meta.Target, Question: meta.Question,
		Options: meta.Options, TimeoutSeconds: meta.TimeoutSeconds,
	}
	if !s.startMetisRun(w, r, orgID, job, runReq) {
		return
	}
	refreshed, err := s.store.GetMetisJob(r.Context(), orgID, job.TaskID)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"job": refreshed, "task": refreshed}})
}

type metisRunOverride struct {
	Command        string                `json:"command"`
	Mode           string                `json:"mode"`
	Target         string                `json:"target"`
	Path           string                `json:"path"`
	Question       string                `json:"question"`
	Patch          string                `json:"patch"`
	PatchName      string                `json:"patch_name"`
	TimeoutSeconds *int                  `json:"timeout_seconds"`
	Options        *metis.CommandOptions `json:"options"`
	metis.CommandOptions
}

func applyMetisOverride(meta *metis.TaskMeta, override *metisRunOverride) error {
	if override == nil {
		return nil
	}
	if cmd := metisFirstNonEmpty(override.Command, override.Mode); cmd != "" {
		normalized, err := metis.NormalizeCommand(cmd)
		if err != nil {
			return err
		}
		meta.Command = normalized
	}
	if override.TimeoutSeconds != nil {
		if *override.TimeoutSeconds < 0 {
			return errors.New("timeout_seconds cannot be negative")
		}
		meta.TimeoutSeconds = *override.TimeoutSeconds
	}
	merged := meta.Options
	if override.Options != nil {
		merged = mergeMetisOptions(merged, *override.Options)
	}
	merged = mergeMetisOptions(merged, override.CommandOptions)
	sanitizeMetisOptions(&merged)
	if target := metisFirstNonEmpty(override.Target, override.Path); target != "" {
		merged.Target = target
	}
	if strings.TrimSpace(override.Question) != "" {
		merged.Question = strings.TrimSpace(override.Question)
	}
	if strings.TrimSpace(override.Patch) != "" {
		merged.Patch = override.Patch
	}
	if strings.TrimSpace(override.PatchName) != "" {
		merged.PatchName = strings.TrimSpace(override.PatchName)
	}
	meta.Options = merged
	meta.Target = merged.Target
	meta.Question = merged.Question
	return nil
}

func (s *Server) handleMetisTaskRetry(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.metisJob(w, r, orgID)
	if !ok {
		return
	}
	var override metisRunOverride
	if _, err := decodeOptionalMetisBody(r, &override); err != nil {
		writeErr(w, r, http.StatusBadRequest, "invalid_json", "request body is not valid JSON", "")
		return
	}
	s.metisRetryTask(w, r, orgID, job, &override)
}

func (s *Server) metisRetryTask(w http.ResponseWriter, r *http.Request, orgID string, job *store.MetisJob, override *metisRunOverride) {
	client := s.metis()
	if client == nil {
		writeErr(w, r, http.StatusServiceUnavailable, "metis_not_configured", "Metis is not configured", "")
		return
	}
	if client.IsRunning(job.TaskID) {
		writeErr(w, r, http.StatusConflict, "task_running", "Metis task is already running", "")
		return
	}
	if job.Workspace == "" {
		writeErr(w, r, http.StatusBadRequest, "metis_workspace_unavailable", "Metis workspace is unavailable", "")
		return
	}
	meta := s.metisWorkspaceMeta(job)
	if err := applyMetisOverride(meta, override); err != nil {
		writeErr(w, r, http.StatusBadRequest, "invalid_command", err.Error(), "")
		return
	}
	command, err := metis.NormalizeCommand(metisFirstNonEmpty(meta.Command, "review_code"))
	if err != nil {
		writeErr(w, r, http.StatusBadRequest, "invalid_command", err.Error(), "")
		return
	}
	meta.Command = command
	if override != nil && strings.TrimSpace(override.CustomPromptContent) != "" && strings.TrimSpace(override.CustomPrompt) == "" && meta.Options.CustomPrompt == "prompts/custom.md" {
		meta.Options.CustomPrompt = ""
	}
	s.applyMetisNoiseFilter(command, meta.RepoPath, meta.Goal, &meta.Options)
	runReq := metis.RunRequest{
		TaskID: job.TaskID, OrgID: orgID, Workspace: job.Workspace, RepoPath: meta.RepoPath,
		Command: command, Target: meta.Target, Question: meta.Question,
		Options: meta.Options, TimeoutSeconds: meta.TimeoutSeconds,
	}
	if !s.startMetisRun(w, r, orgID, job, runReq) {
		return
	}
	if savedMeta, loadErr := metis.LoadMeta(job.Workspace); loadErr == nil && savedMeta != nil {
		meta = savedMeta
	}
	_ = s.store.UpdateMetisJobLaunch(r.Context(), orgID, job.TaskID, job.Workspace, meta.Name, meta.Repository, meta.Goal, command, metisOptionsMap(meta.Options))
	refreshed, err := s.store.GetMetisJob(r.Context(), orgID, job.TaskID)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"job": refreshed, "task": refreshed}})
}

func (s *Server) handleMetisTaskSync(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.metisJob(w, r, orgID)
	if !ok {
		return
	}
	s.metisSyncTask(w, r, orgID, job)
}

func (s *Server) metisSyncTask(w http.ResponseWriter, r *http.Request, orgID string, job *store.MetisJob) {
	client := s.metis()
	if client == nil {
		writeErr(w, r, http.StatusServiceUnavailable, "metis_not_configured", "Metis is not configured", "")
		return
	}
	if job.Workspace == "" {
		writeErr(w, r, http.StatusBadRequest, "metis_workspace_unavailable", "Metis workspace is unavailable", "")
		return
	}
	details, err := client.Inspect(job.Workspace, job.TaskID)
	if err != nil {
		writeErr(w, r, http.StatusBadRequest, "metis_inspect_failed", client.Redact(err.Error()), "")
		return
	}
	counts, err := s.syncMetisDetailsStore(r.Context(), orgID, job.ScopeID, job.TaskID, details, job.Options)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	latest := job
	if current, getErr := s.store.GetMetisJob(r.Context(), orgID, job.TaskID); getErr == nil && current != nil {
		latest = current
	}
	summary := latest.ResultSummary
	if summary == nil {
		summary = map[string]any{}
	}
	summary["synced"] = counts
	summary["findings"] = len(details.Findings)
	summary["assets"] = len(details.Assets)
	summary["reports"] = len(details.Reports)
	summary["exports"] = len(details.Exports)
	summary["artifacts"] = len(details.Artifacts)
	summary["events"] = len(details.Events)
	summary["usage"] = details.Usage
	if err := s.store.UpdateMetisJobStatus(r.Context(), orgID, job.TaskID, latest.Status, latest.Phase, latest.LastError, summary); err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	refreshed, err := s.store.GetMetisJob(r.Context(), orgID, job.TaskID)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	s.recordMetisTrace(r.Context(), orgID, refreshed, details)
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{
		"job": refreshed, "task": refreshed, "counts": counts,
		"findings": len(details.Findings), "assets": len(details.Assets),
		"events": len(details.Events), "artifacts": len(details.Artifacts),
	}})
}

func filterMetisFindings(findings []metis.Finding, severity, status, query string, limit, offset int) ([]metis.Finding, int) {
	severity = strings.ToLower(strings.TrimSpace(severity))
	status = strings.ToLower(strings.TrimSpace(status))
	query = strings.ToLower(strings.TrimSpace(query))
	filtered := make([]metis.Finding, 0, len(findings))
	for _, finding := range findings {
		if severity != "" && strings.ToLower(finding.Severity) != severity {
			continue
		}
		if status != "" && strings.ToLower(finding.Status) != status {
			continue
		}
		if query != "" {
			haystack := strings.ToLower(strings.Join([]string{
				finding.Title, finding.Name, finding.VulnClass, finding.CWE,
				finding.Summary, finding.Evidence, finding.FilePath,
			}, "\n"))
			if !strings.Contains(haystack, query) {
				continue
			}
		}
		filtered = append(filtered, finding)
	}
	total := len(filtered)
	if offset < 0 {
		offset = 0
	}
	if offset > total {
		offset = total
	}
	filtered = filtered[offset:]
	if limit > 0 && limit < len(filtered) {
		filtered = filtered[:limit]
	}
	return filtered, total
}

func filterMetisAssets(assets []metis.Asset, typ string, limit, offset int) ([]metis.Asset, int) {
	typ = strings.TrimSpace(typ)
	filtered := make([]metis.Asset, 0, len(assets))
	for _, asset := range assets {
		if typ != "" && !strings.EqualFold(asset.Type, typ) {
			continue
		}
		filtered = append(filtered, asset)
	}
	total := len(filtered)
	if offset < 0 {
		offset = 0
	}
	if offset > total {
		offset = total
	}
	filtered = filtered[offset:]
	if limit > 0 && limit < len(filtered) {
		filtered = filtered[:limit]
	}
	return filtered, total
}

func (s *Server) handleMetisTaskFindings(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.metisJob(w, r, orgID)
	if !ok {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	severity := r.URL.Query().Get("severity")
	status := r.URL.Query().Get("status")
	query := r.URL.Query().Get("q")
	client := s.metis()
	details := s.inspectMetisCached(client, job)
	if details == nil {
		details = s.metisStoredDetails(r.Context(), orgID, job)
	}
	items, total := filterMetisFindings(details.Findings, severity, status, query, limit, offset)
	writeJSON(w, http.StatusOK, map[string]any{"data": items, "total": total})
}

func (s *Server) handleMetisTaskAssets(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.metisJob(w, r, orgID)
	if !ok {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	typ := r.URL.Query().Get("type")
	client := s.metis()
	details := s.inspectMetisCached(client, job)
	if details == nil {
		details = s.metisStoredDetails(r.Context(), orgID, job)
	}
	items, total := filterMetisAssets(details.Assets, typ, limit, offset)
	writeJSON(w, http.StatusOK, map[string]any{"data": items, "total": total})
}
