package api

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/orbitscale-oss/orbitscale/internal/deepaudit"
	"github.com/orbitscale-oss/orbitscale/internal/safehttp"
	"github.com/orbitscale-oss/orbitscale/internal/store"
	"github.com/orbitscale-oss/orbitscale/internal/traces"
)

// deepauditRuntime holds the optional server-side DeepAudit client/syncer.
// Keeping this in a server-keyed registry lets the integration compile and run
// without modifying the shared Server struct. Shared wiring only needs to call
// s.SetDeepaudit(...) and s.registerDeepauditRoutes().
type deepauditRuntime struct {
	client *deepaudit.Client
	syncer *deepaudit.Syncer
}

// SetDeepaudit wires the upstream DeepAudit client and optional background
// importer into this API server.
func (s *Server) SetDeepaudit(client *deepaudit.Client, syncers ...*deepaudit.Syncer) {
	if s == nil {
		return
	}
	rt := &deepauditRuntime{client: client}
	if len(syncers) > 0 {
		rt.syncer = syncers[0]
	}
	if rt.syncer == nil && client != nil && s.store != nil {
		rt.syncer = &deepaudit.Syncer{Client: client, Store: s.store, Log: s.log}
	}
	if rt.syncer != nil && s.store != nil {
		rt.syncer.OnSynced = func(ctx context.Context, orgID string, job store.DeepauditJob) {
			s.recordDeepauditTrace(ctx, orgID, job.TaskID)
		}
	}
	s.mu.Lock()
	s.deepauditRTField = rt
	s.mu.Unlock()
}

func (s *Server) deepauditRT() *deepauditRuntime {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.deepauditRTField
}

func (s *Server) deepauditClient() *deepaudit.Client {
	if rt := s.deepauditRT(); rt != nil {
		return rt.client
	}
	return nil
}

// registerDeepauditRoutes registers the full DeepAudit framework surface.
// Shared wiring only needs one call to this helper from Server.routes().
func (s *Server) registerDeepauditRoutes() {
	if s == nil || s.mux == nil {
		return
	}
	already := false
	s.deepauditOnce.Do(func() { already = true })
	if !already {
		return
	}
	base := "/v1/frameworks/deepaudit"
	handle := func(method, suffix, scope string, h http.HandlerFunc) {
		s.mux.Handle(method+" "+base+suffix, s.authSession(scope, h))
	}

	handle("GET", "/status", store.ScopeSearch, s.handleDeepauditStatus)
	handle("GET", "/options", store.ScopeSearch, s.handleDeepauditOptions)

	// Repositories (DeepAudit projects plus local RepoRoot imports).
	handle("GET", "/repositories", store.ScopeSearch, s.handleDeepauditRepositories)
	handle("POST", "/repositories", store.ScopeScan, s.handleDeepauditCreateRepository)
	handle("POST", "/repositories/upload", store.ScopeScan, s.handleDeepauditUploadRepository)
	handle("GET", "/repositories/local", store.ScopeSearch, s.handleDeepauditLocalRepositories)
	handle("GET", "/repositories/{id}", store.ScopeSearch, s.handleDeepauditRepository)
	handle("PATCH", "/repositories/{id}", store.ScopeScan, s.handleDeepauditRepository)
	handle("PUT", "/repositories/{id}", store.ScopeScan, s.handleDeepauditRepository)
	handle("DELETE", "/repositories/{id}", store.ScopeScan, s.handleDeepauditRepository)
	handle("GET", "/repositories/{id}/files", store.ScopeSearch, s.handleDeepauditRepositoryAction)
	handle("GET", "/repositories/{id}/branches", store.ScopeSearch, s.handleDeepauditRepositoryAction)
	handle("GET", "/repositories/{id}/zip", store.ScopeSearch, s.handleDeepauditRepositoryAction)
	handle("POST", "/repositories/{id}/zip", store.ScopeScan, s.handleDeepauditRepositoryAction)
	handle("DELETE", "/repositories/{id}/zip", store.ScopeScan, s.handleDeepauditRepositoryAction)
	handle("POST", "/repositories/{id}/scan", store.ScopeScan, s.handleDeepauditRepositoryAction)

	// Agent tasks and full task lifecycle/control/streaming.
	handle("GET", "/tasks", store.ScopeSearch, s.handleDeepauditTasks)
	handle("POST", "/tasks", store.ScopeScan, s.handleCreateDeepauditTask)
	handle("GET", "/tasks/{id}", store.ScopeSearch, s.handleDeepauditTaskDetail)
	handle("GET", "/tasks/{id}/detail", store.ScopeSearch, s.handleDeepauditTaskDetail)
	handle("DELETE", "/tasks/{id}", store.ScopeScan, s.handleDeleteDeepauditTask)
	handle("POST", "/tasks/{id}/control", store.ScopeScan, s.handleDeepauditTaskControl)
	handle("POST", "/tasks/{id}/start", store.ScopeScan, s.handleDeepauditTaskControl)
	handle("POST", "/tasks/{id}/cancel", store.ScopeScan, s.handleDeepauditTaskControl)
	handle("POST", "/tasks/{id}/stop", store.ScopeScan, s.handleDeepauditTaskControl)
	handle("POST", "/tasks/{id}/resume", store.ScopeScan, s.handleDeepauditTaskControl)
	handle("POST", "/tasks/{id}/retry", store.ScopeScan, s.handleDeepauditTaskControl)
	handle("POST", "/tasks/{id}/sync", store.ScopeScan, s.handleSyncDeepauditTask)
	handle("GET", "/tasks/{id}/events", store.ScopeSearch, s.handleDeepauditTaskEvents)
	handle("GET", "/tasks/{id}/events/list", store.ScopeSearch, s.handleDeepauditTaskEvents)
	handle("GET", "/tasks/{id}/events/export", store.ScopeSearch, s.handleDeepauditTaskEventsExport)
	handle("GET", "/tasks/{id}/stream", store.ScopeSearch, s.handleDeepauditTaskStream)
	handle("GET", "/tasks/{id}/findings", store.ScopeSearch, s.handleDeepauditTaskFindings)
	handle("GET", "/tasks/{id}/findings/{findingId}", store.ScopeSearch, s.handleDeepauditTaskFinding)
	handle("PATCH", "/tasks/{id}/findings/{findingId}", store.ScopeScan, s.handleDeepauditTaskFinding)
	handle("GET", "/tasks/{id}/assets", store.ScopeSearch, s.handleDeepauditTaskAssets)
	handle("GET", "/tasks/{id}/usage", store.ScopeSearch, s.handleDeepauditTaskUsage)

	// Organization-level views.
	handle("GET", "/assets", store.ScopeSearch, s.handleDeepauditAssets)
	handle("GET", "/findings", store.ScopeSearch, s.handleDeepauditFindings)
	handle("GET", "/usage", store.ScopeSearch, s.handleDeepauditUsage)
}

// --- Common helpers ---

func decodeDeepauditMap(r *http.Request) (map[string]any, error) {
	if r.Body == nil {
		return map[string]any{}, nil
	}
	defer r.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxFrameworkJSONBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxFrameworkJSONBytes {
		return nil, errors.New("request body exceeds 2 MiB")
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return map[string]any{}, nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var out map[string]any
	if err := dec.Decode(&out); err != nil {
		return nil, err
	}
	if out == nil {
		out = map[string]any{}
	}
	return out, nil
}

func deepauditFirst(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}
func deepauditTrim(v any) string {
	switch t := v.(type) {
	case string:
		return strings.TrimSpace(t)
	case json.Number:
		return t.String()
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	case nil:
		return ""
	default:
		return fmt.Sprintf("%v", t)
	}
}

func deepauditMapValue(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return map[string]any{}
}

func writeDeepauditJSON(s *Server, w http.ResponseWriter, status int, value any) {
	writeJSON(w, status, map[string]any{"data": s.publicDeepauditValue(value)})
}

func (s *Server) publicDeepauditValue(value any) any {
	client := s.deepauditClient()
	if client == nil {
		return value
	}
	return client.RedactValue(value)
}

func (s *Server) deepauditError(err error) string {
	client := s.deepauditClient()
	if client == nil {
		return "DeepAudit is not configured"
	}
	return client.PublicError(err)
}

func (s *Server) deepauditConfigured(w http.ResponseWriter, r *http.Request) (*deepaudit.Client, bool) {
	client := s.deepauditClient()
	if client != nil && client.Configured() {
		return client, true
	}
	writeErr(w, r, http.StatusServiceUnavailable, "deepaudit_not_configured",
		"DeepAudit is not configured on this Orbitscale instance",
		"configure ORBITSCALE_DEEPAUDIT_URL and credentials, then restart the API server")
	return nil, false
}

func validateDeepauditScopeFilter(w http.ResponseWriter, r *http.Request, scopeID string) bool {
	if strings.TrimSpace(scopeID) == "" {
		return true
	}
	if _, err := uuid.Parse(scopeID); err != nil {
		writeErr(w, r, http.StatusBadRequest, "invalid_scope_id", "scope_id must be a UUID", "")
		return false
	}
	return true
}

func (s *Server) requireDeepauditScope(w http.ResponseWriter, r *http.Request, orgID, scopeID string, ready bool) (*store.CheckupScope, bool) {
	scopeID = strings.TrimSpace(scopeID)
	if scopeID == "" {
		writeErr(w, r, http.StatusBadRequest, "scope_required", "scope_id is required", "select a verified scope")
		return nil, false
	}
	if !validateDeepauditScopeFilter(w, r, scopeID) {
		return nil, false
	}
	scope, err := s.store.GetCheckupScope(r.Context(), orgID, scopeID)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return nil, false
	}
	if ready {
		if reason := scope.ValidationBlockReason(); reason != "" {
			writeErr(w, r, http.StatusForbidden, "scope_not_ready", reason,
				"verify control of the scope before starting DeepAudit work")
			return nil, false
		}
		blocked, reason, err := s.store.ExposureBlocked(r.Context(), orgID)
		if err != nil {
			writeStoreErr(w, r, s.log, err)
			return nil, false
		}
		if blocked {
			writeErr(w, r, http.StatusLocked, "kill_switch", reason,
				"disable the exposure kill switch before starting DeepAudit work")
			return nil, false
		}
	}
	return scope, true
}

func (s *Server) deepauditJob(w http.ResponseWriter, r *http.Request, orgID string) (*store.DeepauditJob, bool) {
	taskID := strings.TrimSpace(r.PathValue("id"))
	if taskID == "" {
		taskID = strings.TrimSpace(r.PathValue("taskId"))
	}
	job, err := s.store.GetDeepauditJob(r.Context(), orgID, taskID)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return nil, false
	}
	return job, true
}

func (s *Server) deepauditRepository(w http.ResponseWriter, r *http.Request, orgID string) (*store.DeepauditRepository, bool) {
	id := strings.TrimSpace(r.PathValue("id"))
	repo, err := s.store.GetDeepauditRepository(r.Context(), orgID, id)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return nil, false
	}
	return repo, true
}

// deepauditItems unwraps common list envelopes returned by the upstream API.
func deepauditItems(v any) []any {
	switch typed := v.(type) {
	case []any:
		return typed
	case map[string]any:
		for _, key := range []string{"findings", "items", "events", "files", "data", "results", "repositories"} {
			nested, ok := typed[key]
			if !ok {
				continue
			}
			switch nested.(type) {
			case []any, map[string]any:
				return deepauditItems(nested)
			}
		}
	}
	return []any{}
}

func (s *Server) syncDeepauditJob(ctx context.Context, orgID string, job store.DeepauditJob) (*deepaudit.SyncResult, error) {
	client := s.deepauditClient()
	if client == nil || !client.Configured() {
		return nil, errors.New("DeepAudit is not configured")
	}
	rt := s.deepauditRT()
	syncer := &deepaudit.Syncer{Client: client, Store: s.store, Log: s.log}
	if rt != nil && rt.syncer != nil {
		syncer = rt.syncer
	}
	return syncer.SyncJob(ctx, orgID, job)
}

// --- Status / options ---

func (s *Server) handleDeepauditStatus(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	client := s.deepauditClient()
	data := map[string]any{
		"configured":           client != nil && client.Configured(),
		"reachable":            false,
		"error":                "",
		"model":                deepaudit.DefaultModel,
		"llm_base_url":         deepaudit.DefaultLLMBaseURL,
		"no_artificial_limits": true,
	}
	if blocked, reason, err := s.store.ExposureBlocked(r.Context(), orgID); err == nil {
		data["kill_switch"] = blocked
		if blocked {
			data["blocked_reason"] = reason
		}
	}
	if client != nil {
		cfg := client.Config()
		data["model"] = cfg.Model
		data["llm_base_url"] = cfg.LLMBaseURL
		if client.Configured() {
			_, err := s.fwPerf.healthCheck(r.Context(), "deepaudit:"+strings.TrimSpace(cfg.BaseURL), 8*time.Second, func(ctx context.Context) (any, error) {
				return nil, client.Health(ctx)
			})
			if err != nil {
				data["error"] = client.PublicError(err)
			} else {
				data["reachable"] = true
			}
		}
	}
	writeDeepauditJSON(s, w, http.StatusOK, data)
}

func (s *Server) handleDeepauditOptions(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	client := s.deepauditClient()
	model := deepaudit.DefaultModel
	llmBaseURL := deepaudit.DefaultLLMBaseURL
	if client != nil {
		model = client.Config().Model
		llmBaseURL = client.Config().LLMBaseURL
	}
	repos, _ := s.store.ListDeepauditRepositories(r.Context(), orgID, "")
	repoItems := make([]map[string]any, 0, len(repos))
	for _, repo := range repos {
		repoItems = append(repoItems, map[string]any{
			"id": repo.ProjectID, "project_id": repo.ProjectID, "name": repo.Name,
			"source_type": repo.SourceType, "repository_url": repo.RepositoryURL,
			"default_branch": repo.DefaultBranch, "scope_id": repo.ScopeID,
			"description": repo.Description, "local": false,
		})
	}
	localItems := []deepaudit.LocalRepository{}
	if client != nil {
		localItems = client.LocalRepositoriesForOrg(orgID)
	}
	for _, item := range localItems {
		name := strings.TrimSpace(item.Name)
		if name == "" {
			continue
		}
		ref := "local:" + name
		repoItems = append(repoItems, map[string]any{
			"id": ref, "project_id": ref, "name": name, "source_type": "local",
			"repository_url": "", "default_branch": "main", "scope_id": "",
			"description": "Local repository under the configured repository root",
			"local":       true,
		})
	}
	data := map[string]any{
		"engine_modes":        []string{"standard", "deep_joern", "deep_codeql"},
		"audit_profiles":      []string{"quick", "standard", "deep"},
		"verification_levels": []string{"sandbox", "analysis_only", "generate_poc", "static"},
		"target_vulnerabilities_suggested": []string{
			"sql_injection", "xss", "ssrf", "path_traversal", "command_injection",
			"deserialization", "auth_bypass", "idor", "file_upload", "xxe", "csrf",
			"open_redirect", "hardcoded_secret", "insecure_crypto", "race_condition",
			"business_logic", "template_injection", "ldap_injection", "nosql_injection",
		},
		"defaults": map[string]any{
			"engine_mode": "standard", "audit_profile": "deep", "max_concurrency": 6,
			"verification_level": "sandbox", "max_iterations": 50,
			"timeout_seconds": 0, "token_budget": nil,
		},
		"models": []map[string]any{{
			"id": model, "label": model, "provider": "openai_compatible",
			"base_url": llmBaseURL, "approved": true,
		}},
		"model":                      model,
		"llm_base_url":               llmBaseURL,
		"repositories":               repoItems,
		"local_repositories":         localItems,
		"repository_source_types":    []string{"repository", "zip", "local"},
		"no_artificial_limits":       true,
		"timeout_optional":           true,
		"timeout_unlimited":          true,
		"token_budget_optional":      true,
		"token_budget_unlimited":     true,
		"max_concurrency_unbounded":  true,
		"max_iterations_unbounded":   true,
		"workspace_upload_unlimited": true,
	}
	writeDeepauditJSON(s, w, http.StatusOK, data)
}

func normalizeDeepauditRepositoryBody(body map[string]any) map[string]any {
	if deepauditTrim(body["repository_url"]) == "" {
		if v := deepauditTrim(body["url"]); v != "" {
			body["repository_url"] = v
		}
	}
	if deepauditTrim(body["default_branch"]) == "" {
		if v := deepauditTrim(body["branch"]); v != "" {
			body["default_branch"] = v
		}
	}
	return body
}

func (s *Server) handleDeepauditRepositories(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	scopeID := strings.TrimSpace(r.URL.Query().Get("scope_id"))
	if !validateDeepauditScopeFilter(w, r, scopeID) {
		return
	}
	rows, err := s.store.ListDeepauditRepositories(r.Context(), orgID, scopeID)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	items := make([]map[string]any, 0, len(rows))
	for _, repo := range rows {
		items = append(items, map[string]any{
			"id": repo.ID, "project_id": repo.ProjectID, "name": repo.Name,
			"scope_id": repo.ScopeID, "repository_url": repo.RepositoryURL,
			"source_type": repo.SourceType, "default_branch": repo.DefaultBranch,
			"description": repo.Description, "data": repo.Data,
			"created_at": repo.CreatedAt, "updated_at": repo.UpdatedAt, "local": false,
		})
	}
	if client := s.deepauditClient(); client != nil {
		for _, local := range client.LocalRepositoriesForOrg(orgID) {
			items = append(items, map[string]any{
				"id": local.ID, "project_id": "", "name": local.Name, "local": true,
				"source_type": "local", "repository_url": "", "default_branch": "main",
				"updated_at": local.UpdatedAt, "has_git": local.HasGit,
			})
		}
	}
	writeDeepauditJSON(s, w, http.StatusOK, map[string]any{"repositories": items, "items": items, "total": len(items)})
}

func (s *Server) handleDeepauditLocalRepositories(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	client := s.deepauditClient()
	local := []deepaudit.LocalRepository{}
	if client != nil {
		local = client.LocalRepositoriesForOrg(orgID)
	}
	writeDeepauditJSON(s, w, http.StatusOK, local)
}

func deepauditRepositoryFromProject(project map[string]any, fallback store.DeepauditRepository) store.DeepauditRepository {
	repo := fallback
	if id := deepauditTrim(project["id"]); id != "" {
		repo.ProjectID = id
	}
	if v := deepauditTrim(project["name"]); v != "" {
		repo.Name = v
	}
	if v := deepauditTrim(project["repository_url"]); v != "" {
		repo.RepositoryURL = v
	}
	if v := deepauditTrim(project["source_type"]); v != "" {
		repo.SourceType = v
	}
	if v := deepauditTrim(project["default_branch"]); v != "" {
		repo.DefaultBranch = v
	}
	if v := deepauditTrim(project["description"]); v != "" {
		repo.Description = v
	}
	repo.Data = project
	return repo
}

func (s *Server) importDeepauditLocalRepository(ctx context.Context, orgID, scopeID, name string, metadata map[string]any) (*store.DeepauditRepository, error) {
	client := s.deepauditClient()
	if client == nil || !client.Configured() {
		return nil, errors.New("DeepAudit is not configured")
	}
	archivePath, cleanup, err := client.ArchiveLocalRepository(ctx, orgID, name)
	if err != nil {
		return nil, err
	}
	defer cleanup()
	displayName := strings.TrimSpace(name)
	if v := deepauditTrim(metadata["name"]); v != "" {
		displayName = v
	}
	payload := map[string]any{
		"name": displayName, "source_type": "zip", "repository_type": "other",
		"description":    deepauditTrim(metadata["description"]),
		"default_branch": deepauditFirst(deepauditTrim(metadata["default_branch"]), "main"),
	}
	projectRaw, err := client.CreateProject(ctx, payload)
	if err != nil {
		return nil, err
	}
	project := deepauditMapValue(projectRaw)
	projectID := deepauditTrim(project["id"])
	if projectID == "" {
		return nil, errors.New("DeepAudit project creation did not return an id")
	}
	file, err := os.Open(archivePath) // #nosec G703 -- archivePath is created by ArchiveLocalRepository inside the workspace
	if err != nil {
		return nil, err
	}
	defer file.Close()
	resp, err := client.UploadProjectZip(ctx, projectID, name+".zip", file)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, &deepaudit.APIError{Status: resp.StatusCode, Message: strings.TrimSpace(string(raw))}
	}
	repo := store.DeepauditRepository{
		ProjectID: projectID, Name: displayName, SourceType: "zip",
		DefaultBranch: deepauditFirst(deepauditTrim(metadata["default_branch"]), "main"),
		Description:   deepauditTrim(metadata["description"]), Data: project,
	}
	return s.store.UpsertDeepauditRepository(ctx, orgID, scopeID, repo)
}

func (s *Server) handleDeepauditCreateRepository(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	client, ok := s.deepauditConfigured(w, r)
	if !ok {
		return
	}
	body, err := decodeDeepauditMap(r)
	if err != nil {
		writeErr(w, r, http.StatusBadRequest, "invalid_json", "request body must be valid JSON", "")
		return
	}
	body = normalizeDeepauditRepositoryBody(body)
	scopeID := deepauditFirst(deepauditTrim(body["scope_id"]), strings.TrimSpace(r.URL.Query().Get("scope_id")))
	if _, ok := s.requireDeepauditScope(w, r, orgID, scopeID, true); !ok {
		return
	}
	localName := deepauditFirst(deepauditTrim(body["local_repository"]), deepauditTrim(body["local_path"]), deepauditTrim(body["repository"]))
	if strings.HasPrefix(localName, "local:") || deepauditTrim(body["local_repository"]) != "" || deepauditTrim(body["local_path"]) != "" {
		repo, err := s.importDeepauditLocalRepository(r.Context(), orgID, scopeID, strings.TrimPrefix(localName, "local:"), body)
		if err != nil {
			writeErr(w, r, http.StatusBadGateway, "deepaudit_repository_import_failed", s.deepauditError(err), "")
			return
		}
		writeDeepauditJSON(s, w, http.StatusCreated, reposResponseFromStore(repo))
		return
	}
	payload := map[string]any{}
	for k, v := range body {
		switch k {
		case "scope_id", "local_repository", "local_path", "url", "branch":
			continue
		default:
			payload[k] = v
		}
	}
	if deepauditTrim(payload["name"]) == "" {
		writeErr(w, r, http.StatusBadRequest, "name_required", "repository name is required", "")
		return
	}
	if deepauditTrim(payload["source_type"]) == "" {
		payload["source_type"] = "repository"
	}
	if repoURL := deepauditTrim(payload["repository_url"]); repoURL != "" {
		if err := safehttp.NewPolicy(safehttp.Options{AllowPrivate: s.cfg.AllowPrivateOutbound}).ValidateURL(repoURL); err != nil {
			writeErr(w, r, http.StatusBadRequest, "invalid_repository_url", err.Error(), "use a public http(s) repository URL without embedded credentials")
			return
		}
	}
	projectRaw, err := client.CreateProject(r.Context(), payload)
	if err != nil {
		writeErr(w, r, http.StatusBadGateway, "deepaudit_repository_create_failed", s.deepauditError(err), "")
		return
	}
	project := deepauditMapValue(projectRaw)
	projectID := deepauditTrim(project["id"])
	if projectID == "" {
		writeErr(w, r, http.StatusBadGateway, "deepaudit_repository_create_failed", "upstream did not return a project id", "")
		return
	}
	repo, err := s.store.UpsertDeepauditRepository(r.Context(), orgID, scopeID, deepauditRepositoryFromProject(project, store.DeepauditRepository{
		ProjectID: projectID, Name: deepauditTrim(payload["name"]),
		RepositoryURL: deepauditTrim(payload["repository_url"]),
		SourceType:    deepauditFirst(deepauditTrim(payload["source_type"]), "repository"),
		DefaultBranch: deepauditFirst(deepauditTrim(payload["default_branch"]), "main"),
		Description:   deepauditTrim(payload["description"]), Data: project,
	}))
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	writeDeepauditJSON(s, w, http.StatusCreated, reposResponseFromStore(repo))
}

func reposResponseFromStore(repo *store.DeepauditRepository) map[string]any {
	return map[string]any{
		"repository": repo, "project_id": repo.ProjectID, "id": repo.ProjectID,
		"name": repo.Name, "source_type": repo.SourceType,
	}
}

func (s *Server) handleDeepauditUploadRepository(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	client, ok := s.deepauditConfigured(w, r)
	if !ok {
		return
	}
	// No artificial body cap: net/http streams multipart to memory or temp files.
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		writeErr(w, r, http.StatusBadRequest, "invalid_multipart", "request must be multipart/form-data", "")
		return
	}
	scopeID := strings.TrimSpace(r.FormValue("scope_id"))
	if _, ok := s.requireDeepauditScope(w, r, orgID, scopeID, true); !ok {
		return
	}
	file, header, err := r.FormFile("file")
	if err != nil {
		writeErr(w, r, http.StatusBadRequest, "file_required", "a zip file field named file is required", "")
		return
	}
	defer file.Close()
	projectID := strings.TrimSpace(r.FormValue("project_id"))
	if projectID == "" {
		projectID = strings.TrimSpace(r.FormValue("repository_id"))
	}
	var repo *store.DeepauditRepository
	if projectID != "" {
		repo, err = s.store.GetDeepauditRepository(r.Context(), orgID, projectID)
		if err != nil {
			writeStoreErr(w, r, s.log, err)
			return
		}
	} else {
		name := strings.TrimSpace(r.FormValue("name"))
		if name == "" {
			name = strings.TrimSuffix(header.Filename, path.Ext(header.Filename))
		}
		payload := map[string]any{
			"name": name, "source_type": "zip",
			"description":    strings.TrimSpace(r.FormValue("description")),
			"default_branch": deepauditFirst(strings.TrimSpace(r.FormValue("default_branch")), "main"),
		}
		projectRaw, createErr := client.CreateProject(r.Context(), payload)
		if createErr != nil {
			writeErr(w, r, http.StatusBadGateway, "deepaudit_project_create_failed", s.deepauditError(createErr), "")
			return
		}
		project := deepauditMapValue(projectRaw)
		projectID = deepauditTrim(project["id"])
		if projectID == "" {
			writeErr(w, r, http.StatusBadGateway, "deepaudit_project_create_failed", "upstream did not return a project id", "")
			return
		}
		repo, err = s.store.UpsertDeepauditRepository(r.Context(), orgID, scopeID, deepauditRepositoryFromProject(project, store.DeepauditRepository{
			ProjectID: projectID, Name: name, SourceType: "zip", DefaultBranch: "main",
		}))
		if err != nil {
			writeStoreErr(w, r, s.log, err)
			return
		}
	}
	resp, err := client.UploadProjectZip(r.Context(), repo.ProjectID, header.Filename, file)
	if err != nil {
		writeErr(w, r, http.StatusBadGateway, "deepaudit_upload_failed", s.deepauditError(err), "")
		return
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		writeErr(w, r, http.StatusBadGateway, "deepaudit_upload_failed", redactDeepauditRawString(s, raw), "")
		return
	}
	var upload any
	_ = json.Unmarshal(raw, &upload)
	writeDeepauditJSON(s, w, http.StatusCreated, map[string]any{
		"repository": repo, "project_id": repo.ProjectID, "upload": upload,
	})
}

func (s *Server) handleDeepauditRepository(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	client, ok := s.deepauditConfigured(w, r)
	if !ok {
		return
	}
	repo, ok := s.deepauditRepository(w, r, orgID)
	if !ok {
		return
	}
	switch r.Method {
	case http.MethodGet:
		project, err := client.GetProject(r.Context(), repo.ProjectID)
		if err != nil {
			writeErr(w, r, http.StatusBadGateway, "deepaudit_repository_failed", s.deepauditError(err), "")
			return
		}
		writeDeepauditJSON(s, w, http.StatusOK, map[string]any{"repository": repo, "project": project})
	case http.MethodPatch, http.MethodPut:
		body, err := decodeDeepauditMap(r)
		if err != nil {
			writeErr(w, r, http.StatusBadRequest, "invalid_json", "request body must be valid JSON", "")
			return
		}
		body = normalizeDeepauditRepositoryBody(body)
		delete(body, "url")
		delete(body, "branch")
		project, err := client.UpdateProject(r.Context(), repo.ProjectID, body)
		if err != nil {
			writeErr(w, r, http.StatusBadGateway, "deepaudit_repository_update_failed", s.deepauditError(err), "")
			return
		}
		updated, _ := s.store.UpsertDeepauditRepository(r.Context(), orgID, repo.ScopeID, deepauditRepositoryFromProject(deepauditMapValue(project), *repo))
		if updated == nil {
			updated = repo
		}
		writeDeepauditJSON(s, w, http.StatusOK, map[string]any{"repository": updated, "project": project})
	case http.MethodDelete:
		permanent := strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("permanent")), "1") ||
			strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("permanent")), "true")
		var result any
		var err error
		if permanent {
			result, err = client.PermanentlyDeleteProject(r.Context(), repo.ProjectID)
		} else {
			result, err = client.DeleteProject(r.Context(), repo.ProjectID)
		}
		if err != nil {
			writeErr(w, r, http.StatusBadGateway, "deepaudit_repository_delete_failed", s.deepauditError(err), "")
			return
		}
		if permanent {
			_ = s.store.DeleteDeepauditRepository(r.Context(), orgID, repo.ProjectID)
		} else {
			_ = s.store.TouchDeepauditRepository(r.Context(), orgID, repo.ProjectID, map[string]any{"deleted": true})
		}
		writeDeepauditJSON(s, w, http.StatusOK, map[string]any{"deleted": true, "permanent": permanent, "result": result})
	default:
		writeErr(w, r, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed", "")
	}
}

func (s *Server) handleDeepauditRepositoryAction(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	client, ok := s.deepauditConfigured(w, r)
	if !ok {
		return
	}
	repo, ok := s.deepauditRepository(w, r, orgID)
	if !ok {
		return
	}
	query := r.URL.Query()
	switch {
	case strings.HasSuffix(r.URL.Path, "/files"):
		result, err := client.ProjectFiles(r.Context(), repo.ProjectID, query)
		if err != nil {
			writeErr(w, r, http.StatusBadGateway, "deepaudit_files_failed", s.deepauditError(err), "")
			return
		}
		writeDeepauditJSON(s, w, http.StatusOK, result)
	case strings.HasSuffix(r.URL.Path, "/branches"):
		result, err := client.ProjectBranches(r.Context(), repo.ProjectID)
		if err != nil {
			writeErr(w, r, http.StatusBadGateway, "deepaudit_branches_failed", s.deepauditError(err), "")
			return
		}
		writeDeepauditJSON(s, w, http.StatusOK, result)
	case strings.HasSuffix(r.URL.Path, "/zip") && r.Method == http.MethodGet:
		result, err := client.GetProjectZip(r.Context(), repo.ProjectID)
		if err != nil {
			writeErr(w, r, http.StatusBadGateway, "deepaudit_zip_info_failed", s.deepauditError(err), "")
			return
		}
		writeDeepauditJSON(s, w, http.StatusOK, result)
	case strings.HasSuffix(r.URL.Path, "/zip") && r.Method == http.MethodPost:
		if err := r.ParseMultipartForm(32 << 20); err != nil {
			writeErr(w, r, http.StatusBadRequest, "invalid_multipart", "request must be multipart/form-data", "")
			return
		}
		file, header, err := r.FormFile("file")
		if err != nil {
			writeErr(w, r, http.StatusBadRequest, "file_required", "a zip file field named file is required", "")
			return
		}
		defer file.Close()
		resp, err := client.UploadProjectZip(r.Context(), repo.ProjectID, header.Filename, file)
		if err != nil {
			writeErr(w, r, http.StatusBadGateway, "deepaudit_upload_failed", s.deepauditError(err), "")
			return
		}
		s.writeDeepauditUpstreamRaw(w, r, resp)
	case strings.HasSuffix(r.URL.Path, "/zip") && r.Method == http.MethodDelete:
		result, err := client.DeleteProjectZip(r.Context(), repo.ProjectID)
		if err != nil {
			writeErr(w, r, http.StatusBadGateway, "deepaudit_zip_delete_failed", s.deepauditError(err), "")
			return
		}
		writeDeepauditJSON(s, w, http.StatusOK, result)
	case strings.HasSuffix(r.URL.Path, "/scan") && r.Method == http.MethodPost:
		body, err := decodeDeepauditMap(r)
		if err != nil {
			writeErr(w, r, http.StatusBadRequest, "invalid_json", "request body must be valid JSON", "")
			return
		}
		result, err := client.ScanProject(r.Context(), repo.ProjectID, body)
		if err != nil {
			writeErr(w, r, http.StatusBadGateway, "deepaudit_scan_failed", s.deepauditError(err), "")
			return
		}
		writeDeepauditJSON(s, w, http.StatusAccepted, result)
	default:
		writeErr(w, r, http.StatusNotFound, "not_found", "unknown repository action", "")
	}
}

func redactDeepauditRawString(s *Server, raw []byte) string {
	text := strings.TrimSpace(string(raw))
	if client := s.deepauditClient(); client != nil {
		text = client.RedactText(text)
	}
	if len(text) > 4096 {
		text = text[:4096]
	}
	return text
}

// --- Task handlers ---

func (s *Server) handleDeepauditTasks(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	query := r.URL.Query()
	scopeID := strings.TrimSpace(query.Get("scope_id"))
	if !validateDeepauditScopeFilter(w, r, scopeID) {
		return
	}
	limit, _ := strconv.Atoi(query.Get("limit"))
	offset, _ := strconv.Atoi(query.Get("offset"))
	jobs, total, err := s.store.ListDeepauditJobs(r.Context(), orgID, store.DeepauditJobFilter{
		ScopeID: scopeID, ProjectID: strings.TrimSpace(query.Get("project_id")),
		Status: strings.TrimSpace(query.Get("status")), Search: strings.TrimSpace(query.Get("search")),
		Limit: limit, Offset: offset,
	})
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	writeDeepauditJSON(s, w, http.StatusOK, map[string]any{"tasks": jobs, "jobs": jobs, "total": total})
}

func (s *Server) handleCreateDeepauditTask(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	if _, ok := s.deepauditConfigured(w, r); !ok {
		return
	}
	body, err := decodeDeepauditMap(r)
	if err != nil {
		writeErr(w, r, http.StatusBadRequest, "invalid_json", "request body must be valid JSON", "")
		return
	}
	scopeID := deepauditTrim(body["scope_id"])
	if scopeID == "" {
		scopeID = strings.TrimSpace(r.URL.Query().Get("scope_id"))
	}
	repoID := deepauditFirst(deepauditTrim(body["repository_id"]), deepauditTrim(body["repository"]), deepauditTrim(body["project_id"]))
	if strings.HasPrefix(repoID, "local:") {
		if _, ok := s.requireDeepauditScope(w, r, orgID, scopeID, true); !ok {
			return
		}
		repo, importErr := s.importDeepauditLocalRepository(r.Context(), orgID, scopeID, strings.TrimPrefix(repoID, "local:"), body)
		if importErr != nil {
			writeErr(w, r, http.StatusBadGateway, "deepaudit_repository_import_failed", s.deepauditError(importErr), "")
			return
		}
		repoID = repo.ProjectID
	} else if localName := deepauditTrim(body["local_repository"]); localName != "" {
		if _, ok := s.requireDeepauditScope(w, r, orgID, scopeID, true); !ok {
			return
		}
		repo, importErr := s.importDeepauditLocalRepository(r.Context(), orgID, scopeID, strings.TrimPrefix(localName, "local:"), body)
		if importErr != nil {
			writeErr(w, r, http.StatusBadGateway, "deepaudit_repository_import_failed", s.deepauditError(importErr), "")
			return
		}
		repoID = repo.ProjectID
	}
	repo, err := s.store.GetDeepauditRepository(r.Context(), orgID, repoID)
	if err != nil {
		writeErr(w, r, http.StatusBadRequest, "repository_required",
			"select a tenant-owned DeepAudit repository", "add or import a repository first")
		return
	}
	if scopeID == "" {
		scopeID = repo.ScopeID
	}
	if _, ok := s.requireDeepauditScope(w, r, orgID, scopeID, true); !ok {
		return
	}
	payload := map[string]any{}
	for k, v := range body {
		switch k {
		case "scope_id", "repository_id", "repository", "local_repository", "local_path", "goal":
			continue
		default:
			payload[k] = v
		}
	}
	payload["project_id"] = repo.ProjectID
	if deepauditTrim(payload["name"]) == "" {
		payload["name"] = "DeepAudit: " + deepauditFirst(repo.Name, repo.ProjectID)
	}
	if deepauditTrim(payload["description"]) == "" && deepauditTrim(body["goal"]) != "" {
		payload["description"] = deepauditTrim(body["goal"])
	}
	task, job, ok := s.createDeepauditTaskUpstream(w, r, orgID, scopeID, repo, payload)
	if !ok {
		return
	}
	writeDeepauditJSON(s, w, http.StatusCreated, map[string]any{"task": task, "job": job, "task_id": job.TaskID})
}

func (s *Server) createDeepauditTaskUpstream(w http.ResponseWriter, r *http.Request, orgID, scopeID string, repo *store.DeepauditRepository, payload map[string]any) (any, *store.DeepauditJob, bool) {
	client := s.deepauditClient()
	result, err := client.CreateAgentTask(r.Context(), payload)
	if err != nil {
		writeErr(w, r, http.StatusBadGateway, "deepaudit_create_failed", s.deepauditError(err),
			"check the DeepAudit backend and LLM configuration")
		return nil, nil, false
	}
	task := deepauditMapValue(result)
	taskID := deepauditTrim(task["id"])
	if taskID == "" {
		writeErr(w, r, http.StatusBadGateway, "deepaudit_create_failed", "upstream did not return a task id", "")
		return nil, nil, false
	}
	job, err := s.store.CreateDeepauditJob(r.Context(), orgID, scopeID, store.DeepauditJobInput{
		ProjectID: repo.ProjectID, RepositoryID: repo.ProjectID, Repository: repo.Name,
		TaskID: taskID, Name: deepauditTrim(payload["name"]), Description: deepauditTrim(payload["description"]),
		Options: payload, Status: deepauditFirst(deepauditTrim(task["status"]), "pending"),
	})
	if err != nil {
		_, _ = client.CancelAgentTask(r.Context(), taskID)
		writeStoreErr(w, r, s.log, err)
		return nil, nil, false
	}
	if _, syncErr := s.syncDeepauditJob(r.Context(), orgID, *job); syncErr != nil {
		// Creation still succeeds; the background syncer retries.
		if s.log != nil {
			s.log.Warn("DeepAudit initial sync failed", "task_id", taskID, "error", s.deepauditError(syncErr))
		}
	}
	if refreshed, getErr := s.store.GetDeepauditJob(r.Context(), orgID, taskID); getErr == nil {
		job = refreshed
	}
	return result, job, true
}

func (s *Server) recordDeepauditTrace(ctx context.Context, orgID, taskID string) {
	if s == nil || s.store == nil || strings.TrimSpace(orgID) == "" || strings.TrimSpace(taskID) == "" {
		return
	}
	job, err := s.store.GetDeepauditJob(ctx, orgID, taskID)
	if err != nil || job == nil {
		return
	}
	findings, _, _ := s.store.ListDeepauditFindings(ctx, orgID, store.DeepauditFindingFilter{TaskID: job.TaskID, Limit: -1})
	assets, _, _ := s.store.ListDeepauditAssets(ctx, orgID, store.DeepauditAssetFilter{TaskID: job.TaskID, Limit: -1})
	usage, _ := s.store.GetDeepauditUsage(ctx, orgID, job.TaskID)
	tokens := map[string]any{}
	if usage != nil {
		tokens = map[string]any{
			"input_tokens": usage.InputTokens, "output_tokens": usage.OutputTokens,
			"cache_read_tokens": usage.CacheReadTokens, "cache_write_tokens": usage.CacheWriteTokens,
			"total_tokens": usage.TotalTokens, "cost_usd": usage.CostUSD, "model": usage.Model,
		}
	}
	doc := &traces.Document{
		Framework: "deepaudit", TaskID: job.TaskID, TaskName: job.Name, TaskStatus: job.Status,
		ScopeID: job.ScopeID, Tokens: tokens, Findings: findings, Assets: assets,
		Raw: map[string]any{
			"repository": job.Repository, "project_id": job.ProjectID, "task_id": job.TaskID,
			"name": job.Name, "description": job.Description, "options": job.Options, "summary": job.Summary,
		},
		Metadata: map[string]any{"repository": job.Repository, "project_id": job.ProjectID},
	}
	recordCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	if _, err := traces.Record(recordCtx, s.store, orgID, job.ScopeID, doc, len(assets), len(findings)); err != nil && s.log != nil {
		s.log.Warn("DeepAudit trace capture failed", "task_id", job.TaskID, "error", s.deepauditError(err))
	}
}

func (s *Server) handleDeepauditTaskDetail(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.deepauditJob(w, r, orgID)
	if !ok {
		return
	}
	assets, assetTotal, _ := s.store.ListDeepauditAssets(r.Context(), orgID, store.DeepauditAssetFilter{TaskID: job.TaskID, Limit: -1})
	findings, findingTotal, _ := s.store.ListDeepauditFindings(r.Context(), orgID, store.DeepauditFindingFilter{TaskID: job.TaskID, Limit: -1})
	usage, _ := s.store.GetDeepauditUsage(r.Context(), orgID, job.TaskID)
	payload := map[string]any{
		"job": job, "task": job, "assets": assets, "asset_total": assetTotal,
		"findings": findings, "finding_total": findingTotal, "usage": usage,
		"summary": job.Summary,
	}
	client := s.deepauditClient()
	if client != nil && client.Configured() {
		if live, err := client.GetAgentTask(r.Context(), job.TaskID); err == nil {
			payload["task"] = live
		} else {
			payload["detail_error"] = client.PublicError(err)
		}
	}
	writeDeepauditJSON(s, w, http.StatusOK, payload)
}

func (s *Server) handleDeleteDeepauditTask(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	client, ok := s.deepauditConfigured(w, r)
	if !ok {
		return
	}
	job, ok := s.deepauditJob(w, r, orgID)
	if !ok {
		return
	}
	var upstream any
	if result, err := client.DeleteAgentTask(r.Context(), job.TaskID); err == nil {
		upstream = result
	} else if apiErr, isAPI := errors.AsType[*deepaudit.APIError](err); !isAPI || apiErr.Status != http.StatusNotFound {
		writeErr(w, r, http.StatusBadGateway, "deepaudit_delete_failed", s.deepauditError(err), "")
		return
	}
	if err := s.store.DeleteDeepauditJob(r.Context(), orgID, job.TaskID); err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	writeDeepauditJSON(s, w, http.StatusOK, map[string]any{"deleted": true, "task_id": job.TaskID, "result": upstream})
}

func (s *Server) handleDeepauditTaskControl(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	client, ok := s.deepauditConfigured(w, r)
	if !ok {
		return
	}
	job, ok := s.deepauditJob(w, r, orgID)
	if !ok {
		return
	}
	body, _ := decodeDeepauditMap(r)
	action := strings.ToLower(strings.TrimSpace(deepauditTrim(body["action"])))
	suffix := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
	if action == "" {
		action = strings.ToLower(suffix)
	}
	switch action {
	case "cancel", "stop":
		result, err := client.CancelAgentTask(r.Context(), job.TaskID)
		if err != nil && !isDeepauditNotFound(err) {
			writeErr(w, r, http.StatusBadGateway, "deepaudit_control_failed", s.deepauditError(err), "")
			return
		}
		status := "cancelled"
		if action == "stop" {
			status = "cancelled"
		}
		_ = s.store.UpdateDeepauditJob(r.Context(), orgID, job.TaskID, store.DeepauditJobUpdate{Status: &status, Synced: false})
		refreshed, _ := s.store.GetDeepauditJob(r.Context(), orgID, job.TaskID)
		writeDeepauditJSON(s, w, http.StatusOK, map[string]any{"task": result, "job": refreshed, "action": action})
	case "resume":
		if _, ok := s.requireDeepauditScope(w, r, orgID, job.ScopeID, true); !ok {
			return
		}
		var payload any
		if len(body) > 0 {
			clone := map[string]any{}
			for k, v := range body {
				if k != "action" {
					clone[k] = v
				}
			}
			if len(clone) > 0 {
				payload = clone
			}
		}
		result, err := client.ResumeAgentTask(r.Context(), job.TaskID, payload)
		if err != nil {
			writeErr(w, r, http.StatusBadGateway, "deepaudit_control_failed", s.deepauditError(err), "")
			return
		}
		status := "running"
		_ = s.store.UpdateDeepauditJob(r.Context(), orgID, job.TaskID, store.DeepauditJobUpdate{Status: &status, Synced: false})
		refreshed, _ := s.store.GetDeepauditJob(r.Context(), orgID, job.TaskID)
		writeDeepauditJSON(s, w, http.StatusOK, map[string]any{"task": result, "job": refreshed, "action": action})
	case "start":
		if _, ok := s.requireDeepauditScope(w, r, orgID, job.ScopeID, true); !ok {
			return
		}
		result, err := client.StartAgentTask(r.Context(), job.TaskID)
		if err != nil {
			writeErr(w, r, http.StatusBadGateway, "deepaudit_control_failed", s.deepauditError(err), "")
			return
		}
		status := "running"
		_ = s.store.UpdateDeepauditJob(r.Context(), orgID, job.TaskID, store.DeepauditJobUpdate{Status: &status, Synced: false})
		refreshed, _ := s.store.GetDeepauditJob(r.Context(), orgID, job.TaskID)
		writeDeepauditJSON(s, w, http.StatusOK, map[string]any{"task": result, "job": refreshed, "action": action})
	case "retry":
		scopeID := deepauditFirst(deepauditTrim(body["scope_id"]), job.ScopeID)
		if _, ok := s.requireDeepauditScope(w, r, orgID, scopeID, true); !ok {
			return
		}
		repo, err := s.store.GetDeepauditRepository(r.Context(), orgID, deepauditFirst(job.ProjectID, job.RepositoryID))
		if err != nil {
			writeErr(w, r, http.StatusBadRequest, "repository_required", "original repository is no longer owned by this tenant", "")
			return
		}
		payload := map[string]any{}
		for k, v := range job.Options {
			payload[k] = v
		}
		for k, v := range body {
			if k == "action" || k == "scope_id" {
				continue
			}
			payload[k] = v
		}
		payload["project_id"] = repo.ProjectID
		if deepauditTrim(payload["name"]) == "" {
			payload["name"] = job.Name
		}
		task, newJob, ok := s.createDeepauditTaskUpstream(w, r, orgID, scopeID, repo, payload)
		if !ok {
			return
		}
		writeDeepauditJSON(s, w, http.StatusCreated, map[string]any{"task": task, "job": newJob, "task_id": newJob.TaskID, "action": action})
	default:
		writeErr(w, r, http.StatusBadRequest, "invalid_action", "action must be start, cancel, stop, resume, or retry", "")
	}
}

func isDeepauditNotFound(err error) bool {
	apiErr, ok := errors.AsType[*deepaudit.APIError](err)
	return ok && apiErr.Status == http.StatusNotFound
}

func (s *Server) handleSyncDeepauditTask(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	if _, ok := s.deepauditConfigured(w, r); !ok {
		return
	}
	job, ok := s.deepauditJob(w, r, orgID)
	if !ok {
		return
	}
	result, err := s.syncDeepauditJob(r.Context(), orgID, *job)
	if err != nil {
		writeErr(w, r, http.StatusBadGateway, "deepaudit_sync_failed", s.deepauditError(err), "")
		return
	}
	refreshed, _ := s.store.GetDeepauditJob(r.Context(), orgID, job.TaskID)
	writeDeepauditJSON(s, w, http.StatusOK, map[string]any{"sync": result, "job": refreshed})
}

// --- Events / stream ---

func (s *Server) handleDeepauditTaskEvents(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	client, ok := s.deepauditConfigured(w, r)
	if !ok {
		return
	}
	job, ok := s.deepauditJob(w, r, orgID)
	if !ok {
		return
	}
	result, err := client.ListTaskEvents(r.Context(), job.TaskID, r.URL.Query())
	if err != nil {
		writeErr(w, r, http.StatusBadGateway, "deepaudit_events_failed", s.deepauditError(err), "")
		return
	}
	writeDeepauditJSON(s, w, http.StatusOK, result)
}

func (s *Server) handleDeepauditTaskEventsExport(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	client, ok := s.deepauditConfigured(w, r)
	if !ok {
		return
	}
	job, ok := s.deepauditJob(w, r, orgID)
	if !ok {
		return
	}
	resp, err := client.ExportTaskEvents(r.Context(), job.TaskID, r.URL.Query())
	if err != nil {
		writeErr(w, r, http.StatusBadGateway, "deepaudit_events_export_failed", s.deepauditError(err), "")
		return
	}
	s.writeDeepauditUpstreamRaw(w, r, resp)
}

func (s *Server) handleDeepauditTaskStream(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	client, ok := s.deepauditConfigured(w, r)
	if !ok {
		return
	}
	job, ok := s.deepauditJob(w, r, orgID)
	if !ok {
		return
	}
	resp, err := client.StreamTaskEvents(r.Context(), job.TaskID, r.URL.Query())
	if err != nil {
		writeErr(w, r, http.StatusBadGateway, "deepaudit_stream_failed", s.deepauditError(err), "")
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(resp.Body)
		writeErr(w, r, http.StatusBadGateway, "deepaudit_stream_failed", redactDeepauditRawString(s, raw), "")
		return
	}
	w.Header().Set("Content-Type", deepauditFirst(resp.Header.Get("Content-Type"), "text/event-stream"))
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(resp.StatusCode)
	flusher, _ := w.(http.Flusher)
	reader := bufio.NewReader(resp.Body)
	for {
		line, readErr := reader.ReadString('\n')
		if line != "" {
			redacted := line
			if client := s.deepauditClient(); client != nil {
				redacted = client.RedactText(line)
			}
			if _, err := io.WriteString(w, redacted); err != nil {
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
		if readErr != nil {
			return
		}
	}
}

// --- Findings / assets ---

func (s *Server) fetchAllDeepauditFindings(ctx context.Context, client *deepaudit.Client, taskID string, query url.Values) ([]any, error) {
	explicitPage := query.Has("limit") || query.Has("skip")
	if explicitPage {
		result, err := client.ListTaskFindings(ctx, taskID, query)
		if err != nil {
			return nil, err
		}
		return deepauditItems(result), nil
	}
	base := url.Values{}
	for k, vals := range query {
		if k == "limit" || k == "skip" {
			continue
		}
		for _, v := range vals {
			base.Add(k, v)
		}
	}
	all := make([]any, 0)
	skip := 0
	for {
		pageQuery := url.Values{}
		for k, vals := range base {
			for _, v := range vals {
				pageQuery.Add(k, v)
			}
		}
		pageQuery.Set("limit", "500")
		pageQuery.Set("skip", strconv.Itoa(skip))
		result, err := client.ListTaskFindings(ctx, taskID, pageQuery)
		if err != nil {
			if skip == 0 {
				return nil, err
			}
			break
		}
		arr := deepauditItems(result)
		all = append(all, arr...)
		if len(arr) < 500 {
			break
		}
		skip += len(arr)
	}
	return all, nil
}

func (s *Server) handleDeepauditTaskFindings(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	client := s.deepauditClient()
	if client == nil || !client.Configured() {
		writeErr(w, r, http.StatusServiceUnavailable, "deepaudit_not_configured", "DeepAudit is not configured", "")
		return
	}
	job, ok := s.deepauditJob(w, r, orgID)
	if !ok {
		return
	}
	items, err := s.fetchAllDeepauditFindings(r.Context(), client, job.TaskID, r.URL.Query())
	if err != nil {
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		findings, total, listErr := s.store.ListDeepauditFindings(r.Context(), orgID, store.DeepauditFindingFilter{
			TaskID: job.TaskID, Severity: r.URL.Query().Get("severity"),
			Status: r.URL.Query().Get("status"), Limit: limit,
		})
		if listErr != nil {
			writeStoreErr(w, r, s.log, listErr)
			return
		}
		writeDeepauditJSON(s, w, http.StatusOK, map[string]any{"findings": findings, "data": findings, "total": total, "source": "store"})
		return
	}
	writeDeepauditJSON(s, w, http.StatusOK, map[string]any{"findings": items, "data": items, "total": len(items), "source": "upstream"})
}

func (s *Server) handleDeepauditTaskFinding(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	client, ok := s.deepauditConfigured(w, r)
	if !ok {
		return
	}
	job, ok := s.deepauditJob(w, r, orgID)
	if !ok {
		return
	}
	findingID := strings.TrimSpace(r.PathValue("findingId"))
	if r.Method == http.MethodPatch {
		body, err := decodeDeepauditMap(r)
		if err != nil {
			writeErr(w, r, http.StatusBadRequest, "invalid_json", "request body must be valid JSON", "")
			return
		}
		result, err := client.UpdateTaskFinding(r.Context(), job.TaskID, findingID, body)
		if err != nil {
			writeErr(w, r, http.StatusBadGateway, "deepaudit_finding_update_failed", s.deepauditError(err), "")
			return
		}
		status := deepauditTrim(body["status"])
		if status == "" {
			status = deepauditTrim(deepauditMapValue(result)["status"])
		}
		if status != "" {
			_ = s.store.UpdateDeepauditFindingStatus(r.Context(), orgID, job.TaskID, findingID, status)
		}
		writeDeepauditJSON(s, w, http.StatusOK, result)
		return
	}
	result, err := client.GetTaskFinding(r.Context(), job.TaskID, findingID)
	if err != nil {
		if finding, storeErr := s.store.GetDeepauditFinding(r.Context(), orgID, job.TaskID, findingID); storeErr == nil {
			writeDeepauditJSON(s, w, http.StatusOK, finding)
			return
		}
		writeErr(w, r, http.StatusBadGateway, "deepaudit_finding_failed", s.deepauditError(err), "")
		return
	}
	writeDeepauditJSON(s, w, http.StatusOK, result)
}

func (s *Server) handleDeepauditTaskAssets(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.deepauditJob(w, r, orgID)
	if !ok {
		return
	}
	s.listDeepauditAssets(w, r, orgID, job.TaskID)
}

func (s *Server) listDeepauditAssets(w http.ResponseWriter, r *http.Request, orgID, forcedTask string) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	offset, _ := strconv.Atoi(q.Get("offset"))
	items, total, err := s.store.ListDeepauditAssets(r.Context(), orgID, store.DeepauditAssetFilter{
		TaskID:  deepauditFirst(forcedTask, strings.TrimSpace(q.Get("task_id"))),
		ScopeID: strings.TrimSpace(q.Get("scope_id")), ProjectID: strings.TrimSpace(q.Get("project_id")),
		Type: strings.TrimSpace(q.Get("type")), Search: strings.TrimSpace(q.Get("search")),
		Limit: limit, Offset: offset,
	})
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	writeDeepauditJSON(s, w, http.StatusOK, map[string]any{"assets": items, "asset_list": items, "total": total})
}

func (s *Server) handleDeepauditAssets(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	scopeID := strings.TrimSpace(r.URL.Query().Get("scope_id"))
	if !validateDeepauditScopeFilter(w, r, scopeID) {
		return
	}
	s.listDeepauditAssets(w, r, orgID, "")
}

func (s *Server) handleDeepauditFindings(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	q := r.URL.Query()
	scopeID := strings.TrimSpace(q.Get("scope_id"))
	if !validateDeepauditScopeFilter(w, r, scopeID) {
		return
	}
	limit, _ := strconv.Atoi(q.Get("limit"))
	offset, _ := strconv.Atoi(q.Get("offset"))
	findings, total, err := s.store.ListDeepauditFindings(r.Context(), orgID, store.DeepauditFindingFilter{
		TaskID: strings.TrimSpace(q.Get("task_id")), ScopeID: scopeID,
		ProjectID: strings.TrimSpace(q.Get("project_id")),
		Severity:  strings.TrimSpace(q.Get("severity")), Status: strings.TrimSpace(q.Get("status")),
		Search: deepauditFirst(strings.TrimSpace(q.Get("search")), strings.TrimSpace(q.Get("q"))), Limit: limit, Offset: offset,
	})
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	writeDeepauditJSON(s, w, http.StatusOK, map[string]any{"findings": findings, "data": findings, "total": total})
}

func (s *Server) handleDeepauditUsage(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	scopeID := strings.TrimSpace(r.URL.Query().Get("scope_id"))
	if !validateDeepauditScopeFilter(w, r, scopeID) {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	rows, err := s.store.ListDeepauditUsage(r.Context(), orgID, scopeID, limit)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	var input, output, cache, total int64
	var cost float64
	for _, row := range rows {
		input += row.InputTokens
		output += row.OutputTokens
		cache += row.CacheReadTokens
		total += row.TotalTokens
		cost += row.CostUSD
	}
	writeDeepauditJSON(s, w, http.StatusOK, map[string]any{
		"usage": rows, "data": rows, "total": len(rows),
		"summary": map[string]any{
			"tasks": len(rows), "input_tokens": input, "output_tokens": output,
			"cache_read_tokens": cache, "total_tokens": total, "cost_usd": cost,
		},
	})
}

func (s *Server) handleDeepauditTaskUsage(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.requestOrg(w, r, false)
	if !ok {
		return
	}
	job, ok := s.deepauditJob(w, r, orgID)
	if !ok {
		return
	}
	usage, err := s.store.GetDeepauditUsage(r.Context(), orgID, job.TaskID)
	if err != nil {
		writeDeepauditJSON(s, w, http.StatusOK, map[string]any{"usage": nil, "task_id": job.TaskID})
		return
	}
	writeDeepauditJSON(s, w, http.StatusOK, usage)
}

// writeDeepauditUpstreamRaw relays an upstream HTTP response, redacting
// credential-like strings from textual bodies and keeping streams unbuffered.
func (s *Server) writeDeepauditUpstreamRaw(w http.ResponseWriter, r *http.Request, resp *http.Response) {
	if resp == nil {
		writeErr(w, r, http.StatusBadGateway, "deepaudit_upstream_failed", "empty upstream response", "")
		return
	}
	defer resp.Body.Close()
	for key, values := range resp.Header {
		lower := strings.ToLower(key)
		switch lower {
		case "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
			"te", "trailer", "transfer-encoding", "upgrade", "content-length",
			"content-security-policy", "x-frame-options", "set-cookie",
			"access-control-allow-origin", "access-control-allow-credentials",
			"access-control-allow-headers", "access-control-allow-methods":
			continue
		}
		for _, value := range values {
			w.Header().Add(key, value)
		}
	}
	contentType := strings.ToLower(resp.Header.Get("Content-Type"))
	w.Header().Set("Content-Security-Policy", "sandbox; default-src 'none'")
	if isActiveBrowserMIME(contentType) {
		w.Header().Set("Content-Disposition", `attachment; filename="download"`)
	}
	textual := contentType == "" || strings.HasPrefix(contentType, "text/") ||
		strings.Contains(contentType, "json") || strings.Contains(contentType, "xml") ||
		strings.Contains(contentType, "javascript") || strings.Contains(contentType, "yaml") ||
		strings.Contains(contentType, "csv") || strings.Contains(contentType, "x-www-form-urlencoded") ||
		strings.Contains(contentType, "event-stream")
	if !textual {
		if contentType != "" {
			w.Header().Set("Content-Type", resp.Header.Get("Content-Type"))
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
		return
	}
	if contentType == "" {
		w.Header().Set("Content-Type", "application/json")
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if strings.Contains(contentType, "event-stream") {
		w.WriteHeader(resp.StatusCode)
		controller := http.NewResponseController(w)
		reader := bufio.NewReaderSize(resp.Body, 64<<10)
		const (
			maxSSELineBuf = 256 << 10
			sseOverlap    = 512
		)
		var lineBuf bytes.Buffer
		flushChunk := func(raw string) bool {
			if raw == "" {
				return true
			}
			if c := s.deepauditClient(); c != nil {
				raw = c.RedactText(raw)
			}
			_ = controller.SetWriteDeadline(time.Now().Add(60 * time.Second))
			if _, writeErr := io.WriteString(w, raw); writeErr != nil {
				return false
			}
			_ = controller.Flush()
			return true
		}
		for {
			_ = controller.SetWriteDeadline(time.Now().Add(60 * time.Second))
			lineBytes, sliceErr := reader.ReadSlice('\n')
			if len(lineBytes) > 0 {
				lineBuf.Write(lineBytes)
			}
			if sliceErr == bufio.ErrBufferFull {
				if lineBuf.Len() >= maxSSELineBuf {
					data := lineBuf.String()
					emitLen := len(data) - sseOverlap
					if emitLen > 0 {
						if !flushChunk(data[:emitLen]) {
							return
						}
						tail := data[emitLen:]
						lineBuf.Reset()
						lineBuf.WriteString(tail)
					}
				}
				continue
			}
			if lineBuf.Len() > 0 {
				if !flushChunk(lineBuf.String()) {
					return
				}
				lineBuf.Reset()
			}
			if sliceErr != nil {
				return
			}
		}
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, (32<<20)+1))
	if err != nil {
		writeErr(w, r, http.StatusBadGateway, "deepaudit_upstream_failed", "upstream response could not be read", "")
		return
	}
	if len(raw) > 32<<20 {
		writeErr(w, r, http.StatusBadGateway, "deepaudit_upstream_too_large", "upstream response exceeded 32 MiB", "")
		return
	}
	if c := s.deepauditClient(); c != nil {
		raw = []byte(c.RedactText(string(raw)))
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(raw)))
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(raw)
}
