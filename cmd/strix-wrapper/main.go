// Command strix-wrapper is a private server-side bridge for the Strix OSS CLI.
//
// It is intentionally small: it starts headless Strix runs in a dedicated
// working directory, controls their processes, and exposes the structured run
// artifacts the CLI already writes. It is not a user-facing service and must
// only be reachable by Orbitscale on an internal network.
package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/orbitscale-oss/orbitscale/internal/strix"
)

const (
	defaultListen     = ":8790"
	defaultDataDir    = "/data"
	defaultAccessTTL  = 15 * time.Minute
	defaultRefreshTTL = 24 * time.Hour
	defaultStrixModel = "openai/gpt-4o-mini"
	defaultLLMBaseURL = "https://api.openai.com/v1"
)

//go:embed control_driver.py
var controlDriverSource []byte

var sourceNamespacePattern = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$`)

type config struct {
	listen           string
	dataDir          string
	repoRoot         string
	strixBin         string
	dockerBin        string
	sandboxImage     string
	model            string
	fallbackModel    string
	llmBase          string
	username         string
	password         string
	staticToken      string
	maxConcurrent    int
	accessTTL        time.Duration
	refreshTTL       time.Duration
	frameworkProxy   string
	frameworkProxyCA string
}

func main() {
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	cfg := loadConfig(log)
	if err := os.MkdirAll(filepath.Join(cfg.dataDir, "tasks"), 0o700); err != nil {
		log.Error("create Strix data directory", "error", err)
		os.Exit(1)
	}
	if err := os.MkdirAll(filepath.Join(cfg.dataDir, "home"), 0o700); err != nil {
		log.Error("create Strix home directory", "error", err)
		os.Exit(1)
	}
	if err := os.MkdirAll(cfg.repoRoot, 0o750); err != nil {
		log.Error("create Strix repository root", "error", err)
		os.Exit(1)
	}
	mgr := newManager(cfg, log)
	auth := newAuth(cfg)
	handler := routes(mgr, auth, log)
	server := &http.Server{
		Addr:              cfg.listen,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       0,
		WriteTimeout:      0,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    1 << 20,
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	errCh := make(chan error, 1)
	go func() {
		log.Info("Strix bridge listening", "addr", cfg.listen, "data_dir", cfg.dataDir, "sandbox_image", cfg.sandboxImage)
		errCh <- server.ListenAndServe()
	}()
	select {
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("Strix bridge stopped", "error", err)
			os.Exit(1)
		}
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			log.Error("Strix bridge shutdown failed", "error", err)
			os.Exit(1)
		}
		log.Info("Strix bridge stopped")
	}
}

func defaultStrixConcurrency() int {
	n := runtime.NumCPU()
	if n < 1 {
		return 1
	}
	return n
}

func frameworkProxyEnv(cfg config) []string {
	proxy := strings.TrimSpace(cfg.frameworkProxy)
	if proxy == "" {
		return nil
	}
	noProxy := "localhost,127.0.0.1,::1"
	out := []string{
		"HTTP_PROXY=" + proxy, "HTTPS_PROXY=" + proxy,
		"http_proxy=" + proxy, "https_proxy=" + proxy,
		"NO_PROXY=" + noProxy, "no_proxy=" + noProxy,
	}
	if ca := strings.TrimSpace(cfg.frameworkProxyCA); ca != "" {
		for _, key := range []string{"SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "NODE_EXTRA_CA_CERTS", "GIT_SSL_CAINFO"} {
			out = append(out, key+"="+ca)
		}
	}
	return out
}

func loadConfig(loggers ...*slog.Logger) config {
	log := slog.New(slog.DiscardHandler)
	if len(loggers) > 0 && loggers[0] != nil {
		log = loggers[0]
	}
	model := strings.TrimSpace(env("STRIX_LLM", defaultStrixModel))
	fallbackModel := strings.TrimSpace(env("STRIX_FALLBACK_LLM", model))
	cfg := config{
		listen:           env("STRIX_LISTEN", defaultListen),
		dataDir:          env("STRIX_DATA_DIR", defaultDataDir),
		repoRoot:         env("STRIX_REPO_ROOT", ""),
		strixBin:         env("STRIX_BIN", "strix"),
		dockerBin:        env("STRIX_DOCKER_BIN", "docker"),
		sandboxImage:     env("STRIX_IMAGE", "ghcr.io/usestrix/strix-sandbox:latest"),
		model:            model,
		fallbackModel:    fallbackModel,
		llmBase:          strings.TrimSpace(env("LLM_API_BASE", defaultLLMBaseURL)),
		username:         env("STRIX_WRAPPER_USERNAME", "strix"),
		password:         os.Getenv("STRIX_WRAPPER_PASSWORD"),
		staticToken:      os.Getenv("STRIX_WRAPPER_TOKEN"),
		maxConcurrent:    envInt("STRIX_MAX_CONCURRENT", defaultStrixConcurrency()),
		accessTTL:        envDuration("STRIX_ACCESS_TTL", defaultAccessTTL),
		refreshTTL:       envDuration("STRIX_REFRESH_TTL", defaultRefreshTTL),
		frameworkProxy:   strings.TrimSpace(os.Getenv("ORBITSCALE_FRAMEWORK_PROXY_URL")),
		frameworkProxyCA: strings.TrimSpace(os.Getenv("ORBITSCALE_FRAMEWORK_PROXY_CA")),
	}
	// Non-positive values mean unlimited concurrency. Positive values are
	// respected verbatim (no artificial 1..16 clamp) so operators can match
	// the bridge host's available capacity.
	if cfg.maxConcurrent < 0 {
		cfg.maxConcurrent = defaultStrixConcurrency()
	}
	if strings.TrimSpace(cfg.repoRoot) == "" {
		cfg.repoRoot = filepath.Join(cfg.dataDir, "repos")
	}
	cfg.repoRoot = filepath.Clean(cfg.repoRoot)
	if cfg.password == "" && cfg.staticToken == "" {
		cfg.staticToken = randomToken(32)
		log.Warn("STRIX_WRAPPER_PASSWORD is empty; using an ephemeral bridge token")
	}
	return cfg
}

func routes(mgr *manager, auth *authStore, log *slog.Logger) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok": true, "service": "strix-bridge", "version": "1",
			"model": mgr.cfg.model, "fallback_model": mgr.cfg.fallbackModel,
		})
	})
	mux.HandleFunc("POST /v1/auth/login", auth.login)
	mux.HandleFunc("POST /v1/auth/refresh", auth.refreshHandler)

	protected := func(next http.HandlerFunc) http.Handler {
		return auth.middleware(next)
	}
	mux.Handle("GET /v1/tasks", protected(mgr.listTasks))
	mux.Handle("GET /v1/repositories", protected(mgr.listRepositories))
	mux.Handle("POST /v1/tasks", protected(mgr.createTask))
	mux.Handle("GET /v1/tasks/{id}", protected(mgr.getTask))
	mux.Handle("GET /v1/tasks/{id}/detail", protected(mgr.getDetail))
	mux.Handle("GET /v1/tasks/{id}/run", protected(mgr.getRun))
	mux.Handle("GET /v1/tasks/{id}/report", protected(mgr.getReport))
	mux.Handle("GET /v1/tasks/{id}/findings", protected(mgr.getFindings))
	mux.Handle("GET /v1/tasks/{id}/assets", protected(mgr.getAssets))
	mux.Handle("GET /v1/tasks/{id}/events", protected(mgr.getEvents))
	mux.Handle("GET /v1/tasks/{id}/agents", protected(mgr.getAgents))
	mux.Handle("GET /v1/tasks/{id}/coverage", protected(mgr.getCoverage))
	mux.Handle("GET /v1/tasks/{id}/approvals", protected(mgr.getApprovals))
	mux.Handle("GET /v1/tasks/{id}/approvals/history", protected(mgr.getApprovalHistory))
	mux.Handle("GET /v1/tasks/{id}/usage", protected(mgr.getUsage))
	mux.Handle("GET /v1/tasks/{id}/logs", protected(mgr.getLogs))
	mux.Handle("GET /v1/tasks/{id}/artifacts", protected(mgr.getArtifacts))
	mux.Handle("POST /v1/tasks/{id}/pause", protected(mgr.control("pause")))
	mux.Handle("POST /v1/tasks/{id}/resume", protected(mgr.control("resume")))
	mux.Handle("POST /v1/tasks/{id}/cancel", protected(mgr.control("cancel")))
	mux.Handle("POST /v1/tasks/{id}/extend", protected(mgr.extend))
	mux.Handle("POST /v1/tasks/{id}/instruction", protected(mgr.addInstruction))
	mux.Handle("POST /v1/tasks/{id}/retry", protected(mgr.retry))
	mux.Handle("POST /v1/tasks/{id}/steer", protected(mgr.steer))
	mux.Handle("POST /v1/tasks/{id}/approvals/decide", protected(mgr.decideApproval))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeError(w, http.StatusNotFound, "not_found", "unknown endpoint")
	})
	return requestLog(mux, log)
}

type authStore struct {
	mu         sync.Mutex
	username   string
	password   string
	static     string
	accessTTL  time.Duration
	refreshTTL time.Duration
	access     map[string]time.Time
	refreshes  map[string]time.Time
}

func newAuth(cfg config) *authStore {
	return &authStore{
		username: cfg.username, password: cfg.password, static: cfg.staticToken,
		accessTTL: cfg.accessTTL, refreshTTL: cfg.refreshTTL,
		access: map[string]time.Time{}, refreshes: map[string]time.Time{},
	}
}

func (a *authStore) login(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeJSON(w, r, &req, 1<<20); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if a.password == "" ||
		subtle.ConstantTimeCompare([]byte(req.Username), []byte(a.username)) != 1 ||
		subtle.ConstantTimeCompare([]byte(req.Password), []byte(a.password)) != 1 {
		writeError(w, http.StatusUnauthorized, "invalid_credentials", "invalid credentials")
		return
	}
	a.mu.Lock()
	a.gcLocked()
	access, refresh := randomToken(32), randomToken(48)
	a.access[access] = time.Now().Add(a.accessTTL)
	a.refreshes[refresh] = time.Now().Add(a.refreshTTL)
	a.mu.Unlock()
	writeJSON(w, http.StatusOK, strix.AuthTokens{
		AccessToken: access, RefreshToken: refresh, ExpiresIn: int(a.accessTTL.Seconds()), TokenType: "Bearer",
	})
}

func (a *authStore) refreshHandler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		RefreshToken string `json:"refresh_token"`
	}
	if err := decodeJSON(w, r, &req, 1<<20); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	expiry, ok := a.refreshes[req.RefreshToken]
	if !ok || time.Now().After(expiry) {
		delete(a.refreshes, req.RefreshToken)
		writeError(w, http.StatusUnauthorized, "invalid_refresh_token", "refresh token is invalid or expired")
		return
	}
	delete(a.refreshes, req.RefreshToken)
	a.gcLocked()
	access, refresh := randomToken(32), randomToken(48)
	a.access[access] = time.Now().Add(a.accessTTL)
	a.refreshes[refresh] = time.Now().Add(a.refreshTTL)
	writeJSON(w, http.StatusOK, strix.AuthTokens{
		AccessToken: access, RefreshToken: refresh, ExpiresIn: int(a.accessTTL.Seconds()), TokenType: "Bearer",
	})
}

func (a *authStore) middleware(next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		if token == "" {
			writeError(w, http.StatusUnauthorized, "unauthorized", "missing bearer token")
			return
		}
		ok := a.static != "" && subtle.ConstantTimeCompare([]byte(token), []byte(a.static)) == 1
		if !ok {
			a.mu.Lock()
			expiry, exists := a.access[token]
			if exists && time.Now().After(expiry) {
				delete(a.access, token)
				exists = false
			}
			a.mu.Unlock()
			ok = exists
		}
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized", "bearer token is invalid or expired")
			return
		}
		next(w, r)
	})
}

func (a *authStore) gcLocked() {
	now := time.Now()
	for token, expiry := range a.access {
		if now.After(expiry) {
			delete(a.access, token)
		}
	}
	for token, expiry := range a.refreshes {
		if now.After(expiry) {
			delete(a.refreshes, token)
		}
	}
}

type task struct {
	req           strix.CreateTaskRequest
	rec           strix.Task
	dir           string
	logPath       string
	controlPath   string
	cmd           *exec.Cmd
	resume        bool
	useFallback   bool
	fallbackTried bool
	paused        bool
	cancel        bool
	timedOut      bool
	timer         *time.Timer
}

type cachedDiscoveredAssets struct {
	modTimeNano int64
	size        int64
	targetsKey  string
	assets      []strix.Asset
}

type cachedDetailEntry struct {
	fingerprint string
	detail      strix.TaskDetail
}

type manager struct {
	mu            sync.Mutex
	cfg           config
	log           *slog.Logger
	tasks         map[string]*task
	running       int
	taskFile      map[string]string
	assetCacheMu  sync.Mutex
	assetCache    map[string]cachedDiscoveredAssets
	detailCacheMu sync.Mutex
	detailCache   map[string]cachedDetailEntry
	redactOnce    sync.Once
	redactSecrets []string
	redactHosts   []string
}

type taskSnapshot struct {
	id      string
	rec     strix.Task
	dir     string
	runDir  string
	logPath string
	model   string
}

type detailOptions struct {
	uiOnly    bool
	eventTail int
}

const (
	defaultUIEventTail = 300
	maxEventTail       = 5000
	maxAssetCacheSize  = 128
	maxDetailCacheSize = 64
)

func newManager(cfg config, log *slog.Logger) *manager {
	m := &manager{
		cfg: cfg, log: log, tasks: map[string]*task{}, taskFile: map[string]string{},
		assetCache: map[string]cachedDiscoveredAssets{},
	}
	entries, _ := os.ReadDir(filepath.Join(cfg.dataDir, "tasks"))
	now := time.Now().UTC()
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		dir := filepath.Join(cfg.dataDir, "tasks", entry.Name())
		var rec strix.Task
		if !readJSONFile(filepath.Join(dir, "task.json"), &rec) || rec.ID == "" {
			continue
		}
		resumeAfterRestart := rec.Status == "running" || rec.Status == "paused"
		if resumeAfterRestart {
			m.cleanupTaskSandboxes(rec.ID)
		}
		recoverTaskAfterRestart(&rec, now)
		t := &task{
			rec: rec, dir: dir, logPath: filepath.Join(dir, "task.log"),
			controlPath: filepath.Join(dir, "control.sock"),
			resume:      resumeAfterRestart && latestRunName(dir) != "",
			useFallback: rec.UseFallback, fallbackTried: rec.FallbackTried,
			req: strix.CreateTaskRequest{
				Name: rec.Name, Targets: rec.Targets, TargetList: rec.TargetList,
				TargetLists: rec.TargetLists, Instruction: rec.Instruction,
				InstructionFile: rec.InstructionFile,
				ScanMode:        rec.ScanMode, ScopeMode: rec.ScopeMode, DiffBase: rec.DiffBase,
				MaxBudgetUSD: rec.MaxBudgetUSD, MaxTurns: rec.MaxTurns,
				FailOn: rec.FailOn,
				Skills: rec.Skills, SkillsDirs: rec.SkillsDirs, SkillsDir: rec.SkillsDir,
				Config: rec.Config, MCPConfig: rec.MCPConfig,
				MCPServers: rec.MCPServers, MCPServer: rec.MCPServer,
				MCPExclude: rec.MCPExclude, Resume: rec.Resume,
				TimeoutSeconds:  rec.TimeoutSeconds,
				ActionApprovals: rec.ActionApprovals, ActionApprovalMode: rec.ActionApprovalMode,
				ActionApprovalTimeout:   rec.ActionApprovalTimeout,
				ActionApprovalOnTimeout: rec.ActionApprovalOnTimeout,
				WorkspaceFiles:          rec.WorkspaceFiles,
				SourceRepository:        rec.SourceRepository,
				SourceNamespace:         rec.SourceNamespace, Metadata: rec.Metadata,
			},
		}
		m.tasks[rec.ID] = t
		m.taskFile[rec.ID] = filepath.Join(dir, "task.json")
		_ = m.saveLocked(t)
	}
	m.pokeLocked()
	return m
}

func recoverTaskAfterRestart(rec *strix.Task, now time.Time) {
	if rec == nil {
		return
	}
	rec.Paused = false
	switch rec.Status {
	case "queued":
		// Concurrency waits and fallback retries remain queued across restarts.
		return
	case "running", "paused":
		rec.Status = "queued"
		rec.Paused = false
		rec.LastError = "Strix bridge restarted; task requeued from persisted run state"
		rec.FinishedAt = nil
		rec.ExitCode = nil
		rec.UpdatedAt = now
	case "cancelling":
		rec.Status = "cancelled"
		rec.LastError = "Strix bridge restarted while cancellation was in progress"
		rec.FinishedAt = timePtr(now)
	case "timing_out":
		rec.Status = "timed_out"
		rec.LastError = "Strix task exceeded its Orbitscale timeout"
		rec.FinishedAt = timePtr(now)
	}
}

func (m *manager) createTask(w http.ResponseWriter, r *http.Request) {
	var req strix.CreateTaskRequest
	if err := decodeJSON(w, r, &req, 4<<20); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	req, err := normalizeRequest(req)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_task", err.Error())
		return
	}
	m.mu.Lock()
	id := "strix-" + time.Now().UTC().Format("20060102t150405") + "-" + randomToken(5)
	dir := filepath.Join(m.cfg.dataDir, "tasks", id)
	if err := os.MkdirAll(filepath.Join(dir, "workspace"), 0o700); err != nil {
		m.mu.Unlock()
		writeError(w, http.StatusInternalServerError, "storage_error", err.Error())
		return
	}
	now := time.Now().UTC()
	rec := strix.Task{
		ID: id, Name: req.Name, Status: "queued", Targets: append([]string(nil), req.Targets...),
		TargetList: req.TargetList, TargetLists: req.TargetLists,
		Instruction: req.Instruction, InstructionFile: req.InstructionFile,
		ScanMode: req.ScanMode, ScopeMode: req.ScopeMode,
		DiffBase: req.DiffBase, MaxBudgetUSD: req.MaxBudgetUSD, MaxTurns: req.MaxTurns,
		FailOn: req.FailOn, Skills: req.Skills, SkillsDirs: req.SkillsDirs, SkillsDir: req.SkillsDir,
		Config: req.Config, MCPConfig: req.MCPConfig,
		MCPServers: req.MCPServers, MCPServer: req.MCPServer,
		MCPExclude: req.MCPExclude, Resume: req.Resume,
		TimeoutSeconds: req.TimeoutSeconds,
		CreatedAt:      now, UpdatedAt: now, WorkspaceFiles: req.WorkspaceFiles,
		ActionApprovals: req.ActionApprovals, ActionApprovalMode: req.ActionApprovalMode,
		ActionApprovalTimeout:   req.ActionApprovalTimeout,
		ActionApprovalOnTimeout: req.ActionApprovalOnTimeout,
		SourceRepository:        req.SourceRepository,
		SourceNamespace:         req.SourceNamespace, Metadata: req.Metadata,
	}
	t := &task{
		req: req, rec: rec, dir: dir,
		logPath: filepath.Join(dir, "task.log"), controlPath: filepath.Join(dir, "control.sock"),
	}
	m.tasks[id] = t
	m.taskFile[id] = filepath.Join(dir, "task.json")
	_ = m.saveLocked(t)
	m.pokeLocked()
	out := t.rec
	m.mu.Unlock()
	writeJSON(w, http.StatusCreated, out)
}

func (m *manager) listTasks(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	m.mu.Lock()
	out := make([]strix.Task, 0, len(m.tasks))
	for _, t := range m.tasks {
		m.refreshStatusLocked(t)
		out = append(out, t.rec)
	}
	m.mu.Unlock()
	slices.SortFunc(out, func(a, b strix.Task) int { return b.CreatedAt.Compare(a.CreatedAt) })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	writeJSON(w, http.StatusOK, out)
}

// listRepositories exposes only relative directory names under the private
// source root. Host paths and credentials never cross the bridge boundary.
func (m *manager) listRepositories(w http.ResponseWriter, r *http.Request) {
	namespace := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("namespace")))
	if !sourceNamespacePattern.MatchString(namespace) {
		writeError(w, http.StatusBadRequest, "namespace_required",
			"a valid source repository namespace is required")
		return
	}
	entries, err := os.ReadDir(filepath.Join(m.cfg.repoRoot, namespace))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeJSON(w, http.StatusOK, map[string]any{"repositories": []string{}})
			return
		}
		writeError(w, http.StatusInternalServerError, "repository_root_unavailable",
			"source repository root is unavailable")
		return
	}
	repositories := make([]string, 0, len(entries))
	for _, entry := range entries {
		if !entry.IsDir() || strings.HasPrefix(entry.Name(), ".") {
			continue
		}
		info, infoErr := entry.Info()
		if infoErr != nil || info.Mode()&os.ModeSymlink != 0 {
			continue
		}
		repositories = append(repositories, entry.Name())
	}
	slices.Sort(repositories)
	writeJSON(w, http.StatusOK, map[string]any{"repositories": repositories})
}

func (m *manager) getTask(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	t := m.tasks[r.PathValue("id")]
	if t != nil {
		m.refreshStatusLocked(t)
	}
	var out strix.Task
	if t != nil {
		out = t.rec
	}
	m.mu.Unlock()
	if t == nil {
		writeError(w, http.StatusNotFound, "not_found", "Strix task not found")
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func parseEventTail(r *http.Request, defaultTail int) int {
	raw := strings.TrimSpace(r.URL.Query().Get("tail"))
	if raw == "" {
		return defaultTail
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		return defaultTail
	}
	return min(n, maxEventTail)
}

func (m *manager) snapshotTask(id string) (taskSnapshot, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t := m.tasks[id]
	if t == nil {
		return taskSnapshot{}, false
	}
	m.refreshStatusLocked(t)
	rec := t.rec
	rec.Targets = slices.Clone(t.rec.Targets)
	return taskSnapshot{
		id:      t.rec.ID,
		rec:     rec,
		dir:     t.dir,
		runDir:  runDir(t),
		logPath: t.logPath,
		model:   m.modelFor(t),
	}, true
}

func (m *manager) getDetail(w http.ResponseWriter, r *http.Request) {
	snap, ok := m.snapshotTask(r.PathValue("id"))
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "Strix task not found")
		return
	}
	uiOnly := strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("view")), "ui")
	defaultTail := 0
	if uiOnly {
		defaultTail = defaultUIEventTail
	}
	opts := detailOptions{
		uiOnly:    uiOnly,
		eventTail: parseEventTail(r, defaultTail),
	}
	detail := m.buildDetail(snap, opts)
	writeJSON(w, http.StatusOK, detail)
}

func (m *manager) getRun(w http.ResponseWriter, r *http.Request) {
	m.tasksEndpoint(w, r, "run")
}

func (m *manager) getReport(w http.ResponseWriter, r *http.Request) {
	m.tasksEndpoint(w, r, "report")
}

func (m *manager) getFindings(w http.ResponseWriter, r *http.Request) {
	m.tasksEndpoint(w, r, "findings")
}

func (m *manager) getAssets(w http.ResponseWriter, r *http.Request) {
	m.tasksEndpoint(w, r, "assets")
}

func (m *manager) getEvents(w http.ResponseWriter, r *http.Request) {
	m.tasksEndpoint(w, r, "events")
}

func (m *manager) getAgents(w http.ResponseWriter, r *http.Request) {
	m.tasksEndpoint(w, r, "agents")
}

func (m *manager) getCoverage(w http.ResponseWriter, r *http.Request) {
	m.tasksEndpoint(w, r, "coverage")
}

func (m *manager) getApprovals(w http.ResponseWriter, r *http.Request) {
	m.tasksEndpoint(w, r, "approvals")
}

func (m *manager) getLogs(w http.ResponseWriter, r *http.Request) {
	m.tasksEndpoint(w, r, "logs")
}

func (m *manager) getArtifacts(w http.ResponseWriter, r *http.Request) {
	m.tasksEndpoint(w, r, "artifacts")
}

func (m *manager) getUsage(w http.ResponseWriter, r *http.Request) {
	m.tasksEndpoint(w, r, "usage")
}

func (m *manager) getApprovalHistory(w http.ResponseWriter, r *http.Request) {
	snap, ok := m.snapshotTask(r.PathValue("id"))
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "Strix task not found")
		return
	}
	approvals := m.redactValue(readApprovals(snap))
	writeJSON(w, http.StatusOK, map[string]any{"approvals": approvals})
}

func (m *manager) tasksEndpoint(w http.ResponseWriter, r *http.Request, key string) {
	snap, ok := m.snapshotTask(r.PathValue("id"))
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "Strix task not found")
		return
	}
	var out any
	switch key {
	case "run":
		out = m.redactObject(readRunDir(snap.runDir))
	case "report":
		out = m.redactText(readText(filepath.Join(snap.runDir, "penetration_test_report.md")))
	case "findings":
		_, findings := strix.ParseRunArtifacts(readRunDir(snap.runDir), readVulnerabilitiesDir(snap.runDir))
		m.redactFindings(findings)
		out = findings
	case "assets":
		assets, _ := strix.ParseRunArtifacts(readRunDir(snap.runDir), nil)
		assets = mergeAssets(assets, m.cachedDiscoveredAssets(snap))
		m.redactAssets(assets)
		out = assets
	case "events":
		events, _ := loadTaskEvents(snap, parseEventTail(r, 0))
		out = redactSlice(events, m.redactValue)
	case "agents":
		out = redactSlice(readAgentState(filepath.Join(snap.runDir, ".state", "agents.json")), m.redactValue)
	case "coverage":
		out = m.redactValue(readAnyJSON(filepath.Join(snap.runDir, "coverage.json")))
	case "approvals":
		out = m.redactValue(readApprovals(snap))
	case "logs":
		out = m.redactText(readTaskLogs(snap))
	case "artifacts":
		run := readRunDir(snap.runDir)
		findingsRaw := readVulnerabilitiesDir(snap.runDir)
		out = m.redactObject(map[string]any{
			"run": run, "findings": findingsRaw,
			"files": listArtifacts(snap.runDir),
		})
	case "usage":
		out = parseTaskUsage(snap, readRunDir(snap.runDir), m.cfg.llmBase)
	}
	writeJSON(w, http.StatusOK, out)
}

func (m *manager) control(action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		t := m.tasks[r.PathValue("id")]
		if t == nil {
			m.mu.Unlock()
			writeError(w, http.StatusNotFound, "not_found", "Strix task not found")
			return
		}
		m.refreshStatusLocked(t)
		var err error
		switch action {
		case "pause":
			err = m.pauseLocked(t)
		case "resume":
			err = m.resumeLocked(t)
		case "cancel":
			err = m.cancelLocked(t)
		}
		out := t.rec
		m.mu.Unlock()
		if err != nil {
			writeError(w, http.StatusConflict, "invalid_state", err.Error())
			return
		}
		writeJSON(w, http.StatusOK, out)
	}
}

func (m *manager) extend(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Seconds int `json:"seconds"`
	}
	if err := decodeJSON(w, r, &req, 1<<20); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if req.Seconds <= 0 {
		writeError(w, http.StatusBadRequest, "invalid_seconds", "seconds must be greater than 0")
		return
	}
	m.mu.Lock()
	t := m.tasks[r.PathValue("id")]
	if t == nil {
		m.mu.Unlock()
		writeError(w, http.StatusNotFound, "not_found", "Strix task not found")
		return
	}
	m.refreshStatusLocked(t)
	if terminal(t.rec.Status) {
		m.mu.Unlock()
		writeError(w, http.StatusConflict, "invalid_state", "cannot extend a terminal task")
		return
	}
	current := time.Duration(0)
	if t.rec.TimeoutAt != nil {
		current = time.Until(*t.rec.TimeoutAt)
		if current < 0 {
			current = 0
		}
	}
	newTimeout := current + time.Duration(req.Seconds)*time.Second
	timeoutAt := time.Now().UTC().Add(newTimeout)
	t.rec.TimeoutAt = &timeoutAt
	t.rec.TimeoutSeconds = int(newTimeout.Seconds())
	t.rec.UpdatedAt = time.Now().UTC()
	m.scheduleTimeoutLocked(t, newTimeout)
	_ = m.saveLocked(t)
	out := t.rec
	m.mu.Unlock()
	writeJSON(w, http.StatusOK, out)
}

func (m *manager) addInstruction(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Text string `json:"text"`
		Kind string `json:"kind"`
	}
	if err := decodeJSON(w, r, &req, 1<<20); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	text := strings.TrimSpace(req.Text)
	if text == "" {
		writeError(w, http.StatusBadRequest, "invalid_instruction", "text must not be empty")
		return
	}
	m.mu.Lock()
	t := m.tasks[r.PathValue("id")]
	if t == nil {
		m.mu.Unlock()
		writeError(w, http.StatusNotFound, "not_found", "Strix task not found")
		return
	}
	m.refreshStatusLocked(t)
	if t.cmd != nil && !terminal(t.rec.Status) {
		m.mu.Unlock()
		writeError(w, http.StatusConflict, "task_active", "pause or cancel the active task before appending an instruction")
		return
	}
	if t.rec.RunName == "" {
		t.rec.RunName = latestRunName(t.dir)
	}
	if t.rec.RunName == "" {
		m.mu.Unlock()
		writeError(w, http.StatusConflict, "not_resumable", "this task has no resumable Strix run artifacts")
		return
	}
	kind := strings.TrimSpace(req.Kind)
	if kind == "" {
		kind = "instruction"
	}
	addition := fmt.Sprintf("%s update: %s", titleCase(kind), text)
	if t.req.Instruction == "" {
		t.req.Instruction = addition
	} else {
		t.req.Instruction += "\n\n" + addition
	}
	t.rec.Instruction = t.req.Instruction
	t.rec.LastError = ""
	t.rec.Status = "queued"
	t.rec.FinishedAt = nil
	t.rec.ExitCode = nil
	t.rec.UpdatedAt = time.Now().UTC()
	t.resume = true
	_ = m.saveLocked(t)
	m.pokeLocked()
	out := t.rec
	m.mu.Unlock()
	writeJSON(w, http.StatusAccepted, out)
}

func (m *manager) retry(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Instruction string   `json:"instruction"`
		Targets     []string `json:"targets"`
	}
	_ = decodeJSON(w, r, &req, 1<<20)
	m.mu.Lock()
	source := m.tasks[r.PathValue("id")]
	if source == nil {
		m.mu.Unlock()
		writeError(w, http.StatusNotFound, "not_found", "Strix task not found")
		return
	}
	m.refreshStatusLocked(source)
	if !retryableTask(source.rec.Status) {
		m.mu.Unlock()
		writeError(w, http.StatusConflict, "task_active", "only a terminal task can be retried")
		return
	}
	sourceID := source.rec.ID
	create := source.req
	create.Name = strings.TrimSpace(source.rec.Name + " retry")
	if strings.TrimSpace(req.Instruction) != "" {
		create.Instruction += "\n\nFollow-up: " + strings.TrimSpace(req.Instruction)
	}
	if len(req.Targets) > 0 {
		create.Targets = append([]string(nil), req.Targets...)
	}
	m.mu.Unlock()

	raw, _ := json.Marshal(create)
	next := newTaskThroughManager(m, raw)
	if next == nil {
		writeError(w, http.StatusInternalServerError, "retry_failed", "could not create retry task")
		return
	}
	m.mu.Lock()
	next.rec.RetryOf = sourceID
	_ = m.saveLocked(next)
	out := next.rec
	m.mu.Unlock()
	writeJSON(w, http.StatusCreated, out)
}

// steer forwards a live user message to one running Strix agent through the
// private coordinator control socket created by control_driver.py.
func (m *manager) steer(w http.ResponseWriter, r *http.Request) {
	var req struct {
		AgentID string `json:"agent_id"`
		Message string `json:"message"`
	}
	if err := decodeJSON(w, r, &req, 1<<20); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	req.AgentID = strings.TrimSpace(req.AgentID)
	req.Message = strings.TrimSpace(req.Message)
	if req.AgentID == "" || req.Message == "" {
		writeError(w, http.StatusBadRequest, "invalid_steer",
			"agent_id and a non-empty message are required")
		return
	}

	m.mu.Lock()
	t := m.tasks[r.PathValue("id")]
	if t != nil {
		m.refreshStatusLocked(t)
	}
	var controlPath string
	if t != nil {
		controlPath = t.controlPath
	}
	status := ""
	paused := false
	if t != nil {
		status, paused = t.rec.Status, t.paused
	}
	m.mu.Unlock()
	if t == nil {
		writeError(w, http.StatusNotFound, "not_found", "Strix task not found")
		return
	}
	if terminal(status) || paused {
		writeError(w, http.StatusConflict, "task_not_running", "live steering requires an unpaused running task")
		return
	}

	out, err := controlCall(r.Context(), controlPath, map[string]any{
		"op": "steer", "agent_id": req.AgentID, "message": req.Message,
	})
	if err != nil {
		writeError(w, http.StatusConflict, "control_unavailable", "live Strix control is unavailable for this run")
		return
	}
	if ok, _ := out["ok"].(bool); !ok {
		writeError(w, http.StatusConflict, "not_delivered", "the agent is no longer available to receive a message")
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// decideApproval resolves one exact pending action approval. Unknown, expired,
// or already-settled IDs return conflict, matching Strix's native viewer.
func (m *manager) decideApproval(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ApprovalID string `json:"approval_id"`
		Approved   *bool  `json:"approved"`
	}
	if err := decodeJSON(w, r, &req, 1<<20); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	req.ApprovalID = strings.TrimSpace(req.ApprovalID)
	if req.ApprovalID == "" || req.Approved == nil {
		writeError(w, http.StatusBadRequest, "invalid_decision", "approval_id and boolean approved are required")
		return
	}

	m.mu.Lock()
	t := m.tasks[r.PathValue("id")]
	if t != nil {
		m.refreshStatusLocked(t)
	}
	var controlPath string
	if t != nil {
		controlPath = t.controlPath
	}
	status := ""
	if t != nil {
		status = t.rec.Status
	}
	m.mu.Unlock()
	if t == nil {
		writeError(w, http.StatusNotFound, "not_found", "Strix task not found")
		return
	}
	if terminal(status) {
		writeError(w, http.StatusConflict, "approvals_unavailable", "the run has already finished")
		return
	}

	out, err := controlCall(r.Context(), controlPath, map[string]any{
		"op": "approval_decide", "approval_id": req.ApprovalID, "approved": *req.Approved,
	})
	if err != nil {
		writeError(w, http.StatusConflict, "control_unavailable", "live Strix approvals are unavailable for this run")
		return
	}
	if ok, _ := out["ok"].(bool); !ok {
		writeError(w, http.StatusConflict, "approval_already_settled_or_unknown",
			"approval is unknown, expired, or already settled")
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func controlCall(ctx context.Context, socketPath string, payload map[string]any) (map[string]any, error) {
	socketPath = strings.TrimSpace(socketPath)
	if socketPath == "" {
		return nil, errors.New("control socket is unavailable")
	}
	dialer := net.Dialer{Timeout: 3 * time.Second}
	conn, err := dialer.DialContext(ctx, "unix", socketPath)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	deadline := time.Now().Add(20 * time.Second)
	_ = conn.SetDeadline(deadline)
	if err := json.NewEncoder(conn).Encode(payload); err != nil {
		return nil, err
	}
	var out map[string]any
	if err := json.NewDecoder(conn).Decode(&out); err != nil {
		return nil, err
	}
	return out, nil
}

func newTaskThroughManager(m *manager, raw []byte) *task {
	var req strix.CreateTaskRequest
	if json.Unmarshal(raw, &req) != nil {
		return nil
	}
	req, err := normalizeRequest(req)
	if err != nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	id := "strix-" + time.Now().UTC().Format("20060102t150405") + "-" + randomToken(5)
	dir := filepath.Join(m.cfg.dataDir, "tasks", id)
	if os.MkdirAll(filepath.Join(dir, "workspace"), 0o700) != nil {
		return nil
	}
	now := time.Now().UTC()
	rec := strix.Task{
		ID: id, Name: req.Name, Status: "queued", Targets: req.Targets,
		TargetList: req.TargetList, TargetLists: req.TargetLists,
		Instruction: req.Instruction, InstructionFile: req.InstructionFile,
		ScanMode: req.ScanMode, ScopeMode: req.ScopeMode, DiffBase: req.DiffBase,
		MaxBudgetUSD: req.MaxBudgetUSD, MaxTurns: req.MaxTurns,
		FailOn: req.FailOn,
		Skills: req.Skills, SkillsDirs: req.SkillsDirs, SkillsDir: req.SkillsDir,
		Config: req.Config, MCPConfig: req.MCPConfig,
		MCPServers: req.MCPServers, MCPServer: req.MCPServer,
		MCPExclude: req.MCPExclude, Resume: req.Resume,
		TimeoutSeconds: req.TimeoutSeconds, CreatedAt: now, UpdatedAt: now,
		WorkspaceFiles: req.WorkspaceFiles, ActionApprovals: req.ActionApprovals,
		ActionApprovalMode: req.ActionApprovalMode, ActionApprovalTimeout: req.ActionApprovalTimeout,
		ActionApprovalOnTimeout: req.ActionApprovalOnTimeout,
		SourceRepository:        req.SourceRepository,
		SourceNamespace:         req.SourceNamespace, Metadata: req.Metadata,
	}
	t := &task{
		req: req, rec: rec, dir: dir,
		logPath: filepath.Join(dir, "task.log"), controlPath: filepath.Join(dir, "control.sock"),
	}
	m.tasks[id] = t
	m.taskFile[id] = filepath.Join(dir, "task.json")
	_ = m.saveLocked(t)
	m.pokeLocked()
	return t
}

func (m *manager) pokeLocked() {
	for m.cfg.maxConcurrent <= 0 || m.running < m.cfg.maxConcurrent {
		var next *task
		for _, t := range m.tasks {
			if t.cmd == nil && t.rec.Status == "queued" {
				if next == nil || t.rec.CreatedAt.Before(next.rec.CreatedAt) {
					next = t
				}
			}
		}
		if next == nil {
			return
		}
		if err := m.startLocked(next); err != nil {
			next.rec.Status = "failed"
			next.rec.LastError = err.Error()
			next.rec.FinishedAt = timePtr(time.Now().UTC())
			next.rec.UpdatedAt = time.Now().UTC()
			_ = m.saveLocked(next)
		}
	}
}

type stagedTaskInputs struct {
	instructionFile string
	targetLists     []string
	configFile      string
	mcpConfigFile   string
	skillsDirs      []string
}

func (m *manager) prepareTaskCommand(t *task, runName string, resume bool) ([]string, error) {
	if err := writeWorkspaceFiles(t); err != nil {
		return nil, err
	}
	staged, err := stageTaskInputs(t)
	if err != nil {
		return nil, err
	}
	args := []string{"-n"}
	if resume {
		args = append(args, "--resume", runName)
	} else {
		for _, target := range t.req.Targets {
			args = append(args, "--target", target)
		}
		if t.req.SourceRepository != "" {
			repoPath, repoErr := m.resolveRepository(t.req.SourceNamespace, t.req.SourceRepository)
			if repoErr != nil {
				return nil, repoErr
			}
			args = append(args, "--target", repoPath)
		}
		for _, targetListPath := range staged.targetLists {
			args = append(args, "--target-list", targetListPath)
		}
	}
	if strings.TrimSpace(t.req.ScanMode) != "" {
		args = append(args, "--scan-mode", t.req.ScanMode)
	}
	if strings.TrimSpace(t.req.ScopeMode) != "" {
		args = append(args, "--scope-mode", t.req.ScopeMode)
	}
	if strings.TrimSpace(t.req.DiffBase) != "" {
		args = append(args, "--diff-base", t.req.DiffBase)
	}
	if strings.TrimSpace(t.req.FailOn) != "" {
		args = append(args, "--fail-on", t.req.FailOn)
	}
	if t.req.MaxBudgetUSD > 0 {
		args = append(args, "--max-budget", strconv.FormatFloat(t.req.MaxBudgetUSD, 'f', 6, 64))
	}
	if t.req.MaxTurns > 0 {
		args = append(args, "--max-turns", strconv.Itoa(t.req.MaxTurns))
	}
	if len(t.req.Skills) > 0 {
		args = append(args, "--skills", strings.Join(t.req.Skills, ","))
	}
	for _, dir := range staged.skillsDirs {
		args = append(args, "--skills-dir", dir)
	}
	if staged.instructionFile != "" {
		args = append(args, "--instruction-file", staged.instructionFile)
	} else if strings.TrimSpace(t.req.Instruction) != "" {
		args = append(args, "--instruction", t.req.Instruction)
	}
	if staged.configFile != "" {
		args = append(args, "--config", staged.configFile)
	}
	if staged.mcpConfigFile != "" {
		args = append(args, "--mcp-config", staged.mcpConfigFile)
	}
	for _, server := range strix.EffectiveMCPServers(t.req.MCPServers, t.req.MCPServer) {
		args = append(args, "--mcp-server", server)
	}
	for _, excluded := range t.req.MCPExclude {
		if value := strings.TrimSpace(excluded); value != "" {
			args = append(args, "--mcp-exclude", value)
		}
	}
	for _, file := range t.req.WorkspaceFiles {
		src := filepath.Join(t.dir, "workspace", filepath.FromSlash(file.Path))
		dest := strings.TrimSpace(file.Path)
		if dest == "" {
			continue
		}
		args = append(args, "--workspace-file", src+":"+dest)
	}
	return args, nil
}

func stageTaskInputs(t *task) (stagedTaskInputs, error) {
	var staged stagedTaskInputs
	stagedDir := filepath.Join(t.dir, "staged")
	if err := os.MkdirAll(stagedDir, 0o700); err != nil {
		return staged, err
	}
	stagedRoot, err := os.OpenRoot(stagedDir)
	if err != nil {
		return staged, err
	}
	defer stagedRoot.Close()
	writeFile := func(rel, content string) (string, error) {
		rel = filepath.ToSlash(strings.TrimSpace(rel))
		if !validRelativePath(rel) {
			return "", fmt.Errorf("staged input path %q is invalid", rel)
		}
		cleanRel := filepath.Clean(filepath.FromSlash(rel))
		if dir := filepath.Dir(cleanRel); dir != "." && dir != "" {
			if err := stagedRoot.MkdirAll(dir, 0o700); err != nil {
				return "", err
			}
		}
		if err := stagedRoot.WriteFile(cleanRel, []byte(content), 0o600); err != nil {
			return "", err
		}
		return filepath.Join(stagedDir, cleanRel), nil
	}
	if strings.TrimSpace(t.req.InstructionFile) != "" {
		content := t.req.InstructionFile
		if strings.TrimSpace(t.req.Instruction) != "" {
			content = strings.TrimSpace(t.req.Instruction) + "\n\n" + content
		}
		path, err := writeFile("instructions.txt", content)
		if err != nil {
			return staged, err
		}
		staged.instructionFile = path
	}
	if strings.TrimSpace(t.req.TargetList) != "" {
		path, err := writeFile("target-list-1.txt", t.req.TargetList)
		if err != nil {
			return staged, err
		}
		staged.targetLists = append(staged.targetLists, path)
	}
	for i, file := range t.req.TargetLists {
		rel := strings.TrimSpace(file.Path)
		if rel == "" {
			rel = fmt.Sprintf("target-list-%d.txt", len(staged.targetLists)+1+i)
		}
		path, err := writeFile(rel, file.Content)
		if err != nil {
			return staged, err
		}
		staged.targetLists = append(staged.targetLists, path)
	}
	if strings.TrimSpace(t.req.Config) != "" {
		path, err := writeFile("config.json", t.req.Config)
		if err != nil {
			return staged, err
		}
		staged.configFile = path
	}
	if strings.TrimSpace(t.req.MCPConfig) != "" {
		path, err := writeFile("mcp-servers.json", t.req.MCPConfig)
		if err != nil {
			return staged, err
		}
		staged.mcpConfigFile = path
	}
	workspaceRoot := filepath.Join(t.dir, "workspace")
	skillsDirs := strix.EffectiveSkillsDirs(t.req.SkillsDirs, t.req.SkillsDir)
	if len(skillsDirs) > 0 {
		wsRoot, openErr := os.OpenRoot(workspaceRoot)
		if openErr != nil {
			return staged, fmt.Errorf("skills_dir requires a task workspace: %w", openErr)
		}
		defer wsRoot.Close()
		for _, raw := range skillsDirs {
			rel := filepath.ToSlash(strings.TrimSpace(raw))
			if !validRelativePath(rel) {
				return staged, fmt.Errorf("skills_dir %q must be a relative directory inside the task workspace", raw)
			}
			cleanRel := filepath.Clean(filepath.FromSlash(rel))
			info, statErr := wsRoot.Stat(cleanRel)
			if statErr != nil || !info.IsDir() {
				return staged, fmt.Errorf("skills_dir %q is not a directory in the task workspace", raw)
			}
			staged.skillsDirs = append(staged.skillsDirs, filepath.Join(workspaceRoot, cleanRel))
		}
	}
	return staged, nil
}

func (m *manager) startLocked(t *task) error {
	runName := t.rec.RunName
	resume := t.resume
	t.resume = false
	if !resume && strings.TrimSpace(t.req.Resume) != "" {
		resume = true
		runName = strings.TrimSpace(t.req.Resume)
	}
	if resume && runName == "" {
		runName = latestRunName(t.dir)
	}
	if resume && runName == "" {
		return fmt.Errorf("no resumable Strix run found")
	}
	args, err := m.prepareTaskCommand(t, runName, resume)
	if err != nil {
		return err
	}
	driverPath := filepath.Join(t.dir, "control_driver.py")
	if err := os.WriteFile(driverPath, controlDriverSource, 0o700); err != nil {
		return fmt.Errorf("write Strix control driver: %w", err)
	}
	if t.controlPath == "" {
		t.controlPath = filepath.Join(t.dir, "control.sock")
	}
	_ = os.Remove(t.controlPath)
	logFile, err := os.OpenFile(t.logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	argsPath := filepath.Join(t.dir, "driver_args.json")
	argsRaw, err := json.Marshal(args)
	if err != nil {
		_ = logFile.Close()
		return err
	}
	if err := os.WriteFile(argsPath, argsRaw, 0o600); err != nil {
		_ = logFile.Close()
		return err
	}
	cmd := exec.Command("python3", driverPath)
	cmd.Dir = t.dir
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	taskHome := filepath.Join(t.dir, "home")
	_ = os.MkdirAll(taskHome, 0o700)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	inputRate, outputRate, cachedRate := strix.TokenRates(m.modelFor(t))
	cmd.Env = append(taskCommandEnvironment(os.Environ()), frameworkProxyEnv(m.cfg)...)
	cmd.Env = append(cmd.Env,
		"HOME="+taskHome,
		"STRIX_IMAGE="+m.cfg.sandboxImage,
		"STRIX_TELEMETRY=0",
		"STRIX_RUN_ID="+t.rec.ID,
		"STRIX_RUN_TYPE=orbitscale-strix",
		"LLM_API_BASE="+m.cfg.llmBase,
		"STRIX_LLM="+m.modelFor(t),
		"STRIX_LLM_INPUT_COST_PER_MTOK="+strconv.FormatFloat(inputRate, 'f', 6, 64),
		"STRIX_LLM_OUTPUT_COST_PER_MTOK="+strconv.FormatFloat(outputRate, 'f', 6, 64),
		"STRIX_LLM_CACHED_INPUT_COST_PER_MTOK="+strconv.FormatFloat(cachedRate, 'f', 6, 64),
		"STRIX_ACTION_APPROVALS="+boolString(t.req.ActionApprovals),
		"STRIX_ORBITSCALE_CONTROL_SOCKET="+t.controlPath,
		"STRIX_ORBITSCALE_ARGS_FILE="+argsPath,
	)
	if t.req.ActionApprovalMode != "" {
		cmd.Env = append(cmd.Env, "STRIX_ACTION_APPROVAL_MODE="+t.req.ActionApprovalMode)
	}
	if t.req.ActionApprovalTimeout > 0 {
		cmd.Env = append(cmd.Env, "STRIX_ACTION_APPROVAL_TIMEOUT_SECONDS="+strconv.Itoa(t.req.ActionApprovalTimeout))
	}
	if t.req.ActionApprovalOnTimeout != "" {
		cmd.Env = append(cmd.Env, "STRIX_ACTION_APPROVAL_ON_TIMEOUT="+t.req.ActionApprovalOnTimeout)
	}
	now := time.Now().UTC()
	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
		return fmt.Errorf("start strix: %w", err)
	}
	_ = logFile.Close()
	t.cmd = cmd
	t.paused = false
	t.cancel = false
	t.timedOut = false
	t.rec.Status = "running"
	t.rec.FallbackTried = t.fallbackTried
	t.rec.UseFallback = t.useFallback
	t.rec.StartedAt = &now
	t.rec.FinishedAt = nil
	t.rec.ExitCode = nil
	t.rec.LastError = ""
	t.rec.UpdatedAt = now
	if !resume {
		t.rec.TimeoutSeconds = normalizedTimeout(t.req.TimeoutSeconds)
	}
	if t.rec.TimeoutSeconds > 0 {
		timeoutAt := now.Add(time.Duration(t.rec.TimeoutSeconds) * time.Second)
		t.rec.TimeoutAt = &timeoutAt
		m.scheduleTimeoutLocked(t, time.Duration(t.rec.TimeoutSeconds)*time.Second)
	} else {
		t.rec.TimeoutAt = nil
		if t.timer != nil {
			t.timer.Stop()
			t.timer = nil
		}
	}
	m.running++
	_ = m.saveLocked(t)
	m.log.Info("Strix task started", "task_id", t.rec.ID, "pid", cmd.Process.Pid, "resume", resume, "run_name", runName)
	go m.wait(t, cmd)
	return nil
}

func (m *manager) wait(t *task, cmd *exec.Cmd) {
	err := cmd.Wait()
	m.mu.Lock()
	defer m.mu.Unlock()
	if t.cmd != cmd {
		return
	}
	t.cmd = nil
	t.paused = false
	m.running--
	now := time.Now().UTC()
	t.rec.UpdatedAt = now
	t.rec.FinishedAt = &now
	if t.timer != nil {
		t.timer.Stop()
		t.timer = nil
	}
	code := cmd.ProcessState.ExitCode()
	t.rec.ExitCode = &code
	t.rec.RunName = latestRunName(t.dir)
	run := readRun(t)
	switch {
	case t.timedOut:
		t.rec.Status = "timed_out"
		t.rec.LastError = "Strix task exceeded its Orbitscale timeout"
	case t.cancel:
		t.rec.Status = "cancelled"
		t.rec.LastError = "Strix task cancelled"
	default:
		runStatus := strings.ToLower(firstString(run, "status"))
		switch {
		case runStatus == "completed" || code == 0 || code == 2:
			t.rec.Status = "completed"
		case runStatus == "interrupted":
			t.rec.Status = "interrupted"
		case runStatus == "stopped":
			t.rec.Status = "stopped"
		case runStatus == "failed" || code == 1:
			t.rec.Status = "failed"
			t.rec.LastError = "Strix exited with code " + strconv.Itoa(code)
		default:
			t.rec.Status = "failed"
			t.rec.LastError = "Strix exited with code " + strconv.Itoa(code) + ": " + errorString(err)
		}
	}
	_ = m.saveLocked(t)
	m.log.Info("Strix task finished", "task_id", t.rec.ID, "status", t.rec.Status, "exit_code", code, "error", errorString(err))
	if t.rec.Status == "failed" && !t.fallbackTried && m.cfg.fallbackModel != "" && m.cfg.fallbackModel != m.modelFor(t) {
		m.cleanupTaskSandboxes(t.rec.ID)
		t.fallbackTried = true
		t.useFallback = true
		t.rec.FallbackTried = true
		t.rec.UseFallback = true
		t.resume = latestRunName(t.dir) != ""
		t.rec.Status = "queued"
		t.rec.FinishedAt = nil
		t.rec.ExitCode = nil
		t.rec.LastError = "Primary model failed; retrying with alternate model"
		t.rec.UpdatedAt = now
		_ = m.saveLocked(t)
		m.log.Warn("Strix primary model failed; retrying with fallback", "task_id", t.rec.ID)
	} else {
		m.cleanupTaskSandboxes(t.rec.ID)
	}
	m.pokeLocked()
}

// cleanupTaskSandboxes removes sandbox containers left behind after a bridge
// restart, forced stop, or incomplete Strix teardown. STRIX_RUN_ID is inherited
// by Strix's Docker client and persisted as the strix-run-id container label.
func (m *manager) cleanupTaskSandboxes(taskID string) {
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		return
	}
	dockerBin := strings.TrimSpace(m.cfg.dockerBin)
	if dockerBin == "" {
		dockerBin = "docker"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, dockerBin, "ps", "-aq", "--filter", "label=strix-run-id="+taskID).Output()
	if err != nil {
		m.log.Warn("list stale Strix sandboxes", "task_id", taskID, "error", err)
		return
	}
	ids := make([]string, 0)
	for _, line := range strings.Split(string(out), "\n") {
		id := strings.TrimSpace(line)
		if regexp.MustCompile(`^[a-f0-9]{12,64}$`).MatchString(id) {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return
	}
	args := append([]string{"rm", "-f"}, ids...)
	if raw, err := exec.CommandContext(ctx, dockerBin, args...).CombinedOutput(); err != nil {
		m.log.Warn("remove stale Strix sandboxes", "task_id", taskID, "error", err, "output", m.redactText(string(raw)))
		return
	}
	m.log.Info("removed stale Strix sandboxes", "task_id", taskID, "count", len(ids))
}

func (m *manager) modelFor(t *task) string {
	if t != nil && t.useFallback && m.cfg.fallbackModel != "" {
		return m.cfg.fallbackModel
	}
	return m.cfg.model
}

func (m *manager) pauseLocked(t *task) error {
	if t.cmd == nil || t.cmd.Process == nil || terminal(t.rec.Status) {
		return errors.New("task is not running")
	}
	if t.paused {
		return nil
	}
	if err := t.cmd.Process.Signal(syscall.SIGSTOP); err != nil {
		return err
	}
	t.paused = true
	t.rec.Paused = true
	t.rec.Status = "paused"
	t.rec.UpdatedAt = time.Now().UTC()
	return m.saveLocked(t)
}

func (m *manager) resumeLocked(t *task) error {
	if t.cmd == nil || t.cmd.Process == nil {
		return errors.New("task process is not running; use retry or add an instruction to resume from artifacts")
	}
	if !t.paused {
		return nil
	}
	if err := t.cmd.Process.Signal(syscall.SIGCONT); err != nil {
		return err
	}
	t.paused = false
	t.rec.Paused = false
	t.rec.Status = "running"
	t.rec.UpdatedAt = time.Now().UTC()
	return m.saveLocked(t)
}

func (m *manager) cancelLocked(t *task) error {
	if t.cmd == nil || t.cmd.Process == nil {
		if !terminal(t.rec.Status) {
			t.rec.Status = "cancelled"
			now := time.Now().UTC()
			t.rec.FinishedAt = &now
			t.rec.UpdatedAt = now
			_ = m.saveLocked(t)
		}
		return nil
	}
	t.cancel = true
	t.rec.Status = "cancelling"
	t.rec.UpdatedAt = time.Now().UTC()
	_ = syscall.Kill(-t.cmd.Process.Pid, syscall.SIGCONT)
	if err := syscall.Kill(-t.cmd.Process.Pid, syscall.SIGINT); err != nil {
		_ = t.cmd.Process.Signal(syscall.SIGINT)
	}
	cmd := t.cmd
	time.AfterFunc(12*time.Second, func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		if t.cmd == cmd && cmd.Process != nil {
			if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); err != nil {
				_ = cmd.Process.Kill()
			}
		}
	})
	return m.saveLocked(t)
}

func (m *manager) scheduleTimeoutLocked(t *task, duration time.Duration) {
	if t.timer != nil {
		t.timer.Stop()
		t.timer = nil
	}
	if duration <= 0 {
		return
	}
	t.timer = time.AfterFunc(duration, func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		if t.cmd == nil || t.cmd.Process == nil || terminal(t.rec.Status) {
			return
		}
		t.timedOut = true
		t.rec.Status = "timing_out"
		t.rec.UpdatedAt = time.Now().UTC()
		_ = syscall.Kill(-t.cmd.Process.Pid, syscall.SIGCONT)
		if err := syscall.Kill(-t.cmd.Process.Pid, syscall.SIGINT); err != nil {
			_ = t.cmd.Process.Signal(syscall.SIGINT)
		}
		cmd := t.cmd
		time.AfterFunc(12*time.Second, func() {
			m.mu.Lock()
			defer m.mu.Unlock()
			if t.cmd == cmd && cmd.Process != nil {
				if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); err != nil {
					_ = cmd.Process.Kill()
				}
			}
		})
	})
}

func (m *manager) refreshStatusLocked(t *task) {
	if terminal(t.rec.Status) && t.rec.RunName != "" && t.rec.FinishedAt != nil {
		return
	}
	if t.cmd == nil && t.rec.RunName == "" {
		if name := latestRunName(t.dir); name != "" {
			t.rec.RunName = name
			_ = m.saveLocked(t)
		}
	}
	if run := readRun(t); len(run) > 0 {
		runStatus := strings.ToLower(firstString(run, "status"))
		if !terminal(t.rec.Status) && t.cmd != nil && runStatus == "completed" {
			// The process may still be tearing down; wait() will finalize it.
			t.rec.Status = "running"
		}
		if t.rec.FinishedAt == nil {
			t.rec.FinishedAt = parseTime(firstString(run, "end_time"))
		}
	}
}

func readApprovals(snap taskSnapshot) any {
	approvals := readAnyJSON(filepath.Join(snap.dir, ".state", "approvals.json"))
	if approvals == nil {
		approvals = readAnyJSON(filepath.Join(snap.runDir, "approvals.json"))
	}
	return approvals
}

func readTaskLogs(snap taskSnapshot) string {
	logs := readText(snap.logPath)
	if strixLog := readText(filepath.Join(snap.runDir, "strix.log")); strixLog != "" {
		logs += "\n\n--- Strix run log ---\n" + strixLog
	}
	return logs
}

func parseTaskUsage(snap taskSnapshot, run map[string]any, llmBase string) strix.Usage {
	usage := strix.ParseUsage(run)
	if usage.Model != "" {
		usage.Provider = providerFromModel(snap.model, llmBase)
	}
	return usage
}

func loadTaskEvents(snap taskSnapshot, tail int) ([]any, int) {
	events, total := readJSONLines(filepath.Join(snap.runDir, "events.jsonl"), tail)
	if len(events) == 0 && total == 0 {
		events, total = readAgentMessages(filepath.Join(snap.runDir, ".state", "agents.db"), tail)
	}
	return events, total
}

func fileFingerprint(path string) string {
	info, err := os.Stat(path)
	if err != nil {
		return "-"
	}
	return strconv.FormatInt(info.ModTime().UnixNano(), 36) + ":" + strconv.FormatInt(info.Size(), 36)
}

func detailFingerprint(snap taskSnapshot, opts detailOptions) string {
	parts := []string{
		snap.rec.Status,
		snap.rec.RunName,
		strconv.FormatInt(snap.rec.UpdatedAt.UnixNano(), 36),
		fileFingerprint(filepath.Join(snap.runDir, "run.json")),
		fileFingerprint(filepath.Join(snap.runDir, "vulnerabilities.json")),
		fileFingerprint(filepath.Join(snap.runDir, ".state", "agents.json")),
		fileFingerprint(filepath.Join(snap.runDir, "events.jsonl")),
		fileFingerprint(filepath.Join(snap.runDir, ".state", "agents.db")),
		fileFingerprint(filepath.Join(snap.dir, ".state", "approvals.json")),
		fileFingerprint(filepath.Join(snap.runDir, "approvals.json")),
	}
	if !opts.uiOnly {
		parts = append(parts,
			fileFingerprint(filepath.Join(snap.runDir, "coverage.json")),
			fileFingerprint(filepath.Join(snap.runDir, "penetration_test_report.md")),
			fileFingerprint(snap.logPath),
			fileFingerprint(filepath.Join(snap.runDir, "strix.log")),
		)
	}
	return strings.Join(parts, "|")
}

func (m *manager) buildDetail(snap taskSnapshot, opts detailOptions) strix.TaskDetail {
	cacheKey := snap.id + "\x00" + boolString(opts.uiOnly) + "\x00" + strconv.Itoa(opts.eventTail)
	fp := detailFingerprint(snap, opts)
	m.detailCacheMu.Lock()
	if m.detailCache != nil {
		if entry, ok := m.detailCache[cacheKey]; ok && entry.fingerprint == fp {
			cached := entry.detail
			m.detailCacheMu.Unlock()
			return cached
		}
	}
	m.detailCacheMu.Unlock()

	run := readRunDir(snap.runDir)
	findingsRaw := readVulnerabilitiesDir(snap.runDir)
	baseAssets, findings := strix.ParseRunArtifacts(run, findingsRaw)
	if len(run) > 0 {
		if name := firstString(run, "run_name"); name != "" && name != snap.rec.RunName {
			snap.rec.RunName = name
			m.mu.Lock()
			if t := m.tasks[snap.id]; t != nil && t.rec.RunName == "" {
				t.rec.RunName = name
			}
			m.mu.Unlock()
		}
	}
	approvals := readApprovals(snap)
	agents := readAgentState(filepath.Join(snap.runDir, ".state", "agents.json"))
	events, eventsTotal := loadTaskEvents(snap, opts.eventTail)
	usage := parseTaskUsage(snap, run, m.cfg.llmBase)
	detail := strix.TaskDetail{
		Task: snap.rec, Agents: agents, Events: events, EventsTotal: eventsTotal,
		Findings: findings, Approvals: approvals, Usage: usage,
	}
	if opts.uiOnly {
		if len(events) == 0 {
			detail.Logs = readTaskLogs(snap)
		}
	} else {
		detail.Run = run
		detail.Assets = mergeAssets(baseAssets, m.cachedDiscoveredAssets(snap))
		detail.Coverage = readAnyJSON(filepath.Join(snap.runDir, "coverage.json"))
		detail.Report = readText(filepath.Join(snap.runDir, "penetration_test_report.md"))
		detail.Artifacts = map[string]any{
			"run": run, "findings": findingsRaw,
			"files": listArtifacts(snap.runDir),
		}
		detail.Logs = readTaskLogs(snap)
	}
	m.redactDetail(&detail)
	m.detailCacheMu.Lock()
	if m.detailCache == nil {
		m.detailCache = map[string]cachedDetailEntry{}
	}
	if _, exists := m.detailCache[cacheKey]; !exists && len(m.detailCache) >= maxDetailCacheSize {
		for k := range m.detailCache {
			delete(m.detailCache, k)
			if len(m.detailCache) < maxDetailCacheSize {
				break
			}
		}
	}
	m.detailCache[cacheKey] = cachedDetailEntry{fingerprint: fp, detail: detail}
	m.detailCacheMu.Unlock()
	return detail
}

func (m *manager) cachedDiscoveredAssets(snap taskSnapshot) []strix.Asset {
	dbPath := filepath.Join(snap.runDir, ".state", "agents.db")
	info, err := os.Stat(dbPath)
	if err != nil {
		return nil
	}
	modNano := info.ModTime().UnixNano()
	size := info.Size()
	targetsKey := strings.Join(snap.rec.Targets, "\x00")
	m.assetCacheMu.Lock()
	if m.assetCache != nil {
		if cached, ok := m.assetCache[dbPath]; ok &&
			cached.modTimeNano == modNano && cached.size == size && cached.targetsKey == targetsKey {
			out := cloneAssetSlice(cached.assets)
			m.assetCacheMu.Unlock()
			return out
		}
	}
	m.assetCacheMu.Unlock()
	fresh := extractDiscoveredAssetsFromDB(dbPath, snap.rec.Targets)
	m.assetCacheMu.Lock()
	if m.assetCache == nil {
		m.assetCache = map[string]cachedDiscoveredAssets{}
	}
	if len(m.assetCache) >= maxAssetCacheSize {
		for k := range m.assetCache {
			delete(m.assetCache, k)
			if len(m.assetCache) < maxAssetCacheSize {
				break
			}
		}
	}
	m.assetCache[dbPath] = cachedDiscoveredAssets{
		modTimeNano: modNano,
		size:        size,
		targetsKey:  targetsKey,
		assets:      cloneAssetSlice(fresh),
	}
	m.assetCacheMu.Unlock()
	return fresh
}

func cloneAssetSlice(in []strix.Asset) []strix.Asset {
	if in == nil {
		return nil
	}
	out := make([]strix.Asset, len(in))
	for i, asset := range in {
		if asset.Data != nil {
			asset.Data = maps.Clone(asset.Data)
		}
		out[i] = asset
	}
	return out
}

func (m *manager) redactDetail(detail *strix.TaskDetail) {
	detail.Run = m.redactObject(detail.Run)
	detail.Agents = redactSlice(detail.Agents, m.redactValue)
	detail.Events = redactSlice(detail.Events, m.redactValue)
	detail.Coverage = m.redactValue(detail.Coverage)
	detail.Approvals = m.redactValue(detail.Approvals)
	detail.Artifacts = m.redactObject(detail.Artifacts)
	detail.Report = m.redactText(detail.Report)
	detail.Logs = m.redactText(detail.Logs)
	detail.Traceback = m.redactText(detail.Traceback)
	m.redactAssets(detail.Assets)
	m.redactFindings(detail.Findings)
}

func (m *manager) redactAssets(assets []strix.Asset) {
	for i := range assets {
		assets[i].Data = m.redactObject(assets[i].Data)
		assets[i].Value = m.redactText(assets[i].Value)
		assets[i].URL = m.redactText(assets[i].URL)
		if assets[i].Type == "endpoint" {
			assets[i].Value = strix.RedactURLSecrets(strix.RedactURLUserinfo(assets[i].Value))
		}
		assets[i].URL = strix.RedactURLSecrets(strix.RedactURLUserinfo(assets[i].URL))
	}
}

func (m *manager) redactFindings(findings []strix.Finding) {
	for i := range findings {
		findings[i].Data = m.redactObject(findings[i].Data)
		findings[i].Summary = m.redactText(findings[i].Summary)
		findings[i].Evidence = m.redactText(findings[i].Evidence)
		findings[i].Verification = m.redactText(findings[i].Verification)
	}
}

func (m *manager) redactObject(in map[string]any) map[string]any {
	if in == nil {
		return nil
	}
	out := make(map[string]any, len(in))
	for key, value := range in {
		out[key] = m.redactValue(value)
	}
	return out
}

func (m *manager) redactValue(value any) any {
	switch v := value.(type) {
	case string:
		return m.redactText(v)
	case map[string]any:
		return m.redactObject(v)
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = m.redactValue(item)
		}
		return out
	default:
		return value
	}
}

func redactSlice(in []any, redact func(any) any) []any {
	if in == nil {
		return nil
	}
	out := make([]any, len(in))
	for i, item := range in {
		out[i] = redact(item)
	}
	return out
}

func (m *manager) initRedactionConfig() {
	m.redactOnce.Do(func() {
		rawSecrets := []string{
			os.Getenv("LLM_API_KEY"), os.Getenv("OPENAI_API_KEY"),
			os.Getenv("STRIX_WRAPPER_PASSWORD"), os.Getenv("STRIX_WRAPPER_TOKEN"), m.cfg.staticToken,
		}
		for _, secret := range rawSecrets {
			if len(secret) >= 8 && !slices.Contains(m.redactSecrets, secret) {
				m.redactSecrets = append(m.redactSecrets, secret)
			}
		}
		if base := strings.TrimSpace(m.cfg.llmBase); base != "" {
			m.redactHosts = append(m.redactHosts, base)
			if parsed, err := url.Parse(base); err == nil && parsed.Host != "" {
				if !slices.Contains(m.redactHosts, parsed.Host) {
					m.redactHosts = append(m.redactHosts, parsed.Host)
				}
				if hostname := parsed.Hostname(); hostname != "" && !slices.Contains(m.redactHosts, hostname) {
					m.redactHosts = append(m.redactHosts, hostname)
				}
			}
		}
	})
}

func (m *manager) redactText(text string) string {
	if text == "" {
		return ""
	}
	m.initRedactionConfig()
	for _, secret := range m.redactSecrets {
		if strings.Contains(text, secret) {
			text = strings.ReplaceAll(text, secret, "[redacted]")
		}
	}
	if m.cfg.dataDir != "" && strings.Contains(text, m.cfg.dataDir) {
		text = strings.ReplaceAll(text, m.cfg.dataDir, "[private run storage]")
	}
	for _, host := range m.redactHosts {
		if strings.Contains(text, host) {
			text = strings.ReplaceAll(text, host, "[private model provider]")
		}
	}
	if m.cfg.listen != "" && strings.Contains(text, m.cfg.listen) {
		text = strings.ReplaceAll(text, m.cfg.listen, "[private bridge]")
	}
	if !strix.NeedsTextRedaction(text) {
		return text
	}
	text = privateRuntimeURLPattern.ReplaceAllString(text, "[private runtime endpoint]")
	text = strix.RedactRuntimeHostsInText(text)
	text = strix.RedactURLSecretsInText(text)
	return text
}

var privateRuntimeURLPattern = regexp.MustCompile(
	`(?i)https?://(?:127\.0\.0\.1|localhost|\[::1\]):\d+(?:/[^\s\"'<>]*)?`,
)

func readAgentState(path string) []any {
	raw := readAnyJSON(path)
	state, ok := raw.(map[string]any)
	if !ok {
		if rows, ok := raw.([]any); ok {
			return rows
		}
		return nil
	}
	statuses, _ := state["statuses"].(map[string]any)
	names, _ := state["names"].(map[string]any)
	parents, _ := state["parent_of"].(map[string]any)
	metadata, _ := state["metadata"].(map[string]any)
	out := make([]any, 0, len(statuses))
	for id, status := range statuses {
		entry := map[string]any{"id": id, "status": status}
		if names != nil && names[id] != nil {
			entry["name"] = names[id]
		}
		if parents != nil {
			entry["parent_id"] = parents[id]
		}
		if metadata != nil && metadata[id] != nil {
			entry["metadata"] = metadata[id]
		}
		out = append(out, entry)
	}
	return out
}

// readAgentMessages returns the live transcript from Strix's local agent
// database when telemetry JSONL is absent. When tail > 0, only the trailing tail
// rows are loaded from SQLite alongside the total message count.
func readAgentMessages(db string, tail int) ([]any, int) {
	if _, err := os.Stat(db); err != nil {
		return nil, 0
	}
	script := `
import json, sqlite3, sys
db = sys.argv[1]
tail = int(sys.argv[2]) if len(sys.argv) > 2 else 0
total = 0
rows = []
try:
    con = sqlite3.connect(db)
    total = int(con.execute("select count(*) from agent_messages").fetchone()[0])
    if tail > 0:
        rows = list(con.execute(
            "select session_id, message_data, created_at from "
            "(select id, session_id, message_data, created_at from agent_messages order by id desc limit ?) "
            "order by id asc",
            (tail,),
        ))
    else:
        rows = list(con.execute("select session_id, message_data, created_at from agent_messages order by id"))
    con.close()
except Exception:
    rows = []
out = []
for session_id, message_data, created_at in rows:
    try:
        payload = json.loads(message_data)
    except Exception:
        payload = {"raw": str(message_data)}
    out.append({"agent_id": session_id, "created_at": created_at, "message": payload})
print(json.dumps({"total": total, "items": out}, separators=(",", ":"), default=str))
`
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "python3", "-c", script, db, strconv.Itoa(max(tail, 0)))
	raw, err := cmd.Output()
	if err != nil {
		return nil, 0
	}
	var payload struct {
		Total int   `json:"total"`
		Items []any `json:"items"`
	}
	if json.Unmarshal(raw, &payload) != nil {
		return nil, 0
	}
	return payload.Items, max(payload.Total, len(payload.Items))
}

// extractDiscoveredAssetsFromDB reads Strix's local agent transcript database and
// extracts only in-scope hostnames/URLs and host:port observations. It uses the
// Python standard library already present in the bridge image; no framework or
// scanner binary is installed on the Orbitscale host.
func extractDiscoveredAssetsFromDB(db string, targetList []string) []strix.Asset {
	if _, err := os.Stat(db); err != nil {
		return nil
	}
	targets, _ := json.Marshal(targetList)
	script := `
import json, re, sqlite3, sys
from urllib.parse import urlsplit
db, targets_json = sys.argv[1], sys.argv[2]
targets = json.loads(targets_json or "[]")
allowed = []
for target in targets:
    raw = str(target or "").strip()
    value = raw if "://" in raw else "//" + raw
    try:
        host = (urlsplit(value).hostname or "").strip(".").lower()
    except Exception:
        host = ""
    if host and host not in allowed:
        allowed.append(host)
def in_scope(host):
    host = (host or "").strip(".").lower()
    return any(host == root or host.endswith("." + root) for root in allowed)
try:
    con = sqlite3.connect(db)
    messages = [row[0] for row in con.execute("select message_data from agent_messages")]
except Exception:
    messages = []
text = "\n".join(str(m) for m in messages)
url_re = re.compile(r'https?://[^\s"\'<>\\\])}]+', re.I)
host_re = re.compile(r'(?<![/\w.-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63})(?::([0-9]{1,5}))?', re.I)
seen = set()
out = []
def add(kind, value, host="", url="", port=None):
    value = (value or "").strip().rstrip(".,;:" + chr(96))
    if not value or (kind + "\0" + value) in seen:
        return
    seen.add(kind + "\0" + value)
    out.append({"type": kind, "value": value, "domain": host, "url": url, "port": port})
for match in url_re.finditer(text):
    raw = match.group(0)
    try:
        parsed = urlsplit(raw)
        host = (parsed.hostname or "").strip(".").lower()
        port = parsed.port
    except Exception:
        continue
    if not in_scope(host):
        continue
    add("endpoint", raw, host, raw, port)
    add("domain", host, host)
    if port:
        add("service", host + ":" + str(port), host, raw, port)
for match in host_re.finditer(text):
    host = (match.group(1) or "").strip(".").lower()
    if not in_scope(host):
        continue
    add("domain", host, host)
    raw_port = match.group(2)
    if raw_port:
        try:
            port = int(raw_port)
        except ValueError:
            continue
        if 0 < port <= 65535:
            add("service", host + ":" + str(port), host, "", port)
print(json.dumps(out, separators=(",", ":")))
`
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "python3", "-c", script, db, string(targets))
	raw, err := cmd.Output()
	if err != nil {
		return nil
	}
	var rows []struct {
		Type   string `json:"type"`
		Value  string `json:"value"`
		Domain string `json:"domain"`
		URL    string `json:"url"`
		Port   *int   `json:"port"`
	}
	if json.Unmarshal(raw, &rows) != nil {
		return nil
	}
	out := make([]strix.Asset, 0, len(rows))
	for _, row := range rows {
		value := cleanDiscoveredValue(row.Value)
		rawURL := cleanDiscoveredValue(row.URL)
		if row.Type == "endpoint" {
			value = strix.RedactURLSecrets(strix.RedactURLUserinfo(value))
		}
		rawURL = strix.RedactURLSecrets(strix.RedactURLUserinfo(rawURL))
		if value == "" {
			continue
		}
		sum := sha256.Sum256([]byte(row.Type + "\x00" + value))
		out = append(out, strix.Asset{
			ExternalID: hex.EncodeToString(sum[:11]), Type: row.Type, Value: value,
			Domain: row.Domain, URL: rawURL, Port: row.Port,
			Data: map[string]any{"source": "agent_transcript"},
		})
	}
	return out
}

func cleanDiscoveredValue(value string) string {
	value = strings.TrimSpace(value)
	path := strings.SplitN(value, "?", 2)[0]
	if strings.HasSuffix(path, "/...") {
		return ""
	}
	return strings.TrimRight(value, ".,;:`")
}

func mergeAssets(primary, extra []strix.Asset) []strix.Asset {
	out := make([]strix.Asset, 0, len(primary)+len(extra))
	seen := map[string]struct{}{}
	for _, asset := range append(primary, extra...) {
		key := asset.Type + "\x00" + asset.ExternalID
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, asset)
	}
	return out
}

func normalizeRequest(req strix.CreateTaskRequest) (strix.CreateTaskRequest, error) {
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		req.Name = "Orbitscale Strix task"
	}
	req.TargetList = strings.TrimSpace(req.TargetList)
	req.Resume = strings.TrimSpace(req.Resume)
	if len(req.Targets) == 0 && req.TargetList == "" && len(req.TargetLists) == 0 && req.Resume == "" {
		return req, errors.New("at least one target, target-list source, or resume run is required")
	}
	cleanTargets := make([]string, 0, len(req.Targets))
	for _, raw := range req.Targets {
		target := strings.TrimSpace(raw)
		if target == "" {
			return req, errors.New("each target must be a non-empty value")
		}
		if strings.Contains(target, "\x00") || strings.HasPrefix(target, "/") || strings.HasPrefix(target, ".") {
			return req, fmt.Errorf("target %q is not a network target", target)
		}
		cleanTargets = append(cleanTargets, target)
	}
	req.Targets = cleanTargets
	for i := range req.TargetLists {
		path := filepath.ToSlash(strings.TrimSpace(req.TargetLists[i].Path))
		if path != "" && !validRelativePath(path) {
			return req, fmt.Errorf("target list path %q is invalid", path)
		}
		req.TargetLists[i].Path = path
	}
	switch req.ScanMode {
	case "", "quick", "standard", "deep":
	default:
		return req, errors.New("scan_mode must be quick, standard, or deep")
	}
	if req.ScanMode == "" {
		req.ScanMode = "deep"
	}
	switch req.ScopeMode {
	case "", "auto", "diff", "full":
	default:
		return req, errors.New("scope_mode must be auto, diff, or full")
	}
	if req.ScopeMode == "" {
		req.ScopeMode = "auto"
	}
	switch req.FailOn {
	case "", "critical", "high", "medium", "low", "info":
	default:
		return req, errors.New("fail_on must be critical, high, medium, low, or info")
	}
	if req.MaxTurns < 0 {
		return req, errors.New("max_turns cannot be negative")
	}
	if req.MaxBudgetUSD < 0 {
		return req, errors.New("max_budget_usd cannot be negative")
	}
	if req.TimeoutSeconds < 0 {
		return req, errors.New("timeout_seconds cannot be negative")
	}
	req.TimeoutSeconds = normalizedTimeout(req.TimeoutSeconds)
	switch req.ActionApprovalMode {
	case "", "auto", "ask":
	default:
		return req, errors.New("action_approval_mode must be auto or ask")
	}
	switch req.ActionApprovalOnTimeout {
	case "", "block", "allow":
	default:
		return req, errors.New("action_approval_on_timeout must be block or allow")
	}
	if req.ActionApprovalTimeout < 0 {
		return req, errors.New("action_approval_timeout_seconds cannot be negative")
	}
	for i := range req.WorkspaceFiles {
		path := filepath.ToSlash(strings.TrimSpace(req.WorkspaceFiles[i].Path))
		if !validRelativePath(path) {
			return req, fmt.Errorf("workspace file path %q is invalid", path)
		}
		req.WorkspaceFiles[i].Path = path
	}
	for _, raw := range strix.EffectiveSkillsDirs(req.SkillsDirs, req.SkillsDir) {
		if !validRelativePath(filepath.ToSlash(strings.TrimSpace(raw))) {
			return req, fmt.Errorf("skills_dir %q is invalid", raw)
		}
	}
	req.SourceRepository = strings.TrimSpace(req.SourceRepository)
	if req.SourceRepository != "" {
		req.SourceNamespace = strings.ToLower(strings.TrimSpace(req.SourceNamespace))
		if !sourceNamespacePattern.MatchString(req.SourceNamespace) {
			return req, errors.New("source_namespace is required for a source repository")
		}
		cleaned := filepath.ToSlash(req.SourceRepository)
		if !validRelativePath(cleaned) {
			return req, errors.New("source_repository must be a relative repository name")
		}
		req.SourceRepository = cleaned
	}
	return req, nil
}

func normalizedTimeout(seconds int) int {
	// Zero (or negative, normalized by callers) means no Orbitscale wall-clock
	// timeout. Positive values are honored verbatim with no artificial bounds.
	if seconds <= 0 {
		return 0
	}
	return seconds
}

func (m *manager) resolveRepository(namespace, name string) (string, error) {
	root, err := filepath.Abs(m.cfg.repoRoot)
	if err != nil {
		return "", fmt.Errorf("resolve source repository root: %w", err)
	}
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", fmt.Errorf("source repository root is unavailable: %w", err)
	}
	namespace = strings.ToLower(strings.TrimSpace(namespace))
	if !sourceNamespacePattern.MatchString(namespace) {
		return "", errors.New("source repository namespace is invalid")
	}
	if strings.TrimSpace(name) == "" {
		return "", errors.New("source repository is invalid")
	}
	name = relativeSlashPath(name)
	if name == "" || strings.Contains(name, "..") {
		return "", errors.New("source repository is invalid")
	}
	full := filepath.Join(realRoot, namespace, filepath.FromSlash(name))
	realFull, err := filepath.EvalSymlinks(full)
	if err != nil {
		return "", fmt.Errorf("source repository is unavailable: %w", err)
	}
	rel, err := filepath.Rel(realRoot, realFull)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", errors.New("source repository escapes the configured root")
	}
	info, err := os.Stat(realFull)
	if err != nil || !info.IsDir() {
		return "", errors.New("source repository is not a directory")
	}
	return realFull, nil
}

func relativeSlashPath(value string) string {
	return filepath.ToSlash(filepath.Clean(filepath.FromSlash(strings.TrimSpace(value))))
}

func providerFromModel(model, baseURL string) string {
	model = strings.TrimSpace(model)
	if provider, rest, ok := strings.Cut(model, "/"); ok && provider != "" && strings.TrimSpace(rest) != "" {
		return strings.ToLower(strings.TrimSpace(provider))
	}
	if parsed, err := url.Parse(strings.TrimSpace(baseURL)); err == nil {
		if host := strings.ToLower(parsed.Hostname()); host != "" {
			return host
		}
	}
	return "custom"
}

func titleCase(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	return strings.ToUpper(value[:1]) + value[1:]
}

func validRelativePath(path string) bool {
	if path == "" || strings.HasPrefix(path, "/") || strings.ContainsAny(path, "\x00:") {
		return false
	}
	for _, part := range strings.Split(path, "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return true
}

func taskCommandEnvironment(base []string) []string {
	out := make([]string, 0, len(base))
	hasExtraHeaders := false
	for _, entry := range base {
		key, value, _ := strings.Cut(entry, "=")
		switch {
		case key == "DATABASE_URL", key == "PGPASSWORD", key == "POSTGRES_PASSWORD":
			continue
		case strings.HasPrefix(key, "ORBITSCALE_"):
			continue
		case strings.HasPrefix(key, "STRIX_WRAPPER_"):
			continue
		case key == "STRIX_ACCESS_TTL", key == "STRIX_REFRESH_TTL":
			continue
		case key == "LLM_EXTRA_HEADERS":
			hasExtraHeaders = true
			out = append(out, key+"="+normalizeLLMExtraHeaders(value))
		default:
			out = append(out, entry)
		}
	}
	if !hasExtraHeaders {
		out = append(out, "LLM_EXTRA_HEADERS={}")
	}
	return out
}

func normalizeLLMExtraHeaders(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return "{}"
	}
	return value
}

func writeWorkspaceFiles(t *task) error {
	if len(t.req.WorkspaceFiles) == 0 {
		return nil
	}
	workspaceRoot := filepath.Join(t.dir, "workspace")
	if err := os.MkdirAll(workspaceRoot, 0o700); err != nil {
		return err
	}
	wsRoot, err := os.OpenRoot(workspaceRoot)
	if err != nil {
		return err
	}
	defer wsRoot.Close()
	for _, file := range t.req.WorkspaceFiles {
		rel := filepath.ToSlash(strings.TrimSpace(file.Path))
		if !validRelativePath(rel) {
			return fmt.Errorf("workspace file escapes task directory")
		}
		cleanRel := filepath.Clean(filepath.FromSlash(rel))
		if dir := filepath.Dir(cleanRel); dir != "." && dir != "" {
			if err := wsRoot.MkdirAll(dir, 0o700); err != nil {
				return err
			}
		}
		if err := wsRoot.WriteFile(cleanRel, []byte(file.Content), 0o600); err != nil {
			return err
		}
	}
	return nil
}

func (m *manager) saveLocked(t *task) error {
	path := m.taskFile[t.rec.ID]
	if path == "" {
		path = filepath.Join(t.dir, "task.json")
		m.taskFile[t.rec.ID] = path
	}
	raw, err := json.MarshalIndent(t.rec, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func runDir(t *task) string {
	name := t.rec.RunName
	if name == "" {
		name = latestRunName(t.dir)
	}
	if name == "" {
		return filepath.Join(t.dir, "strix_runs", "missing")
	}
	return filepath.Join(t.dir, "strix_runs", name)
}

func latestRunName(taskDir string) string {
	base := filepath.Join(taskDir, "strix_runs")
	entries, err := os.ReadDir(base)
	if err != nil {
		return ""
	}
	var best string
	var bestTime time.Time
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		path := filepath.Join(base, entry.Name(), "run.json")
		info, err := os.Stat(path)
		if err != nil || info.IsDir() {
			continue
		}
		if best == "" || info.ModTime().After(bestTime) {
			best, bestTime = entry.Name(), info.ModTime()
		}
	}
	return best
}

func readRun(t *task) map[string]any {
	return readRunDir(runDir(t))
}

func readRunDir(dir string) map[string]any {
	value := readAnyJSON(filepath.Join(dir, "run.json"))
	if out, ok := value.(map[string]any); ok {
		return out
	}
	return map[string]any{}
}

func readVulnerabilitiesDir(dir string) []map[string]any {
	value := readAnyJSON(filepath.Join(dir, "vulnerabilities.json"))
	rows, ok := value.([]any)
	if !ok {
		return nil
	}
	out := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		if m, ok := row.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

func readAnyJSON(path string) any {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var out any
	if json.Unmarshal(raw, &out) != nil {
		return nil
	}
	return out
}

func readJSONLines(path string, maxItems int) ([]any, int) {
	file, err := os.Open(path)
	if err != nil {
		return nil, 0
	}
	defer file.Close()
	if maxItems <= 0 {
		maxItems = maxEventTail
	}
	ring := make([]any, 0)
	pos := 0
	total := 0
	dec := json.NewDecoder(file)
	for {
		var item any
		if err := dec.Decode(&item); err != nil {
			break
		}
		total++
		if len(ring) < maxItems {
			ring = append(ring, item)
		} else {
			ring[pos] = item
			pos = (pos + 1) % maxItems
		}
	}
	if pos == 0 {
		return ring, total
	}
	out := make([]any, len(ring))
	copy(out, ring[pos:])
	copy(out[len(ring)-pos:], ring[:pos])
	return out, total
}

func readJSONFile(path string, out any) bool {
	raw, err := os.ReadFile(path)
	return err == nil && json.Unmarshal(raw, out) == nil
}

func readText(path string) string {
	file, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer file.Close()
	const maxBytes int64 = 4 << 20
	if info, err := file.Stat(); err == nil && info.Size() > maxBytes {
		_, _ = file.Seek(info.Size()-maxBytes, io.SeekStart)
	}
	raw, _ := io.ReadAll(io.LimitReader(file, maxBytes))
	return string(raw)
}

func listArtifacts(dir string) []map[string]any {
	out := make([]map[string]any, 0)
	_ = filepath.WalkDir(dir, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if path == dir {
			return nil
		}
		info, infoErr := entry.Info()
		if infoErr != nil {
			return nil
		}
		rel, relErr := filepath.Rel(dir, path)
		if relErr != nil {
			rel = entry.Name()
		}
		out = append(out, map[string]any{
			"name": entry.Name(), "path": filepath.ToSlash(rel),
			"directory": entry.IsDir(), "size": info.Size(),
			"modified_at": info.ModTime().UTC(),
		})
		return nil
	})
	return out
}

func firstString(m map[string]any, keys ...string) string {
	for _, key := range keys {
		if value, ok := m[key]; ok {
			switch v := value.(type) {
			case string:
				if strings.TrimSpace(v) != "" {
					return strings.TrimSpace(v)
				}
			case json.Number:
				return string(v)
			}
		}
	}
	return ""
}

func parseTime(raw string) *time.Time {
	if raw == "" {
		return nil
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02 15:04:05 MST"} {
		if value, err := time.Parse(layout, raw); err == nil {
			u := value.UTC()
			return &u
		}
	}
	return nil
}

func terminal(status string) bool {
	switch status {
	case "completed", "failed", "cancelled", "stopped", "interrupted", "timed_out",
		"token_budget_exceeded", "cancelling", "timing_out":
		return true
	default:
		return false
	}
}

func retryableTask(status string) bool {
	switch status {
	case "completed", "failed", "cancelled", "stopped", "interrupted", "timed_out", "token_budget_exceeded":
		return true
	default:
		return false
	}
}

func boolString(v bool) string {
	if v {
		return "1"
	}
	return "0"
}

func timePtr(v time.Time) *time.Time { return new(v) }

func errorString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func randomToken(bytes int) string {
	buf := make([]byte, bytes)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return base64.RawURLEncoding.EncodeToString(buf)
}

func requestLog(next http.Handler, log *slog.Logger) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		next.ServeHTTP(w, r)
		log.Debug("bridge request", "method", r.Method, "path", r.URL.Path, "duration", time.Since(start))
	})
}

func decodeJSON(w http.ResponseWriter, r *http.Request, out any, maxBytes int64) error {
	defer r.Body.Close()
	if maxBytes > 0 {
		r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	return dec.Decode(out)
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]any{"error": code, "message": message})
}

func env(key, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(key)); value != "" {
		return value
	}
	return fallback
}

func envInt(key string, fallback int) int {
	if value, err := strconv.Atoi(strings.TrimSpace(os.Getenv(key))); err == nil {
		return value
	}
	return fallback
}

func envDuration(key string, fallback time.Duration) time.Duration {
	if value, err := time.ParseDuration(strings.TrimSpace(os.Getenv(key))); err == nil && value > 0 {
		return value
	}
	return fallback
}
