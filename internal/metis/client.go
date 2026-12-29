package metis

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Client runs the Metis CLI in isolated per-task workspaces.
type Client struct {
	cfg  Config
	mu   sync.Mutex
	runs map[string]*runningRun
}

type runningRun struct {
	cancel context.CancelFunc
}

func New(cfg Config) *Client {
	cfg.Binary = strings.TrimSpace(cfg.Binary)
	cfg.Venv = strings.TrimSpace(cfg.Venv)
	cfg.Container = strings.TrimSpace(cfg.Container)
	cfg.ContainerBinary = strings.TrimSpace(cfg.ContainerBinary)
	if cfg.ContainerBinary == "" {
		cfg.ContainerBinary = "metis"
	}
	cfg.RepoRoot = filepath.Clean(strings.TrimSpace(cfg.RepoRoot))
	cfg.WorkspaceRoot = filepath.Clean(strings.TrimSpace(cfg.WorkspaceRoot))
	cfg.Model = firstNonEmpty(cfg.Model, DefaultModel)
	cfg.BaseURL = firstNonEmpty(cfg.BaseURL, DefaultBaseURL)
	cfg.EmbeddingModel = firstNonEmpty(cfg.EmbeddingModel, DefaultEmbeddingModel)
	cfg.EmbeddingBaseURL = firstNonEmpty(cfg.EmbeddingBaseURL, cfg.BaseURL)
	cfg.Backend = firstNonEmpty(strings.ToLower(cfg.Backend), "chroma")
	if len(cfg.Formats) == 0 {
		cfg.Formats = []string{"json", "sarif", "html", "csv"}
	}
	cfg.LogLevel = firstNonEmpty(strings.ToUpper(cfg.LogLevel), "ERROR")
	// Timeout and Concurrency intentionally keep zero as "unlimited/upstream
	// default"; no artificial timeout or concurrency cap is injected.
	return &Client{cfg: cfg, runs: map[string]*runningRun{}}
}

func (c *Client) Config() Config {
	if c == nil {
		return Config{}
	}
	return c.cfg
}

func (c *Client) Configured() bool {
	if c == nil {
		return false
	}
	return c.cfg.RepoRoot != "" && c.cfg.RepoRoot != "." &&
		c.cfg.WorkspaceRoot != "" && c.cfg.WorkspaceRoot != "." &&
		strings.TrimSpace(c.cfg.APIKey) != "" &&
		strings.TrimSpace(c.cfg.Model) != "" &&
		strings.TrimSpace(c.cfg.BaseURL) != ""
}

func (c *Client) binaryPath() (string, error) {
	if c == nil {
		return "", errors.New("metis is not configured")
	}
	if c.cfg.Venv != "" {
		venvBin := filepath.Join(c.cfg.Venv, "bin", "metis")
		if info, err := os.Stat(venvBin); err == nil && !info.IsDir() {
			return venvBin, nil
		}
		python := filepath.Join(c.cfg.Venv, "bin", "python")
		if info, err := os.Stat(python); err == nil && !info.IsDir() {
			return python, nil
		}
		return "", errors.New("metis virtualenv is unavailable")
	}
	bin := firstNonEmpty(c.cfg.Binary, "metis")
	if strings.ContainsRune(bin, filepath.Separator) {
		info, err := os.Stat(bin)
		if err != nil || info.IsDir() {
			return "", errors.New("metis CLI binary is unavailable")
		}
		return bin, nil
	}
	found, err := exec.LookPath(bin)
	if err != nil {
		return "", errors.New("metis CLI binary is unavailable")
	}
	return found, nil
}

func (c *Client) commandEnv(overrides map[string]string) []string {
	allow := map[string]bool{
		"PATH": true, "HOME": true, "TMPDIR": true, "TEMP": true, "TMP": true,
		"USER": true, "LOGNAME": true, "SHELL": true, "LANG": true, "LC_ALL": true,
		"SSL_CERT_FILE": true, "SSL_CERT_DIR": true, "VIRTUAL_ENV": true,
		"HTTPS_PROXY": true, "HTTP_PROXY": true, "NO_PROXY": true,
		"https_proxy": true, "http_proxy": true, "no_proxy": true,
		"DOCKER_HOST": true,
	}
	merged := map[string]string{
		"OPENAI_API_KEY":       c.cfg.APIKey,
		"OPENAI_BASE_URL":      firstNonEmpty(c.cfg.BaseURL, DefaultBaseURL),
		"PYTHONUNBUFFERED":     "1",
		"LANGSMITH_TRACING":    "false",
		"LANGCHAIN_TRACING_V2": "false",
	}
	for _, entry := range c.cfg.ExtraEnv {
		key, value, ok := strings.Cut(entry, "=")
		if ok && strings.TrimSpace(key) != "" {
			merged[strings.TrimSpace(key)] = value
		}
	}
	for key, value := range overrides {
		merged[key] = value
	}
	env := make([]string, 0, len(allow)+len(merged))
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		if !allow[key] {
			continue
		}
		if _, replaced := merged[key]; replaced {
			continue
		}
		env = append(env, entry)
	}
	keys := make([]string, 0, len(merged))
	for key := range merged {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	for _, key := range keys {
		if strings.TrimSpace(merged[key]) != "" {
			env = append(env, key+"="+merged[key])
		}
	}
	return env
}

func (c *Client) newCommand(ctx context.Context, workspace string, args []string) (*exec.Cmd, error) {
	overrides := map[string]string{
		"OPENAI_API_KEY":       c.cfg.APIKey,
		"OPENAI_BASE_URL":      c.cfg.BaseURL,
		"PYTHONUNBUFFERED":     "1",
		"LANGSMITH_TRACING":    "false",
		"LANGCHAIN_TRACING_V2": "false",
	}
	if c.cfg.Container != "" {
		// Publish the workspace into the container at the same absolute path.
		containerArgs := []string{"run", "--rm", "-i", "--security-opt", "no-new-privileges"}
		if workspace != "" {
			containerArgs = append(containerArgs, "--volume", workspace+":"+workspace, "--workdir", workspace)
		}
		keys := []string{"OPENAI_API_KEY", "OPENAI_BASE_URL"}
		for _, entry := range c.cfg.ExtraEnv {
			if key, _, ok := strings.Cut(entry, "="); ok && strings.TrimSpace(key) != "" {
				keys = appendUnique(keys, strings.TrimSpace(key))
			}
		}
		for _, key := range keys {
			containerArgs = append(containerArgs, "-e", key)
		}
		containerArgs = append(containerArgs, c.cfg.Container, c.cfg.ContainerBinary)
		containerArgs = append(containerArgs, args...)
		docker, err := exec.LookPath("docker")
		if err != nil {
			return nil, errors.New("docker is unavailable for container Metis")
		}
		cmd := exec.CommandContext(ctx, docker, containerArgs...)
		if workspace != "" {
			cmd.Dir = workspace
		}
		cmd.Env = c.commandEnv(overrides)
		return cmd, nil
	}
	bin, err := c.binaryPath()
	if err != nil {
		return nil, err
	}
	argv := args
	if c.cfg.Venv != "" && filepath.Base(bin) == "python" {
		argv = append([]string{"-m", "metis"}, args...)
	}
	cmd := exec.CommandContext(ctx, bin, argv...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		} else {
			return err
		}
	}
	if workspace != "" {
		cmd.Dir = workspace
	}
	cmd.Env = c.commandEnv(overrides)
	return cmd, nil
}

func (c *Client) Health(ctx context.Context) error {
	if !c.Configured() {
		return errors.New("metis is not configured")
	}
	for _, dir := range []string{c.cfg.RepoRoot, c.cfg.WorkspaceRoot} {
		info, err := os.Stat(dir)
		if err != nil || !info.IsDir() {
			return fmt.Errorf("metis directory is unavailable: %s", filepath.Base(dir))
		}
	}
	checkCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd, err := c.newCommand(checkCtx, "", []string{"--version"})
	if err != nil {
		return err
	}
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		message := strings.TrimSpace(c.Redact(out.String()))
		if message == "" {
			message = err.Error()
		}
		return fmt.Errorf("metis CLI health check failed: %s", message)
	}
	return nil
}

func (c *Client) Repositories(orgID string) []string {
	if c == nil || c.cfg.RepoRoot == "" || c.cfg.RepoRoot == "." {
		return []string{}
	}
	namespace := strings.TrimSpace(orgID)
	if namespace == "" || !safeNamespace.MatchString(namespace) {
		return []string{}
	}
	root := filepath.Join(c.cfg.RepoRoot, namespace)
	if _, err := os.Stat(filepath.Join(root, ".git")); err == nil {
		return []string{"."}
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return []string{}
	}
	var repos []string
	for _, entry := range entries {
		if !entry.IsDir() || strings.HasPrefix(entry.Name(), ".") {
			continue
		}
		full := filepath.Join(root, entry.Name())
		if _, err := os.Stat(filepath.Join(full, ".git")); err == nil || dirHasFiles(full) {
			repos = append(repos, entry.Name())
		}
	}
	slices.Sort(repos)
	return repos
}

func dirHasFiles(dir string) bool {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for _, entry := range entries {
		if entry.IsDir() {
			switch entry.Name() {
			case ".git", "node_modules", "vendor", "dist", ".metis":
				continue
			}
			if dirHasFiles(filepath.Join(dir, entry.Name())) {
				return true
			}
			continue
		}
		if !strings.HasPrefix(entry.Name(), ".") {
			return true
		}
	}
	return false
}

func (c *Client) ResolveRepository(orgID, repo string) (string, error) {
	if c == nil || c.cfg.RepoRoot == "" || c.cfg.RepoRoot == "." {
		return "", errors.New("metis repository root is not configured")
	}
	namespace := strings.TrimSpace(orgID)
	if namespace == "" || !safeNamespace.MatchString(namespace) {
		return "", errors.New("invalid organization namespace")
	}
	root, err := filepath.Abs(filepath.Join(c.cfg.RepoRoot, namespace))
	if err != nil {
		return "", err
	}
	repo = strings.TrimSpace(repo)
	if repo == "" {
		return "", errors.New("repository is required")
	}
	if filepath.IsAbs(repo) || strings.Contains(repo, "..") {
		return "", errors.New("repository must be a relative path under the configured repository root")
	}
	full := filepath.Join(root, filepath.Clean(repo))
	realFull, err := filepath.EvalSymlinks(full)
	if err != nil {
		return "", fmt.Errorf("source repository %q is unavailable", repo)
	}
	if _, statErr := os.Stat(root); statErr == nil {
		realRoot, rootErr := filepath.EvalSymlinks(root)
		if rootErr != nil {
			return "", errors.New("repository root is unavailable")
		}
		rel, relErr := filepath.Rel(realRoot, realFull)
		if relErr != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return "", errors.New("repository escapes the configured root")
		}
	}
	info, err := os.Stat(realFull)
	if err != nil || !info.IsDir() {
		return "", errors.New("repository is not a directory")
	}
	return realFull, nil
}

var allowedGitHosts = map[string]bool{
	"github.com": true, "gitlab.com": true, "bitbucket.org": true, "codeberg.org": true,
}

func validateRepositoryURL(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("repository URL is required")
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" {
		return nil, errors.New("repository URL must be a public HTTPS Git URL")
	}
	if parsed.User != nil {
		return nil, errors.New("repository URL must not contain credentials")
	}
	host := strings.ToLower(strings.TrimPrefix(parsed.Hostname(), "www."))
	if !allowedGitHosts[host] {
		return nil, errors.New("repository host must be github.com, gitlab.com, bitbucket.org, or codeberg.org")
	}
	if ip := net.ParseIP(parsed.Hostname()); ip != nil {
		return nil, errors.New("repository URL must use a public Git host")
	}
	return parsed, nil
}

func repositoryNameFromURL(parsed *url.URL) (string, error) {
	cleaned := strings.Trim(strings.TrimSpace(parsed.Path), "/")
	parts := strings.Split(cleaned, "/")
	if len(parts) < 2 {
		return "", errors.New("repository URL must include an owner and repository name")
	}
	name := strings.TrimSuffix(parts[len(parts)-1], ".git")
	name = sanitizeFileName(name)
	if name == "" || name == "." || name == ".." {
		return "", errors.New("repository URL has an invalid repository name")
	}
	return name, nil
}

// AddRepository clones a public HTTPS Git repository into the tenant namespace.
// When URL is empty, an existing directory name/path under the namespace is
// selected so operators can register pre-mounted repositories.
func (c *Client) AddRepository(ctx context.Context, orgID string, req RepositoryRequest) (string, error) {
	if c == nil || c.cfg.RepoRoot == "" || c.cfg.RepoRoot == "." {
		return "", errors.New("metis repository root is not configured")
	}
	namespace := strings.TrimSpace(orgID)
	if namespace == "" || !safeNamespace.MatchString(namespace) {
		return "", errors.New("invalid organization namespace")
	}
	orgRoot := filepath.Join(c.cfg.RepoRoot, namespace)
	if err := os.MkdirAll(orgRoot, 0o750); err != nil {
		return "", err
	}
	if strings.TrimSpace(req.URL) == "" {
		selector := strings.TrimSpace(firstNonEmpty(req.Name, req.Path, req.Branch))
		if selector == "" {
			return "", errors.New("repository URL is required")
		}
		if _, err := c.ResolveRepository(orgID, selector); err != nil {
			return "", err
		}
		return filepath.ToSlash(filepath.Clean(selector)), nil
	}
	parsed, err := validateRepositoryURL(req.URL)
	if err != nil {
		return "", err
	}
	name := sanitizeFileName(firstNonEmpty(req.Name, ""))
	if strings.TrimSpace(req.Name) == "" {
		name, err = repositoryNameFromURL(parsed)
		if err != nil {
			return "", err
		}
	}
	branch, err := cleanGitBranch(req.Branch)
	if err != nil {
		return "", err
	}
	finalPath := filepath.Join(orgRoot, name)
	if _, statErr := os.Stat(finalPath); statErr == nil {
		return "", fmt.Errorf("repository %q already exists", name)
	}
	tempPath := filepath.Join(orgRoot, ".clone-"+strconv.FormatInt(time.Now().UnixNano(), 36))
	args := []string{"clone", "--depth", "1", "--single-branch"}
	if branch != "" {
		args = append(args, "--branch="+branch)
	}
	args = append(args, "--", parsed.String(), tempPath)
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = orgRoot
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		_ = os.RemoveAll(tempPath)
		message := strings.TrimSpace(out.String())
		if message == "" {
			message = err.Error()
		}
		return "", fmt.Errorf("repository clone failed: %s", c.Redact(message))
	}
	if err := os.Rename(tempPath, finalPath); err != nil {
		_ = os.RemoveAll(tempPath)
		return "", fmt.Errorf("repository could not be stored: %w", err)
	}
	return name, nil
}

const gitBranchAlphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._/-"

func cleanGitBranch(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	if len(raw) > 200 || strings.HasPrefix(raw, "-") || strings.HasPrefix(raw, "/") ||
		strings.HasSuffix(raw, "/") || strings.HasSuffix(raw, ".lock") ||
		strings.Contains(raw, "..") || strings.Contains(raw, "//") {
		return "", errors.New("repository branch is invalid")
	}
	buf := make([]byte, 0, len(raw))
	for i := 0; i < len(raw); i++ {
		idx := strings.IndexByte(gitBranchAlphabet, raw[i])
		if idx < 0 {
			return "", errors.New("repository branch is invalid")
		}
		buf = append(buf, gitBranchAlphabet[idx])
	}
	return string(buf), nil
}

func (c *Client) workspacePath(orgID, taskID string) (string, error) {
	if c == nil || c.cfg.WorkspaceRoot == "" || c.cfg.WorkspaceRoot == "." {
		return "", errors.New("metis workspace root is not configured")
	}
	if !safeNamespace.MatchString(strings.TrimSpace(orgID)) {
		return "", errors.New("invalid organization namespace")
	}
	if !safeNamespace.MatchString(strings.TrimSpace(taskID)) {
		return "", errors.New("invalid task id")
	}
	return filepath.Join(c.cfg.WorkspaceRoot, orgID, taskID), nil
}

func copyTree(src, dst string) error {
	srcInfo, err := os.Stat(src)
	if err != nil {
		return err
	}
	if !srcInfo.IsDir() {
		return errors.New("source repository is not a directory")
	}
	if err := os.MkdirAll(dst, 0o750); err != nil {
		return err
	}
	return filepath.WalkDir(src, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if path == src {
			return nil
		}
		name := entry.Name()
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if name == ".git" || name == ".metis" || name == "chromadb" || name == "node_modules" {
				return filepath.SkipDir
			}
			return os.MkdirAll(filepath.Join(dst, rel), 0o750)
		}
		if entry.Type()&os.ModeSymlink != 0 || !entry.Type().IsRegular() {
			// Symlinks and special files are skipped so a source repository
			// cannot redirect a review outside the isolated copy.
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if err := os.MkdirAll(filepath.Dir(target), 0o750); err != nil {
			return err
		}
		in, err := os.Open(path)
		if err != nil {
			return err
		}
		out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, info.Mode().Perm())
		if err != nil {
			in.Close()
			return err
		}
		if _, copyErr := io.Copy(out, in); copyErr != nil {
			in.Close()
			out.Close()
			return copyErr
		}
		if closeErr := out.Close(); closeErr != nil {
			in.Close()
			return closeErr
		}
		return in.Close()
	})
}

// PrepareWorkspace creates the preserved per-task workspace and copies the
// source repository once. Resume/retry reuses checkpoints and artifacts.
func (c *Client) PrepareWorkspace(orgID, taskID, name string, sourceRepo string, repository string) (string, error) {
	workspace, err := c.workspacePath(orgID, taskID)
	if err != nil {
		return "", err
	}
	for _, dir := range []string{
		workspace,
		filepath.Join(workspace, "artifacts"),
		filepath.Join(workspace, "exports"),
		filepath.Join(workspace, "logs"),
		filepath.Join(workspace, "traces"),
		filepath.Join(workspace, "patches"),
		filepath.Join(workspace, "prompts"),
		filepath.Join(workspace, "config"),
	} {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return "", err
		}
	}
	repoDest := filepath.Join(workspace, "repo")
	marker := filepath.Join(workspace, ".repo-copied")
	if _, statErr := os.Stat(marker); os.IsNotExist(statErr) {
		if entries, readErr := os.ReadDir(repoDest); readErr == nil && len(entries) > 0 {
			// Preserve an existing workspace copy.
		} else {
			if err := os.RemoveAll(repoDest); err != nil {
				return "", err
			}
			if err := copyTree(sourceRepo, repoDest); err != nil {
				return "", fmt.Errorf("copy repository into workspace: %w", err)
			}
		}
		if err := os.WriteFile(marker, []byte(repository+"\n"), 0o600); err != nil {
			return "", err
		}
	}
	if strings.TrimSpace(name) != "" {
		if err := os.WriteFile(filepath.Join(workspace, ".metis-task-name"), []byte(name+"\n"), 0o600); err != nil {
			return "", err
		}
	}
	return workspace, nil
}

// SaveMeta atomically persists task metadata in the workspace.
func SaveMeta(workspace string, meta *TaskMeta) error {
	if meta == nil || strings.TrimSpace(workspace) == "" {
		return errors.New("workspace and metadata are required")
	}
	raw, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	target := filepath.Join(workspace, ".metis-task.json")
	temp := target + ".tmp-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	if err := os.WriteFile(temp, raw, 0o600); err != nil {
		return err
	}
	if err := os.Rename(temp, target); err != nil {
		_ = os.Remove(temp)
		return err
	}
	return nil
}

// LoadMeta loads task metadata from the workspace.
func LoadMeta(workspace string) (*TaskMeta, error) {
	if strings.TrimSpace(workspace) == "" {
		return nil, errors.New("workspace is required")
	}
	raw, err := os.ReadFile(filepath.Join(workspace, ".metis-task.json"))
	if err != nil {
		return nil, err
	}
	var meta TaskMeta
	if err := json.Unmarshal(raw, &meta); err != nil {
		return nil, err
	}
	return &meta, nil
}

// RemoveWorkspace deletes one tenant task workspace after resolving it inside
// the configured workspace root.
func (c *Client) RemoveWorkspace(orgID, taskID string) error {
	workspace, err := c.workspacePath(orgID, taskID)
	if err != nil {
		return err
	}
	rootAbs, err := filepath.Abs(c.cfg.WorkspaceRoot)
	if err != nil {
		return err
	}
	abs, err := filepath.Abs(workspace)
	if err != nil {
		return err
	}
	if !isWithin(rootAbs, abs) || abs == rootAbs {
		return errors.New("workspace path escapes the workspace root")
	}
	return os.RemoveAll(abs)
}

var ansiPattern = regexp.MustCompile(`\x1b\[[0-9;]*m`)

func stripANSI(value string) string { return ansiPattern.ReplaceAllString(value, "") }

// WriteWorkspaceFile writes one workspace-confined file for imports/exports.
func (c *Client) WriteWorkspaceFile(workspace, rel string, content []byte) error {
	return writeWorkspaceFile(workspace, rel, content, 0o640)
}

// RedactWorkspace removes secrets and server paths using a task workspace.
func (c *Client) RedactWorkspace(workspace, value string) string {
	if c == nil {
		return strings.TrimSpace(value)
	}
	return strings.TrimSpace(c.redactWorkspace(workspace, value))
}

// Redact removes the API key and server-side mount paths from output.
func (c *Client) Redact(value string) string {
	if c == nil {
		return strings.TrimSpace(value)
	}
	return strings.TrimSpace(c.redactWorkspace("", value))
}

func (c *Client) redactWorkspace(workspace, value string) string {
	if strings.TrimSpace(c.cfg.APIKey) != "" {
		value = strings.ReplaceAll(value, c.cfg.APIKey, "[redacted]")
	}
	pairs := []struct {
		path string
		repl string
	}{
		{workspace, "[workspace]"},
		{c.cfg.WorkspaceRoot, "[workspace-root]"},
		{c.cfg.RepoRoot, "[repository-root]"},
		{c.cfg.Venv, "[venv]"},
	}
	for _, pair := range pairs {
		if strings.TrimSpace(pair.path) != "" && pair.path != "." {
			value = strings.ReplaceAll(value, filepath.Clean(pair.path), pair.repl)
		}
	}
	return value
}
