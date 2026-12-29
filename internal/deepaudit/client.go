// Package deepaudit is an authenticated client for the upstream DeepAudit
// FastAPI backend. Orbitscale keeps the backend URL and connector credentials
// server-side and talks to every upstream capability through this client.
package deepaudit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultBaseURL is the loopback deployment port used by deploy/deepaudit.
	DefaultBaseURL = "http://127.0.0.1:8795"
	// DefaultModel is the generic OpenAI-compatible model for DeepAudit.
	DefaultModel = "gpt-4o-mini"
	// DefaultLLMBaseURL is a generic OpenAI-compatible endpoint.
	DefaultLLMBaseURL = "https://api.openai.com/v1"
)

// Config is the complete server-side DeepAudit connector configuration.
// Secrets are supplied by the operator through the environment and never
// returned by the public API.
type Config struct {
	BaseURL        string
	Email          string
	Password       string
	Token          string
	RepoRoot       string
	WorkspaceRoot  string
	ZipStagingRoot string
	Model          string
	LLMBaseURL     string
	Timeout        time.Duration
}

// APIError is a structured upstream FastAPI error.
type APIError struct {
	Status  int
	Message string
	Body    string
}

func (e *APIError) Error() string {
	if e == nil {
		return ""
	}
	if strings.TrimSpace(e.Message) != "" {
		return fmt.Sprintf("DeepAudit API %d: %s", e.Status, e.Message)
	}
	return fmt.Sprintf("DeepAudit API %d", e.Status)
}

// Client is a concurrency-safe DeepAudit HTTP client. When Token is empty it
// logs in with Email/Password through the upstream OAuth2 password endpoint
// and refreshes the bearer token on a 401.
type Client struct {
	cfg        Config
	baseURL    string
	apiBase    string
	httpClient *http.Client
	mu         sync.Mutex
	token      string
}

// New creates a DeepAudit client. A nil client is safe to call Configured on.
func New(cfg Config) *Client {
	cfg.BaseURL = strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if cfg.BaseURL == "" {
		cfg.BaseURL = DefaultBaseURL
	}
	cfg.Email = strings.TrimSpace(cfg.Email)
	cfg.Password = strings.TrimSpace(cfg.Password)
	cfg.Token = strings.TrimSpace(cfg.Token)
	cfg.RepoRoot = strings.TrimSpace(cfg.RepoRoot)
	cfg.WorkspaceRoot = strings.TrimSpace(cfg.WorkspaceRoot)
	cfg.ZipStagingRoot = strings.TrimSpace(cfg.ZipStagingRoot)
	if strings.TrimSpace(cfg.Model) == "" {
		cfg.Model = DefaultModel
	}
	if strings.TrimSpace(cfg.LLMBaseURL) == "" {
		cfg.LLMBaseURL = DefaultLLMBaseURL
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 60 * time.Second
	}
	if cfg.WorkspaceRoot == "" && cfg.ZipStagingRoot != "" {
		cfg.WorkspaceRoot = cfg.ZipStagingRoot
	}
	if cfg.ZipStagingRoot == "" && cfg.WorkspaceRoot != "" {
		cfg.ZipStagingRoot = filepath.Join(cfg.WorkspaceRoot, "zips")
	}
	root := strings.TrimRight(cfg.BaseURL, "/")
	root = strings.TrimSuffix(root, "/api/v1")
	apiBase := root + "/api/v1"
	return &Client{
		cfg: cfg, baseURL: root, apiBase: apiBase,
		httpClient: &http.Client{Timeout: cfg.Timeout},
		token:      cfg.Token,
	}
}

func (c *Client) Config() Config {
	if c == nil {
		return Config{}
	}
	return c.cfg
}

func (c *Client) BaseURL() string {
	if c == nil {
		return ""
	}
	return c.baseURL
}

// Configured reports whether a backend URL and a credential are present.
func (c *Client) Configured() bool {
	if c == nil || strings.TrimSpace(c.baseURL) == "" {
		return false
	}
	return strings.TrimSpace(c.cfg.Token) != "" ||
		(strings.TrimSpace(c.cfg.Email) != "" && strings.TrimSpace(c.cfg.Password) != "")
}

func (c *Client) basePath(path string) string {
	if strings.HasPrefix(path, "/api/") || path == "/api" {
		return c.baseURL + path
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return c.apiBase + path
}

func (c *Client) authToken() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.token
}

// Login authenticates with the upstream /auth/login OAuth2 password form.
func (c *Client) Login(ctx context.Context) error {
	if c == nil {
		return errors.New("DeepAudit client is not configured")
	}
	if strings.TrimSpace(c.cfg.Email) == "" || strings.TrimSpace(c.cfg.Password) == "" {
		if strings.TrimSpace(c.cfg.Token) != "" {
			return nil
		}
		return errors.New("DeepAudit email/password or token is required")
	}
	form := url.Values{}
	form.Set("username", c.cfg.Email)
	form.Set("password", c.cfg.Password)
	form.Set("grant_type", "password")
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.apiBase+"/auth/login", strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return &APIError{Status: resp.StatusCode, Message: upstreamDetail(raw), Body: string(raw)}
	}
	var out struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return fmt.Errorf("invalid DeepAudit login response: %w", err)
	}
	if strings.TrimSpace(out.AccessToken) == "" {
		return errors.New("DeepAudit login response did not include an access_token")
	}
	c.mu.Lock()
	c.token = out.AccessToken
	c.mu.Unlock()
	return nil
}

func (c *Client) ensureToken(ctx context.Context) (string, error) {
	if c == nil {
		return "", errors.New("DeepAudit client is not configured")
	}
	if tok := c.authToken(); tok != "" {
		return tok, nil
	}
	if err := c.Login(ctx); err != nil {
		return "", err
	}
	return c.authToken(), nil
}

func (c *Client) refreshToken(ctx context.Context, failed string) (string, error) {
	if strings.TrimSpace(c.cfg.Token) != "" && failed == strings.TrimSpace(c.cfg.Token) {
		return "", errors.New("DeepAudit bearer token was rejected")
	}
	c.mu.Lock()
	if c.token != "" && c.token != failed {
		tok := c.token
		c.mu.Unlock()
		return tok, nil
	}
	c.token = ""
	c.mu.Unlock()
	if err := c.Login(ctx); err != nil {
		return "", err
	}
	return c.authToken(), nil
}

func newHTTPRequest(ctx context.Context, method, target string, body io.Reader) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	return req, nil
}

func (c *Client) request(ctx context.Context, method, path string, query url.Values, body []byte, contentType string, allowRetry bool) (*http.Response, error) {
	if c == nil {
		return nil, errors.New("DeepAudit client is not configured")
	}
	target := c.basePath(path)
	if len(query) > 0 {
		target += "?" + query.Encode()
	}
	attempt := func(token string) (*http.Response, error) {
		var rdr io.Reader
		if body != nil {
			rdr = bytes.NewReader(body)
		}
		req, err := newHTTPRequest(ctx, method, target, rdr)
		if err != nil {
			return nil, err
		}
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		return c.httpClient.Do(req)
	}
	token, err := c.ensureToken(ctx)
	if err != nil {
		return nil, err
	}
	resp, err := attempt(token)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusUnauthorized && allowRetry {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if next, refreshErr := c.refreshToken(ctx, token); refreshErr == nil && next != token {
			return attempt(next)
		}
		return nil, &APIError{Status: resp.StatusCode, Message: "DeepAudit authentication failed"}
	}
	return resp, nil
}

func upstreamDetail(raw []byte) string {
	var probe struct {
		Detail any `json:"detail"`
	}
	if json.Unmarshal(raw, &probe) == nil && probe.Detail != nil {
		switch v := probe.Detail.(type) {
		case string:
			return v
		default:
			if b, err := json.Marshal(v); err == nil {
				return string(b)
			}
		}
	}
	text := strings.TrimSpace(string(raw))
	if len(text) > 4096 {
		text = text[:4096]
	}
	return text
}

func decodeJSONBody(raw []byte) (any, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, nil
	}
	var out any
	if err := json.Unmarshal(raw, &out); err != nil {
		return string(raw), nil
	}
	return out, nil
}

func (c *Client) doJSON(ctx context.Context, method, path string, query url.Values, payload any) (any, error) {
	var body []byte
	contentType := ""
	if payload != nil {
		var err error
		body, err = json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		contentType = "application/json"
	}
	resp, err := c.request(ctx, method, path, query, body, contentType, true)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, &APIError{Status: resp.StatusCode, Message: upstreamDetail(raw), Body: string(raw)}
	}
	return decodeJSONBody(raw)
}

func (c *Client) getRaw(ctx context.Context, method, path string, query url.Values, payload any) (*http.Response, error) {
	var body []byte
	contentType := ""
	if payload != nil {
		var err error
		body, err = json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		contentType = "application/json"
	}
	return c.request(ctx, method, path, query, body, contentType, true)
}

// --- Health / auth ---

func (c *Client) Health(ctx context.Context) error {
	if c == nil {
		return errors.New("DeepAudit client is not configured")
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/health", nil)
	if err != nil {
		return err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return &APIError{Status: resp.StatusCode, Message: "health check failed"}
	}
	return nil
}

// --- Projects / repositories ---

func (c *Client) ListProjects(ctx context.Context, query url.Values) (any, error) {
	return c.doJSON(ctx, http.MethodGet, "/projects/", query, nil)
}
func (c *Client) CreateProject(ctx context.Context, payload any) (any, error) {
	return c.doJSON(ctx, http.MethodPost, "/projects/", nil, payload)
}
func (c *Client) GetProject(ctx context.Context, id string) (any, error) {
	return c.doJSON(ctx, http.MethodGet, "/projects/"+url.PathEscape(id), nil, nil)
}
func (c *Client) UpdateProject(ctx context.Context, id string, payload any) (any, error) {
	return c.doJSON(ctx, http.MethodPut, "/projects/"+url.PathEscape(id), nil, payload)
}
func (c *Client) DeleteProject(ctx context.Context, id string) (any, error) {
	return c.doJSON(ctx, http.MethodDelete, "/projects/"+url.PathEscape(id), nil, nil)
}
func (c *Client) PermanentlyDeleteProject(ctx context.Context, id string) (any, error) {
	return c.doJSON(ctx, http.MethodDelete, "/projects/"+url.PathEscape(id)+"/permanent", nil, nil)
}
func (c *Client) ProjectFiles(ctx context.Context, id string, query url.Values) (any, error) {
	return c.doJSON(ctx, http.MethodGet, "/projects/"+url.PathEscape(id)+"/files", query, nil)
}
func (c *Client) ProjectBranches(ctx context.Context, id string) (any, error) {
	return c.doJSON(ctx, http.MethodGet, "/projects/"+url.PathEscape(id)+"/branches", nil, nil)
}
func (c *Client) GetProjectZip(ctx context.Context, id string) (any, error) {
	return c.doJSON(ctx, http.MethodGet, "/projects/"+url.PathEscape(id)+"/zip", nil, nil)
}
func (c *Client) DeleteProjectZip(ctx context.Context, id string) (any, error) {
	return c.doJSON(ctx, http.MethodDelete, "/projects/"+url.PathEscape(id)+"/zip", nil, nil)
}
func (c *Client) ScanProject(ctx context.Context, id string, payload any) (any, error) {
	return c.doJSON(ctx, http.MethodPost, "/projects/"+url.PathEscape(id)+"/scan", nil, payload)
}
func (c *Client) UploadProjectZip(ctx context.Context, projectID, filename string, body io.Reader) (*http.Response, error) {
	if _, err := c.ensureToken(ctx); err != nil {
		return nil, err
	}
	pr, pw := io.Pipe()
	mw := multipart.NewWriter(pw)
	go func() {
		part, err := mw.CreateFormFile("file", sanitizeUploadFilename(filename))
		if err == nil {
			_, err = io.Copy(part, body)
		}
		if err == nil {
			err = mw.Close()
		}
		_ = pw.CloseWithError(err)
	}()
	resp, err := c.uploadRequest(ctx, http.MethodPost, "/projects/"+url.PathEscape(projectID)+"/zip", pr, mw.FormDataContentType())
	if err != nil {
		_ = pr.Close()
	}
	return resp, err
}

func (c *Client) uploadRequest(ctx context.Context, method, path string, body io.Reader, contentType string) (*http.Response, error) {
	token, err := c.ensureToken(ctx)
	if err != nil {
		return nil, err
	}
	req, err := newHTTPRequest(ctx, method, c.basePath(path), body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", contentType)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	// Uploads use the shared client timeout (0 means no client timeout).
	return c.httpClient.Do(req)
}

func sanitizeUploadFilename(name string) string {
	name = filepath.Base(strings.TrimSpace(name))
	if name == "" || name == "." || name == string(filepath.Separator) {
		return "upload.zip"
	}
	return name
}

// --- Agent tasks ---

func taskPath(id, suffix string) string {
	return "/agent-tasks/" + url.PathEscape(id) + suffix
}

func (c *Client) CreateAgentTask(ctx context.Context, payload any) (any, error) {
	return c.doJSON(ctx, http.MethodPost, "/agent-tasks/", nil, payload)
}
func (c *Client) ListAgentTasks(ctx context.Context, query url.Values) (any, error) {
	return c.doJSON(ctx, http.MethodGet, "/agent-tasks/", query, nil)
}
func (c *Client) GetAgentTask(ctx context.Context, id string) (any, error) {
	return c.doJSON(ctx, http.MethodGet, taskPath(id, ""), nil, nil)
}
func (c *Client) StartAgentTask(ctx context.Context, id string) (any, error) {
	return c.doJSON(ctx, http.MethodPost, taskPath(id, "/start"), nil, nil)
}
func (c *Client) ResumeAgentTask(ctx context.Context, id string, payload any) (any, error) {
	return c.doJSON(ctx, http.MethodPost, taskPath(id, "/resume"), nil, payload)
}
func (c *Client) CancelAgentTask(ctx context.Context, id string) (any, error) {
	return c.doJSON(ctx, http.MethodPost, taskPath(id, "/cancel"), nil, nil)
}
func (c *Client) DeleteAgentTask(ctx context.Context, id string) (any, error) {
	return c.doJSON(ctx, http.MethodDelete, taskPath(id, ""), nil, nil)
}
func (c *Client) ListTaskFindings(ctx context.Context, id string, query url.Values) (any, error) {
	return c.doJSON(ctx, http.MethodGet, taskPath(id, "/findings"), query, nil)
}
func (c *Client) GetTaskFinding(ctx context.Context, id, findingID string) (any, error) {
	return c.doJSON(ctx, http.MethodGet, taskPath(id, "/findings/"+url.PathEscape(findingID)), nil, nil)
}
func (c *Client) UpdateTaskFinding(ctx context.Context, id, findingID string, payload any) (any, error) {
	return c.doJSON(ctx, http.MethodPatch, taskPath(id, "/findings/"+url.PathEscape(findingID)), nil, payload)
}

// ListTaskEvents is defined in events.go so limit clamping and paging stay
// consistent for every caller.
func (c *Client) ExportTaskEvents(ctx context.Context, id string, query url.Values) (*http.Response, error) {
	return c.getRaw(ctx, http.MethodGet, taskPath(id, "/events/export"), query, nil)
}
func (c *Client) StreamTaskEvents(ctx context.Context, id string, query url.Values) (*http.Response, error) {
	return c.getRaw(ctx, http.MethodGet, taskPath(id, "/stream"), query, nil)
}
func (c *Client) GetTaskSummary(ctx context.Context, id string) (any, error) {
	return c.doJSON(ctx, http.MethodGet, taskPath(id, "/summary"), nil, nil)
}

// --- Redaction / public error helpers ---

// SecretValues returns the configured credential values that must never be
// echoed in public responses or logs.
func (c *Client) SecretValues() []string {
	if c == nil {
		return nil
	}
	out := make([]string, 0, 4)
	for _, s := range []string{c.cfg.Token, c.cfg.Password, c.baseURL, c.cfg.BaseURL} {
		s = strings.TrimSpace(s)
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

func (c *Client) RedactText(text string) string {
	return RedactText(text, c.SecretValues()...)
}

func (c *Client) RedactValue(value any) any {
	return RedactValue(value, c.SecretValues()...)
}

// PublicError returns a sanitized error message safe to send to an operator.
func (c *Client) PublicError(err error) string {
	if err == nil {
		return ""
	}
	if c == nil {
		return "DeepAudit is not configured"
	}
	msg := err.Error()
	if apiErr, ok := errors.AsType[*APIError](err); ok {
		msg = apiErr.Message
		if msg == "" {
			msg = fmt.Sprintf("upstream returned HTTP %d", apiErr.Status)
		}
	}
	msg = c.RedactText(msg)
	if email := strings.TrimSpace(c.cfg.Email); email != "" {
		msg = strings.ReplaceAll(msg, email, "[redacted]")
	}
	return msg
}

// RedactText replaces known secret values in arbitrary text.
func RedactText(text string, secrets ...string) string {
	for _, secret := range secrets {
		secret = strings.TrimSpace(secret)
		if secret == "" {
			continue
		}
		text = strings.ReplaceAll(text, secret, "[REDACTED]")
	}
	return text
}

// RedactValue recursively masks sensitive map keys and known secret values.
func RedactValue(value any, secrets ...string) any {
	switch v := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		for key, item := range v {
			if SensitiveKey(key) {
				if item == nil || item == "" {
					out[key] = item
				} else {
					out[key] = "[REDACTED]"
				}
				continue
			}
			out[key] = RedactValue(item, secrets...)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = RedactValue(item, secrets...)
		}
		return out
	case string:
		return RedactText(v, secrets...)
	default:
		return value
	}
}

// SensitiveKey identifies credential-like field names in upstream payloads.
func SensitiveKey(key string) bool {
	lower := strings.ToLower(strings.TrimSpace(key))
	if lower == "" {
		return false
	}
	normalized := strings.NewReplacer("_", "", "-", "", " ", "").Replace(lower)
	if strings.Contains(normalized, "apikey") || strings.Contains(normalized, "secret") ||
		strings.Contains(normalized, "password") || strings.Contains(normalized, "passwd") ||
		strings.Contains(normalized, "privatekey") || strings.Contains(normalized, "authorization") ||
		normalized == "token" || strings.HasSuffix(normalized, "token") && !strings.Contains(normalized, "tokenbudget") && !strings.Contains(normalized, "tokenusage") && !strings.Contains(normalized, "tokensused") && !strings.Contains(normalized, "tokensprompt") && !strings.Contains(normalized, "tokenscompletion") && !strings.Contains(normalized, "tokenscached") && !strings.Contains(normalized, "total") {
		return true
	}
	return false
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func ensureDir(path string) error {
	if strings.TrimSpace(path) == "" {
		return errors.New("directory is not configured")
	}
	return os.MkdirAll(path, 0o750)
}
