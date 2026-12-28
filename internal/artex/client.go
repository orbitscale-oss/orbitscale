// Package artex integrates Orbitscale with an ARTEX server through its REST API.
// ARTEX owns the offensive agent loop; Orbitscale creates tasks, polls status, and
// imports the assets/findings ARTEX records.
package artex

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Config is the ARTEX API connection. Token may be a pre-issued JWT; when it is
// empty the client logs in with Username/Password and refreshes on 401.
type Config struct {
	BaseURL  string
	Token    string
	Username string
	Password string
	Timeout  time.Duration
	HTTP     *http.Client
}

// Client is a small, concurrency-safe ARTEX REST client.
type Client struct {
	cfg    Config
	mu     sync.Mutex
	token  string
	client *http.Client
}

// New returns an ARTEX client. It does not contact the server.
func New(cfg Config) *Client {
	if strings.TrimSpace(cfg.BaseURL) == "" {
		cfg.BaseURL = "http://127.0.0.1:8787"
	}
	cfg.BaseURL = strings.TrimRight(cfg.BaseURL, "/")
	// Keep the configured timeout verbatim. Zero means no client-wide deadline;
	// callers control cancellation through their request context.
	if cfg.Username == "" {
		cfg.Username = "ARTEX"
	}
	if cfg.HTTP == nil {
		cfg.HTTP = &http.Client{Timeout: cfg.Timeout}
	}
	return &Client{cfg: cfg, token: strings.TrimSpace(cfg.Token), client: cfg.HTTP}
}

// Configured reports whether a base URL exists.
func (c *Client) Configured() bool { return c != nil && c.cfg.BaseURL != "" }

// BaseURL is the normalized server root.
func (c *Client) BaseURL() string {
	if c == nil {
		return ""
	}
	return c.cfg.BaseURL
}

// Health checks /api/health.
func (c *Client) Health(ctx context.Context) error {
	var out map[string]any
	return c.do(ctx, http.MethodGet, "/api/health", nil, &out)
}

// Login exchanges the admin password for a JWT.
func (c *Client) Login(ctx context.Context) error {
	body := map[string]string{"username": c.cfg.Username, "password": c.cfg.Password}
	var out struct {
		Token string `json:"token"`
	}
	if err := c.doOnce(ctx, http.MethodPost, "/api/auth/login", body, &out, ""); err != nil {
		return err
	}
	if strings.TrimSpace(out.Token) == "" {
		return fmt.Errorf("artex login returned no token")
	}
	c.mu.Lock()
	c.token = out.Token
	c.mu.Unlock()
	return nil
}

func (c *Client) authToken() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.token
}

func (c *Client) do(ctx context.Context, method, path string, body any, out any) error {
	token := c.authToken()
	err := c.doOnce(ctx, method, path, body, out, token)
	if err == nil {
		return nil
	}
	if !isUnauthorized(err) || c.cfg.Password == "" {
		return err
	}
	if loginErr := c.Login(ctx); loginErr != nil {
		return err
	}
	return c.doOnce(ctx, method, path, body, out, c.authToken())
}

type apiError struct {
	Status int
	Body   string
}

func (e *apiError) Error() string {
	return fmt.Sprintf("artex api %d: %s", e.Status, strings.TrimSpace(e.Body))
}

func isUnauthorized(err error) bool {
	ae, ok := errors.AsType[*apiError](err)
	return ok && ae.Status == http.StatusUnauthorized
}

func (c *Client) doOnce(ctx context.Context, method, path string, body any, out any, token string) error {
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(raw)
	}
	contentType := ""
	if body != nil {
		contentType = "application/json"
	}
	resp, err := c.doRawOnce(ctx, method, path, reader, contentType, token)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("decode artex response: %w", err)
		}
	}
	return nil
}

// RawBody performs an authenticated request with a caller-supplied body and
// content type. It is used for exports whose payloads must not be re-encoded
// as JSON. Uploads use RawUpload so they can stream from a bounded spool file.
func (c *Client) RawBody(ctx context.Context, method, path, contentType string, body []byte) ([]byte, http.Header, error) {
	token := c.authToken()
	resp, err := c.doRawOnce(ctx, method, path, bytes.NewReader(body), contentType, token)
	if err != nil && isUnauthorized(err) && c.cfg.Password != "" {
		if loginErr := c.Login(ctx); loginErr != nil {
			return nil, nil, err
		}
		resp, err = c.doRawOnce(ctx, method, path, bytes.NewReader(body), contentType, c.authToken())
	}
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, nil, err
	}
	return raw, resp.Header.Clone(), nil
}

func (c *Client) doRawOnce(ctx context.Context, method, path string, requestBody io.Reader, contentType, token string) (*http.Response, error) {
	return c.doRawOnceWithLength(ctx, method, path, requestBody, contentType, token, -1)
}

func (c *Client) doRawOnceWithLength(ctx context.Context, method, path string, requestBody io.Reader, contentType, token string, contentLength int64) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.cfg.BaseURL+path, requestBody)
	if err != nil {
		return nil, err
	}
	if contentLength >= 0 {
		req.ContentLength = contentLength
	}
	req.Header.Set("Accept", "application/json")
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		return nil, &apiError{Status: resp.StatusCode, Body: string(raw)}
	}
	return resp, nil
}

// TaskRequest creates an ARTEX task.
type TaskRequest struct {
	Name                 string           `json:"name,omitempty"`
	CategoryID           *int64           `json:"category_id,omitempty"`
	Description          string           `json:"description"`
	Goal                 string           `json:"goal"`
	LLMProfileID         *int64           `json:"llm_profile_id,omitempty"`
	LLMProfileIDs        []int64          `json:"llm_profile_ids,omitempty"`
	SourceTaskIDs        []string         `json:"source_task_ids,omitempty"`
	CompanyIDs           []int64          `json:"company_ids,omitempty"`
	TimeoutSeconds       int              `json:"timeout_seconds,omitempty"`
	LLMRotate            *bool            `json:"llm_rotate,omitempty"`
	PlanHeartbeatSeconds int              `json:"plan_heartbeat_seconds,omitempty"`
	PlanQuietMode        *bool            `json:"plan_quiet_mode,omitempty"`
	TargetGate           *bool            `json:"target_gate,omitempty"`
	SeedFirstIntent      *bool            `json:"seed_first_intent,omitempty"`
	CoverageEnabled      *bool            `json:"coverage_enabled,omitempty"`
	InterceptRules       []map[string]any `json:"intercept_rules,omitempty"`
	Credentials          []map[string]any `json:"credentials,omitempty"`
}

// Task is the subset of ARTEX task fields Orbitscale needs.
type Task struct {
	ID          string         `json:"id"`
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Goal        string         `json:"goal"`
	Status      string         `json:"status"`
	CreatedAt   string         `json:"created_at"`
	CompletedAt string         `json:"completed_at"`
	Tokens      map[string]any `json:"tokens,omitempty"`
}

// Asset is one ARTEX asset row. Data is kept verbatim so no framework-specific
// field is lost during normalization.
type Asset struct {
	ID          ID             `json:"id"`
	Type        string         `json:"type"`
	CompanyID   *int64         `json:"company_id"`
	TaskIDs     []int64        `json:"task_ids"`
	Domain      string         `json:"domain"`
	RootDomain  string         `json:"root_domain"`
	IP          string         `json:"ip"`
	CSegment    string         `json:"c_segment"`
	Port        *int           `json:"port"`
	URL         string         `json:"url"`
	Method      string         `json:"method"`
	ServiceType string         `json:"service_type"`
	ServiceName string         `json:"service_name"`
	StatusCode  *int           `json:"status_code"`
	PageTitle   string         `json:"page_title"`
	Tech        []string       `json:"technologies"`
	BundleID    string         `json:"bundle_id"`
	AppName     string         `json:"app_name"`
	Extra       map[string]any `json:"extra"`
	LastSeen    string         `json:"last_seen"`
	Raw         map[string]any `json:"-"`
}

// Finding is one ARTEX finding.
type Finding struct {
	ID                 ID               `json:"id"`
	VulnClass          string           `json:"vulnclass"`
	Name               string           `json:"name"`
	Severity           string           `json:"severity"`
	Status             string           `json:"status"`
	Summary            string           `json:"summary"`
	Evidence           string           `json:"evidence"`
	VerificationStatus string           `json:"verification_status"`
	TaskID             string           `json:"task_id"`
	Assets             []map[string]any `json:"assets"`
	LastSeen           string           `json:"last_seen"`
	Raw                map[string]any   `json:"-"`
}

// ControlTask pauses, resumes, or resumes planning for one task.
func (c *Client) ControlTask(ctx context.Context, id, action string) (map[string]any, error) {
	var out map[string]any
	err := c.do(ctx, http.MethodPost, "/api/tasks/"+url.PathEscape(id)+"/control", map[string]any{"action": action}, &out)
	return out, err
}

// ExtendTask adds seconds to the task timeout.
func (c *Client) ExtendTask(ctx context.Context, id string, seconds int) (map[string]any, error) {
	var out map[string]any
	err := c.do(ctx, http.MethodPost, "/api/tasks/"+url.PathEscape(id)+"/extend", map[string]any{"seconds": seconds}, &out)
	return out, err
}

// ListGoals returns the task goal nodes.
func (c *Client) ListGoals(ctx context.Context, id string) ([]map[string]any, error) {
	var out struct {
		Goals []map[string]any `json:"goals"`
	}
	err := c.do(ctx, http.MethodGet, "/api/tasks/"+url.PathEscape(id)+"/goals", nil, &out)
	return out.Goals, err
}

// AddGoal adds a human goal and revives the task.
func (c *Client) AddGoal(ctx context.Context, id, text, vulnClass string) (map[string]any, error) {
	var out map[string]any
	body := map[string]any{"text": text}
	if strings.TrimSpace(vulnClass) != "" {
		body["vulnclass"] = vulnClass
	}
	err := c.do(ctx, http.MethodPost, "/api/tasks/"+url.PathEscape(id)+"/goals", body, &out)
	return out, err
}

// Raw performs one arbitrary authenticated ARTEX API request. Callers must
// restrict the path to task-scoped endpoints they already own.
// AddTaskScope records an operator-approved target scope on a task. ARTEX's
// sandbox egress and WebFetch tools only allow destinations covered by an
// approved task_scope entry, so task creation must seed the verified Orbitscale
// scope before workers begin network access.
func (c *Client) AddTaskScope(ctx context.Context, id, kind, value, reason string) error {
	var out map[string]any
	return c.do(ctx, http.MethodPost, "/api/tasks/"+url.PathEscape(strings.TrimSpace(id))+"/scope", map[string]string{
		"kind": kind, "value": value, "reason": reason,
	}, &out)
}

func (c *Client) Raw(ctx context.Context, method, path string, body any) (any, error) {
	var out any
	if err := c.do(ctx, method, path, body, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// CreateTask queues an ARTEX task.
func (c *Client) CreateTask(ctx context.Context, req TaskRequest) (*Task, error) {
	var out Task
	if err := c.do(ctx, http.MethodPost, "/api/tasks", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// GetTask loads one task.
func (c *Client) GetTask(ctx context.Context, id string) (*Task, error) {
	var out Task
	if err := c.do(ctx, http.MethodGet, "/api/tasks/"+url.PathEscape(id), nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListAssets loads every asset of one task, paging and iterating known types.
func (c *Client) ListAssets(ctx context.Context, taskID string, max int) ([]Asset, error) {
	// max <= 0 means no Orbitscale-side ceiling; upstream pagination is followed
	// until every matching asset has been collected.
	types := []string{"root_domain", "subdomain", "ip", "service", "endpoint", "app", "c_segment", "icp", ""}
	seen := map[ID]struct{}{}
	out := make([]Asset, 0)
	// Upstream caps asset page size at 200; use that page size so a full page
	// is never mistaken for the end of the list.
	const pageSize = 200
	for _, typ := range types {
		offset := 0
		for max <= 0 || len(out) < max {
			q := url.Values{"task_id": {taskID}, "limit": {fmt.Sprint(pageSize)}, "offset": {fmt.Sprint(offset)}}
			if typ != "" {
				q.Set("type", typ)
			}
			var page struct {
				Assets []Asset `json:"assets"`
				Total  int     `json:"total"`
			}
			if err := c.do(ctx, http.MethodGet, "/api/assets?"+q.Encode(), nil, &page); err != nil {
				return nil, err
			}
			if len(page.Assets) == 0 {
				break
			}
			for _, asset := range page.Assets {
				if _, ok := seen[asset.ID]; ok {
					continue
				}
				seen[asset.ID] = struct{}{}
				out = append(out, asset)
			}
			offset += len(page.Assets)
			if offset >= page.Total || len(page.Assets) < pageSize {
				break
			}
		}
		if max > 0 && len(out) >= max {
			break
		}
	}
	if max > 0 && len(out) > max {
		out = out[:max]
	}
	return out, nil
}

// ListFindings loads findings for one ARTEX task.
func (c *Client) ListFindings(ctx context.Context, taskID string, max int) ([]Finding, error) {
	var out []Finding
	if err := c.do(ctx, http.MethodGet, "/api/exploration/findings?task="+url.QueryEscape(taskID), nil, &out); err != nil {
		return nil, err
	}
	if max > 0 && len(out) > max {
		out = out[:max]
	}
	return out, nil
}
