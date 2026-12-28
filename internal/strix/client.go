// Package strix integrates Orbitscale with the Strix OSS pentesting CLI.
//
// Strix does not expose a standalone control-plane API. Orbitscale talks to a small
// server-side bridge (cmd/strix-wrapper) that owns the Dockerized Strix CLI,
// process lifecycle, and structured run artifacts. The bridge is never exposed
// to Orbitscale users; Orbitscale API handlers enforce tenant ownership above it.
package strix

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

// Config describes the private Strix bridge connection. Credentials are
// server-side only. When Token is empty the client logs in with
// Username/Password and refreshes expired credentials on a 401.
type Config struct {
	BaseURL  string
	Token    string
	Username string
	Password string
	Timeout  time.Duration
	HTTP     *http.Client
}

// Client is a concurrency-safe client for the Strix bridge.
type Client struct {
	cfg          Config
	mu           sync.Mutex
	token        string
	refreshToken string
	client       *http.Client
}

// New creates a Strix bridge client without contacting the bridge.
func New(cfg Config) *Client {
	if strings.TrimSpace(cfg.BaseURL) == "" {
		cfg.BaseURL = "http://127.0.0.1:8790"
	}
	cfg.BaseURL = strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if cfg.Timeout <= 0 {
		cfg.Timeout = 30 * time.Second
	}
	if cfg.Username == "" {
		cfg.Username = "strix"
	}
	if cfg.HTTP == nil {
		cfg.HTTP = &http.Client{Timeout: cfg.Timeout}
	}
	return &Client{cfg: cfg, token: strings.TrimSpace(cfg.Token), client: cfg.HTTP}
}

// Configured reports whether the connector has a bridge address.
func (c *Client) Configured() bool { return c != nil && c.cfg.BaseURL != "" }

// BaseURL returns the configured bridge URL for internal diagnostics only.
// API handlers must never serialize this value.
func (c *Client) BaseURL() string {
	if c == nil {
		return ""
	}
	return c.cfg.BaseURL
}

// SensitiveValues returns credentials that must never cross the public Orbitscale
// API boundary. The API layer uses this for defense-in-depth redaction of
// bridge artifacts that may accidentally echo an authorization value.
func (c *Client) SensitiveValues() []string {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	values := []string{c.cfg.Token, c.cfg.Password, c.token, c.refreshToken}
	out := make([]string, 0, len(values))
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			out = append(out, value)
		}
	}
	return out
}

// HealthStatus is the public, non-secret health payload from the Strix bridge.
type HealthStatus struct {
	OK            bool   `json:"ok"`
	Service       string `json:"service"`
	Version       string `json:"version"`
	Model         string `json:"model,omitempty"`
	FallbackModel string `json:"fallback_model,omitempty"`
}

// Health verifies that the private bridge is reachable and authenticated.
func (c *Client) Health(ctx context.Context) error {
	_, err := c.HealthStatus(ctx)
	return err
}

// HealthStatus fetches bridge health including the configured model names.
func (c *Client) HealthStatus(ctx context.Context) (*HealthStatus, error) {
	var out HealthStatus
	if err := c.do(ctx, http.MethodGet, "/health", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Login obtains an access and refresh token from the bridge.
func (c *Client) Login(ctx context.Context) error {
	body := map[string]string{"username": c.cfg.Username, "password": c.cfg.Password}
	var out AuthTokens
	if err := c.doOnce(ctx, http.MethodPost, "/v1/auth/login", body, &out, ""); err != nil {
		return err
	}
	if strings.TrimSpace(out.AccessToken) == "" {
		return fmt.Errorf("strix bridge login returned no access token")
	}
	c.setTokens(out.AccessToken, out.RefreshToken)
	return nil
}

func (c *Client) refresh(ctx context.Context) error {
	c.mu.Lock()
	refreshToken := c.refreshToken
	c.mu.Unlock()
	if refreshToken == "" {
		return c.Login(ctx)
	}
	var out AuthTokens
	err := c.doOnce(ctx, http.MethodPost, "/v1/auth/refresh", map[string]string{"refresh_token": refreshToken}, &out, "")
	if err != nil {
		return c.Login(ctx)
	}
	if strings.TrimSpace(out.AccessToken) == "" {
		return c.Login(ctx)
	}
	c.setTokens(out.AccessToken, out.RefreshToken)
	return nil
}

func (c *Client) setTokens(access, refresh string) {
	c.mu.Lock()
	c.token = access
	if refresh != "" {
		c.refreshToken = refresh
	}
	c.mu.Unlock()
}

func (c *Client) authToken() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.token
}

func (c *Client) do(ctx context.Context, method, path string, body any, out any) error {
	err := c.doOnce(ctx, method, path, body, out, c.authToken())
	if err == nil {
		return nil
	}
	if !isUnauthorized(err) || !c.canRefresh() {
		return err
	}
	if refreshErr := c.refresh(ctx); refreshErr != nil {
		return err
	}
	return c.doOnce(ctx, method, path, body, out, c.authToken())
}

func (c *Client) canRefresh() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cfg.Password != "" || c.refreshToken != ""
}

type apiError struct {
	Status int
	Body   string
}

func (e *apiError) Error() string {
	return fmt.Sprintf("strix bridge api %d: %s", e.Status, strings.TrimSpace(e.Body))
}

func isUnauthorized(err error) bool {
	ae, ok := errors.AsType[*apiError](err)
	return ok && ae.Status == http.StatusUnauthorized
}

func (c *Client) doBounded(ctx context.Context, path string, parse func(io.Reader) error) error {
	err := c.doBoundedOnce(ctx, path, c.authToken(), parse)
	if err == nil {
		return nil
	}
	if !isUnauthorized(err) || !c.canRefresh() {
		return err
	}
	if refreshErr := c.refresh(ctx); refreshErr != nil {
		return err
	}
	return c.doBoundedOnce(ctx, path, c.authToken(), parse)
}

func (c *Client) doBoundedOnce(ctx context.Context, path, token string, parse func(io.Reader) error) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.cfg.BaseURL+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
		return &apiError{Status: resp.StatusCode, Body: string(raw)}
	}
	if err := parse(resp.Body); err != nil {
		return fmt.Errorf("decode strix bridge response: %w", err)
	}
	return nil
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
	req, err := http.NewRequestWithContext(ctx, method, c.cfg.BaseURL+path, reader)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return &apiError{Status: resp.StatusCode, Body: string(raw)}
	}
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("decode strix bridge response: %w", err)
		}
	}
	return nil
}

// CreateTask queues a Strix run through the bridge.
func (c *Client) CreateTask(ctx context.Context, req CreateTaskRequest) (*Task, error) {
	var out Task
	if err := c.do(ctx, http.MethodPost, "/v1/tasks", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Repositories lists relative source repository names available to the private
// bridge. Host paths remain server-side.
func (c *Client) Repositories(ctx context.Context, namespace string) ([]string, error) {
	var out struct {
		Repositories []string `json:"repositories"`
	}
	path := "/v1/repositories?namespace=" + url.QueryEscape(namespace)
	if err := c.do(ctx, http.MethodGet, path, nil, &out); err != nil {
		return nil, err
	}
	return out.Repositories, nil
}

// GetTask loads one task.
func (c *Client) GetTask(ctx context.Context, id string) (*Task, error) {
	var out Task
	if err := c.do(ctx, http.MethodGet, "/v1/tasks/"+url.PathEscape(id), nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// GetTaskDetail loads the complete run bundle: task, run record, agents,
// events, assets, findings, coverage, report, approvals, and bounded logs.
func (c *Client) GetTaskDetail(ctx context.Context, id string) (*TaskDetail, error) {
	var out TaskDetail
	if err := c.do(ctx, http.MethodGet, "/v1/tasks/"+url.PathEscape(id)+"/detail", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// GetTaskDetailBounded decodes the detail bundle incrementally, keeping only
// the most recent eventLimit events and the trailing logLimit bytes of logs
// and traceback. When supported by the bridge, tail limits event decoding on
// the server as well.
func (c *Client) GetTaskDetailBounded(ctx context.Context, id string, eventLimit, logLimit int) (*TaskDetail, error) {
	query := ""
	if eventLimit > 0 {
		query = fmt.Sprintf("?tail=%d", eventLimit)
	}
	return c.getTaskDetailStream(ctx, id, query, eventLimit, logLimit)
}

// GetTaskUIDetail fetches the compact UI view of a task bundle (omitting large
// unused run/artifact/coverage/report/asset blobs) and streams only the most
// recent eventLimit events and trailing logLimit bytes of logs and traceback.
func (c *Client) GetTaskUIDetail(ctx context.Context, id string, eventLimit, logLimit int) (*TaskDetail, error) {
	query := "?view=ui"
	if eventLimit > 0 {
		query = fmt.Sprintf("?view=ui&tail=%d", eventLimit)
	}
	return c.getTaskDetailStream(ctx, id, query, eventLimit, logLimit)
}

func (c *Client) getTaskDetailStream(ctx context.Context, id, query string, eventLimit, logLimit int) (*TaskDetail, error) {
	var detail TaskDetail
	path := "/v1/tasks/" + url.PathEscape(id) + "/detail" + query
	parse := func(r io.Reader) error {
		detail = TaskDetail{}
		dec := json.NewDecoder(r)
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		if delim, ok := tok.(json.Delim); !ok || delim != '{' {
			return fmt.Errorf("detail response is not an object")
		}
		for dec.More() {
			keyToken, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := keyToken.(string)
			if !ok {
				return fmt.Errorf("detail field key is not a string")
			}
			switch key {
			case "task":
				if err := dec.Decode(&detail.Task); err != nil {
					return err
				}
			case "run":
				if err := dec.Decode(&detail.Run); err != nil {
					return err
				}
			case "agents":
				if err := dec.Decode(&detail.Agents); err != nil {
					return err
				}
			case "events":
				events, count, err := decodeRecentJSONArray(dec, eventLimit)
				if err != nil {
					return err
				}
				detail.Events = events
				detail.EventsTotal = max(detail.EventsTotal, count)
			case "events_total":
				var total int
				if err := dec.Decode(&total); err != nil {
					return err
				}
				detail.EventsTotal = max(detail.EventsTotal, total)
			case "assets":
				if err := dec.Decode(&detail.Assets); err != nil {
					return err
				}
			case "findings":
				if err := dec.Decode(&detail.Findings); err != nil {
					return err
				}
			case "coverage":
				if err := dec.Decode(&detail.Coverage); err != nil {
					return err
				}
			case "report":
				if err := dec.Decode(&detail.Report); err != nil {
					return err
				}
			case "approvals":
				if err := dec.Decode(&detail.Approvals); err != nil {
					return err
				}
			case "usage":
				if err := dec.Decode(&detail.Usage); err != nil {
					return err
				}
			case "artifacts":
				if err := dec.Decode(&detail.Artifacts); err != nil {
					return err
				}
			case "logs":
				if err := dec.Decode(&detail.Logs); err != nil {
					return err
				}
				detail.Logs = tailString(detail.Logs, logLimit)
			case "traceback":
				if err := dec.Decode(&detail.Traceback); err != nil {
					return err
				}
				detail.Traceback = tailString(detail.Traceback, logLimit)
			default:
				var discard json.RawMessage
				if err := dec.Decode(&discard); err != nil {
					return err
				}
			}
		}
		_, err = dec.Token()
		return err
	}
	if err := c.doBounded(ctx, path, parse); err != nil {
		return nil, err
	}
	return &detail, nil
}

func tailString(text string, limit int) string {
	if limit <= 0 || len(text) <= limit {
		return text
	}
	return strings.Clone(text[len(text)-limit:])
}

func decodeRecentJSONArray(dec *json.Decoder, limit int) ([]any, int, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, 0, err
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '[' {
		return nil, 0, fmt.Errorf("events is not an array")
	}
	if limit < 0 {
		limit = 0
	}
	if limit == 0 {
		count := 0
		for dec.More() {
			var discard json.RawMessage
			if err := dec.Decode(&discard); err != nil {
				return nil, 0, err
			}
			count++
		}
		if _, err := dec.Token(); err != nil {
			return nil, 0, err
		}
		return []any{}, count, nil
	}
	ring := make([]json.RawMessage, limit)
	count := 0
	for dec.More() {
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, 0, err
		}
		ring[count%limit] = raw
		count++
	}
	if _, err := dec.Token(); err != nil {
		return nil, 0, err
	}
	n := min(count, limit)
	start := 0
	if count > limit {
		start = count % limit
	}
	out := make([]any, 0, n)
	for i := 0; i < n; i++ {
		var value any
		if err := json.Unmarshal(ring[(start+i)%limit], &value); err != nil {
			return nil, 0, err
		}
		out = append(out, value)
	}
	return out, count, nil
}

// GetTaskSubresource fetches a targeted sub-resource endpoint from the bridge
// (for example "findings", "agents", "assets", "report", "coverage", "run",
// "artifacts", "logs", or "events") without transferring the full detail bundle.
func (c *Client) GetTaskSubresource(ctx context.Context, id, resource, query string, out any) error {
	path := "/v1/tasks/" + url.PathEscape(id) + "/" + strings.TrimLeft(resource, "/")
	if query != "" {
		if !strings.HasPrefix(query, "?") {
			path += "?"
		}
		path += query
	}
	return c.do(ctx, http.MethodGet, path, nil, out)
}

// GetTaskUsage returns the live token and cost accounting recorded in the run
// ledger for one task.
func (c *Client) GetTaskUsage(ctx context.Context, id string) (*Usage, error) {
	var out Usage
	if err := c.do(ctx, http.MethodGet,
		"/v1/tasks/"+url.PathEscape(id)+"/usage", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ApprovalHistory returns the full approval pending queue and history for one
// task.
func (c *Client) ApprovalHistory(ctx context.Context, id string) (map[string]any, error) {
	var out map[string]any
	if err := c.do(ctx, http.MethodGet,
		"/v1/tasks/"+url.PathEscape(id)+"/approvals/history", nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// Action executes one lifecycle action.
func (c *Client) Action(ctx context.Context, id, action string, body any) (any, error) {
	if body == nil {
		body = map[string]any{}
	}
	var out any
	path := "/v1/tasks/" + url.PathEscape(id) + "/" + strings.TrimLeft(action, "/")
	if err := c.do(ctx, http.MethodPost, path, body, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// Steer delivers a live user instruction to one running agent through the
// bridge's private coordinator control channel.
func (c *Client) Steer(ctx context.Context, id, agentID, message string) (map[string]any, error) {
	var out map[string]any
	body := map[string]any{"agent_id": agentID, "message": message}
	if err := c.do(ctx, http.MethodPost,
		"/v1/tasks/"+url.PathEscape(id)+"/steer", body, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// Approvals returns the live pending action approvals and bounded history.
func (c *Client) Approvals(ctx context.Context, id string) (map[string]any, error) {
	var out map[string]any
	if err := c.do(ctx, http.MethodGet,
		"/v1/tasks/"+url.PathEscape(id)+"/approvals", nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// DecideApproval resolves one exact pending approval request.
func (c *Client) DecideApproval(ctx context.Context, id, approvalID string, approved bool) (map[string]any, error) {
	var out map[string]any
	body := map[string]any{"approval_id": approvalID, "approved": approved}
	if err := c.do(ctx, http.MethodPost,
		"/v1/tasks/"+url.PathEscape(id)+"/approvals/decide", body, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// Raw performs one task-scoped bridge request. Orbitscale restricts path to the
// bridge's task-scoped control/artifact surface before calling this method.
func (c *Client) Raw(ctx context.Context, method, taskID, path string, body any) (any, error) {
	var out any
	full := "/v1/tasks/" + url.PathEscape(taskID) + "/" + strings.TrimLeft(path, "/")
	if err := c.do(ctx, method, full, body, &out); err != nil {
		return nil, err
	}
	return out, nil
}
