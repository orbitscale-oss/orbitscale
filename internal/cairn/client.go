// Package cairn integrates Orbitscale with Cairn's project/fact/intent API.
//
// Cairn has no standalone task resource. A project is the execution unit,
// facts are confirmed results, and intents are dispatch/exploration edges.
// Orbitscale creates and polls projects only through its private server-side client.
package cairn

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Config describes the private Cairn server connection. Upstream Cairn has no
// native authentication; Token is attached when Orbitscale is deployed behind an
// authenticated private gateway.
type Config struct {
	BaseURL         string
	Token           string
	Timeout         time.Duration
	DispatchProfile string
	HTTP            *http.Client
}

// Client is a concurrency-safe Cairn API client.
type Client struct {
	cfg    Config
	mu     sync.Mutex
	client *http.Client
}

// New creates a client without contacting Cairn.
func New(cfg Config) *Client {
	cfg.BaseURL = strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	// Keep the configured timeout verbatim. Zero means no client-wide deadline;
	// callers bound requests with their own context.
	if cfg.HTTP == nil {
		cfg.HTTP = &http.Client{Timeout: cfg.Timeout}
	}
	return &Client{cfg: cfg, client: cfg.HTTP}
}

// Configured reports whether the connector has a server address.
func (c *Client) Configured() bool { return c != nil && c.cfg.BaseURL != "" }

// BaseURL is for private diagnostics only and must never be serialized.
func (c *Client) BaseURL() string {
	if c == nil {
		return ""
	}
	return c.cfg.BaseURL
}

// DispatchProfile is used only for server-side logging. It is never exposed.
func (c *Client) DispatchProfile() string {
	if c == nil {
		return ""
	}
	return c.cfg.DispatchProfile
}

// SensitiveValues returns values that must never cross the public API boundary.
func (c *Client) SensitiveValues() []string {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if strings.TrimSpace(c.cfg.Token) == "" {
		return nil
	}
	return []string{c.cfg.Token}
}

// Health verifies the private Cairn API. Upstream's own Compose healthcheck
// uses the project list as its liveness probe.
func (c *Client) Health(ctx context.Context) error {
	var out []ProjectSummary
	return c.do(ctx, http.MethodGet, "/projects", nil, &out)
}

// CreateProject creates a project, origin fact, goal fact, and optional hints.
func (c *Client) CreateProject(ctx context.Context, req CreateProjectRequest) (*ProjectDetail, error) {
	var out ProjectDetail
	if err := c.do(ctx, http.MethodPost, "/projects", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// GetProject returns the complete fact/intent/hint graph.
func (c *Client) GetProject(ctx context.Context, projectID string) (*ProjectDetail, error) {
	var out ProjectDetail
	path := "/projects/" + url.PathEscape(strings.TrimSpace(projectID))
	if err := c.do(ctx, http.MethodGet, path, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// UpdateStatus stops or resumes a project using Cairn's native status model.
func (c *Client) UpdateStatus(ctx context.Context, projectID, status string) (*ProjectMeta, error) {
	var out ProjectMeta
	path := "/projects/" + url.PathEscape(strings.TrimSpace(projectID)) + "/status"
	if err := c.do(ctx, http.MethodPut, path, map[string]string{"status": status}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// AddHint appends an operator hint to a project.
func (c *Client) AddHint(ctx context.Context, projectID string, req CreateHintRequest) (*Hint, error) {
	var out Hint
	path := "/projects/" + url.PathEscape(strings.TrimSpace(projectID)) + "/hints"
	if err := c.do(ctx, http.MethodPost, path, req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// GetSettings reads Cairn's global intent and reason lease timeouts.
func (c *Client) GetSettings(ctx context.Context) (*Settings, error) {
	var out Settings
	if err := c.do(ctx, http.MethodGet, "/settings", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// UpdateSettings changes Cairn's global intent and reason lease timeouts.
func (c *Client) UpdateSettings(ctx context.Context, settings Settings) (*Settings, error) {
	var out Settings
	if err := c.do(ctx, http.MethodPut, "/settings", settings, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// UpdateTitle renames a project.
func (c *Client) UpdateTitle(ctx context.Context, projectID, title string) (*ProjectMeta, error) {
	var out ProjectMeta
	path := "/projects/" + url.PathEscape(strings.TrimSpace(projectID)) + "/title"
	if err := c.do(ctx, http.MethodPut, path, UpdateTitleRequest{Title: title}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// CompleteProject records a native completion edge and marks the project done.
func (c *Client) CompleteProject(ctx context.Context, projectID string, req CompleteProjectRequest) (*Intent, error) {
	var out Intent
	path := "/projects/" + url.PathEscape(strings.TrimSpace(projectID)) + "/complete"
	if err := c.do(ctx, http.MethodPost, path, req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ReopenProject reverses a completion using externally verified feedback.
func (c *Client) ReopenProject(ctx context.Context, projectID string, req ReopenProjectRequest) (*ReopenResult, error) {
	var out ReopenResult
	path := "/projects/" + url.PathEscape(strings.TrimSpace(projectID)) + "/reopen"
	if err := c.do(ctx, http.MethodPost, path, req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// DeleteProject deletes the native project and its graph.
func (c *Client) DeleteProject(ctx context.Context, projectID string) error {
	path := "/projects/" + url.PathEscape(strings.TrimSpace(projectID))
	return c.do(ctx, http.MethodDelete, path, nil, nil)
}

// ExportProject calls Cairn's native graph exporter. The caller is responsible
// for removing dispatcher actor identities before returning the text.
func (c *Client) ExportProject(ctx context.Context, projectID, format string) (string, error) {
	format = strings.ToLower(strings.TrimSpace(format))
	if format != "yaml" && format != "timeline" {
		return "", fmt.Errorf("unsupported cairn export format %q", format)
	}
	path := "/projects/" + url.PathEscape(strings.TrimSpace(projectID)) +
		"/export?format=" + url.QueryEscape(format)
	raw, err := c.doRaw(ctx, http.MethodGet, path, nil)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

// ClaimReason acquires the project-level reasoning lease.
func (c *Client) ClaimReason(ctx context.Context, projectID, worker, trigger string) (*ProjectMeta, error) {
	var out ProjectMeta
	path := "/projects/" + url.PathEscape(strings.TrimSpace(projectID)) + "/reason/claim"
	if err := c.do(ctx, http.MethodPost, path, ReasonClaimRequest{Worker: worker, Trigger: trigger}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// HeartbeatReason renews the project-level reasoning lease.
func (c *Client) HeartbeatReason(ctx context.Context, projectID, worker string) (*ProjectMeta, error) {
	var out ProjectMeta
	path := "/projects/" + url.PathEscape(strings.TrimSpace(projectID)) + "/reason/heartbeat"
	if err := c.do(ctx, http.MethodPost, path, HeartbeatRequest{Worker: worker}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ReleaseReason releases the project-level reasoning lease.
func (c *Client) ReleaseReason(ctx context.Context, projectID, worker string) (*ProjectMeta, error) {
	var out ProjectMeta
	path := "/projects/" + url.PathEscape(strings.TrimSpace(projectID)) + "/reason/release"
	if err := c.do(ctx, http.MethodPost, path, HeartbeatRequest{Worker: worker}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// CreateIntent declares an exploration intent on a project.
func (c *Client) CreateIntent(ctx context.Context, projectID string, req CreateIntentRequest) (*Intent, error) {
	var out Intent
	path := "/projects/" + url.PathEscape(strings.TrimSpace(projectID)) + "/intents"
	if err := c.do(ctx, http.MethodPost, path, req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// HeartbeatIntent claims or renews an intent lease.
func (c *Client) HeartbeatIntent(ctx context.Context, projectID, intentID, worker string) (*Intent, error) {
	var out Intent
	path := "/projects/" + url.PathEscape(strings.TrimSpace(projectID)) + "/intents/" +
		url.PathEscape(strings.TrimSpace(intentID)) + "/heartbeat"
	if err := c.do(ctx, http.MethodPost, path, HeartbeatRequest{Worker: worker}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ReleaseIntent releases a claimed intent.
func (c *Client) ReleaseIntent(ctx context.Context, projectID, intentID, worker string) (*Intent, error) {
	var out Intent
	path := "/projects/" + url.PathEscape(strings.TrimSpace(projectID)) + "/intents/" +
		url.PathEscape(strings.TrimSpace(intentID)) + "/release"
	if err := c.do(ctx, http.MethodPost, path, HeartbeatRequest{Worker: worker}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ConcludeIntent records a confirmed fact and closes an intent.
func (c *Client) ConcludeIntent(ctx context.Context, projectID, intentID, worker, description string) (*ConcludeResult, error) {
	var out ConcludeResult
	path := "/projects/" + url.PathEscape(strings.TrimSpace(projectID)) + "/intents/" +
		url.PathEscape(strings.TrimSpace(intentID)) + "/conclude"
	if err := c.do(ctx, http.MethodPost, path, ConcludeRequest{Worker: worker, Description: description}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

type apiError struct {
	Status int
	Body   string
}

func (e *apiError) Error() string {
	return fmt.Sprintf("cairn api %d: %s", e.Status, strings.TrimSpace(e.Body))
}

func (c *Client) do(ctx context.Context, method, path string, body any, out any) error {
	raw, err := c.doRaw(ctx, method, path, body)
	if err != nil {
		return err
	}
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("decode cairn response: %w", err)
		}
	}
	return nil
}

func (c *Client) doRaw(ctx context.Context, method, path string, body any) ([]byte, error) {
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.cfg.BaseURL+path, reader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	c.mu.Lock()
	token := c.cfg.Token
	c.mu.Unlock()
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, &apiError{Status: resp.StatusCode, Body: string(raw)}
	}
	return raw, nil
}
