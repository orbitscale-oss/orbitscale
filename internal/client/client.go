// Package client is the HTTP client shared by agents, the CLI, and the MCP
// bridge. Keeping one client means error shapes and retry behavior stay
// consistent everywhere.
package client

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/orbitscale-oss/orbitscale/internal/cve"
	"github.com/orbitscale-oss/orbitscale/internal/model"
	"github.com/orbitscale-oss/orbitscale/internal/query"
)

// Client talks to a Orbitscale server.
type Client struct {
	BaseURL string
	APIKey  string
	OrgID   string
	HTTP    *http.Client
}

// New returns a client with sensible timeouts.
func New(baseURL, apiKey string) *Client {
	return &Client{
		BaseURL: strings.TrimRight(baseURL, "/"),
		APIKey:  apiKey,
		HTTP:    &http.Client{Timeout: 120 * time.Second},
	}
}

// APIError is the server's structured error response.
type APIError struct {
	Status   int    `json:"-"`
	Code     string `json:"code"`
	Message  string `json:"message"`
	Hint     string `json:"hint,omitempty"`
	Position int    `json:"position,omitempty"`
}

func (e *APIError) Error() string {
	if e.Hint != "" {
		return fmt.Sprintf("%s: %s (%s)", e.Code, e.Message, e.Hint)
	}
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

// Do performs a JSON request and decodes a successful response into out.
func (c *Client) Do(ctx context.Context, method, path string, body, out any) error {
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, rdr)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.APIKey)
	}
	if c.OrgID != "" {
		req.Header.Set("X-Org-ID", c.OrgID)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024*1024))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var env struct {
			Error *APIError `json:"error"`
		}
		if json.Unmarshal(data, &env) == nil && env.Error != nil {
			env.Error.Status = resp.StatusCode
			return env.Error
		}
		return &APIError{Status: resp.StatusCode, Code: "http_error", Message: strings.TrimSpace(string(data))}
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("decode response: %w", err)
		}
	}
	return nil
}

// SearchRequest mirrors the search endpoint body.
type SearchRequest struct {
	Query  string `json:"query,omitempty"`
	Limit  int    `json:"limit,omitempty"`
	Cursor string `json:"cursor,omitempty"`
	Sort   string `json:"sort,omitempty"`
	Order  string `json:"order,omitempty"`
	Detail string `json:"detail,omitempty"`
}

// Page is pagination metadata.
type Page struct {
	Limit      int    `json:"limit"`
	Returned   int    `json:"returned"`
	Total      int64  `json:"total"`
	NextCursor string `json:"next_cursor,omitempty"`
}

// QueryMeta describes query execution.
type QueryMeta struct {
	Query  string `json:"query"`
	TookMS int64  `json:"took_ms"`
}

// SearchResponse is a page of hosts.
type SearchResponse struct {
	Data  []model.Host `json:"data"`
	Page  Page         `json:"page"`
	Query QueryMeta    `json:"query"`
	Hints []string     `json:"hints,omitempty"`
}

// FacetResponse is one aggregation.
type FacetResponse struct {
	Data  model.FacetResult `json:"data"`
	Query QueryMeta         `json:"query"`
}

// Search runs a DSL query.
func (c *Client) Search(ctx context.Context, req SearchRequest) (*SearchResponse, error) {
	var out SearchResponse
	if err := c.Do(ctx, "POST", "/v1/search", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Host returns one host with all services.
func (c *Client) Host(ctx context.Context, ip string) (*model.Host, error) {
	var out struct {
		Data model.Host `json:"data"`
	}
	if err := c.Do(ctx, "GET", "/v1/hosts/"+url.PathEscape(ip), nil, &out); err != nil {
		return nil, err
	}
	return &out.Data, nil
}

// Facets aggregates a field.
func (c *Client) Facets(ctx context.Context, q, field string, limit int) (*FacetResponse, error) {
	vals := url.Values{}
	vals.Set("q", q)
	vals.Set("field", field)
	if limit > 0 {
		vals.Set("limit", strconv.Itoa(limit))
	}
	var out FacetResponse
	if err := c.Do(ctx, "GET", "/v1/facets?"+vals.Encode(), nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// SchemaResponse documents fields and grammar.
type SchemaResponse struct {
	Version  string         `json:"version"`
	Fields   []*query.Field `json:"fields"`
	Grammar  string         `json:"grammar"`
	Examples []string       `json:"examples"`
	Limits   map[string]any `json:"limits"`
}

// Schema fetches the search schema.
func (c *Client) Schema(ctx context.Context) (*SchemaResponse, error) {
	var out SchemaResponse
	if err := c.Do(ctx, "GET", "/v1/schema", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Stats returns inventory counts.
func (c *Client) Stats(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	if err := c.Do(ctx, "GET", "/v1/stats", nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// CreateScanRequest starts a crawl.
type CreateScanRequest struct {
	Name        string         `json:"name,omitempty"`
	Targets     []string       `json:"targets"`
	Ports       string         `json:"ports,omitempty"`
	Modules     []string       `json:"modules,omitempty"`
	EgressID    string         `json:"egress_id,omitempty"`
	AllowPublic bool           `json:"allow_public,omitempty"`
	Options     map[string]any `json:"options,omitempty"`
}

// CreateScan starts a scan and returns it.
func (c *Client) CreateScan(ctx context.Context, req CreateScanRequest) (*model.Scan, error) {
	var out struct {
		Data model.Scan `json:"data"`
	}
	if err := c.Do(ctx, "POST", "/v1/scans", req, &out); err != nil {
		return nil, err
	}
	return &out.Data, nil
}

// Scans lists recent scans.
func (c *Client) Scans(ctx context.Context) ([]model.Scan, error) {
	var out struct {
		Data []model.Scan `json:"data"`
	}
	if err := c.Do(ctx, "GET", "/v1/scans", nil, &out); err != nil {
		return nil, err
	}
	return out.Data, nil
}

// Scan fetches one scan.
func (c *Client) Scan(ctx context.Context, id string) (*model.Scan, error) {
	var out struct {
		Data model.Scan `json:"data"`
	}
	if err := c.Do(ctx, "GET", "/v1/scans/"+url.PathEscape(id), nil, &out); err != nil {
		return nil, err
	}
	return &out.Data, nil
}

// CancelScan stops a scan.
func (c *Client) CancelScan(ctx context.Context, id string) error {
	return c.Do(ctx, "POST", "/v1/scans/"+url.PathEscape(id)+"/cancel", nil, nil)
}

// Lease asks for work.
func (c *Client) Lease(ctx context.Context, agentID, egressID string, limit int) ([]model.Task, error) {
	var out struct {
		Data struct {
			Tasks []model.Task `json:"tasks"`
		} `json:"data"`
	}
	err := c.Do(ctx, "POST", "/v1/agent/lease", map[string]any{"agent_id": agentID, "egress_id": egressID, "limit": limit}, &out)
	return out.Data.Tasks, err
}

// Heartbeat renews a task lease.
func (c *Client) Heartbeat(ctx context.Context, taskID, agentID string) error {
	return c.Do(ctx, "POST", "/v1/agent/tasks/"+url.PathEscape(taskID)+"/heartbeat", map[string]any{"agent_id": agentID}, nil)
}

// Complete posts task results.
func (c *Client) Complete(ctx context.Context, taskID, agentID string, hosts []model.Host, source string) (*model.Scan, error) {
	var out struct {
		Data struct {
			Scan model.Scan `json:"scan"`
		} `json:"data"`
	}
	err := c.Do(ctx, "POST", "/v1/agent/tasks/"+url.PathEscape(taskID)+"/complete",
		map[string]any{"agent_id": agentID, "hosts": hosts, "source": source}, &out)
	return &out.Data.Scan, err
}

// Fail reports a task failure.
func (c *Client) Fail(ctx context.Context, taskID, agentID, message string) error {
	return c.Do(ctx, "POST", "/v1/agent/tasks/"+url.PathEscape(taskID)+"/fail",
		map[string]any{"agent_id": agentID, "error": message}, nil)
}

// IngestHosts merges native host objects.
func (c *Client) IngestHosts(ctx context.Context, hosts []model.Host, source string) (map[string]any, error) {
	var out struct {
		Data map[string]any `json:"data"`
	}
	err := c.Do(ctx, "POST", "/v1/ingest/hosts", map[string]any{"hosts": hosts, "source": source}, &out)
	return out.Data, err
}

// IngestNmap uploads raw Nmap/Masscan XML.
func (c *Client) IngestNmap(ctx context.Context, r io.Reader) (map[string]any, error) {
	req, err := http.NewRequestWithContext(ctx, "POST", c.BaseURL+"/v1/ingest/nmap", r)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/xml")
	req.Header.Set("Authorization", "Bearer "+c.APIKey)
	if c.OrgID != "" {
		req.Header.Set("X-Orbitscale-Org", c.OrgID)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1024*1024))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("ingest failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(data)))
	}
	var out struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, err
	}
	return out.Data, nil
}

// Changes returns the event feed after sinceID.
func (c *Client) Changes(ctx context.Context, sinceID int64, limit int) ([]model.Change, error) {
	vals := url.Values{}
	vals.Set("since_id", strconv.FormatInt(sinceID, 10))
	vals.Set("limit", strconv.Itoa(limit))
	var out struct {
		Data []model.Change `json:"data"`
	}
	err := c.Do(ctx, "GET", "/v1/changes?"+vals.Encode(), nil, &out)
	return out.Data, err
}

// CVEListResponse is a page of the CVE catalog.
type CVEListResponse struct {
	Data []cve.Record `json:"data"`
	Page struct {
		Limit    int   `json:"limit"`
		Offset   int   `json:"offset"`
		Total    int64 `json:"total"`
		Returned int   `json:"returned"`
	} `json:"page"`
}

// CVEs lists the CVE catalog.
func (c *Client) CVEs(ctx context.Context, q, severity string, kev bool, minCVSS float64, limit, offset int) (*CVEListResponse, error) {
	vals := url.Values{}
	if q != "" {
		vals.Set("q", q)
	}
	if severity != "" {
		vals.Set("severity", severity)
	}
	if kev {
		vals.Set("kev", "true")
	}
	if minCVSS > 0 {
		vals.Set("min_cvss", strconv.FormatFloat(minCVSS, 'f', -1, 64))
	}
	if limit > 0 {
		vals.Set("limit", strconv.Itoa(limit))
	}
	if offset > 0 {
		vals.Set("offset", strconv.Itoa(offset))
	}
	var out CVEListResponse
	if err := c.Do(ctx, "GET", "/v1/cves?"+vals.Encode(), nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// CVE fetches one CVE with affected rules and exposure counters.
func (c *Client) CVE(ctx context.Context, id string) (*cve.Record, error) {
	var out struct {
		Data cve.Record `json:"data"`
	}
	if err := c.Do(ctx, "GET", "/v1/cves/"+url.PathEscape(id), nil, &out); err != nil {
		return nil, err
	}
	return &out.Data, nil
}

// VulnStats returns the vulnerability summary.
func (c *Client) VulnStats(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	if err := c.Do(ctx, "GET", "/v1/vulns/stats", nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// RegisterAgent announces an agent and its egress.
func (c *Client) RegisterAgent(ctx context.Context, a model.Agent) error {
	return c.Do(ctx, "POST", "/v1/agents/register", a, nil)
}

// HeartbeatAgent updates liveness and counters.
func (c *Client) HeartbeatAgent(ctx context.Context, id, egressID string, tasksDone, servicesSeen int64) error {
	return c.Do(ctx, "POST", "/v1/agents/heartbeat", map[string]any{
		"agent_id": id, "egress_id": egressID,
		"tasks_done": tasksDone, "services_seen": servicesSeen,
	}, nil)
}

// Agents lists registered agents.
func (c *Client) Agents(ctx context.Context, limit int) ([]model.Agent, error) {
	var out struct {
		Data []model.Agent `json:"data"`
	}
	path := "/v1/agents"
	if limit > 0 {
		path += "?limit=" + strconv.Itoa(limit)
	}
	err := c.Do(ctx, "GET", path, nil, &out)
	return out.Data, err
}

// Enrich returns the compact FailFast-oriented host view.
func (c *Client) Enrich(ctx context.Context, ip string) (map[string]any, error) {
	var out struct {
		Data map[string]any `json:"data"`
	}
	if err := c.Do(ctx, "GET", "/v1/enrich?ip="+url.QueryEscape(ip), nil, &out); err != nil {
		return nil, err
	}
	return out.Data, nil
}
