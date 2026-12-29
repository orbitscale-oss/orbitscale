// Package pentagi integrates Orbitscale with PentAGI's versioned REST API.
// PentAGI owns the agent loop; Orbitscale creates flows, exposes flow-scoped
// controls, and imports the assets and findings the agent records.
package pentagi

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

var credentialURLPattern = regexp.MustCompile(`(?i)(https?://)[^/\s:@]+:[^@/\s]+@`)

// Config is the server-side PentAGI connection. Token may be an API token.
// When Token is empty, Username/Password are exchanged for a session cookie
// and refreshed after an unauthorized response.
type Config struct {
	BaseURL     string
	Token       string
	Username    string
	Password    string
	Timeout     time.Duration
	TLSInsecure bool
	HTTP        *http.Client
}

// Client is a concurrency-safe PentAGI REST client.
type Client struct {
	cfg    Config
	client *http.Client
}

// New returns a PentAGI client. It does not contact the server.
func New(cfg Config) *Client {
	if strings.TrimSpace(cfg.BaseURL) == "" {
		cfg.BaseURL = "http://127.0.0.1:8791"
	}
	cfg.BaseURL = strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if cfg.Timeout <= 0 {
		cfg.Timeout = 30 * time.Second
	}
	if cfg.Username == "" {
		cfg.Username = "admin@pentagi.com"
	}

	jar, _ := cookiejar.New(nil)
	var httpClient *http.Client
	if cfg.HTTP != nil {
		clone := *cfg.HTTP
		httpClient = &clone
	} else {
		httpClient = &http.Client{}
	}
	if httpClient.Timeout <= 0 {
		httpClient.Timeout = cfg.Timeout
	}
	httpClient.Jar = jar
	baseURL, _ := url.Parse(cfg.BaseURL)
	httpClient.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return errors.New("pentagi redirect limit exceeded")
		}
		if baseURL == nil || !strings.EqualFold(req.URL.Scheme, baseURL.Scheme) ||
			!strings.EqualFold(req.URL.Host, baseURL.Host) {
			return http.ErrUseLastResponse
		}
		return nil
	}
	if cfg.TLSInsecure {
		transport := httpClient.Transport
		if transport == nil {
			transport = http.DefaultTransport
		}
		if t, ok := transport.(*http.Transport); ok {
			t = t.Clone()
			t.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} // #nosec G402 -- explicit operator opt-in for self-signed PentAGI backends
			httpClient.Transport = t
		}
	}
	return &Client{cfg: cfg, client: httpClient}
}

// Configured reports whether a backend URL is present.
func (c *Client) Configured() bool { return c != nil && c.cfg.BaseURL != "" }

// Health verifies that the PentAGI HTTP surface is reachable. /info is public
// and returns a guest object when the caller is not authenticated.
func (c *Client) Health(ctx context.Context) error {
	resp, err := c.doRaw(ctx, http.MethodGet, "/api/v1/info", "", nil, false)
	if err != nil {
		return err
	}
	if resp.Status >= 200 && resp.Status < 500 {
		return nil
	}
	return fmt.Errorf("pentagi health returned HTTP %d", resp.Status)
}

// Login exchanges local credentials for a PentAGI session cookie.
func (c *Client) Login(ctx context.Context) error {
	if strings.TrimSpace(c.cfg.Password) == "" {
		return fmt.Errorf("pentagi password is empty")
	}
	body, _ := json.Marshal(map[string]string{
		"mail": c.cfg.Username, "password": c.cfg.Password,
	})
	resp, err := c.doRaw(ctx, http.MethodPost, "/api/v1/auth/login", "application/json", body, false)
	if err != nil {
		return err
	}
	if resp.Status < 200 || resp.Status >= 300 {
		return &APIError{Status: resp.Status, Body: string(resp.Body)}
	}
	return nil
}

// CreateFlow starts an automation flow.
func (c *Client) CreateFlow(ctx context.Context, req CreateFlowRequest) (*Flow, error) {
	var flow Flow
	if err := c.doJSON(ctx, http.MethodPost, "/api/v1/flows/", req, &flow); err != nil {
		return nil, err
	}
	return &flow, nil
}

// GetFlow loads the current flow record.
func (c *Client) GetFlow(ctx context.Context, id string) (*Flow, error) {
	var flow Flow
	if err := c.doJSON(ctx, http.MethodGet, "/api/v1/flows/"+url.PathEscape(id), nil, &flow); err != nil {
		return nil, err
	}
	return &flow, nil
}

// ControlFlow sends a supported PentAGI flow action.
func (c *Client) ControlFlow(ctx context.Context, id string, action ControlRequest) (map[string]any, error) {
	var out map[string]any
	err := c.doJSON(ctx, http.MethodPut, "/api/v1/flows/"+url.PathEscape(id), action, &out)
	return out, err
}

// DetailLimits bounds paginated section imports. Page 1 is the newest page in
// PentAGI, so keeping one small page per section preserves current activity
// without loading the entire historical transcript.
type DetailLimits struct {
	PageSize       int
	MaxPages       int
	MaxResponseLen int64
}

var DefaultDetailLimits = DetailLimits{PageSize: 50, MaxPages: 1, MaxResponseLen: 8 << 20}

func normalizeDetailLimits(limits DetailLimits) DetailLimits {
	if limits.PageSize <= 0 {
		limits.PageSize = DefaultDetailLimits.PageSize
	}
	if limits.PageSize > 100 {
		limits.PageSize = 100
	}
	if limits.MaxPages <= 0 {
		limits.MaxPages = DefaultDetailLimits.MaxPages
	}
	if limits.MaxResponseLen <= 0 {
		limits.MaxResponseLen = DefaultDetailLimits.MaxResponseLen
	}
	return limits
}

func (c *Client) detail(ctx context.Context, id string, limits DetailLimits) (*Detail, error) {
	limits = normalizeDetailLimits(limits)
	flow, err := c.GetFlow(ctx, id)
	if err != nil {
		return nil, err
	}
	out := &Detail{Flow: *flow, Errors: map[string]string{}, Raw: map[string]any{}, Bounded: true}

	graph, err := c.getMap(ctx, "/api/v1/flows/"+url.PathEscape(id)+"/graph")
	if err != nil {
		out.Errors["graph"] = err.Error()
	} else {
		out.Raw["graph"] = graph
		if tasks, ok := graph["tasks"]; ok {
			encoded, err := json.Marshal(tasks)
			if err == nil {
				err = decodeInto(encoded, &out.Tasks)
			}
			if err != nil {
				out.Errors["tasks"] = err.Error()
			}
		}
		for _, task := range out.Tasks {
			out.Subtasks = append(out.Subtasks, task.Subtasks...)
		}
	}

	base := "/api/v1/flows/" + url.PathEscape(id)
	sections := []struct {
		key       string
		path      string
		extra     string
		paginated bool
		dst       *[]map[string]any
	}{
		{"termlogs", base + "/termlogs/", "type=page", true, &out.TermLogs},
		{"agentlogs", base + "/agentlogs/", "type=page", true, &out.AgentLogs},
		{"assistantlogs", base + "/assistantlogs/", "type=page", true, &out.AssistantLogs},
		{"msglogs", base + "/msglogs/", "type=page", true, &out.MsgLogs},
		{"searchlogs", base + "/searchlogs/", "type=page", true, &out.SearchLogs},
		{"vecstorelogs", base + "/vecstorelogs/", "type=page", true, &out.VecstoreLogs},
		{"toolcalls", base + "/toolcalls/", "type=page", true, &out.Toolcalls},
		{"assistants", base + "/assistants/", "type=page", true, &out.Assistants},
		{"containers", base + "/containers/", "type=page", true, &out.Containers},
		{"files", base + "/files/", "", false, &out.Files},
		{"screenshots", base + "/screenshots/", "type=page", true, &out.Screenshots},
	}
	sem := make(chan struct{}, 6)
	var wg sync.WaitGroup
	var mu sync.Mutex
	for _, section := range sections {
		wg.Go(func() {
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				mu.Lock()
				out.Errors[section.key] = ctx.Err().Error()
				mu.Unlock()
				return
			}
			var rows []map[string]any
			var err error
			if section.paginated {
				rows, err = c.listMapsBounded(ctx, section.path, section.extra, limits)
			} else {
				rows, err = c.listMapsBoundedFile(ctx, section.path, limits)
			}
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				out.Errors[section.key] = err.Error()
				return
			}
			*section.dst = rows
			out.Raw[section.key] = rows
		})
	}
	wg.Go(func() {
		select {
		case sem <- struct{}{}:
			defer func() { <-sem }()
		case <-ctx.Done():
			mu.Lock()
			out.Errors["usage"] = ctx.Err().Error()
			mu.Unlock()
			return
		}
		usage, err := c.getMap(ctx, base+"/usage")
		mu.Lock()
		defer mu.Unlock()
		if err != nil {
			out.Errors["usage"] = err.Error()
			return
		}
		out.Usage = usage
		out.Raw["usage"] = usage
	})
	wg.Wait()
	return out, nil
}

// Detail loads the complete Orbitscale task bundle. Callers that poll or run in
// the background should use DetailBounded.
func (c *Client) Detail(ctx context.Context, id string) (*Detail, error) {
	limits := DetailLimits{PageSize: 500, MaxPages: 0, MaxResponseLen: 0}
	return c.detailFull(ctx, id, limits)
}

func (c *Client) detailFull(ctx context.Context, id string, limits DetailLimits) (*Detail, error) {
	// The legacy Detail method intentionally pages until completion.
	flow, err := c.GetFlow(ctx, id)
	if err != nil {
		return nil, err
	}
	out := &Detail{Flow: *flow, Errors: map[string]string{}, Raw: map[string]any{}}
	graph, err := c.getMap(ctx, "/api/v1/flows/"+url.PathEscape(id)+"/graph")
	if err != nil {
		out.Errors["graph"] = err.Error()
	} else {
		out.Raw["graph"] = graph
		if tasks, ok := graph["tasks"]; ok {
			encoded, err := json.Marshal(tasks)
			if err == nil {
				err = decodeInto(encoded, &out.Tasks)
			}
			if err != nil {
				out.Errors["tasks"] = err.Error()
			}
		}
		for _, task := range out.Tasks {
			out.Subtasks = append(out.Subtasks, task.Subtasks...)
		}
	}
	base := "/api/v1/flows/" + url.PathEscape(id)
	sections := []struct {
		key       string
		path      string
		extra     string
		paginated bool
		dst       *[]map[string]any
	}{
		{"termlogs", base + "/termlogs/", "type=page", true, &out.TermLogs},
		{"agentlogs", base + "/agentlogs/", "type=page", true, &out.AgentLogs},
		{"assistantlogs", base + "/assistantlogs/", "type=page", true, &out.AssistantLogs},
		{"msglogs", base + "/msglogs/", "type=page", true, &out.MsgLogs},
		{"searchlogs", base + "/searchlogs/", "type=page", true, &out.SearchLogs},
		{"vecstorelogs", base + "/vecstorelogs/", "type=page", true, &out.VecstoreLogs},
		{"toolcalls", base + "/toolcalls/", "type=page", true, &out.Toolcalls},
		{"assistants", base + "/assistants/", "type=page", true, &out.Assistants},
		{"containers", base + "/containers/", "type=page", true, &out.Containers},
		{"files", base + "/files/", "", false, &out.Files},
		{"screenshots", base + "/screenshots/", "type=page", true, &out.Screenshots},
	}
	for _, section := range sections {
		var rows []map[string]any
		var err error
		if section.paginated {
			rows, err = c.listMapsPaged(ctx, section.path, section.extra)
		} else {
			rows, err = c.listMaps(ctx, section.path)
		}
		if err != nil {
			out.Errors[section.key] = err.Error()
			continue
		}
		*section.dst = rows
		out.Raw[section.key] = rows
	}
	usage, err := c.getMap(ctx, base+"/usage")
	if err != nil {
		out.Errors["usage"] = err.Error()
	} else {
		out.Usage = usage
		out.Raw["usage"] = usage
	}
	_ = limits
	return out, nil
}

// DetailBounded fetches only the newest bounded page for each paginated section.
func (c *Client) DetailBounded(ctx context.Context, id string) (*Detail, error) {
	return c.detail(ctx, id, DefaultDetailLimits)
}

// Raw performs a flow-scoped authenticated request. Callers must prefix the
// path with the owned flow id and must never expose the returned transport
// details to a browser.
func (c *Client) Raw(ctx context.Context, method, path, contentType string, body []byte) (*RawResponse, error) {
	return c.doRaw(ctx, method, path, contentType, body, true)
}

// GraphQL performs one server-authored GraphQL operation. Orbitscale never forwards
// browser-supplied query text; handlers use this method with fixed documents
// and bounded variables so the private GraphQL/admin surface is not exposed.
func (c *Client) GraphQL(
	ctx context.Context, query string, variables map[string]any,
) (map[string]any, error) {
	if strings.TrimSpace(query) == "" {
		return nil, fmt.Errorf("pentagi graphql query is empty")
	}
	payload, err := json.Marshal(map[string]any{"query": query, "variables": variables})
	if err != nil {
		return nil, err
	}
	resp, err := c.doRaw(ctx, http.MethodPost, "/api/v1/graphql", "application/json", payload, true)
	if resp == nil {
		return nil, err
	}
	if resp.Status < 200 || resp.Status >= 300 {
		return nil, &APIError{Status: resp.Status, Body: string(resp.Body)}
	}
	var envelope struct {
		Data   map[string]any `json:"data"`
		Errors []struct {
			Message string `json:"message"`
		} `json:"errors"`
	}
	if decodeErr := json.Unmarshal(resp.Body, &envelope); decodeErr != nil {
		return nil, fmt.Errorf("decode pentagi graphql response: %w", decodeErr)
	}
	if len(envelope.Errors) > 0 {
		messages := make([]string, 0, len(envelope.Errors))
		for _, item := range envelope.Errors {
			if text := strings.TrimSpace(item.Message); text != "" {
				messages = append(messages, text)
			}
		}
		if len(messages) == 0 {
			messages = append(messages, "unknown graphql error")
		}
		return nil, fmt.Errorf("pentagi graphql: %s", strings.Join(messages, "; "))
	}
	return envelope.Data, nil
}

// DeleteFlow removes a flow through the REST flow endpoint used by the native
// UI. Orbitscale retains its local audit record and marks it cancelled.
func (c *Client) DeleteFlow(ctx context.Context, id string) error {
	resp, err := c.doRaw(ctx, http.MethodDelete, "/api/v1/flows/"+url.PathEscape(id), "", nil, true)
	if resp == nil {
		return err
	}
	if resp.Status < 200 || resp.Status >= 300 {
		return &APIError{Status: resp.Status, Body: string(resp.Body)}
	}
	return nil
}

// CreateAssistant creates an assistant flow through PentAGI's REST endpoint.
// A zero flowID asks upstream to create the flow and assistant atomically.
func (c *Client) CreateAssistant(
	ctx context.Context, flowID string, req CreateAssistantRequest,
) (map[string]any, error) {
	var out map[string]any
	path := "/api/v1/flows/" + url.PathEscape(flowID) + "/assistants/"
	if err := c.doJSON(ctx, http.MethodPost, path, req, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// ListAssistants returns the assistants attached to one flow.
func (c *Client) ListAssistants(ctx context.Context, flowID string) ([]map[string]any, error) {
	return c.listMapsPaged(ctx, "/api/v1/flows/"+url.PathEscape(flowID)+"/assistants/", "type=page")
}

// ControlAssistant sends input or stop to an assistant.
func (c *Client) ControlAssistant(
	ctx context.Context, flowID, assistantID string, req ControlAssistantRequest,
) (map[string]any, error) {
	var out map[string]any
	path := "/api/v1/flows/" + url.PathEscape(flowID) +
		"/assistants/" + url.PathEscape(assistantID)
	if err := c.doJSON(ctx, http.MethodPut, path, req, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// DeleteAssistant closes and deletes one assistant.
func (c *Client) DeleteAssistant(ctx context.Context, flowID, assistantID string) error {
	path := "/api/v1/flows/" + url.PathEscape(flowID) +
		"/assistants/" + url.PathEscape(assistantID)
	resp, err := c.doRaw(ctx, http.MethodDelete, path, "", nil, true)
	if resp == nil {
		return err
	}
	if resp.Status < 200 || resp.Status >= 300 {
		return &APIError{Status: resp.Status, Body: string(resp.Body)}
	}
	return nil
}

// Analytics loads tenant-safe per-flow execution, usage, tool, and model
// analytics. The caller must have already checked flow ownership in Orbitscale.
func (c *Client) Analytics(ctx context.Context, flowID string) (map[string]any, error) {
	const document = `
query PentagiFlowAnalytics($id: ID!) {
  flowStatsByFlow(flowId: $id) {
    totalTasksCount
    totalSubtasksCount
    totalAssistantsCount
  }
  usageStatsByFlow(flowId: $id) {
    totalUsageIn
    totalUsageOut
    totalUsageCacheIn
    totalUsageCacheOut
    totalUsageCostIn
    totalUsageCostOut
  }
  usageStatsByAgentTypeForFlow(flowId: $id) {
    agentType
    stats {
      totalUsageIn
      totalUsageOut
      totalUsageCacheIn
      totalUsageCacheOut
      totalUsageCostIn
      totalUsageCostOut
    }
  }
  usageStatsByModelAgentsForFlow(flowId: $id) {
    model
    provider
    agentTypes
    stats {
      totalUsageIn
      totalUsageOut
      totalUsageCacheIn
      totalUsageCacheOut
      totalUsageCostIn
      totalUsageCostOut
    }
  }
  toolcallsStatsByFlow(flowId: $id) {
    totalCount
    totalDurationSeconds
  }
  toolcallsStatsByFunctionForFlow(flowId: $id) {
    functionName
    isAgent
    totalCount
    totalDurationSeconds
    avgDurationSeconds
  }
}`
	return c.GraphQL(ctx, document, map[string]any{"id": flowID})
}

func (c *Client) doJSON(ctx context.Context, method, path string, body, out any) error {
	var payload []byte
	if body != nil {
		var err error
		payload, err = json.Marshal(body)
		if err != nil {
			return err
		}
	}
	resp, err := c.doRaw(ctx, method, path, "application/json", payload, true)
	if err != nil {
		return err
	}
	if resp.Status < 200 || resp.Status >= 300 {
		return &APIError{Status: resp.Status, Body: string(resp.Body)}
	}
	if out == nil || len(resp.Body) == 0 {
		return nil
	}
	return decodeData(resp.Body, out)
}

func (c *Client) doJSONLimit(ctx context.Context, method, path string, body, out any, maxBytes int64) error {
	if maxBytes <= 0 {
		return c.doJSON(ctx, method, path, body, out)
	}
	var payload []byte
	if body != nil {
		var err error
		payload, err = json.Marshal(body)
		if err != nil {
			return err
		}
	}
	resp, err := c.doRawLimit(ctx, method, path, "application/json", payload, true, maxBytes)
	if err != nil {
		return err
	}
	if resp.Status < 200 || resp.Status >= 300 {
		return &APIError{Status: resp.Status, Body: string(resp.Body)}
	}
	if out == nil || len(resp.Body) == 0 {
		return nil
	}
	return decodeData(resp.Body, out)
}

func (c *Client) doRawLimit(ctx context.Context, method, path, contentType string, body []byte, auth bool, maxBytes int64) (*RawResponse, error) {
	first, err := c.doRawOnceLimit(ctx, method, path, contentType, body, auth, maxBytes)
	if err == nil || !auth || !isUnauthorized(first) {
		return first, err
	}
	if strings.TrimSpace(c.cfg.Token) != "" || strings.TrimSpace(c.cfg.Password) == "" {
		return first, err
	}
	if loginErr := c.Login(ctx); loginErr != nil {
		return first, err
	}
	return c.doRawOnceLimit(ctx, method, path, contentType, body, auth, maxBytes)
}

func (c *Client) doRawOnceLimit(ctx context.Context, method, path, contentType string, body []byte, auth bool, maxBytes int64) (*RawResponse, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.cfg.BaseURL+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if auth && strings.TrimSpace(c.cfg.Token) != "" {
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(c.cfg.Token))
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > maxBytes {
		return nil, fmt.Errorf("pentagi response exceeds %d bytes", maxBytes)
	}
	out := &RawResponse{
		Status: resp.StatusCode, ContentType: resp.Header.Get("Content-Type"),
		ContentDisposition: c.sanitize(resp.Header.Get("Content-Disposition")), Body: raw,
	}
	if sanitizableContentType(out.ContentType) {
		out.Body = []byte(c.sanitize(string(out.Body)))
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		out.Body = []byte(c.sanitize(string(out.Body)))
		return out, &APIError{Status: resp.StatusCode, Body: string(out.Body)}
	}
	return out, nil
}

func (c *Client) getMap(ctx context.Context, path string) (map[string]any, error) {
	var out map[string]any
	if err := c.doJSONLimit(ctx, http.MethodGet, path, nil, &out, 16<<20); err != nil {
		return nil, err
	}
	return out, nil
}

func (c *Client) listMaps(ctx context.Context, path string) ([]map[string]any, error) {
	var decoded any
	if err := c.doJSON(ctx, http.MethodGet, path, nil, &decoded); err != nil {
		return nil, err
	}
	return extractMapRows(decoded), nil
}

// listMapsPaged walks every upstream page so Orbitscale never silently drops
// rows at an arbitrary page boundary.
func (c *Client) listMapsPaged(ctx context.Context, path, extra string) ([]map[string]any, error) {
	const pageSize = 500
	out := make([]map[string]any, 0)
	for page := 1; ; page++ {
		separator := "?"
		if strings.Contains(path, "?") {
			separator = "&"
		}
		query := fmt.Sprintf("page=%d&pageSize=%d", page, pageSize)
		if extra != "" {
			query += "&" + extra
		}
		var decoded any
		if err := c.doJSON(ctx, http.MethodGet, path+separator+query, nil, &decoded); err != nil {
			return nil, err
		}
		rows, total := extractMapRowsInfo(decoded)
		out = append(out, rows...)
		if len(rows) == 0 || len(rows) < pageSize || (total > 0 && len(out) >= total) {
			return out, nil
		}
	}
}

func (c *Client) listMapsBounded(ctx context.Context, path, extra string, limits DetailLimits) ([]map[string]any, error) {
	limits = normalizeDetailLimits(limits)
	out := make([]map[string]any, 0)
	for page := 1; page <= limits.MaxPages; page++ {
		separator := "?"
		if strings.Contains(path, "?") {
			separator = "&"
		}
		query := fmt.Sprintf("page=%d&pageSize=%d", page, limits.PageSize)
		if extra != "" {
			query += "&" + extra
		}
		var decoded any
		if err := c.doJSONLimit(ctx, http.MethodGet, path+separator+query, nil, &decoded, limits.MaxResponseLen); err != nil {
			return nil, err
		}
		rows, total := extractMapRowsInfo(decoded)
		out = append(out, rows...)
		if len(rows) == 0 || len(rows) < limits.PageSize || (total > 0 && len(out) >= total) {
			break
		}
	}
	return out, nil
}

func (c *Client) listMapsBoundedFile(ctx context.Context, path string, limits DetailLimits) ([]map[string]any, error) {
	var decoded any
	if err := c.doJSONLimit(ctx, http.MethodGet, path, nil, &decoded, limits.MaxResponseLen); err != nil {
		return nil, err
	}
	return extractMapRows(decoded), nil
}

func extractMapRows(decoded any) []map[string]any {
	rows, _ := extractMapRowsInfo(decoded)
	return rows
}

func extractMapRowsInfo(decoded any) ([]map[string]any, int) {
	switch value := decoded.(type) {
	case []any:
		return mapRows(value), len(value)
	case map[string]any:
		total := clampInt64ToInt(intFrom(value["total"]))
		for _, key := range []string{
			"termlogs", "agentlogs", "assistants", "assistantlogs", "msglogs", "searchlogs", "vecstorelogs",
			"toolcalls", "containers", "files", "screenshots", "items", "data",
		} {
			if rows, ok := value[key].([]any); ok {
				return mapRows(rows), total
			}
		}
	}
	return []map[string]any{}, 0
}

func mapRows(rows []any) []map[string]any {
	out := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		if m, ok := row.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

func (c *Client) doRaw(ctx context.Context, method, path, contentType string, body []byte, auth bool) (*RawResponse, error) {
	first, err := c.doRawOnce(ctx, method, path, contentType, body, auth)
	if err == nil || !auth || !isUnauthorized(first) {
		return first, err
	}
	if strings.TrimSpace(c.cfg.Token) != "" || strings.TrimSpace(c.cfg.Password) == "" {
		return first, err
	}
	if loginErr := c.Login(ctx); loginErr != nil {
		return first, err
	}
	return c.doRawOnce(ctx, method, path, contentType, body, auth)
}

func (c *Client) doRawOnce(ctx context.Context, method, path, contentType string, body []byte, auth bool) (*RawResponse, error) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.cfg.BaseURL+path, reader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if auth && strings.TrimSpace(c.cfg.Token) != "" {
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(c.cfg.Token))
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
	out := &RawResponse{
		Status: resp.StatusCode, ContentType: resp.Header.Get("Content-Type"),
		ContentDisposition: c.sanitize(resp.Header.Get("Content-Disposition")), Body: raw,
	}
	if sanitizableContentType(out.ContentType) {
		out.Body = []byte(c.sanitize(string(out.Body)))
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		out.Body = []byte(c.sanitize(string(out.Body)))
		return out, &APIError{Status: resp.StatusCode, Body: string(out.Body)}
	}
	return out, nil
}

// sanitize removes the private connector address and configured authentication
// material from textual upstream responses. Target URLs and ordinary error
// detail remain available to operators.
func (c *Client) sanitize(value string) string {
	if value == "" || c == nil {
		return value
	}
	replacements := []string{
		strings.TrimRight(c.cfg.BaseURL, "/"),
		strings.TrimSpace(c.cfg.BaseURL),
	}
	if parsed, err := url.Parse(c.cfg.BaseURL); err == nil && parsed.Host != "" {
		replacements = append(replacements, parsed.Host)
	}
	if password := strings.TrimSpace(c.cfg.Password); len(password) >= 8 {
		replacements = append(replacements, password)
	}
	if token := strings.TrimSpace(c.cfg.Token); len(token) >= 8 {
		replacements = append(replacements, token)
	}
	changed := false
	for _, secret := range replacements {
		if secret == "" {
			continue
		}
		if strings.Contains(value, secret) {
			value = strings.ReplaceAll(value, secret, "[REDACTED]")
			changed = true
		}
		if escaped := url.QueryEscape(secret); strings.Contains(value, escaped) {
			value = strings.ReplaceAll(value, escaped, "[REDACTED]")
			changed = true
		}
	}
	if changed || strings.Contains(value, "://") {
		value = credentialURLPattern.ReplaceAllString(value, `${1}[REDACTED]@`)
	}
	return value
}

func sanitizableContentType(contentType string) bool {
	contentType = strings.ToLower(contentType)
	for _, marker := range []string{"json", "text/", "xml", "javascript"} {
		if strings.Contains(contentType, marker) {
			return true
		}
	}
	return false
}

func isUnauthorized(resp *RawResponse) bool {
	return resp != nil && (resp.Status == http.StatusUnauthorized || resp.Status == http.StatusForbidden)
}

// APIError is one non-success PentAGI response.
type APIError struct {
	Status int
	Body   string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("pentagi api %d: %s", e.Status, strings.TrimSpace(e.Body))
}

// PublicError returns an error safe for a Orbitscale API response. Transport errors
// can contain the private backend URL, so they collapse to a generic message.
func PublicError(err error) string {
	if err == nil {
		return ""
	}
	if apiErr, ok := errors.AsType[*APIError](err); ok {
		body := strings.TrimSpace(apiErr.Body)
		if len(body) > 2048 {
			body = body[:2048]
		}
		if body == "" {
			return fmt.Sprintf("PentAGI rejected the request (HTTP %d)", apiErr.Status)
		}
		return fmt.Sprintf("PentAGI rejected the request (HTTP %d): %s", apiErr.Status, body)
	}
	return "PentAGI is unreachable or returned an invalid response"
}

// RawResponse is the sanitized result of one flow-scoped request.
type RawResponse struct {
	Status             int
	ContentType        string
	ContentDisposition string
	Body               []byte
}

func decodeData(raw []byte, out any) error {
	var envelope struct {
		Data   json.RawMessage `json:"data"`
		Status string          `json:"status"`
		Code   string          `json:"code"`
		Msg    string          `json:"msg"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return fmt.Errorf("decode pentagi response: %w", err)
	}
	if envelope.Status == "error" || (len(envelope.Data) == 0 && envelope.Code != "") {
		return fmt.Errorf("pentagi %s: %s", envelope.Code, envelope.Msg)
	}
	target := raw
	if len(envelope.Data) > 0 && string(envelope.Data) != "null" {
		target = envelope.Data
	}
	return decodeInto(target, out)
}

func decodeInto(raw []byte, out any) error {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	if err := json.Unmarshal(raw, out); err == nil {
		return nil
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return err
	}
	for _, key := range []string{"items", "rows", "data"} {
		if value, ok := m[key]; ok {
			encoded, err := json.Marshal(value)
			if err == nil && json.Unmarshal(encoded, out) == nil {
				return nil
			}
		}
	}
	return fmt.Errorf("unexpected pentagi response shape")
}

func clampInt64ToInt(n int64) int {
	if n > math.MaxInt {
		return math.MaxInt
	}
	if n < math.MinInt {
		return math.MinInt
	}
	return int(n)
}

func intFrom(v any) int64 {
	switch n := v.(type) {
	case float64:
		return int64(n)
	case json.Number:
		i, _ := n.Int64()
		return i
	case string:
		i, _ := strconv.ParseInt(n, 10, 64)
		return i
	default:
		return 0
	}
}
