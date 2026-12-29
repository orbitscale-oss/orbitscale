package deepaudit

import (
	"context"
	"log/slog"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/orbitscale-oss/orbitscale/internal/store"
)

// Syncer polls or explicitly imports DeepAudit task state into Orbitscale's
// tenant-owned asset, finding, usage, and job tables.
type Syncer struct {
	Client   *Client
	Store    *store.Store
	Log      *slog.Logger
	OnSynced func(ctx context.Context, orgID string, job store.DeepauditJob)
	running  atomic.Bool
}

// SyncResult reports what one job sync imported.
type SyncResult struct {
	TaskID   string `json:"task_id"`
	Status   string `json:"status"`
	Assets   int    `json:"assets"`
	Findings int    `json:"findings"`
	Synced   bool   `json:"synced"`
}

func mapValue(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return map[string]any{}
}

func mapSlice(v any) []map[string]any {
	switch typed := v.(type) {
	case []any:
		out := make([]map[string]any, 0, len(typed))
		for _, item := range typed {
			if m, ok := item.(map[string]any); ok {
				out = append(out, m)
			}
		}
		return out
	case map[string]any:
		for _, key := range []string{"findings", "items", "files", "events", "data", "results", "repositories"} {
			if nested, ok := typed[key]; ok {
				if out := mapSlice(nested); out != nil {
					return out
				}
			}
		}
	}
	return nil
}

func textValue(m map[string]any, keys ...string) string {
	for _, key := range keys {
		if raw, ok := m[key]; ok {
			if s, ok := raw.(string); ok && strings.TrimSpace(s) != "" {
				return s
			}
		}
	}
	return ""
}

func int64Value(m map[string]any, keys ...string) int64 {
	for _, key := range keys {
		switch v := m[key].(type) {
		case float64:
			return int64(v)
		case int64:
			return v
		case int:
			return int64(v)
		case string:
			if n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil {
				return n
			}
		}
	}
	return 0
}

func intPointer(m map[string]any, key string) *int {
	switch v := m[key].(type) {
	case float64:
		n := int(v)
		return &n
	case int:
		return &v
	case string:
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
			return &n
		}
	}
	return nil
}

func firstText(m map[string]any, keys ...string) string {
	return strings.TrimSpace(textValue(m, keys...))
}

// SyncJob fetches the latest upstream task, findings, summary, usage, and
// project files for one tenant-owned job. It applies no artificial row cap.
func (s *Syncer) SyncJob(ctx context.Context, orgID string, job store.DeepauditJob) (*SyncResult, error) {
	if s == nil || s.Client == nil || !s.Client.Configured() {
		return nil, &APIError{Status: 0, Message: "DeepAudit is not configured"}
	}
	if s.Store == nil {
		return nil, &APIError{Status: 0, Message: "DeepAudit store is not configured"}
	}
	result := &SyncResult{TaskID: job.TaskID}
	rawTask, err := s.Client.GetAgentTask(ctx, job.TaskID)
	if err != nil {
		msg := s.Client.PublicError(err)
		_ = s.Store.UpdateDeepauditJob(ctx, orgID, job.TaskID, store.DeepauditJobUpdate{
			Error: new(msg), Synced: false,
		})
		return result, err
	}
	task := mapValue(rawTask)
	status := firstText(task, "status")
	if status == "" {
		status = job.Status
	}
	if status == "" {
		status = "unknown"
	}
	result.Status = status
	projectID := firstNonEmpty(job.ProjectID, firstText(task, "project_id"))
	branch := firstText(task, "branch_name")
	if branch == "" && job.Options != nil {
		branch = strings.TrimSpace(textValue(job.Options, "branch_name", "branch"))
	}

	// Findings: page through every upstream row without an Orbitscale cap.
	var findings []store.DeepauditFinding
	skip := 0
	for {
		q := mapToValues(map[string]string{
			"skip": strconv.Itoa(skip), "limit": "500", "include_rejected": "true",
		})
		pageRaw, pageErr := s.Client.ListTaskFindings(ctx, job.TaskID, q)
		if pageErr != nil {
			break
		}
		page := mapSlice(pageRaw)
		for _, item := range page {
			id := firstText(item, "id")
			if id == "" {
				continue
			}
			evidence := firstText(item, "code_snippet", "poc_output", "evidence")
			summary := firstText(item, "description", "ai_explanation")
			suggestion := firstText(item, "suggestion", "fix_description", "fix_code")
			findings = append(findings, store.DeepauditFinding{
				TaskID: job.TaskID, ProjectID: projectID, ExternalID: id,
				VulnerabilityType: firstText(item, "vulnerability_type"),
				Title:             firstText(item, "title"),
				Severity:          firstNonEmpty(firstText(item, "severity"), "info"),
				Status:            firstNonEmpty(firstText(item, "status"), "new"),
				FilePath:          firstText(item, "file_path"),
				LineStart:         intPointer(item, "line_start"), LineEnd: intPointer(item, "line_end"),
				Summary: summary, Evidence: evidence, Suggestion: suggestion,
				CWEID: firstText(item, "cwe_id"), Data: item,
			})
		}
		if len(page) < 500 {
			break
		}
		skip += len(page)
	}
	if len(findings) > 0 {
		count, upsertErr := s.Store.UpsertDeepauditFindings(ctx, orgID, job.ScopeID, job.TaskID, projectID, findings)
		if upsertErr == nil {
			result.Findings = count
		}
	}

	// Code assets: project file inventory becomes tenant-owned assets.
	var assets []store.DeepauditAsset
	if projectID != "" {
		query := mapToValues(map[string]string{"branch": branch})
		if filesRaw, filesErr := s.Client.ProjectFiles(ctx, projectID, query); filesErr == nil {
			for _, file := range mapSlice(filesRaw) {
				path := firstText(file, "path")
				if path == "" {
					continue
				}
				assets = append(assets, store.DeepauditAsset{
					TaskID: job.TaskID, ProjectID: projectID,
					ExternalID: "file:" + path, Type: "file", Value: path, Path: path, Data: file,
				})
			}
		}
	}
	if len(assets) > 0 {
		count, upsertErr := s.Store.UpsertDeepauditAssets(ctx, orgID, job.ScopeID, job.TaskID, projectID, assets)
		if upsertErr == nil {
			result.Assets = count
		}
	}

	// Summary snapshot (if available) and usage from task counters.
	var upstreamSummary any
	if summaryRaw, summaryErr := s.Client.GetTaskSummary(ctx, job.TaskID); summaryErr == nil {
		upstreamSummary = summaryRaw
	}
	model := s.Client.Config().Model
	provider := "openai_compatible"
	if job.Options != nil {
		model = firstNonEmpty(textValue(job.Options, "model"), model)
		provider = firstNonEmpty(textValue(job.Options, "provider"), provider)
	}
	inputTokens := int64Value(task, "tokens_prompt", "input_tokens", "prompt_tokens")
	outputTokens := int64Value(task, "tokens_completion", "output_tokens", "completion_tokens")
	cachedTokens := int64Value(task, "tokens_cached", "tokens_cache_read", "cache_read_tokens")
	totalTokens := int64Value(task, "tokens_used", "total_tokens")
	if totalTokens == 0 {
		totalTokens = inputTokens + outputTokens
	}
	usage := store.DeepauditUsage{
		Framework: "deepaudit", TaskID: job.TaskID, ProjectID: projectID,
		Provider: provider, Model: model,
		Requests:    int64Value(task, "tool_calls_count"),
		InputTokens: inputTokens, OutputTokens: outputTokens,
		CacheReadTokens: cachedTokens, TotalTokens: totalTokens,
		CostUSD: float64Value(task, "estimated_cost_usd"),
		Data: map[string]any{
			"tokens_used": totalTokens, "tokens_prompt": inputTokens,
			"tokens_completion": outputTokens, "tokens_cached": cachedTokens,
			"total_iterations": int64Value(task, "total_iterations"),
			"tool_calls_count": int64Value(task, "tool_calls_count"),
		},
	}
	_ = s.Store.UpsertDeepauditUsage(ctx, orgID, job.ScopeID, job.TaskID, projectID, usage)

	summary := map[string]any{
		"task_id": job.TaskID, "project_id": projectID, "status": status,
		"progress_percentage":  task["progress_percentage"],
		"quality_score":        task["quality_score"],
		"security_score":       task["security_score"],
		"findings_count":       int64Value(task, "findings_count"),
		"verified_count":       int64Value(task, "verified_count"),
		"false_positive_count": int64Value(task, "false_positive_count"),
		"critical_count":       int64Value(task, "critical_count"),
		"high_count":           int64Value(task, "high_count"),
		"medium_count":         int64Value(task, "medium_count"),
		"low_count":            int64Value(task, "low_count"),
		"total_files":          int64Value(task, "total_files"),
		"analyzed_files":       int64Value(task, "analyzed_files"),
		"tokens_used":          totalTokens,
		"estimated_cost_usd":   float64Value(task, "estimated_cost_usd"),
		"imported_assets":      result.Assets, "imported_findings": result.Findings,
		"upstream_summary": upstreamSummary,
		"synced_at":        time.Now().UTC().Format(time.RFC3339Nano),
	}
	errMsg := firstText(task, "error_message")
	update := store.DeepauditJobUpdate{
		Status: new(status), Error: new(errMsg), Summary: summary, Synced: true,
	}
	if projectID != "" {
		update.ProjectID = new(projectID)
	}
	_ = s.Store.UpdateDeepauditJob(ctx, orgID, job.TaskID, update)
	result.Synced = true
	if s.OnSynced != nil {
		s.OnSynced(ctx, orgID, job)
	}
	return result, nil
}

func float64Value(m map[string]any, keys ...string) float64 {
	for _, key := range keys {
		switch v := m[key].(type) {
		case float64:
			return v
		case int64:
			return float64(v)
		case int:
			return float64(v)
		case string:
			if n, err := strconv.ParseFloat(strings.TrimSpace(v), 64); err == nil {
				return n
			}
		}
	}
	return 0
}

func mapToValues(values map[string]string) mapValues {
	out := mapValues{}
	for k, v := range values {
		if strings.TrimSpace(v) != "" {
			out[k] = []string{v}
		}
	}
	return out
}

// mapValues is a local alias implemented as url.Values in values.go to keep
// this file focused on mapping. It satisfies the url.Values parameter type.
type mapValues = urlValues

// Run polls syncable jobs on the configured interval until ctx is canceled.
func (s *Syncer) Run(ctx context.Context, interval time.Duration) {
	if s == nil || s.Client == nil || s.Store == nil {
		return
	}
	if interval <= 0 {
		interval = 30 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if !s.running.CompareAndSwap(false, true) {
				continue
			}
			jobs, err := s.Store.ListSyncableDeepauditJobs(ctx, "", 0)
			if err != nil {
				s.running.Store(false)
				if s.Log != nil {
					s.Log.Warn("DeepAudit sync poll failed", "error", s.Client.RedactText(err.Error()))
				}
				continue
			}
			for _, job := range jobs {
				select {
				case <-ctx.Done():
					s.running.Store(false)
					return
				default:
				}
				if _, err := s.SyncJob(ctx, job.OrgID, job); err != nil && s.Log != nil {
					s.Log.Warn("DeepAudit job sync failed", "task_id", job.TaskID, "error", s.Client.PublicError(err))
				}
			}
			s.running.Store(false)
		}
	}
}
