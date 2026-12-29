// Package pentagisync imports PentAGI flow output into Orbitscale's tenant
// inventory while preserving upstream flow execution limits.
package pentagisync

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/orbitscale-oss/orbitscale/internal/pentagi"
	"github.com/orbitscale-oss/orbitscale/internal/store"
)

// Syncer polls PentAGI flows and persists normalized observations.
type Syncer struct {
	Client  *pentagi.Client
	Store   *store.Store
	Log     *slog.Logger
	running atomic.Bool
}

// SyncJob refreshes one flow, imports its complete current output, and applies
// Orbitscale-side budgets.
func (s *Syncer) SyncJob(ctx context.Context, job store.PentagiJob) (assets, findings int, err error) {
	if s == nil || s.Client == nil || s.Store == nil {
		return 0, 0, fmt.Errorf("pentagi sync is not configured")
	}
	if strings.TrimSpace(job.TaskID) == "" || strings.HasPrefix(job.TaskID, "pending-") {
		return 0, 0, fmt.Errorf("pentagi task is not approved")
	}
	if strings.TrimSpace(job.ScopeID) == "" {
		err := fmt.Errorf("pentagi task has no authorized scope")
		_ = s.Store.UpdatePentagiJob(ctx, job.OrgID, job.TaskID, job.Status, err.Error(), false)
		return 0, 0, err
	}
	scope, scopeErr := s.Store.GetCheckupScope(ctx, job.OrgID, job.ScopeID)
	if scopeErr != nil {
		_ = s.Store.UpdatePentagiJob(ctx, job.OrgID, job.TaskID, job.Status, "authorized scope is unavailable", false)
		return 0, 0, scopeErr
	}
	scopeDomain := strings.TrimSpace(scope.Domain)
	if scopeDomain == "" {
		scopeDomain = strings.TrimSpace(scope.Value)
	}
	if scopeDomain == "" {
		err := fmt.Errorf("pentagi task authorized scope has no target")
		_ = s.Store.UpdatePentagiJob(ctx, job.OrgID, job.TaskID, job.Status, err.Error(), false)
		return 0, 0, err
	}
	detail, err := s.Client.DetailBounded(ctx, job.TaskID)
	if err != nil {
		if apiErr, ok := errors.AsType[*pentagi.APIError](err); ok && apiErr.Status == 404 {
			message := "PentAGI flow no longer exists in the framework"
			if updateErr := s.Store.UpdatePentagiJob(ctx, job.OrgID, job.TaskID, "failed", message, true); updateErr != nil {
				return 0, 0, updateErr
			}
			return 0, 0, nil
		}
		_ = s.Store.UpdatePentagiJob(ctx, job.OrgID, job.TaskID, job.Status,
			pentagi.RedactText(pentagi.PublicError(err), job.FrameworkInput), false)
		return 0, 0, err
	}
	status := strings.TrimSpace(detail.Flow.Status)
	if status == "" {
		status = job.Status
	}

	assetRows, findingRows := pentagi.ExtractScoped(detail, scopeDomain)
	assetRows = redactAssets(assetRows, job.FrameworkInput)
	findingRows = redactFindings(findingRows, job.FrameworkInput)
	enrichAssetIPs(ctx, assetRows)
	usageAvailable := detail.Errors["usage"] == ""
	usage := pentagiUsage(job, detail.Usage)
	if usageAvailable {
		if _, usageErr := s.Store.UpsertFrameworkUsage(ctx, usage); usageErr != nil {
			_ = s.Store.UpdatePentagiJob(ctx, job.OrgID, job.TaskID, status, usageErr.Error(), false)
			return 0, 0, usageErr
		}
	}
	replaceSnapshot := !detail.Bounded && detail.Errors["graph"] == "" && detail.Errors["termlogs"] == "" &&
		detail.Errors["agentlogs"] == "" && detail.Errors["msglogs"] == ""
	if assets, err = s.Store.UpsertPentagiAssets(ctx, job.OrgID, job.ScopeID, job.TaskID, assetRows, replaceSnapshot); err != nil {
		_ = s.Store.UpdatePentagiJob(ctx, job.OrgID, job.TaskID, status, safeSyncJobError(err, job.FrameworkInput), false)
		return assets, 0, err
	}
	if _, err = s.Store.ProjectPentagiAssets(ctx, job.OrgID, job.ScopeID, assetRows); err != nil {
		_ = s.Store.UpdatePentagiJob(ctx, job.OrgID, job.TaskID, status, safeSyncJobError(err, job.FrameworkInput), false)
		return assets, 0, err
	}
	if findings, err = s.Store.UpsertPentagiFindings(ctx, job.OrgID, job.ScopeID, job.TaskID, findingRows, replaceSnapshot); err != nil {
		_ = s.Store.UpdatePentagiJob(ctx, job.OrgID, job.TaskID, status, safeSyncJobError(err, job.FrameworkInput), false)
		return assets, findings, err
	}

	// PentAGI can stop its task runner after exhausting model retries while
	// leaving the flow record in "waiting". Close that stale flow promptly so it
	// is not polled until the wall-clock deadline.
	if failure := pentagi.TerminalTaskFailure(detail); failure != "" && !isTerminal(status) {
		lastError := pentagi.RedactText(failure, job.FrameworkInput)
		if _, controlErr := s.Client.ControlFlow(ctx, job.TaskID, pentagi.ControlRequest{Action: "finish"}); controlErr != nil {
			lastError += "; upstream finish failed: " +
				pentagi.RedactText(pentagi.PublicError(controlErr), job.FrameworkInput)
		}
		if err := s.Store.UpdatePentagiJob(ctx, job.OrgID, job.TaskID, "failed", lastError, true); err != nil {
			return assets, findings, err
		}
		return assets, findings, nil
	}

	budgetReason := ""
	if job.DeadlineAt != nil && !job.DeadlineAt.After(time.Now().UTC()) && !isTerminal(status) {
		budgetReason = "Orbitscale task deadline reached"
	}
	if budgetReason != "" {
		_, controlErr := s.Client.ControlFlow(ctx, job.TaskID, pentagi.ControlRequest{Action: "stop"})
		if controlErr != nil {
			budgetReason += "; upstream stop failed: " +
				pentagi.RedactText(pentagi.PublicError(controlErr), job.FrameworkInput)
		}
		status = "budget_exceeded"
		if err := s.Store.UpdatePentagiJob(ctx, job.OrgID, job.TaskID, status, budgetReason, true); err != nil {
			return assets, findings, err
		}
		return assets, findings, nil
	}

	lastError := ""
	if len(detail.Errors) > 0 {
		parts := make([]string, 0, len(detail.Errors))
		for section := range detail.Errors {
			parts = append(parts, section+" unavailable")
		}
		lastError = strings.Join(parts, "; ")
	}
	if err := s.Store.UpdatePentagiJob(ctx, job.OrgID, job.TaskID, status, lastError, len(detail.Errors) == 0); err != nil {
		return assets, findings, err
	}
	recordPentagiTrace(ctx, s, job, detail, status, assetRows, findingRows)
	return assets, findings, nil
}

// enrichAssetIPs resolves a domain observation so Orbitscale can project a public
// service into hosts/services. Resolution is bounded and only the first public
// address is used; unresolved assets stay in the framework evidence table.
func enrichAssetIPs(ctx context.Context, assets []pentagi.Asset) {
	for i := range assets {
		if strings.TrimSpace(assets[i].IP) != "" {
			continue
		}
		host := strings.TrimSpace(assets[i].Domain)
		if host == "" && assets[i].URL != "" {
			if parsed, err := url.Parse(assets[i].URL); err == nil {
				host = parsed.Hostname()
			}
		}
		if host == "" {
			continue
		}
		lookupCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
		ips, err := net.DefaultResolver.LookupHost(lookupCtx, host)
		cancel()
		if err != nil {
			continue
		}
		for _, ip := range ips {
			if parsed := net.ParseIP(ip); parsed != nil && parsed.IsGlobalUnicast() && !parsed.IsPrivate() && !parsed.IsLoopback() {
				assets[i].IP = ip
				break
			}
		}
	}
}

// SyncAll refreshes every active flow and terminal flow not yet imported.
func (s *Syncer) SyncAll(ctx context.Context) (jobs, assets, findings int, err error) {
	if s == nil || s.Store == nil || s.Client == nil {
		return 0, 0, 0, fmt.Errorf("pentagi sync is not configured")
	}
	list, err := s.Store.ListSyncablePentagiJobs(ctx, 200)
	if err != nil {
		return 0, 0, 0, err
	}
	return s.syncJobs(ctx, list)
}

// SyncOrg refreshes only the calling tenant's syncable PentAGI flows.
func (s *Syncer) SyncOrg(ctx context.Context, orgID string) (jobs, assets, findings int, err error) {
	if s == nil || s.Store == nil || s.Client == nil {
		return 0, 0, 0, fmt.Errorf("pentagi sync is not configured")
	}
	list, err := s.Store.ListSyncablePentagiJobsForOrg(ctx, orgID, 200)
	if err != nil {
		return 0, 0, 0, err
	}
	return s.syncJobs(ctx, list)
}

func (s *Syncer) syncJobs(ctx context.Context, list []store.PentagiJob) (jobs, assets, findings int, err error) {
	for _, job := range list {
		a, f, syncErr := s.SyncJob(ctx, job)
		if syncErr != nil {
			if s.Log != nil {
				s.Log.Warn("pentagi task sync failed", "task_id", job.TaskID, "org_id", job.OrgID,
					"error", pentagi.RedactText(syncErr.Error(), job.FrameworkInput))
			}
			continue
		}
		jobs++
		assets += a
		findings += f
	}
	return jobs, assets, findings, nil
}

func safeSyncJobError(err error, frameworkInput string) string {
	if err == nil {
		return ""
	}
	if _, ok := errors.AsType[*pgconn.PgError](err); ok {
		return "database error while saving PentAGI sync results"
	}
	return pentagi.RedactText(pentagi.PublicError(err), frameworkInput)
}

// Run polls until the context is cancelled.
func (s *Syncer) Run(ctx context.Context, interval time.Duration) {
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
			_, _, _, err := s.SyncAll(ctx)
			s.running.Store(false)
			if err != nil && s.Log != nil {
				s.Log.Warn("pentagi sync cycle failed", "error", err)
			}
		}
	}
}

func pentagiUsage(job store.PentagiJob, raw map[string]any) store.FrameworkUsage {
	stats, _ := raw["usage_stats_by_flow"].(map[string]any)
	input := numeric(stats["total_usage_in"])
	output := numeric(stats["total_usage_out"])
	return store.FrameworkUsage{
		OrgID: job.OrgID, ScopeID: job.ScopeID, Framework: "pentagi", TaskID: job.TaskID,
		InputTokens: input, OutputTokens: output,
		CacheReadTokens:  numeric(stats["total_usage_cache_in"]),
		CacheWriteTokens: numeric(stats["total_usage_cache_out"]),
		TotalTokens:      input + output,
		InputCost:        decimal(stats["total_usage_cost_in"]),
		OutputCost:       decimal(stats["total_usage_cost_out"]),
		Data:             raw,
	}
}

func numeric(value any) int64 {
	switch n := value.(type) {
	case float64:
		return int64(n)
	case int:
		return int64(n)
	case int64:
		return n
	default:
		return 0
	}
}

func decimal(value any) float64 {
	switch n := value.(type) {
	case float64:
		return n
	case int:
		return float64(n)
	case int64:
		return float64(n)
	default:
		return 0
	}
}

func isTerminal(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "finished", "failed", "cancelled", "budget_exceeded":
		return true
	default:
		return false
	}
}

func redactAssets(assets []pentagi.Asset, frameworkInput string) []pentagi.Asset {
	if len(assets) == 0 {
		return assets
	}
	raw, err := json.Marshal(pentagi.Redact(assets, frameworkInput))
	if err != nil {
		return assets
	}
	var out []pentagi.Asset
	if err := json.Unmarshal(raw, &out); err != nil {
		return assets
	}
	return out
}

func redactFindings(findings []pentagi.Finding, frameworkInput string) []pentagi.Finding {
	if len(findings) == 0 {
		return findings
	}
	raw, err := json.Marshal(pentagi.Redact(findings, frameworkInput))
	if err != nil {
		return findings
	}
	var out []pentagi.Finding
	if err := json.Unmarshal(raw, &out); err != nil {
		return findings
	}
	return out
}
