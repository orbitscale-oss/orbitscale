// Package cairnsync imports Cairn project graphs into Orbitscale's tenant inventory.
package cairnsync

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/orbitscale-oss/orbitscale/internal/cairn"
	"github.com/orbitscale-oss/orbitscale/internal/store"
)

var (
	httpURLPattern = regexp.MustCompile(`(?i)https?://[^\s<>"'\]\[),;]+`)
	ipv4Pattern    = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	cidrPattern    = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}/\d{1,2}\b`)
)

// Syncer polls Cairn projects and persists their confirmed graph results.
type Syncer struct {
	Client  *cairn.Client
	Store   *store.Store
	Log     *slog.Logger
	running atomic.Bool
}

// SyncJob refreshes one project and imports its complete current graph.
func (s *Syncer) SyncJob(ctx context.Context, job store.CairnJob) (assets, findings int, err error) {
	if s == nil || s.Client == nil || s.Store == nil {
		return 0, 0, fmt.Errorf("cairn sync is not configured")
	}
	if strings.TrimSpace(job.TaskID) == "" {
		return 0, 0, fmt.Errorf("cairn project id is empty")
	}
	detail, err := s.Client.GetProject(ctx, job.TaskID)
	if err != nil {
		publicErr := s.Client.PublicError(err)
		_ = s.Store.UpdateCairnJobError(ctx, job.OrgID, job.TaskID, publicErr)
		return 0, 0, err
	}
	recs, facts, usage := NormalizeProject(job.TaskID, detail)
	if strings.TrimSpace(job.ScopeID) != "" {
		scope, scopeErr := s.Store.GetCheckupScope(ctx, job.OrgID, job.ScopeID)
		if scopeErr != nil {
			_ = s.Store.UpdateCairnJob(ctx, job.OrgID, job.TaskID, detail, s.Client.PublicError(scopeErr), false)
			return 0, 0, scopeErr
		}
		if scope == nil {
			err = fmt.Errorf("cairn job scope %s not found", job.ScopeID)
			_ = s.Store.UpdateCairnJob(ctx, job.OrgID, job.TaskID, detail, s.Client.PublicError(err), false)
			return 0, 0, err
		}
		recs = filterCairnAssetsByScope(recs, scope)
	}
	if err := s.Store.UpsertCairnUsage(ctx, job.OrgID, job.ScopeID, job.TaskID, detail.Project.ID, usage); err != nil {
		_ = s.Store.UpdateCairnJob(ctx, job.OrgID, job.TaskID, detail, s.Client.PublicError(err), false)
		return 0, 0, err
	}
	if assets, err = s.Store.UpsertCairnAssets(ctx, job.OrgID, job.ScopeID, job.TaskID, recs); err != nil {
		_ = s.Store.UpdateCairnJob(ctx, job.OrgID, job.TaskID, detail, s.Client.PublicError(err), false)
		return assets, 0, err
	}
	if _, err := s.Store.ProjectCairnAssets(ctx, job.OrgID, job.ScopeID, recs); err != nil {
		_ = s.Store.UpdateCairnJob(ctx, job.OrgID, job.TaskID, detail, s.Client.PublicError(err), false)
		return assets, 0, err
	}
	if findings, err = s.Store.UpsertCairnFindings(ctx, job.OrgID, job.ScopeID, job.TaskID, facts); err != nil {
		_ = s.Store.UpdateCairnJob(ctx, job.OrgID, job.TaskID, detail, s.Client.PublicError(err), false)
		return assets, findings, err
	}
	if err := s.Store.UpdateCairnJob(ctx, job.OrgID, job.TaskID, detail, "", true); err != nil {
		return assets, findings, err
	}
	recordCairnTrace(ctx, s, job, detail, recs, facts, detail.Project.Status)
	return assets, findings, nil
}

// NormalizeProject maps the native graph without inventing results. Every
// non-structural fact becomes exactly one confirmed finding. Assets are limited
// to literal HTTP(S) URLs, IPv4 addresses, and IPv4 CIDRs in fact descriptions.
func NormalizeProject(taskID string, detail *cairn.ProjectDetail) (assets []cairn.Asset, findings []cairn.Finding, usage cairn.Usage) {
	if detail == nil {
		return nil, nil, cairn.Usage{}
	}
	assetByKey := map[string]cairn.Asset{}
	for _, fact := range detail.Facts {
		if fact.ID == "goal" {
			continue
		}
		for _, asset := range assetsFromFact(fact) {
			key := asset.Type + "\x00" + asset.Value
			if _, exists := assetByKey[key]; !exists {
				assetByKey[key] = asset
			}
		}
		if fact.ID == "origin" || strings.TrimSpace(fact.Description) == "" {
			continue
		}
		summary := strings.TrimSpace(fact.Description)
		findings = append(findings, cairn.Finding{
			ExternalID: fact.ID, Title: factTitle(summary), Summary: summary,
			Severity: "info", Status: "confirmed", Category: "fact",
			Verification: "cairn_fact", SourceFactID: fact.ID,
			Data: map[string]any{"fact_id": fact.ID, "native_model": "fact"},
		})
	}
	assets = make([]cairn.Asset, 0, len(assetByKey))
	for _, asset := range assetByKey {
		assets = append(assets, asset)
	}
	working, unclaimed := 0, 0
	for _, intent := range detail.Intents {
		if intent.To != nil {
			continue
		}
		if intent.Worker != nil && strings.TrimSpace(*intent.Worker) != "" {
			working++
		} else {
			unclaimed++
		}
	}
	usage = cairn.Usage{
		Data: map[string]any{
			"usage_available":       false,
			"facts":                 len(detail.Facts),
			"intents":               len(detail.Intents),
			"working_intents":       working,
			"unclaimed_intents":     unclaimed,
			"hints":                 len(detail.Hints),
			"native_project_status": detail.Project.Status,
			"task_id":               taskID,
		},
	}
	return assets, findings, usage
}

func assetsFromFact(fact cairn.Fact) []cairn.Asset {
	if fact.ID == "goal" || strings.TrimSpace(fact.Description) == "" {
		return nil
	}
	var out []cairn.Asset
	seen := map[string]struct{}{}
	add := func(asset cairn.Asset) {
		key := asset.Type + "\x00" + asset.Value
		if _, exists := seen[key]; exists {
			return
		}
		seen[key] = struct{}{}
		asset.ExternalID = "cairn-" + shortHash(key)
		asset.Data = map[string]any{
			"source_fact_id": fact.ID,
			"fact":           fact.Description,
		}
		out = append(out, asset)
	}

	for _, raw := range httpURLPattern.FindAllString(fact.Description, -1) {
		value := strings.TrimRight(raw, ".,;:!?")
		u, err := url.Parse(value)
		if err != nil || u.Hostname() == "" {
			continue
		}
		var port *int
		if parsed, parseErr := strconv.Atoi(u.Port()); parseErr == nil && parsed > 0 && parsed <= 65535 {
			port = new(parsed)
		}
		ip := ""
		if net.ParseIP(u.Hostname()) != nil {
			ip = u.Hostname()
		}
		add(cairn.Asset{
			Type: "endpoint", Value: value, Domain: u.Hostname(), IP: ip,
			Port: port, URL: value,
		})
	}
	cidrBases := map[string]struct{}{}
	for _, raw := range cidrPattern.FindAllString(fact.Description, -1) {
		if _, _, err := net.ParseCIDR(raw); err != nil {
			continue
		}
		base, _, _ := strings.Cut(raw, "/")
		cidrBases[base] = struct{}{}
		add(cairn.Asset{Type: "cidr", Value: raw})
	}
	for _, raw := range ipv4Pattern.FindAllString(fact.Description, -1) {
		if net.ParseIP(raw) == nil {
			continue
		}
		if _, isCIDRBase := cidrBases[raw]; isCIDRBase {
			continue
		}
		add(cairn.Asset{Type: "ip", Value: raw, Domain: raw, IP: raw})
	}
	return out
}

func shortHash(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:8])
}

func factTitle(text string) string {
	text = strings.Join(strings.Fields(text), " ")
	if text == "" {
		return "Cairn fact"
	}
	for _, separator := range []string{". ", ": ", "\n"} {
		if index := strings.Index(text, separator); index > 0 {
			text = text[:index]
			break
		}
	}
	return text
}

// SyncOrg refreshes only one tenant's projects. Interactive API syncs use this
// path so a caller cannot advance or observe another workspace.
func (s *Syncer) SyncOrg(ctx context.Context, orgID string) (jobs, assets, findings int, err error) {
	if s == nil || s.Store == nil || s.Client == nil {
		return 0, 0, 0, fmt.Errorf("cairn sync is not configured")
	}
	list, err := s.Store.ListSyncableCairnJobsForOrg(ctx, orgID, -1)
	if err != nil {
		return 0, 0, 0, err
	}
	return s.syncJobs(ctx, list)
}

// SyncAll refreshes every active project plus terminal projects not yet
// finalized. It is reserved for the background worker.
func (s *Syncer) SyncAll(ctx context.Context) (jobs, assets, findings int, err error) {
	if s == nil || s.Store == nil || s.Client == nil {
		return 0, 0, 0, fmt.Errorf("cairn sync is not configured")
	}
	list, err := s.Store.ListSyncableCairnJobs(ctx, -1)
	if err != nil {
		return 0, 0, 0, err
	}
	return s.syncJobs(ctx, list)
}

func (s *Syncer) syncJobs(ctx context.Context, list []store.CairnJob) (jobs, assets, findings int, err error) {
	for _, job := range list {
		a, f, syncErr := s.SyncJob(ctx, job)
		if syncErr != nil {
			if s.Log != nil {
				s.Log.Warn("cairn project sync failed",
					"task_id", job.TaskID, "org_id", job.OrgID,
					"error", s.Client.PublicError(syncErr))
			}
			continue
		}
		jobs++
		assets += a
		findings += f
	}
	return jobs, assets, findings, nil
}

func filterCairnAssetsByScope(assets []cairn.Asset, scope *store.CheckupScope) []cairn.Asset {
	if scope == nil || len(assets) == 0 {
		return assets
	}
	scopeDomain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(scope.Domain)), ".")
	scopeValue := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(scope.Value)), ".")
	if scopeDomain == "" && scope.Kind == "domain" {
		scopeDomain = scopeValue
	}
	if scopeDomain == "" && scope.Kind == "url" && scopeValue != "" {
		if u, err := url.Parse(scopeValue); err == nil {
			scopeDomain = strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
		}
	}
	var scopePrefix netip.Prefix
	hasPrefix := false
	if scope.Kind == "cidr" && scopeValue != "" {
		if p, err := netip.ParsePrefix(scopeValue); err == nil {
			scopePrefix = p.Masked()
			hasPrefix = true
		}
	} else if scope.Kind == "ip" && scopeValue != "" {
		if addr, err := netip.ParseAddr(scopeValue); err == nil {
			addr = addr.Unmap()
			scopePrefix = netip.PrefixFrom(addr, addr.BitLen())
			hasPrefix = true
		}
	}
	if scopeDomain == "" && !hasPrefix {
		return nil
	}
	inScopeFacts := map[string]bool{}
	offScopeFacts := map[string]bool{}
	if !hasPrefix {
		for _, a := range assets {
			if a.Type == "ip" || a.Type == "cidr" {
				continue
			}
			host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(a.Domain)), ".")
			if host == "" && a.URL != "" {
				if u, err := url.Parse(a.URL); err == nil {
					host = strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
				}
			}
			factID, _ := a.Data["source_fact_id"].(string)
			if factID == "" || host == "" {
				continue
			}
			if host == scopeDomain || strings.HasSuffix(host, "."+scopeDomain) {
				inScopeFacts[factID] = true
			} else {
				offScopeFacts[factID] = true
			}
		}
	}
	out := make([]cairn.Asset, 0, len(assets))
	for _, a := range assets {
		if a.Type == "cidr" {
			if p, err := netip.ParsePrefix(a.Value); err == nil && hasPrefix {
				p = p.Masked()
				if scopePrefix.Contains(p.Addr()) && scopePrefix.Bits() <= p.Bits() {
					out = append(out, a)
				}
			}
			continue
		}
		if hasPrefix {
			if rawIP := strings.TrimSpace(a.IP); rawIP != "" {
				if addr, err := netip.ParseAddr(rawIP); err == nil && scopePrefix.Contains(addr.Unmap()) {
					out = append(out, a)
				}
			}
			continue
		}
		host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(a.Domain)), ".")
		if host == "" && a.URL != "" {
			if u, err := url.Parse(a.URL); err == nil {
				host = strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
			}
		}
		if host != "" && (host == scopeDomain || strings.HasSuffix(host, "."+scopeDomain)) {
			out = append(out, a)
			continue
		}
		if a.Type == "ip" {
			if factID, ok := a.Data["source_fact_id"].(string); ok && inScopeFacts[factID] && !offScopeFacts[factID] {
				if addr, err := netip.ParseAddr(strings.TrimSpace(a.IP)); err == nil {
					addr = addr.Unmap()
					if addr.IsGlobalUnicast() && !addr.IsPrivate() && !addr.IsLoopback() && !addr.IsLinkLocalUnicast() {
						out = append(out, a)
					}
				}
			}
		}
	}
	return out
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
				s.Log.Warn("cairn sync cycle failed", "error", err)
			}
		}
	}
}
