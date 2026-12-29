// Package strixsync imports Strix run artifacts into Orbitscale's tenant inventory.
package strixsync

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/orbitscale-oss/orbitscale/internal/store"
	"github.com/orbitscale-oss/orbitscale/internal/strix"
)

// Syncer polls the private Strix bridge and persists task output.
type Syncer struct {
	Client  *strix.Client
	Store   *store.Store
	Log     *slog.Logger
	running atomic.Bool
}

// SyncJob refreshes one task and imports its complete current snapshot.
func (s *Syncer) SyncJob(ctx context.Context, job store.StrixJob) (assets, findings int, err error) {
	if s == nil || s.Client == nil || s.Store == nil {
		return 0, 0, fmt.Errorf("strix sync is not configured")
	}
	if strings.TrimSpace(job.TaskID) == "" {
		return 0, 0, fmt.Errorf("strix task id is empty")
	}
	detail, err := s.Client.GetTaskDetailBounded(ctx, job.TaskID, 600, 128<<10)
	if err != nil {
		_ = s.Store.UpdateStrixJob(ctx, job.OrgID, job.TaskID, &strix.Task{
			ID: job.TaskID, Status: job.Status, RunName: job.RunName,
		}, err.Error(), false)
		return 0, 0, err
	}
	task := detail.Task
	if strings.TrimSpace(task.Status) == "" {
		task.Status = job.Status
	}
	if err := s.Store.UpsertStrixUsage(ctx, "strix", job.OrgID, job.ScopeID, job.TaskID, task.RunName, detail.Usage); err != nil {
		_ = s.Store.UpdateStrixJob(ctx, job.OrgID, job.TaskID, &task, err.Error(), false)
		return 0, 0, err
	}
	recs := detail.Assets
	enrichAssetIPs(ctx, recs)
	if assets, err = s.Store.UpsertStrixAssets(ctx, job.OrgID, job.ScopeID, job.TaskID, recs); err != nil {
		_ = s.Store.UpdateStrixJob(ctx, job.OrgID, job.TaskID, &task, err.Error(), false)
		return assets, 0, err
	}
	if _, err := s.Store.ProjectStrixAssets(ctx, job.OrgID, job.ScopeID, recs); err != nil {
		_ = s.Store.UpdateStrixJob(ctx, job.OrgID, job.TaskID, &task, err.Error(), false)
		return assets, 0, err
	}
	if findings, err = s.Store.UpsertStrixFindings(ctx, job.OrgID, job.ScopeID, job.TaskID, detail.Findings); err != nil {
		_ = s.Store.UpdateStrixJob(ctx, job.OrgID, job.TaskID, &task, err.Error(), false)
		return assets, findings, err
	}
	if err := s.Store.UpdateStrixJob(ctx, job.OrgID, job.TaskID, &task, "", true); err != nil {
		return assets, findings, err
	}
	recordStrixTrace(ctx, s, job, detail, task.Status)
	return assets, findings, nil
}

// enrichAssetIPs resolves host assets without an address so they can be
// projected into Orbitscale's host/service inventory. Unresolved framework rows stay
// in strix_assets as evidence.
func enrichAssetIPs(ctx context.Context, assets []strix.Asset) {
	enrichAssetIPsWithResolver(ctx, assets, net.DefaultResolver.LookupHost)
}

type strixHostLookup func(context.Context, string) ([]string, error)

func enrichAssetIPsWithResolver(ctx context.Context, assets []strix.Asset, lookup strixHostLookup) {
	hosts := make([]string, 0)
	seenHost := map[string]struct{}{}
	for i := range assets {
		if strings.TrimSpace(assets[i].IP) != "" {
			continue
		}
		host := strings.TrimSpace(assets[i].Domain)
		if host == "" && assets[i].URL != "" {
			if u, err := url.Parse(assets[i].URL); err == nil {
				host = u.Hostname()
			}
		}
		if host == "" || net.ParseIP(host) != nil {
			continue
		}
		if _, ok := seenHost[host]; ok {
			continue
		}
		seenHost[host] = struct{}{}
		hosts = append(hosts, host)
	}
	if len(hosts) == 0 || lookup == nil {
		return
	}

	resolveCtx, stop := context.WithTimeout(ctx, 15*time.Second)
	defer stop()
	jobs := make(chan string)
	var workers sync.WaitGroup
	var mu sync.Mutex
	resolved := map[string]string{}
	workerCount := min(len(hosts), 16)
	for range workerCount {
		workers.Go(func() {
			for host := range jobs {
				lookupCtx, cancel := context.WithTimeout(resolveCtx, 4*time.Second)
				ips, err := lookup(lookupCtx, host)
				cancel()
				if err != nil || len(ips) == 0 {
					continue
				}
				picked := ""
				for _, candidate := range ips {
					if parsed := net.ParseIP(candidate); parsed != nil && parsed.IsGlobalUnicast() && !parsed.IsPrivate() && !parsed.IsLoopback() {
						picked = candidate
						break
					}
				}
				if picked == "" {
					continue
				}
				mu.Lock()
				resolved[host] = picked
				mu.Unlock()
			}
		})
	}
	for _, host := range hosts {
		select {
		case jobs <- host:
		case <-resolveCtx.Done():
			close(jobs)
			workers.Wait()
			goto apply
		}
	}
	close(jobs)
	workers.Wait()

apply:
	mu.Lock()
	defer mu.Unlock()
	for i := range assets {
		if strings.TrimSpace(assets[i].IP) != "" {
			continue
		}
		host := strings.TrimSpace(assets[i].Domain)
		if host == "" && assets[i].URL != "" {
			if u, err := url.Parse(assets[i].URL); err == nil {
				host = u.Hostname()
			}
		}
		if ip := resolved[host]; ip != "" {
			assets[i].IP = ip
		}
	}
}

// SyncAll refreshes every queued/running task and terminal tasks not finalized.
func (s *Syncer) SyncAll(ctx context.Context) (jobs, assets, findings int, err error) {
	if s == nil || s.Store == nil || s.Client == nil {
		return 0, 0, 0, fmt.Errorf("strix sync is not configured")
	}
	list, err := s.Store.ListSyncableStrixJobs(ctx, 0)
	if err != nil {
		return 0, 0, 0, err
	}
	return s.syncJobs(ctx, list)
}

// SyncOrg refreshes only the calling tenant's syncable Strix jobs.
func (s *Syncer) SyncOrg(ctx context.Context, orgID string) (jobs, assets, findings int, err error) {
	if s == nil || s.Store == nil || s.Client == nil {
		return 0, 0, 0, fmt.Errorf("strix sync is not configured")
	}
	list, err := s.Store.ListSyncableStrixJobsForOrg(ctx, orgID, 0)
	if err != nil {
		return 0, 0, 0, err
	}
	return s.syncJobs(ctx, list)
}

func (s *Syncer) syncJobs(ctx context.Context, list []store.StrixJob) (jobs, assets, findings int, err error) {
	for _, job := range list {
		a, f, syncErr := s.SyncJob(ctx, job)
		if syncErr != nil {
			if s.Log != nil {
				s.Log.Warn("strix task sync failed", "task_id", job.TaskID, "org_id", job.OrgID, "error", syncErr)
			}
			continue
		}
		jobs++
		assets += a
		findings += f
	}
	return jobs, assets, findings, nil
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
				s.Log.Warn("strix sync cycle failed", "error", err)
			}
		}
	}
}
