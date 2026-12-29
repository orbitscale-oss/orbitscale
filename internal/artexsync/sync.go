// Package artexsync imports ARTEX task output into Orbitscale's tenant inventory.
package artexsync

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/orbitscale-oss/orbitscale/internal/artex"
	"github.com/orbitscale-oss/orbitscale/internal/store"
)

// Syncer polls ARTEX and persists its assets/findings.
type Syncer struct {
	Client  *artex.Client
	Store   *store.Store
	Log     *slog.Logger
	running atomic.Bool
}

// SyncJob refreshes one task and imports its complete current output.
func (s *Syncer) SyncJob(ctx context.Context, job store.ArtexJob) (assets, findings int, err error) {
	if s == nil || s.Client == nil || s.Store == nil {
		return 0, 0, fmt.Errorf("artex sync is not configured")
	}
	if strings.TrimSpace(job.TaskID) == "" {
		return 0, 0, fmt.Errorf("artex task id is empty")
	}
	task, err := s.Client.GetTask(ctx, job.TaskID)
	if err != nil {
		_ = s.Store.UpdateArtexJob(ctx, job.OrgID, job.TaskID, job.Status, s.Client.PublicError(err), false)
		return 0, 0, err
	}
	status := strings.ToLower(strings.TrimSpace(task.Status))
	if status == "" {
		status = job.Status
	}
	// ARTEX pauses the whole task when an individual sandbox command outlives
	// the agent's short request context. That is not a dead runner, but older
	// ARTEX builds still pause. Keep continuous scans moving unless the task is
	// genuinely terminal.
	if status == "paused" && job.Status != "paused" && strings.TrimSpace(task.CompletedAt) == "" {
		if _, resumeErr := s.Client.ControlTask(ctx, job.TaskID, "resume_planning"); resumeErr != nil {
			if s.Log != nil {
				s.Log.Warn("artex auto-resume failed", "task_id", job.TaskID, "error", s.Client.PublicError(resumeErr))
			}
		} else {
			status = "running"
			if s.Log != nil {
				s.Log.Info("artex auto-resumed paused task", "task_id", job.TaskID)
			}
		}
	}
	if err := recordArtexUsage(ctx, s.Store, job.OrgID, job.ScopeID, task); err != nil {
		_ = s.Store.UpdateArtexJob(ctx, job.OrgID, job.TaskID, status, s.Client.PublicError(err), false)
		return 0, 0, err
	}
	recs, err := s.Client.ListAssets(ctx, job.TaskID, 0)
	if err != nil {
		_ = s.Store.UpdateArtexJob(ctx, job.OrgID, job.TaskID, status, s.Client.PublicError(err), false)
		return 0, 0, err
	}
	enrichAssetIPs(ctx, recs)
	if assets, err = s.Store.UpsertArtexAssets(ctx, job.OrgID, job.ScopeID, job.TaskID, recs); err != nil {
		_ = s.Store.UpdateArtexJob(ctx, job.OrgID, job.TaskID, status, s.Client.PublicError(err), false)
		return assets, 0, err
	}
	if _, err := s.Store.ProjectArtexAssets(ctx, job.OrgID, job.ScopeID, recs); err != nil {
		_ = s.Store.UpdateArtexJob(ctx, job.OrgID, job.TaskID, status, s.Client.PublicError(err), false)
		return assets, 0, err
	}
	findingsList, err := s.Client.ListFindings(ctx, job.TaskID, 0)
	if err != nil {
		_ = s.Store.UpdateArtexJob(ctx, job.OrgID, job.TaskID, status, s.Client.PublicError(err), false)
		return assets, 0, err
	}
	if findings, err = s.Store.UpsertArtexFindings(ctx, job.OrgID, job.ScopeID, job.TaskID, findingsList); err != nil {
		_ = s.Store.UpdateArtexJob(ctx, job.OrgID, job.TaskID, status, s.Client.PublicError(err), false)
		return assets, findings, err
	}
	if err := s.Store.UpdateArtexJob(ctx, job.OrgID, job.TaskID, status, "", true); err != nil {
		return assets, findings, err
	}
	recordArtexTrace(ctx, s, job, task, status, recs, findingsList)
	return assets, findings, nil
}

// enrichAssetIPs resolves service/domain hosts that ARTEX recorded without an
// address. The projection needs an address to write into Orbitscale's host inventory;
// unresolved assets stay in the framework mirror as evidence.
func enrichAssetIPs(ctx context.Context, assets []artex.Asset) {
	enrichAssetIPsWith(ctx, assets, 15*time.Second, net.DefaultResolver.LookupHost)
}

type lookupHostFunc func(context.Context, string) ([]string, error)

func enrichAssetIPsWith(ctx context.Context, assets []artex.Asset, timeout time.Duration, lookup lookupHostFunc) {
	resolveCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	sem := make(chan struct{}, 16)
	var wg sync.WaitGroup
	for i := range assets {
		if strings.TrimSpace(assets[i].IP) != "" {
			continue
		}
		host := strings.TrimSpace(assets[i].Domain)
		if host == "" {
			if u, err := url.Parse(assets[i].URL); err == nil {
				host = u.Hostname()
			}
		}
		if host == "" || net.ParseIP(host) != nil {
			continue
		}
		wg.Go(func() {
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
				if resolveCtx.Err() != nil {
					return
				}
			case <-resolveCtx.Done():
				return
			}
			lctx, lookupCancel := context.WithTimeout(resolveCtx, 4*time.Second)
			ips, err := lookup(lctx, host)
			lookupCancel()
			if err == nil && len(ips) > 0 {
				assets[i].IP = ips[0]
			}
		})
	}
	wg.Wait()
}

func recordArtexUsage(ctx context.Context, st *store.Store, orgID, scopeID string, task *artex.Task) error {
	if task == nil || st == nil {
		return nil
	}
	u := store.FrameworkUsage{
		OrgID: orgID, ScopeID: scopeID, Framework: "artex", TaskID: task.ID,
	}
	if task.Tokens != nil {
		u.InputTokens = tokenInt(task.Tokens["input_tokens"])
		u.OutputTokens = tokenInt(task.Tokens["output_tokens"])
		u.CacheReadTokens = tokenInt(task.Tokens["cache_read_tokens"])
		u.CacheWriteTokens = tokenInt(task.Tokens["cache_write_tokens"])
		u.TotalTokens = u.InputTokens + u.OutputTokens
	}
	_, err := st.UpsertFrameworkUsage(ctx, u)
	return err
}

func tokenInt(v any) int64 {
	switch n := v.(type) {
	case float64:
		return int64(n)
	case int64:
		return n
	case int:
		return int64(n)
	case json.Number:
		i, _ := n.Int64()
		return i
	}
	return 0
}

// SyncAll refreshes every queued/running task and terminal tasks not yet finalized.
func (s *Syncer) SyncAll(ctx context.Context) (jobs, assets, findings int, err error) {
	if s == nil || s.Store == nil || s.Client == nil {
		return 0, 0, 0, fmt.Errorf("artex sync is not configured")
	}
	list, err := s.Store.ListSyncableArtexJobs(ctx, -1)
	if err != nil {
		return 0, 0, 0, err
	}
	return s.syncJobs(ctx, list)
}

// SyncOrg refreshes only the calling tenant's jobs. HTTP-triggered syncs must
// use this path so one workspace cannot advance or observe another's work.
func (s *Syncer) SyncOrg(ctx context.Context, orgID string) (jobs, assets, findings int, err error) {
	if s == nil || s.Store == nil || s.Client == nil {
		return 0, 0, 0, fmt.Errorf("artex sync is not configured")
	}
	list, err := s.Store.ListSyncableArtexJobsForOrg(ctx, orgID, -1)
	if err != nil {
		return 0, 0, 0, err
	}
	return s.syncJobs(ctx, list)
}

func (s *Syncer) syncJobs(ctx context.Context, list []store.ArtexJob) (jobs, assets, findings int, err error) {
	for _, job := range list {
		a, f, e := s.SyncJob(ctx, job)
		if e != nil {
			if s.Log != nil {
				s.Log.Warn("artex task sync failed", "task_id", job.TaskID, "org_id", job.OrgID, "error", s.Client.PublicError(e))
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
				s.Log.Warn("artex sync cycle failed", "error", err)
			}
		}
	}
}
