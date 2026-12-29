// Package shannonsync imports Shannon task output into Orbitscale's tenant inventory.
package shannonsync

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/orbitscale-oss/orbitscale/internal/shannon"
	"github.com/orbitscale-oss/orbitscale/internal/store"
)

// Syncer polls Shannon workspaces and persists their normalized output.
type Syncer struct {
	Client  *shannon.Client
	Store   *store.Store
	Log     *slog.Logger
	lockMu  sync.Mutex
	locks   map[string]*jobLock
	running atomic.Bool
}

type jobLock struct {
	mu   sync.Mutex
	refs int
}

func (s *Syncer) lockJob(key string) func() {
	s.lockMu.Lock()
	if s.locks == nil {
		s.locks = map[string]*jobLock{}
	}
	lock := s.locks[key]
	if lock == nil {
		lock = &jobLock{}
		s.locks[key] = lock
	}
	lock.refs++
	s.lockMu.Unlock()
	lock.mu.Lock()
	return func() {
		lock.mu.Unlock()
		s.lockMu.Lock()
		lock.refs--
		if lock.refs == 0 {
			delete(s.locks, key)
		}
		s.lockMu.Unlock()
	}
}

// SyncJob refreshes one task and imports every currently available asset/finding.
func (s *Syncer) SyncJob(ctx context.Context, job store.ShannonJob) (assets, findings int, err error) {
	if s == nil || s.Client == nil || s.Store == nil {
		return 0, 0, fmt.Errorf("shannon sync is not configured")
	}
	unlock := s.lockJob(job.OrgID + "/" + job.TaskID)
	defer unlock()
	return s.syncJob(ctx, job)
}

func (s *Syncer) syncJob(ctx context.Context, job store.ShannonJob) (assets, findings int, err error) {
	task := taskFromJob(job)
	status, err := s.Client.Status(ctx, task)
	if err != nil {
		_ = s.Store.UpdateShannonTask(ctx, job.OrgID, job.TaskID, task, status, s.Client.PublicError(err), false)
		return 0, 0, err
	}
	bundle, err := s.Client.Artifacts(task)
	if err != nil {
		_ = s.Store.UpdateShannonTask(ctx, job.OrgID, job.TaskID, task, status, s.Client.PublicError(err), false)
		return 0, 0, err
	}
	if _, err := s.Store.UpsertShannonUsage(ctx, store.ShannonUsage{
		Framework: "shannon", OrgID: job.OrgID, ScopeID: job.ScopeID,
		TaskID: job.TaskID, ExternalTaskID: task.WorkflowID,
		Model: status.Usage.Model, InputTokens: status.Usage.InputTokens,
		OutputTokens: status.Usage.OutputTokens, CacheReadTokens: status.Usage.CacheReadTokens,
		CacheWriteTokens: status.Usage.CacheWriteTokens, TotalTokens: status.Usage.TotalTokens,
		Turns: status.Usage.Turns, CostUSD: status.Usage.CostUSD,
	}); err != nil {
		_ = s.Store.UpdateShannonTask(ctx, job.OrgID, job.TaskID, task, status, s.Client.PublicError(err), false)
		return 0, 0, err
	}
	for i := range bundle.Assets {
		if strings.TrimSpace(bundle.Assets[i].IP) == "" && strings.TrimSpace(bundle.Assets[i].URL) != "" {
			bundle.Assets[i].IP = shannon.ResolveIP(ctx, bundle.Assets[i].URL)
		}
	}
	if assets, err = s.Store.UpsertShannonAssets(ctx, job.OrgID, job.ScopeID, job.TaskID, bundle.Assets); err != nil {
		_ = s.Store.UpdateShannonTask(ctx, job.OrgID, job.TaskID, task, status, s.Client.PublicError(err), false)
		return 0, 0, err
	}
	if _, err = s.Store.ProjectShannonAssets(ctx, job.OrgID, job.ScopeID, bundle.Assets); err != nil {
		_ = s.Store.UpdateShannonTask(ctx, job.OrgID, job.TaskID, task, status, s.Client.PublicError(err), false)
		return assets, 0, err
	}
	if findings, err = s.Store.UpsertShannonFindings(ctx, job.OrgID, job.ScopeID, job.TaskID, bundle.Findings); err != nil {
		_ = s.Store.UpdateShannonTask(ctx, job.OrgID, job.TaskID, task, status, s.Client.PublicError(err), false)
		return assets, findings, err
	}
	lastErr := status.FailureMessage
	if lastErr == "" {
		lastErr = bundle.ReportError
	}
	if err := s.Store.UpdateShannonTask(ctx, job.OrgID, job.TaskID, task, status, lastErr, true); err != nil {
		return assets, findings, err
	}
	recordShannonTrace(ctx, s, job, task, status, bundle)
	return assets, findings, nil
}

func taskFromJob(job store.ShannonJob) shannon.Task {
	model, _ := job.Options["model"].(string)
	timeoutHours := intOption(job.Options, "agent_timeout_hours")
	maxConcurrency := intOption(job.Options, "max_concurrency")
	validationMode, _ := job.Options["validation_mode"].(string)
	return shannon.Task{
		ID: job.TaskID, Workspace: job.Workspace, WorkflowID: job.WorkflowID,
		TaskQueue: job.TaskQueue, ContainerID: job.ContainerID,
		TargetURL: job.TargetURL, Repository: job.Repository, Name: job.Name,
		Description: job.Description, Goal: job.Goal, Status: job.Status,
		Model: model, AgentTimeoutHours: timeoutHours, MaxConcurrency: maxConcurrency,
		ValidateAuth: validationMode == "auth", ValidateModel: validationMode == "model",
		LastError: job.LastError, StartedAt: job.CreatedAt, UpdatedAt: job.UpdatedAt,
	}
}

func intOption(options map[string]any, key string) int {
	if n, ok := options[key].(float64); ok {
		return int(n)
	}
	if n, ok := options[key].(int); ok {
		return n
	}
	return 0
}

// SyncAll refreshes queued/running and not-yet-finalized tasks for every org.
func (s *Syncer) SyncAll(ctx context.Context) (jobs, assets, findings int, err error) {
	if s == nil || s.Store == nil || s.Client == nil {
		return 0, 0, 0, fmt.Errorf("shannon sync is not configured")
	}
	list, err := s.Store.ListSyncableShannonJobs(ctx, 200)
	if err != nil {
		return 0, 0, 0, err
	}
	return s.syncJobs(ctx, list)
}

// SyncOrg refreshes only the selected organization's tasks. Interactive force
// sync must never initiate work for another tenant.
func (s *Syncer) SyncOrg(ctx context.Context, orgID string) (jobs, assets, findings int, err error) {
	if s == nil || s.Store == nil || s.Client == nil {
		return 0, 0, 0, fmt.Errorf("shannon sync is not configured")
	}
	list, err := s.Store.ListSyncableShannonJobsForOrg(ctx, orgID, 200)
	if err != nil {
		return 0, 0, 0, err
	}
	return s.syncJobs(ctx, list)
}

func (s *Syncer) syncJobs(ctx context.Context, list []store.ShannonJob) (jobs, assets, findings int, err error) {
	var failures []error
	for _, job := range list {
		a, f, syncErr := s.SyncJob(ctx, job)
		if syncErr != nil {
			if s.Log != nil {
				s.Log.Warn("shannon task sync failed", "task_id", job.TaskID, "org_id", job.OrgID, "error", syncErr)
			}
			failures = append(failures, fmt.Errorf("%s: %w", job.TaskID, syncErr))
			continue
		}
		jobs++
		assets += a
		findings += f
	}
	if len(failures) > 0 && jobs == 0 {
		return jobs, assets, findings, errors.Join(failures...)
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
				s.Log.Warn("shannon sync cycle failed", "error", err)
			}
		}
	}
}
