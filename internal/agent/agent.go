// Package agent implements the worker side of Orbitscale's distributed crawler.
package agent

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/orbitscale-oss/orbitscale/internal/buildinfo"
	"github.com/orbitscale-oss/orbitscale/internal/client"
	"github.com/orbitscale-oss/orbitscale/internal/discovery"
	"github.com/orbitscale-oss/orbitscale/internal/egress"
	"github.com/orbitscale-oss/orbitscale/internal/model"
	"github.com/orbitscale-oss/orbitscale/internal/scan"
)

// Config configures an agent.
type Config struct {
	Server            string
	APIKey            string
	ID                string
	Concurrency       int
	Rate              int
	AllowPublic       bool
	Timeout           time.Duration
	PollInterval      time.Duration
	Egress            string
	EgressID          string
	MasscanBinary     string
	MasscanRate       int
	MasscanWait       time.Duration
	DiscoveryFallback bool
	Logger            *slog.Logger
}

// Agent leases tasks and executes probes.
type Agent struct {
	cfg          Config
	client       *client.Client
	scanner      *scan.Scanner
	dialer       egress.Dialer
	log          *slog.Logger
	tasksDone    atomic.Int64
	servicesSeen atomic.Int64
}

// New builds an agent.
func New(cfg Config) (*Agent, error) {
	if cfg.Concurrency <= 0 {
		cfg.Concurrency = 2
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = 5 * time.Second
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 5 * time.Second
	}
	if cfg.ID == "" {
		host, _ := os.Hostname()
		host, _, _ = strings.Cut(host, ".")
		buf := make([]byte, 3)
		_, _ = rand.Read(buf)
		cfg.ID = host + "-" + hex.EncodeToString(buf)
	}
	log := cfg.Logger
	if log == nil {
		log = slog.Default()
	}
	dialer, err := egress.FromURL(cfg.Egress)
	if err != nil {
		return nil, err
	}
	if cfg.EgressID == "" {
		cfg.EgressID = "direct"
	}
	if cfg.MasscanBinary == "" {
		cfg.MasscanBinary = "masscan"
	}
	if cfg.MasscanRate <= 0 {
		cfg.MasscanRate = 1000
	}
	if cfg.MasscanWait <= 0 {
		cfg.MasscanWait = 3 * time.Second
	}
	return &Agent{
		cfg:    cfg,
		client: client.New(cfg.Server, cfg.APIKey),
		scanner: scan.New(scan.Config{
			Concurrency:   32,
			Timeout:       cfg.Timeout,
			RatePerSecond: cfg.Rate,
			AllowPublic:   cfg.AllowPublic,
			Dialer:        dialer,
		}),
		dialer: dialer,
		log:    log,
	}, nil
}

// Run polls for work until ctx is cancelled.
func (a *Agent) Run(ctx context.Context) error {
	a.log.Info("agent starting", "agent_id", a.cfg.ID, "server", a.cfg.Server, "concurrency", a.cfg.Concurrency, "egress_id", a.cfg.EgressID)
	regCtx, regCancel := context.WithTimeout(ctx, 10*time.Second)
	err := a.client.RegisterAgent(regCtx, model.Agent{
		ID: a.cfg.ID, EgressID: a.cfg.EgressID, Version: buildinfo.Version,
		Capabilities: map[string]any{"concurrency": a.cfg.Concurrency, "rate": a.cfg.Rate},
	})
	regCancel()
	if err != nil {
		a.log.Warn("agent registration failed; leases may still work", "error", err)
	}
	hbCtx, hbCancel := context.WithCancel(ctx)
	var hbWG sync.WaitGroup
	hbWG.Go(func() { a.heartbeatLoop(hbCtx) })
	defer func() {
		hbCancel()
		hbWG.Wait()
	}()
	sem := make(chan struct{}, a.cfg.Concurrency)
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		select {
		case <-ctx.Done():
			a.log.Info("agent stopping", "agent_id", a.cfg.ID)
			return nil
		default:
		}
		tasks, err := a.client.Lease(ctx, a.cfg.ID, a.cfg.EgressID, a.cfg.Concurrency)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			a.log.Warn("lease failed", "error", err)
			if !sleep(ctx, a.cfg.PollInterval) {
				return nil
			}
			continue
		}
		if len(tasks) == 0 {
			if !sleep(ctx, a.cfg.PollInterval) {
				return nil
			}
			continue
		}
		for _, task := range tasks {
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return nil
			}
			wg.Go(func() {
				defer func() { <-sem }()
				a.process(ctx, task)
			})
		}
	}
}

func (a *Agent) process(ctx context.Context, task model.Task) {
	log := a.log.With("task_id", task.ID, "ip", task.IP, "scan_id", task.ScanID,
		"checkup_id", task.CheckupID, "kind", task.Kind)
	timeout := a.cfg.Timeout
	if v, ok := task.Options["timeout_seconds"]; ok {
		switch n := v.(type) {
		case float64:
			if n > 0 {
				timeout = time.Duration(n * float64(time.Second))
			}
		case int:
			if n > 0 {
				timeout = time.Duration(n) * time.Second
			}
		case string:
			if d, err := time.ParseDuration(n); err == nil && d > 0 {
				timeout = d
			}
		}
	}
	taskCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	ttl := time.Duration(task.LeaseTTL) * time.Second
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	var hbWG sync.WaitGroup
	hbWG.Go(func() {
		interval := ttl / 2
		if interval < 10*time.Second {
			interval = 10 * time.Second
		}
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-taskCtx.Done():
				return
			case <-t.C:
				if err := a.client.Heartbeat(taskCtx, task.ID, a.cfg.ID); err != nil {
					log.Warn("heartbeat failed", "error", err)
				}
			}
		}
	})

	start := time.Now()
	ips := task.IPs
	if len(ips) == 0 {
		ips = []string{task.IP}
	}
	sc := a.scanner
	if v, ok := task.Options["rate_per_second"]; ok {
		rate := 0
		switch n := v.(type) {
		case float64:
			rate = int(n)
		case int:
			rate = n
		case string:
			if parsed, err := strconv.Atoi(n); err == nil {
				rate = parsed
			}
		}
		if rate > 0 {
			sc = scan.New(scan.Config{
				Concurrency:   32,
				Timeout:       timeout,
				RatePerSecond: rate,
				AllowPublic:   a.cfg.AllowPublic,
				Dialer:        a.dialer,
			})
		}
	}
	portsFor := func(ip string) []int {
		return task.Ports
	}
	if mode, _ := task.Options["discovery"].(string); strings.EqualFold(mode, "masscan") {
		rate := a.cfg.MasscanRate
		if v, ok := task.Options["discovery_rate"]; ok {
			switch n := v.(type) {
			case float64:
				rate = int(n)
			case int:
				rate = n
			}
		}
		disc := discovery.NewMasscan(a.cfg.MasscanBinary, rate, a.cfg.MasscanWait)
		log.Info("masscan discovery starting", "hosts", len(ips), "ports", len(task.Ports), "rate", rate)
		open, derr := disc.Scan(taskCtx, ips, task.Ports)
		if derr != nil {
			if !a.cfg.DiscoveryFallback {
				cancel()
				hbWG.Wait()
				log.Warn("masscan discovery failed", "error", derr)
				failCtx, failCancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
				_ = a.client.Fail(failCtx, task.ID, a.cfg.ID, derr.Error())
				failCancel()
				return
			}
			log.Warn("masscan discovery failed; falling back to stateful scan", "error", derr)
		} else {
			portsFor = func(ip string) []int { return open[ip] }
			log.Info("masscan discovery complete", "open_hosts", len(open))
		}
	}

	results := make([]model.Host, 0)
	services := 0
	var firstErr error
	for _, ip := range ips {
		ports := portsFor(ip)
		if len(ports) == 0 {
			continue
		}
		host, err := sc.ScanHost(taskCtx, ip, ports, task.Modules, timeout)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if len(host.Services) > 0 {
			results = append(results, host)
			services += len(host.Services)
		}
	}
	cancel()
	hbWG.Wait()
	if len(results) == 0 && firstErr != nil {
		log.Warn("scan failed", "error", firstErr, "hosts", len(ips), "duration_ms", time.Since(start).Milliseconds())
		failCtx, failCancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		_ = a.client.Fail(failCtx, task.ID, a.cfg.ID, firstErr.Error())
		failCancel()
		return
	}
	if services == 0 {
		log.Info("no open ports", "hosts", len(ips), "duration_ms", time.Since(start).Milliseconds())
	} else {
		log.Info("scan complete", "hosts", len(ips), "services", services, "duration_ms", time.Since(start).Milliseconds())
	}
	source := "probe"
	if task.Kind == "checkup" {
		source = "checkup"
	}
	completeCtx, completeCancel := context.WithTimeout(context.WithoutCancel(ctx), 60*time.Second)
	if _, err := a.client.Complete(completeCtx, task.ID, a.cfg.ID, results, source); err != nil {
		log.Warn("complete failed", "error", err)
	} else {
		a.tasksDone.Add(1)
		a.servicesSeen.Add(int64(services))
	}
	completeCancel()
}

func (a *Agent) heartbeatLoop(ctx context.Context) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			hb, cancel := context.WithTimeout(ctx, 10*time.Second)
			err := a.client.HeartbeatAgent(hb, a.cfg.ID, a.cfg.EgressID, a.tasksDone.Load(), a.servicesSeen.Load())
			cancel()
			if err != nil {
				a.log.Debug("agent heartbeat failed", "error", err)
			}
		}
	}
}

func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
