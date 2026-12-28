package api

import (
	"net/http"
	"sync"
	"time"
)

// concurrencyEntry is a non-blocking semaphore for one key or org. A request
// that cannot acquire a slot is rejected with 503 rather than queued, which
// keeps latency bounded and lets clients retry with Retry-After.
type concurrencyEntry struct {
	sem      chan struct{}
	lastSeen time.Time
}

var (
	concurrencyMu        sync.Mutex
	concurrencyEntries   = map[string]*concurrencyEntry{}
	lastConcurrencySweep time.Time
)

func acquireConcurrency(key string, limit int) (func(), bool) {
	if limit <= 0 {
		limit = 32
	}
	now := time.Now()
	concurrencyMu.Lock()
	if len(concurrencyEntries) > 4096 && now.Sub(lastConcurrencySweep) > time.Minute {
		lastConcurrencySweep = now
		for k, e := range concurrencyEntries {
			if len(e.sem) == 0 && now.Sub(e.lastSeen) > 10*time.Minute {
				delete(concurrencyEntries, k)
			}
		}
	}
	if len(concurrencyEntries) >= 50000 {
		for k, e := range concurrencyEntries {
			if len(e.sem) == 0 {
				delete(concurrencyEntries, k)
			}
		}
	}
	entry, ok := concurrencyEntries[key]
	if !ok {
		entry = &concurrencyEntry{sem: make(chan struct{}, limit)}
		concurrencyEntries[key] = entry
	}
	// A key can be recreated with a different limit; grow the semaphore by
	// replacing it only when no request is in flight.
	if cap(entry.sem) != limit && len(entry.sem) == 0 {
		entry.sem = make(chan struct{}, limit)
	}
	entry.lastSeen = now
	sem := entry.sem
	concurrencyMu.Unlock()

	select {
	case sem <- struct{}{}:
		var once sync.Once
		return func() { once.Do(func() { <-sem }) }, true
	default:
		return func() {}, false
	}
}

func resetConcurrencyLimits() {
	concurrencyMu.Lock()
	concurrencyEntries = map[string]*concurrencyEntry{}
	concurrencyMu.Unlock()
}

// concurrencyLimit writes a 503 with Retry-After and records the event.
func (s *Server) concurrencyLimit(w http.ResponseWriter, r *http.Request, scope string) {
	s.stats.loadShed(scope)
	w.Header().Set("Retry-After", "1")
	writeErr(w, r, http.StatusServiceUnavailable, "concurrency_limited",
		"too many concurrent requests for this "+scope, "retry after the in-flight request completes")
}

// acquirePrincipalLimits applies non-blocking per-key and per-org concurrency
// caps. The returned release function is safe to defer.
func (s *Server) acquirePrincipalLimits(w http.ResponseWriter, r *http.Request, p *principal) (func(), bool) {
	if p == nil {
		return func() {}, true
	}
	releases := make([]func(), 0, 2)
	if p.KeyID != "" {
		release, ok := acquireConcurrency("key:"+p.KeyID, s.cfg.ConcurrencyPerKey)
		if !ok {
			releaseAll(releases)
			s.concurrencyLimit(w, r, "api key")
			return func() {}, false
		}
		releases = append(releases, release)
	}
	if p.OrgID != "" {
		release, ok := acquireConcurrency("org:"+p.OrgID, s.cfg.ConcurrencyPerOrg)
		if !ok {
			releaseAll(releases)
			s.concurrencyLimit(w, r, "organization")
			return func() {}, false
		}
		releases = append(releases, release)
	}
	return func() { releaseAll(releases) }, true
}

func releaseAll(releases []func()) {
	for i := len(releases) - 1; i >= 0; i-- {
		releases[i]()
	}
}
