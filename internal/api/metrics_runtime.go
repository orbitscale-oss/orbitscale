package api

import (
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var httpLatencyBuckets = []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}

// runtimeMetrics holds process-local request and limiter counters. Persisted
// product metrics (checkups, scans, graph, policies, validations) are queried
// from Postgres at scrape time by store.Metrics.
type runtimeMetrics struct {
	requests         atomic.Int64
	inflight         atomic.Int64
	errors           atomic.Int64
	panics           atomic.Int64
	rateLimitedTotal atomic.Int64
	loadShedTotal    atomic.Int64
	authFailures     atomic.Int64
	durationCounts   [12]atomic.Int64

	mu          sync.Mutex
	statusCount map[int]int64
	limitScope  map[string]int64
}

func newRuntimeMetrics() *runtimeMetrics {
	return &runtimeMetrics{
		statusCount: map[int]int64{},
		limitScope:  map[string]int64{},
	}
}

func (m *runtimeMetrics) begin() { m.requests.Add(1); m.inflight.Add(1) }

func (m *runtimeMetrics) end(status int, d time.Duration) {
	m.inflight.Add(-1)
	if status == 0 {
		status = 200
	}
	if status >= 500 {
		m.errors.Add(1)
	}
	seconds := d.Seconds()
	index := len(httpLatencyBuckets)
	for i, bucket := range httpLatencyBuckets {
		if seconds <= bucket {
			index = i
			break
		}
	}
	m.durationCounts[index].Add(1)
	m.mu.Lock()
	m.statusCount[status]++
	m.mu.Unlock()
}

func (m *runtimeMetrics) panic() { m.panics.Add(1) }

func (m *runtimeMetrics) rateLimited(scope string) {
	m.rateLimitedTotal.Add(1)
	m.limit("rate_limit", scope)
}

func (m *runtimeMetrics) loadShed(scope string) {
	m.loadShedTotal.Add(1)
	m.limit("load_shed", scope)
}

func (m *runtimeMetrics) authFailure() { m.authFailures.Add(1) }

func (m *runtimeMetrics) limit(kind, scope string) {
	if scope == "" {
		scope = "unknown"
	}
	m.mu.Lock()
	m.limitScope[kind+":"+scope]++
	m.mu.Unlock()
}

func (m *runtimeMetrics) writePrometheus(w io.Writer) {
	fmt.Fprintf(w, "# HELP orbitscale_http_requests_total HTTP requests received\n# TYPE orbitscale_http_requests_total counter\norbitscale_http_requests_total %d\n", m.requests.Load())
	fmt.Fprintf(w, "# HELP orbitscale_http_inflight In-flight HTTP requests\n# TYPE orbitscale_http_inflight gauge\norbitscale_http_inflight %d\n", m.inflight.Load())
	fmt.Fprintf(w, "# HELP orbitscale_http_errors_total HTTP responses with status >= 500\n# TYPE orbitscale_http_errors_total counter\norbitscale_http_errors_total %d\n", m.errors.Load())
	fmt.Fprintf(w, "# HELP orbitscale_http_panics_total Recovered handler panics\n# TYPE orbitscale_http_panics_total counter\norbitscale_http_panics_total %d\n", m.panics.Load())
	fmt.Fprintf(w, "# HELP orbitscale_http_rate_limited_total Requests rejected by rate limits\n# TYPE orbitscale_http_rate_limited_total counter\norbitscale_http_rate_limited_total %d\n", m.rateLimitedTotal.Load())
	fmt.Fprintf(w, "# HELP orbitscale_http_load_shed_total Requests rejected by concurrency or load shedding\n# TYPE orbitscale_http_load_shed_total counter\norbitscale_http_load_shed_total %d\n", m.loadShedTotal.Load())
	fmt.Fprintf(w, "# HELP orbitscale_http_auth_failures_total Authentication failures\n# TYPE orbitscale_http_auth_failures_total counter\norbitscale_http_auth_failures_total %d\n", m.authFailures.Load())
	fmt.Fprint(w, "# HELP orbitscale_http_request_duration_seconds HTTP request duration\n# TYPE orbitscale_http_request_duration_seconds histogram\n")
	var cumulative int64
	for i, bucket := range httpLatencyBuckets {
		cumulative += m.durationCounts[i].Load()
		fmt.Fprintf(w, "orbitscale_http_request_duration_seconds_bucket{le=%q} %d\n", formatFloat(bucket), cumulative)
	}
	cumulative += m.durationCounts[len(httpLatencyBuckets)].Load()
	fmt.Fprintf(w, "orbitscale_http_request_duration_seconds_bucket{le=\"+Inf\"} %d\n", cumulative)
	fmt.Fprintf(w, "orbitscale_http_request_duration_seconds_count %d\n", cumulative)
	fmt.Fprint(w, "# HELP orbitscale_http_responses_total HTTP responses by status\n# TYPE orbitscale_http_responses_total counter\n")
	m.mu.Lock()
	for status, count := range m.statusCount {
		fmt.Fprintf(w, "orbitscale_http_responses_total{status=%q} %d\n", fmt.Sprintf("%d", status), count)
	}
	fmt.Fprint(w, "# HELP orbitscale_http_limit_events_total Rate-limit and load-shed events\n# TYPE orbitscale_http_limit_events_total counter\n")
	for key, count := range m.limitScope {
		kind, scope, _ := splitLimitKey(key)
		fmt.Fprintf(w, "orbitscale_http_limit_events_total{kind=%q,scope=%q} %d\n", kind, scope, count)
	}
	m.mu.Unlock()
}

func splitLimitKey(key string) (string, string, bool) {
	kind, scope, ok := strings.Cut(key, ":")
	if !ok {
		return key, "", false
	}
	return kind, scope, true
}

func formatFloat(v float64) string {
	if v == float64(int64(v)) {
		return fmt.Sprintf("%d", int64(v))
	}
	return fmt.Sprintf("%g", v)
}
