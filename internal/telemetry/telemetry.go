// Package telemetry provides self-contained OpenTelemetry-compatible trace
// propagation and an optional OTLP/HTTP JSON exporter. It deliberately has no
// dependency on the OpenTelemetry SDK so the single binary keeps its small
// dependency surface and air-gapped builds remain reproducible. Metrics are
// exported in Prometheus text format by the API server.
package telemetry

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/orbitscale-oss/orbitscale/internal/redact"
	"github.com/orbitscale-oss/orbitscale/internal/safehttp"
)

// Config controls tracing. A zero Config is a no-op tracer that still
// propagates incoming trace context.
type Config struct {
	Enabled     bool
	Endpoint    string
	ServiceName string
	SampleRatio float64
	Version     string
	Logger      *slog.Logger
}

type traceCtxKey struct{}

type traceContext struct {
	TraceID string
	SpanID  string
	Sampled bool
}

// Tracer creates spans and optionally exports them with OTLP/HTTP JSON.
type Tracer struct {
	enabled     bool
	service     string
	version     string
	sampleRatio float64
	endpoint    string
	log         *slog.Logger
	client      *http.Client
	ch          chan *Span
	stop        chan struct{}
	wg          sync.WaitGroup
	dropped     atomic.Int64
	closed      atomic.Bool
	closeOnce   sync.Once
}

// New builds a tracer. A nil logger discards trace diagnostics.
func New(cfg Config) *Tracer {
	log := cfg.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	service := strings.TrimSpace(cfg.ServiceName)
	if service == "" {
		service = "orbitscale"
	}
	ratio := cfg.SampleRatio
	if ratio <= 0 || ratio > 1 {
		ratio = 1
	}
	t := &Tracer{
		enabled: cfg.Enabled, service: service, version: cfg.Version,
		sampleRatio: ratio, log: log,
		endpoint: normalizeEndpoint(cfg.Endpoint),
		stop:     make(chan struct{}),
	}
	if t.enabled {
		t.ch = make(chan *Span, 2048)
		if t.endpoint != "" {
			t.client = safehttp.New(safehttp.Options{Timeout: 10 * time.Second, AllowPrivate: true})
		}
		t.wg.Add(1)
		go t.loop()
	}
	return t
}

func normalizeEndpoint(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if strings.HasSuffix(raw, "/v1/traces") {
		return raw
	}
	return strings.TrimRight(raw, "/") + "/v1/traces"
}

// Enabled reports whether span export is on.
func (t *Tracer) Enabled() bool { return t != nil && t.enabled }

// Extract reads a W3C traceparent header and stores it in the context. Invalid
// or all-zero identifiers are ignored.
func (t *Tracer) Extract(ctx context.Context, traceparent string) context.Context {
	tc, ok := parseTraceparent(traceparent)
	if !ok {
		return ctx
	}
	return context.WithValue(ctx, traceCtxKey{}, tc)
}

// Start begins a span. The returned context carries the new span so nested
// calls share trace and parent IDs.
func (t *Tracer) Start(ctx context.Context, name string) (context.Context, *Span) {
	if t == nil {
		return ctx, &Span{}
	}
	parent, _ := ctx.Value(traceCtxKey{}).(traceContext)
	traceID := parent.TraceID
	if traceID == "" {
		traceID = newTraceID()
	}
	sampled := parent.Sampled
	if parent.TraceID == "" {
		sampled = t.sample()
	}
	if !t.enabled {
		sampled = false
	}
	span := &Span{
		tracer: t, traceID: traceID, spanID: newSpanID(), parentID: parent.SpanID,
		name: name, start: time.Now(), sampled: sampled, attrs: map[string]string{},
	}
	child := context.WithValue(ctx, traceCtxKey{}, traceContext{TraceID: traceID, SpanID: span.spanID, Sampled: sampled})
	return child, span
}

// TraceID returns the trace ID associated with ctx, if any.
func TraceID(ctx context.Context) string {
	tc, _ := ctx.Value(traceCtxKey{}).(traceContext)
	return tc.TraceID
}

// SpanID returns the active span ID associated with ctx, if any.
func SpanID(ctx context.Context) string {
	tc, _ := ctx.Value(traceCtxKey{}).(traceContext)
	return tc.SpanID
}

// Span is one completed interval of work.
type Span struct {
	tracer   *Tracer
	traceID  string
	spanID   string
	parentID string
	name     string
	start    time.Time
	end      time.Time
	attrs    map[string]string
	sampled  bool
	ended    bool
	mu       sync.Mutex
}

// SetAttr adds a bounded string attribute.
func (s *Span) SetAttr(key, value string) {
	if s == nil || s.tracer == nil {
		return
	}
	if len(value) > 256 {
		value = value[:256]
	}
	s.mu.Lock()
	s.attrs[key] = value
	s.mu.Unlock()
}

// TraceID exposes the span's trace ID even when export is disabled.
func (s *Span) TraceID() string {
	if s == nil {
		return ""
	}
	return s.traceID
}

// End finishes the span. err marks the span as failed.
func (s *Span) End(err error) {
	if s == nil || s.tracer == nil {
		return
	}
	s.mu.Lock()
	if s.ended {
		s.mu.Unlock()
		return
	}
	s.ended = true
	if !s.sampled {
		s.mu.Unlock()
		return
	}
	s.end = time.Now()
	if err != nil {
		s.attrs["error"] = redact.String(err.Error())
	}
	s.mu.Unlock()
	if s.tracer.closed.Load() {
		s.tracer.dropped.Add(1)
		return
	}
	select {
	case s.tracer.ch <- s:
	default:
		s.tracer.dropped.Add(1)
	}
}

// Close flushes queued spans. It is safe to call more than once.
func (t *Tracer) Close(ctx context.Context) {
	if t == nil || !t.enabled {
		return
	}
	t.closeOnce.Do(func() {
		t.closed.Store(true)
		close(t.stop)
	})
	done := make(chan struct{})
	go func() {
		t.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
	}
}

func (t *Tracer) sample() bool {
	if t.sampleRatio >= 1 {
		return true
	}
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return true
	}
	// Interpret the random bytes as a fraction. This is independent of trace
	// ID generation and adequate for sampling decisions.
	var n uint64
	for _, b := range buf {
		n = (n << 8) | uint64(b)
	}
	return float64(n)/float64(^uint64(0)) < t.sampleRatio
}

func (t *Tracer) loop() {
	defer t.wg.Done()
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	batch := make([]*Span, 0, 64)
	flush := func() {
		if len(batch) == 0 {
			return
		}
		t.export(batch)
		clear(batch)
		batch = batch[:0]
	}
	for {
		select {
		case span, ok := <-t.ch:
			if !ok {
				flush()
				return
			}
			batch = append(batch, span)
			if len(batch) >= 64 {
				flush()
			}
		case <-ticker.C:
			flush()
		case <-t.stop:
			for {
				select {
				case span := <-t.ch:
					batch = append(batch, span)
					if len(batch) >= 64 {
						flush()
					}
				default:
					flush()
					return
				}
			}
		}
	}
}

// OTLP JSON wire types. Field names follow the OpenTelemetry protocol.
type otlpEnvelope struct {
	ResourceSpans []otlpResourceSpans `json:"resourceSpans"`
}
type otlpResourceSpans struct {
	Resource   otlpResource     `json:"resource"`
	ScopeSpans []otlpScopeSpans `json:"scopeSpans"`
}
type otlpResource struct {
	Attributes []otlpAttribute `json:"attributes"`
}
type otlpScopeSpans struct {
	Scope otlpScope  `json:"scope"`
	Spans []otlpSpan `json:"spans"`
}
type otlpScope struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
}
type otlpSpan struct {
	TraceID           string          `json:"traceId"`
	SpanID            string          `json:"spanId"`
	ParentSpanID      string          `json:"parentSpanId,omitempty"`
	Name              string          `json:"name"`
	Kind              int             `json:"kind"`
	StartTimeUnixNano string          `json:"startTimeUnixNano"`
	EndTimeUnixNano   string          `json:"endTimeUnixNano"`
	Attributes        []otlpAttribute `json:"attributes,omitempty"`
	Status            otlpStatus      `json:"status"`
}
type otlpAttribute struct {
	Key   string    `json:"key"`
	Value otlpValue `json:"value"`
}
type otlpValue struct {
	StringValue string `json:"stringValue"`
}
type otlpStatus struct {
	Code int `json:"code"`
}

func (t *Tracer) export(batch []*Span) {
	envelope := otlpEnvelope{ResourceSpans: []otlpResourceSpans{{
		Resource: otlpResource{Attributes: []otlpAttribute{
			attr("service.name", t.service),
			attr("service.version", t.version),
		}},
		ScopeSpans: []otlpScopeSpans{{Scope: otlpScope{Name: "orbitscale-api"}, Spans: make([]otlpSpan, 0, len(batch))}},
	}}}
	spans := &envelope.ResourceSpans[0].ScopeSpans[0].Spans
	for _, span := range batch {
		span.mu.Lock()
		attrs := make([]otlpAttribute, 0, len(span.attrs)+2)
		for k, v := range span.attrs {
			attrs = append(attrs, attr(k, v))
		}
		status := 1
		if span.attrs["error"] != "" {
			status = 2
		}
		end := span.end
		if end.IsZero() {
			end = time.Now()
		}
		span.mu.Unlock()
		*spans = append(*spans, otlpSpan{
			TraceID: span.traceID, SpanID: span.spanID, ParentSpanID: span.parentID,
			Name: span.name, Kind: 2,
			StartTimeUnixNano: fmt.Sprintf("%d", span.start.UnixNano()),
			EndTimeUnixNano:   fmt.Sprintf("%d", end.UnixNano()),
			Attributes:        attrs,
			Status:            otlpStatus{Code: status},
		})
	}
	body, err := json.Marshal(envelope)
	if err != nil {
		t.log.Warn("otel encode failed", "error", redact.String(err.Error()))
		return
	}
	if t.endpoint == "" || t.client == nil {
		t.log.Debug("otel span batch", "spans", len(batch))
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.endpoint, bytes.NewReader(body))
	if err != nil {
		t.log.Warn("otel request failed", "error", redact.String(err.Error()))
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := t.client.Do(req)
	if err != nil {
		t.log.Warn("otel export failed", "error", redact.String(err.Error()))
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		t.log.Warn("otel collector rejected batch", "status", resp.StatusCode)
	}
}

func attr(key, value string) otlpAttribute {
	return otlpAttribute{Key: key, Value: otlpValue{StringValue: value}}
}

func newTraceID() string {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return strings.Repeat("0", 32)
	}
	return hex.EncodeToString(buf[:])
}

func newSpanID() string {
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return strings.Repeat("0", 16)
	}
	return hex.EncodeToString(buf[:])
}

func parseTraceparent(value string) (traceContext, bool) {
	parts := strings.Split(strings.TrimSpace(value), "-")
	if len(parts) != 4 || len(parts[0]) != 2 || parts[0] == "ff" {
		return traceContext{}, false
	}
	if len(parts[1]) != 32 || len(parts[2]) != 16 || len(parts[3]) != 2 {
		return traceContext{}, false
	}
	if isZeroHex(parts[1]) || isZeroHex(parts[2]) {
		return traceContext{}, false
	}
	if _, err := hex.DecodeString(parts[1]); err != nil {
		return traceContext{}, false
	}
	if _, err := hex.DecodeString(parts[2]); err != nil {
		return traceContext{}, false
	}
	flags, err := hex.DecodeString(parts[3])
	if err != nil {
		return traceContext{}, false
	}
	return traceContext{
		TraceID: strings.ToLower(parts[1]),
		SpanID:  strings.ToLower(parts[2]),
		Sampled: flags[0]&1 == 1,
	}, true
}

func isZeroHex(value string) bool {
	for _, c := range value {
		if c != '0' {
			return false
		}
	}
	return true
}
