package telemetry

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestTraceparentPropagation(t *testing.T) {
	tr := New(Config{Enabled: false})
	parent := "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
	ctx := tr.Extract(t.Context(), parent)
	if got := TraceID(ctx); got != "4bf92f3577b34da6a3ce929d0e0e4736" {
		t.Fatalf("trace id=%q", got)
	}
	ctx, span := tr.Start(ctx, "test")
	if span.TraceID() != "4bf92f3577b34da6a3ce929d0e0e4736" {
		t.Fatalf("span trace id=%q", span.TraceID())
	}
	if SpanID(ctx) == "00f067aa0ba902b7" || SpanID(ctx) == "" {
		t.Fatalf("expected a new child span id, got %q", SpanID(ctx))
	}
}

func TestInvalidTraceparentIgnored(t *testing.T) {
	tr := New(Config{Enabled: false})
	for _, value := range []string{"", "00-00000000000000000000000000000000-0000000000000000-01", "garbage", "01-abc-def-01"} {
		if got := TraceID(tr.Extract(t.Context(), value)); got != "" {
			t.Fatalf("traceparent %q was accepted: %s", value, got)
		}
	}
}

func TestConcurrentEndAndCloseIsSafe(t *testing.T) {
	tr := New(Config{Enabled: true, SampleRatio: 1})
	var spans sync.WaitGroup
	for range 100 {
		spans.Go(func() {
			_, span := tr.Start(t.Context(), "concurrent")
			span.SetAttr("component", "test")
			span.End(nil)
			span.End(nil)
		})
	}
	spans.Wait()
	var closers sync.WaitGroup
	for range 3 {
		closers.Go(func() { tr.Close(t.Context()) })
	}
	closers.Wait()
	_, late := tr.Start(t.Context(), "late")
	late.End(nil)
	tr.Close(t.Context())
}

func TestOTLPExport(t *testing.T) {
	var mu sync.Mutex
	var body []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/traces" {
			t.Errorf("path=%s", r.URL.Path)
		}
		mu.Lock()
		body, _ = io.ReadAll(r.Body)
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}))
	defer server.Close()

	tr := New(Config{Enabled: true, Endpoint: server.URL, ServiceName: "orbitscale-test", SampleRatio: 1})
	_, span := tr.Start(t.Context(), "unit")
	span.SetAttr("component", "test")
	span.End(nil)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	tr.Close(ctx)

	mu.Lock()
	defer mu.Unlock()
	if len(body) == 0 {
		t.Fatal("collector received no payload")
	}
	var envelope map[string]any
	if err := json.Unmarshal(body, &envelope); err != nil {
		t.Fatal(err)
	}
	raw := string(body)
	for _, want := range []string{"resourceSpans", "service.name", "orbitscale-test", "unit", "component"} {
		if !strings.Contains(raw, want) {
			t.Fatalf("payload missing %q: %s", want, raw)
		}
	}
}
