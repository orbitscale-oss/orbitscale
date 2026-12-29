package api

import (
	"compress/gzip"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/orbitscale-oss/orbitscale/internal/webui"
)

func TestGzipMiddlewareCompressesLargeJSONAndSkipsSmallOrStreams(t *testing.T) {
	largeBody := strings.Repeat(`{"key":"value"},`, 200)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/large", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, "["+largeBody+"{}]")
	})
	mux.HandleFunc("GET /v1/small", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	})
	mux.HandleFunc("GET /v1/tasks/1/stream", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: "+largeBody+"\n\n")
	})

	h := gzipMiddleware(mux)

	req := httptest.NewRequest(http.MethodGet, "/v1/large", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("large status=%d encoding=%q", rec.Code, rec.Header().Get("Content-Encoding"))
	}
	zr, err := gzip.NewReader(rec.Body)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := io.ReadAll(zr)
	_ = zr.Close()
	if err != nil || string(decoded) != "["+largeBody+"{}]" {
		t.Fatalf("decoded len=%d err=%v", len(decoded), err)
	}

	reqSmall := httptest.NewRequest(http.MethodGet, "/v1/small", nil)
	reqSmall.Header.Set("Accept-Encoding", "gzip")
	recSmall := httptest.NewRecorder()
	h.ServeHTTP(recSmall, reqSmall)
	if recSmall.Header().Get("Content-Encoding") != "" || recSmall.Body.String() != `{"ok":true}` {
		t.Fatalf("small encoding=%q body=%q", recSmall.Header().Get("Content-Encoding"), recSmall.Body.String())
	}

	reqStream := httptest.NewRequest(http.MethodGet, "/v1/tasks/1/stream", nil)
	reqStream.Header.Set("Accept-Encoding", "gzip")
	recStream := httptest.NewRecorder()
	h.ServeHTTP(recStream, reqStream)
	if recStream.Header().Get("Content-Encoding") != "" {
		t.Fatalf("stream unexpectedly compressed: %q", recStream.Header().Get("Content-Encoding"))
	}
}

func TestFrameworkPerfCacheHealthCheckAndJSON(t *testing.T) {
	var cache frameworkPerfCache
	var calls atomic.Int32
	for range 3 {
		v, err := cache.healthCheck(t.Context(), "test-fw", time.Second, func(context.Context) (any, error) {
			calls.Add(1)
			return "ok", nil
		})
		if err != nil || v != "ok" {
			t.Fatalf("v=%v err=%v", v, err)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("healthCheck calls=%d want 1", calls.Load())
	}
}

func TestServeFrameworkStreamSuppressesIdenticalSnapshots(t *testing.T) {
	var ticks atomic.Int32
	req := httptest.NewRequest(http.MethodGet, "/v1/test/stream?interval_ms=20&max_seconds=2", nil)
	rec := httptest.NewRecorder()
	serveFrameworkStream(rec, req, frameworkStreamOptions{
		Event:           "snapshot",
		DefaultInterval: 20 * time.Millisecond,
		MinInterval:     20 * time.Millisecond,
		MaxDuration:     2 * time.Second,
		Snapshot: func(context.Context) (any, bool, error) {
			n := ticks.Add(1)
			if n <= 3 {
				return map[string]any{"status": "running", "count": 1}, false, nil
			}
			return map[string]any{"status": "completed", "count": 2}, true, nil
		},
	})
	body := rec.Body.String()
	// Initial snapshot (tick 1) + final snapshot (tick 4) = 2 snapshot events; ticks 2 and 3 suppressed.
	if got := strings.Count(body, "event: snapshot\n"); got != 2 {
		t.Fatalf("snapshot count=%d want 2; body=%s", got, body)
	}
	if !strings.Contains(body, "event: end\n") {
		t.Fatalf("missing end event: %s", body)
	}
}

func TestWebUIHandlerServesETagAnd304(t *testing.T) {
	h := webui.Handler()
	req := httptest.NewRequest(http.MethodGet, "/ui/", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d", rec.Code)
	}
	etag := rec.Header().Get("ETag")
	if etag == "" {
		t.Fatal("missing ETag header on /ui/")
	}
	req304 := httptest.NewRequest(http.MethodGet, "/ui/", nil)
	req304.Header.Set("If-None-Match", etag)
	rec304 := httptest.NewRecorder()
	h.ServeHTTP(rec304, req304)
	if rec304.Code != http.StatusNotModified || rec304.Body.Len() != 0 {
		t.Fatalf("304 status=%d len=%d", rec304.Code, rec304.Body.Len())
	}
}
