package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestServeFrameworkStreamEmitsSnapshotsAndTerminalEnd(t *testing.T) {
	calls := 0
	req := httptest.NewRequest(http.MethodGet, "/v1/frameworks/test/tasks/t1/stream", nil)
	rec := httptest.NewRecorder()
	serveFrameworkStream(rec, req, frameworkStreamOptions{
		Event:           "snapshot",
		DefaultInterval: 5 * time.Millisecond,
		MinInterval:     5 * time.Millisecond,
		MaxInterval:     5 * time.Millisecond,
		DefaultDuration: 200 * time.Millisecond,
		MaxDuration:     200 * time.Millisecond,
		Snapshot: func(context.Context) (any, bool, error) {
			calls++
			if calls < 2 {
				return map[string]any{"status": "running"}, false, nil
			}
			return map[string]any{"status": "finished"}, true, nil
		},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("content-type=%q", ct)
	}
	if rec.Header().Get("Cache-Control") == "" || rec.Header().Get("X-Accel-Buffering") != "no" {
		t.Fatalf("stream headers=%v", rec.Header())
	}
	body := rec.Body.String()
	for _, want := range []string{"event: snapshot", `"status":"running"`, `"status":"finished"`, "event: end"} {
		if !strings.Contains(body, want) {
			t.Fatalf("stream missing %q:\n%s", want, body)
		}
	}
}

func TestServeFrameworkStreamReturnsInitialError(t *testing.T) {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/stream", nil)
	serveFrameworkStream(rec, req, frameworkStreamOptions{
		Snapshot: func(context.Context) (any, bool, error) {
			return nil, false, errors.New("upstream unavailable")
		},
		WriteStreamErr: func(w http.ResponseWriter, r *http.Request, _ error) {
			writeErr(w, r, http.StatusBadGateway, "stream_failed", "stream unavailable", "")
		},
	})
	if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "stream_failed") {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestPentagiLogChannelsSeparatesChatTerminalAndTools(t *testing.T) {
	bundle := map[string]any{"activity": []any{
		map[string]any{"kind": "terminal", "text": "ls"},
		map[string]any{"kind": "message", "text": "hello"},
		map[string]any{"kind": "assistant", "text": "answer"},
		map[string]any{"kind": "toolcall", "name": "nmap"},
	}}
	channels := pentagiLogChannels(bundle)
	if len(channels["terminal"]) != 1 || len(channels["chat"]) != 2 ||
		len(channels["message"]) != 1 || len(channels["assistant"]) != 1 ||
		len(channels["toolcall"]) != 1 {
		t.Fatalf("channels=%+v", channels)
	}
}

func TestShannonRequestValidationMode(t *testing.T) {
	if got := shannonRequestValidationMode(false, false); got != "" {
		t.Fatalf("none=%q", got)
	}
	if got := shannonRequestValidationMode(true, false); got != "auth" {
		t.Fatalf("auth=%q", got)
	}
	if got := shannonRequestValidationMode(false, true); got != "model" {
		t.Fatalf("model=%q", got)
	}
}

func TestStrixBundleTerminalUsesJobOrTaskStatus(t *testing.T) {
	if !strixBundleTerminal(nil, map[string]any{"task": map[string]any{"status": "completed"}}) {
		t.Fatal("completed task not detected as terminal")
	}
	if strixBundleTerminal(nil, map[string]any{"task": map[string]any{"status": "running"}}) {
		t.Fatal("running task treated as terminal")
	}
}
