package api

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// frameworkStreamOptions describes one authenticated, tenant-owned SSE feed.
// Snapshots must already be redacted by the caller; the helper never relays
// framework-native transport details.
type frameworkStreamOptions struct {
	Event           string
	DefaultInterval time.Duration
	MinInterval     time.Duration
	MaxInterval     time.Duration
	DefaultDuration time.Duration
	MaxDuration     time.Duration
	Snapshot        func(context.Context) (value any, done bool, err error)
	ErrorEvent      func(error) string
	WriteStreamErr  func(http.ResponseWriter, *http.Request, error)
}

func serveFrameworkStream(w http.ResponseWriter, r *http.Request, opts frameworkStreamOptions) {
	if opts.Snapshot == nil {
		writeErr(w, r, http.StatusInternalServerError, "stream_unavailable", "stream is unavailable", "")
		return
	}
	if opts.Event == "" {
		opts.Event = "snapshot"
	}
	if opts.DefaultInterval <= 0 {
		opts.DefaultInterval = 2 * time.Second
	}
	if opts.MinInterval <= 0 {
		opts.MinInterval = 2 * time.Second
	}
	if opts.MaxInterval <= 0 {
		opts.MaxInterval = 30 * time.Second
	}
	if opts.DefaultDuration <= 0 {
		opts.DefaultDuration = 30 * time.Minute
	}
	if opts.MaxDuration <= 0 {
		opts.MaxDuration = 30 * time.Minute
	}
	interval := opts.DefaultInterval
	if raw := strings.TrimSpace(r.URL.Query().Get("interval_ms")); raw != "" {
		if ms, err := strconv.Atoi(raw); err == nil {
			interval = time.Duration(ms) * time.Millisecond
		}
	}
	if interval < opts.MinInterval {
		interval = opts.MinInterval
	}
	if interval > opts.MaxInterval {
		interval = opts.MaxInterval
	}
	maxDuration := opts.DefaultDuration
	if raw := strings.TrimSpace(r.URL.Query().Get("max_seconds")); raw != "" {
		if seconds, err := strconv.Atoi(raw); err == nil {
			maxDuration = time.Duration(seconds) * time.Second
		}
	}
	if maxDuration < time.Second {
		maxDuration = time.Second
	}
	if maxDuration > opts.MaxDuration {
		maxDuration = opts.MaxDuration
	}

	ctx, cancel := context.WithTimeout(r.Context(), maxDuration)
	defer cancel()
	initial, done, err := opts.Snapshot(ctx)
	if err != nil {
		if opts.WriteStreamErr != nil {
			opts.WriteStreamErr(w, r, err)
			return
		}
		writeErr(w, r, http.StatusBadGateway, "stream_failed", "stream could not be loaded", "")
		return
	}

	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store, no-transform")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)

	controller := http.NewResponseController(w)
	_ = controller.SetWriteDeadline(time.Now().Add(maxDuration + 5*time.Second))
	var lastHash [32]byte
	var hasLast bool
	writeEvent := func(event string, value any, finished bool, dedupe bool) bool {
		if dedupe && !finished {
			if valueRaw, err := json.Marshal(value); err == nil {
				sum := sha256.Sum256(valueRaw)
				if hasLast && sum == lastHash {
					return true
				}
				lastHash = sum
				hasLast = true
			}
		} else if event == opts.Event {
			if valueRaw, err := json.Marshal(value); err == nil {
				lastHash = sha256.Sum256(valueRaw)
				hasLast = true
			}
		}
		payload := map[string]any{
			"event": event,
			"at":    time.Now().UTC().Format(time.RFC3339Nano),
			"done":  finished,
			"data":  value,
		}
		raw, err := json.Marshal(payload)
		if err != nil {
			return false
		}
		if _, err := fmt.Fprintf(w, "id: %d\nevent: %s\nretry: 3000\ndata: %s\n\n",
			time.Now().UnixNano(), event, raw); err != nil {
			return false
		}
		return controller.Flush() == nil
	}
	if !writeEvent(opts.Event, initial, done, false) {
		return
	}
	if done {
		_, _ = fmt.Fprint(w, "event: end\ndata: {\"done\":true}\n\n")
		_ = controller.Flush()
		return
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	heartbeat := time.NewTicker(15 * time.Second)
	defer heartbeat.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-heartbeat.C:
			if _, err := fmt.Fprint(w, ": keep-alive\n\n"); err != nil {
				return
			}
			if controller.Flush() != nil {
				return
			}
		case <-ticker.C:
			value, finished, snapErr := opts.Snapshot(ctx)
			if snapErr != nil {
				message := "snapshot unavailable"
				if opts.ErrorEvent != nil {
					if custom := strings.TrimSpace(opts.ErrorEvent(snapErr)); custom != "" {
						message = custom
					}
				}
				if !writeEvent("error", map[string]any{"message": message}, false, false) {
					return
				}
				continue
			}
			if !writeEvent(opts.Event, value, finished, true) {
				return
			}
			if finished {
				_, _ = fmt.Fprint(w, "event: end\ndata: {\"done\":true}\n\n")
				_ = controller.Flush()
				return
			}
		}
	}
}
