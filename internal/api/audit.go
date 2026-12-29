package api

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/orbitscale-oss/orbitscale/internal/redact"
	"github.com/orbitscale-oss/orbitscale/internal/store"
)

func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	entries, err := s.store.ListAudit(r.Context(), limit)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": entries})
}

// handleAuditExport streams a bounded audit window as CSV or JSON. It is the
// operator path for compliance exports and incident reconstruction; normal
// list pagination stays on /v1/audit.
func (s *Server) handleAuditExport(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 {
		limit = 10000
	}
	if limit > 100000 {
		limit = 100000
	}
	filter := store.AuditFilter{
		Action: strings.TrimSpace(q.Get("action")),
		Actor:  strings.TrimSpace(q.Get("actor")),
		Limit:  limit,
	}
	var err error
	if filter.Since, err = parseAuditTime(q.Get("since")); err != nil {
		writeErr(w, r, http.StatusBadRequest, "invalid_time", "invalid since timestamp", "use RFC3339, for example 2026-01-01T00:00:00Z")
		return
	}
	if filter.Until, err = parseAuditTime(q.Get("until")); err != nil {
		writeErr(w, r, http.StatusBadRequest, "invalid_time", "invalid until timestamp", "use RFC3339")
		return
	}
	entries, err := s.store.ListAuditFiltered(r.Context(), filter)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	if q.Get("redact") == "1" || strings.EqualFold(q.Get("redact"), "true") {
		for i := range entries {
			entries[i].Data = redact.Map(entries[i].Data)
		}
	}
	format := strings.ToLower(strings.TrimSpace(q.Get("format")))
	if format == "" {
		format = "json"
	}
	s.store.Audit(r.Context(), actorFrom(r.Context()), "audit.export", format, map[string]any{
		"count": len(entries), "action": filter.Action, "actor": filter.Actor,
		"since": filter.Since, "until": filter.Until, "redacted": q.Get("redact"),
	})
	switch format {
	case "json":
		w.Header().Set("Content-Disposition", `attachment; filename="orbitscale-audit.json"`)
		writeJSON(w, http.StatusOK, map[string]any{
			"data": entries,
			"meta": map[string]any{
				"count": len(entries), "limit": limit,
				"since": filter.Since, "until": filter.Until,
			},
		})
	case "csv":
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="orbitscale-audit.csv"`)
		w.WriteHeader(http.StatusOK)
		cw := csv.NewWriter(w)
		_ = cw.Write([]string{"id", "at", "actor", "action", "target", "data"})
		for _, entry := range entries {
			data := ""
			if len(entry.Data) > 0 {
				b, _ := json.Marshal(entry.Data)
				data = string(b)
			}
			_ = cw.Write([]string{
				strconv.FormatInt(entry.ID, 10), entry.At.UTC().Format(time.RFC3339Nano),
				entry.Actor, entry.Action, entry.Target, data,
			})
		}
		cw.Flush()
		if err := cw.Error(); err != nil {
			s.log.Warn("audit export write failed", "error", err)
		}
	default:
		writeErr(w, r, http.StatusBadRequest, "invalid_format", "format must be json or csv", "")
	}
}

func parseAuditTime(raw string) (time.Time, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return time.Time{}, fmt.Errorf("invalid audit time: %w", err)
	}
	return t, nil
}
