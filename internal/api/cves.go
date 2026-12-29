package api

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/orbitscale-oss/orbitscale/internal/cve"
	"github.com/orbitscale-oss/orbitscale/internal/store"
)

func (s *Server) handleListCVEs(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.optionalRequestOrg(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	offset, _ := strconv.Atoi(q.Get("offset"))
	if offset < 0 {
		offset = 0
	}
	minCVSS, _ := strconv.ParseFloat(q.Get("min_cvss"), 64)
	year, _ := strconv.Atoi(q.Get("year"))
	years := parseYearCSV(q.Get("years"))
	// Also accept year=2025,2026 for one parameter.
	if raw := strings.TrimSpace(q.Get("year")); strings.Contains(raw, ",") {
		years = append(years, parseYearCSV(raw)...)
		year = 0
	}
	opts := store.CVEOptions{
		OrgID: orgID, Query: q.Get("q"), Severity: q.Get("severity"), Sort: q.Get("sort"),
		KEV:     strings.EqualFold(q.Get("kev"), "true") || q.Get("kev") == "1",
		MinCVSS: minCVSS, Year: year, Years: years, Limit: limit, Offset: offset,
	}
	page, err := s.store.ListCVEsPage(r.Context(), opts)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"data":   page.Data,
		"page":   map[string]any{"limit": limit, "offset": offset, "total": page.Total, "returned": len(page.Data)},
		"facets": map[string]any{"years": page.Years},
	})
}

func parseYearCSV(raw string) []int {
	var out []int
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		y, err := strconv.Atoi(part)
		if err != nil || y < 1999 || y > 2100 {
			continue
		}
		out = append(out, y)
	}
	return out
}

func (s *Server) handleGetCVE(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.optionalRequestOrg(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	item, err := s.store.GetCVEForOrg(r.Context(), orgID, id)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": item})
}

func (s *Server) handleVulnStats(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.optionalRequestOrg(w, r)
	if !ok {
		return
	}
	st, err := s.store.VulnStatsForOrg(r.Context(), orgID)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": st})
}

// handleAdminCVESync is the operator view of the CVE pipeline: feed health,
// failure backoff, resumable backfills, catalog coverage, and the loop config.
func (s *Server) handleAdminCVESync(w http.ResponseWriter, r *http.Request) {
	if p := principalFrom(r.Context()); p != nil && p.OrgID != "" {
		writeErr(w, r, http.StatusForbidden, "org_forbidden", "org-bound keys cannot read global CVE sync state", "use an operator key without an org binding")
		return
	}
	ctx := r.Context()
	states, err := s.store.CVESyncStates(ctx)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	backfills, err := s.store.ListBackfillCheckpoints(ctx, 20)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	coverage, err := s.store.CVECoverage(ctx, time.Time{}, time.Time{})
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	interval := s.cfg.CVESyncInterval
	if interval <= 0 {
		interval = 24 * time.Hour
	}
	staleAfter := interval * 2
	if staleAfter < 2*time.Hour {
		staleAfter = 2 * time.Hour
	}
	now := time.Now().UTC()
	status := "disabled"
	if s.cfg.CVESync {
		status = "unknown"
	}
	var nvd *store.CVESyncState
	for i := range states {
		if states[i].Source == "nvd-api" {
			nvd = &states[i]
		}
	}
	if s.cfg.CVESync && nvd != nil {
		anyFailures := false
		for _, state := range states {
			if state.ConsecutiveFailures > 0 {
				anyFailures = true
				break
			}
		}
		switch {
		case anyFailures:
			status = "backoff"
		case nvd.LastSuccessAt == nil:
			status = "unknown"
		case now.Sub(*nvd.LastSuccessAt) > staleAfter:
			status = "stale"
		default:
			status = "healthy"
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"data": map[string]any{
			"status":       status,
			"loop_enabled": s.cfg.CVESync,
			"interval":     interval.String(),
			"overlap_days": s.cfg.CVESyncDays,
			"stale_after":  staleAfter.String(),
			"next_run_at":  nextCVESyncAt(states, interval),
			"sources":      states,
			"backfills":    backfills,
			"coverage":     coverage,
		},
	})
}

func nextCVESyncAt(states []store.CVESyncState, interval time.Duration) *time.Time {
	var next *time.Time
	consider := func(t time.Time) {
		t = t.UTC()
		if next == nil || t.Before(*next) {
			next = &t
		}
	}
	for _, st := range states {
		if st.NextAttemptAt != nil {
			consider(*st.NextAttemptAt)
		}
		if st.LastSuccessAt != nil && interval > 0 {
			consider(st.LastSuccessAt.Add(interval))
		}
	}
	return next
}

func (s *Server) handleImportCVEs(w http.ResponseWriter, r *http.Request) {
	body, err := readBody(w, r, 256<<20)
	if err != nil {
		writeErr(w, r, http.StatusBadRequest, "invalid_request", "body too large or unreadable", "limit is 256 MiB")
		return
	}
	if strings.EqualFold(r.Header.Get("Content-Encoding"), "gzip") || (len(body) > 2 && body[0] == 0x1f && body[1] == 0x8b) {
		zr, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			writeErr(w, r, http.StatusBadRequest, "invalid_gzip", err.Error(), "")
			return
		}
		body, err = io.ReadAll(io.LimitReader(zr, (512<<20)+1))
		_ = zr.Close()
		if err != nil {
			writeErr(w, r, http.StatusBadRequest, "invalid_gzip", err.Error(), "")
			return
		}
		if len(body) > 512<<20 {
			writeErr(w, r, http.StatusBadRequest, "invalid_gzip", "decompressed CVE payload exceeds 512 MiB", "")
			return
		}
	}
	typ := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("type")))
	if typ == "" || typ == "auto" {
		typ = detectCVEFeed(body)
	}
	ctx := r.Context()
	result := map[string]any{"type": typ}
	switch typ {
	case "nvd":
		records, err := cve.ParseNVD(bytes.NewReader(body))
		if err != nil {
			writeErr(w, r, http.StatusBadRequest, "invalid_nvd", err.Error(), "upload NVD 2.0 JSON")
			return
		}
		n, err := s.store.UpsertCVEs(ctx, records)
		if err != nil {
			writeStoreErr(w, r, s.log, err)
			return
		}
		s.store.RecordCVESync(ctx, "nvd-api", n, nil)
		s.store.Audit(ctx, actorFrom(ctx), "cve.import.nvd", "", map[string]any{"imported": n})
		result["imported"] = n
	case "kev":
		entries, err := cve.ParseKEV(bytes.NewReader(body))
		if err != nil {
			writeErr(w, r, http.StatusBadRequest, "invalid_kev", err.Error(), "upload the CISA KEV JSON feed")
			return
		}
		n, err := s.store.ApplyKEV(ctx, entries)
		if err != nil {
			writeStoreErr(w, r, s.log, err)
			return
		}
		s.store.RecordCVESync(ctx, "cisa-kev", n, nil)
		s.store.Audit(ctx, actorFrom(ctx), "cve.import.kev", "", map[string]any{"imported": n})
		result["imported"] = n
	case "epss":
		entries, err := cve.ParseEPSS(bytes.NewReader(body))
		if err != nil {
			writeErr(w, r, http.StatusBadRequest, "invalid_epss", err.Error(), "upload the FIRST EPSS CSV")
			return
		}
		n, err := s.store.ApplyEPSS(ctx, entries)
		if err != nil {
			writeStoreErr(w, r, s.log, err)
			return
		}
		s.store.RecordCVESync(ctx, "first-epss", n, nil)
		s.store.Audit(ctx, actorFrom(ctx), "cve.import.epss", "", map[string]any{"updated": n})
		result["updated"] = n
	default:
		writeErr(w, r, http.StatusBadRequest, "invalid_type", "unknown CVE feed type", "use type=nvd, type=kev, or type=epss")
		return
	}
	if strings.EqualFold(r.URL.Query().Get("rematch"), "true") {
		limit, _ := strconv.Atoi(r.URL.Query().Get("rematch_limit"))
		if limit <= 0 {
			limit = 5000
		}
		n, err := s.store.RematchServices(ctx, limit)
		if err != nil {
			writeStoreErr(w, r, s.log, err)
			return
		}
		result["rematched"] = n
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": result})
}

func detectCVEFeed(body []byte) string {
	head := strings.ToLower(string(body[:min(len(body), 4096)]))
	switch {
	case strings.Contains(head, "\"knownransomwarecampaignuse\"") || strings.Contains(head, "\"cveid\""):
		return "kev"
	case strings.HasPrefix(strings.TrimSpace(head), "cve,epss") || strings.Contains(head, "\n#model_version"):
		return "epss"
	default:
		return "nvd"
	}
}

func (s *Server) handleRematchCVEs(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit == 0 {
		limit = 5000
	}
	n, err := s.store.RematchServices(r.Context(), limit)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	s.store.Audit(r.Context(), actorFrom(r.Context()), "cve.rematch", "", map[string]any{"services": n, "limit": limit})
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"services": n, "limit": limit}})
}
