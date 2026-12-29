package api

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/orbitscale-oss/orbitscale/internal/intel"
	"github.com/orbitscale-oss/orbitscale/internal/store"
)

// IntelSyncer is the admin-triggered sync surface. The API never implements
// fetch logic itself; tests inject a fake.
type IntelSyncer interface {
	SyncSources(ctx context.Context, ids []string, mode string) ([]intel.SyncResult, error)
}

// SetIntelSyncer wires the continuous feed runner.
func (s *Server) SetIntelSyncer(syncer IntelSyncer) { s.intelSyncer = syncer }

type intelPage struct {
	Limit    int   `json:"limit"`
	Offset   int   `json:"offset"`
	Returned int   `json:"returned"`
	Total    int64 `json:"total"`
}

func (s *Server) handleListIntel(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.intelOrg(w, r)
	if !ok {
		return
	}
	filters, err := parseIntelFilters(r)
	if err != nil {
		writeErr(w, r, http.StatusBadRequest, "invalid_request", err.Error(), "see /v1/intel for filter syntax")
		return
	}
	items, total, err := s.store.ListIntel(r.Context(), orgID, filters)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"data": items,
		"page": intelPage{Limit: filters.Limit, Offset: filters.Offset, Returned: len(items), Total: total},
	})
}

func (s *Server) handleGetIntel(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.intelOrg(w, r)
	if !ok {
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if _, err := uuid.Parse(id); err != nil {
		writeErr(w, r, http.StatusBadRequest, "invalid_id", "intel item id must be a UUID", "")
		return
	}
	item, err := s.store.GetIntelItem(r.Context(), orgID, id)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": item})
}

func (s *Server) handleIntelSources(w http.ResponseWriter, r *http.Request) {
	sources, err := s.store.ListSources(r.Context())
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	intel.SortSources(sources)
	writeJSON(w, http.StatusOK, map[string]any{"data": sources})
}

func (s *Server) handleIntelStats(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.intelOrg(w, r)
	if !ok {
		return
	}
	stats, err := s.store.IntelStats(r.Context(), orgID)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": stats})
}

func (s *Server) handleIntelRuns(w http.ResponseWriter, r *http.Request) {
	source := strings.TrimSpace(r.URL.Query().Get("source"))
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	runs, err := s.store.ListIntelSyncRuns(r.Context(), source, limit)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": runs})
}

var validIntelSeverities = map[string]bool{
	"critical": true, "high": true, "medium": true, "low": true, "info": true,
}

func parseIntelFilters(r *http.Request) (intel.Filters, error) {
	q := r.URL.Query()
	filters := intel.Filters{
		CVE:      strings.TrimSpace(q.Get("cve")),
		Severity: strings.ToLower(strings.TrimSpace(q.Get("severity"))),
		Query:    strings.TrimSpace(q.Get("q")),
	}
	for _, raw := range q["source"] {
		for _, source := range strings.Split(raw, ",") {
			source = strings.ToLower(strings.TrimSpace(source))
			if source != "" {
				filters.Sources = append(filters.Sources, source)
			}
		}
	}
	if filters.Severity != "" && !validIntelSeverities[filters.Severity] {
		return filters, errors.New("severity must be critical, high, medium, low, or info")
	}
	if raw := strings.TrimSpace(q.Get("exploit")); raw != "" {
		value, err := strconv.ParseBool(raw)
		if err != nil {
			return filters, errors.New("exploit must be true or false")
		}
		filters.Exploit = &value
	}
	if raw := strings.TrimSpace(q.Get("since")); raw != "" {
		since, err := parseIntelTime(raw)
		if err != nil {
			return filters, errors.New("since must be RFC3339 or YYYY-MM-DD")
		}
		filters.Since = &since
	}
	if raw := strings.TrimSpace(q.Get("merged")); raw != "" {
		value, err := strconv.ParseBool(raw)
		if err != nil {
			return filters, errors.New("merged must be true or false")
		}
		filters.IncludeMerged = value
	}
	filters.Limit, _ = strconv.Atoi(q.Get("limit"))
	if filters.Limit <= 0 {
		filters.Limit = 50
	}
	if filters.Limit > 500 {
		filters.Limit = 500
	}
	filters.Offset, _ = strconv.Atoi(q.Get("offset"))
	if filters.Offset < 0 {
		filters.Offset = 0
	}
	return filters, nil
}

func parseIntelTime(raw string) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		return t.UTC(), nil
	}
	t, err := time.Parse("2006-01-02", raw)
	if err != nil {
		return time.Time{}, err
	}
	return t.UTC(), nil
}

// intelOrg resolves the visibility scope. Browser sessions must belong to an
// org; API keys default to global intel and may request one org when they are
// an unbound admin key.
func (s *Server) intelOrg(w http.ResponseWriter, r *http.Request) (string, bool) {
	p := principalFrom(r.Context())
	if p == nil {
		writeErr(w, r, http.StatusUnauthorized, "unauthorized", "authentication required", "")
		return "", false
	}
	raw := orgReference(r)
	if p.OrgID != "" {
		if raw != "" && raw != p.OrgID {
			writeErr(w, r, http.StatusForbidden, "org_forbidden", "API key is not scoped to this org", "")
			return "", false
		}
		return p.OrgID, true
	}
	if raw == "" {
		return "", true
	}
	if !p.has(store.ScopeAdmin) {
		writeErr(w, r, http.StatusForbidden, "org_forbidden", "API key is not scoped to this org", "")
		return "", false
	}
	if _, err := uuid.Parse(raw); err != nil {
		writeErr(w, r, http.StatusBadRequest, "invalid_org", "org_id must be a UUID", "")
		return "", false
	}
	return raw, true
}

type intelSyncRequest struct {
	Source  string   `json:"source,omitempty"`
	Sources []string `json:"sources,omitempty"`
	Mode    string   `json:"mode,omitempty"`
	Wait    bool     `json:"wait,omitempty"`
}

func (s *Server) handleIntelSync(w http.ResponseWriter, r *http.Request) {
	if s.intelSyncer == nil {
		writeErr(w, r, http.StatusServiceUnavailable, "sync_unavailable", "intel syncer is not configured", "")
		return
	}
	var req intelSyncRequest
	if r.ContentLength != 0 {
		if err := decodeJSON(w, r, &req, 1<<20); err != nil {
			writeErr(w, r, http.StatusBadRequest, "invalid_request", err.Error(), "send {source, mode, wait}")
			return
		}
	}
	q := r.URL.Query()
	if req.Source == "" {
		req.Source = strings.TrimSpace(q.Get("source"))
	}
	if len(req.Sources) == 0 {
		for _, raw := range q["source"] {
			req.Sources = append(req.Sources, strings.Split(raw, ",")...)
		}
	}
	if req.Source != "" {
		req.Sources = append(req.Sources, req.Source)
	}
	if req.Mode == "" {
		req.Mode = strings.TrimSpace(q.Get("mode"))
	}
	if !req.Wait && (q.Get("wait") == "true" || q.Get("wait") == "1") {
		req.Wait = true
	}
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode != "backfill" {
		mode = "incremental"
	}
	ids := []string{}
	for _, id := range req.Sources {
		if id = strings.ToLower(strings.TrimSpace(id)); id != "" {
			ids = append(ids, id)
		}
	}
	s.store.Audit(r.Context(), actorFrom(r.Context()), "intel.sync.trigger", strings.Join(ids, ","), map[string]any{
		"mode": mode, "wait": req.Wait,
	})
	if req.Wait {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
		defer cancel()
		results, err := s.intelSyncer.SyncSources(ctx, ids, mode)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{
				"error": map[string]any{"code": "sync_partial", "message": err.Error()},
				"data":  results,
			})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"data": results})
		return
	}
	bgCtx := context.WithoutCancel(r.Context())
	go func() {
		ctx, cancel := context.WithTimeout(bgCtx, 10*time.Minute)
		defer cancel()
		if _, err := s.intelSyncer.SyncSources(ctx, ids, mode); err != nil {
			s.log.Warn("intel sync triggered by admin failed", "error", err, "sources", ids)
		}
	}()
	writeJSON(w, http.StatusAccepted, map[string]any{
		"data": map[string]any{"queued": true, "sources": ids, "mode": mode},
	})
}

func (s *Server) handleIntelSourceSync(w http.ResponseWriter, r *http.Request) {
	if s.intelSyncer == nil {
		writeErr(w, r, http.StatusServiceUnavailable, "sync_unavailable", "intel syncer is not configured", "")
		return
	}
	id := strings.ToLower(strings.TrimSpace(r.PathValue("id")))
	if id == "" {
		writeErr(w, r, http.StatusBadRequest, "invalid_request", "source id is required", "")
		return
	}
	mode := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("mode")))
	if mode != "backfill" {
		mode = "incremental"
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	results, err := s.intelSyncer.SyncSources(ctx, []string{id}, mode)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"error": map[string]any{"code": "sync_failed", "message": err.Error()},
			"data":  results,
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": results})
}

type createIntelSourceRequest struct {
	ID                 string `json:"id"`
	Name               string `json:"name"`
	Kind               string `json:"kind"`
	Category           string `json:"category,omitempty"`
	URL                string `json:"url"`
	Homepage           string `json:"homepage,omitempty"`
	Description        string `json:"description,omitempty"`
	License            string `json:"license,omitempty"`
	Enabled            *bool  `json:"enabled,omitempty"`
	MinIntervalSeconds int    `json:"min_interval_seconds,omitempty"`
}

func (s *Server) handleCreateIntelSource(w http.ResponseWriter, r *http.Request) {
	var req createIntelSourceRequest
	if err := decodeJSON(w, r, &req, 1<<20); err != nil {
		writeErr(w, r, http.StatusBadRequest, "invalid_request", err.Error(), "send {id,name,kind,url}")
		return
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	def := intel.SourceDef{
		ID: req.ID, Name: req.Name, Kind: req.Kind, Category: req.Category, URL: req.URL,
		Homepage: req.Homepage, Description: req.Description, License: req.License,
		Enabled: enabled, MinIntervalSeconds: req.MinIntervalSeconds,
	}
	source, err := s.store.CreateIntelSource(r.Context(), def)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "duplicate") || strings.Contains(strings.ToLower(err.Error()), "unique") {
			writeErr(w, r, http.StatusConflict, "source_exists", "intel source already exists", "")
			return
		}
		if strings.Contains(strings.ToLower(err.Error()), "slug") || strings.Contains(strings.ToLower(err.Error()), "kind") ||
			strings.Contains(strings.ToLower(err.Error()), "required") || strings.Contains(strings.ToLower(err.Error()), "supported") {
			writeErr(w, r, http.StatusBadRequest, "invalid_source", err.Error(), "")
			return
		}
		writeStoreErr(w, r, s.log, err)
		return
	}
	s.store.Audit(r.Context(), actorFrom(r.Context()), "intel.source.create", source.ID, map[string]any{
		"kind": source.Kind, "url": source.URL,
	})
	writeJSON(w, http.StatusCreated, map[string]any{"data": source})
}
