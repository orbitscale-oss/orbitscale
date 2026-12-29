package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"github.com/orbitscale-oss/orbitscale/internal/ingest"
	"github.com/orbitscale-oss/orbitscale/internal/model"
	"github.com/orbitscale-oss/orbitscale/internal/query"
	"github.com/orbitscale-oss/orbitscale/internal/store"
)

type searchPage struct {
	Limit      int    `json:"limit"`
	Returned   int    `json:"returned"`
	Total      int64  `json:"total"`
	NextCursor string `json:"next_cursor,omitempty"`
}

type searchQueryMeta struct {
	Query  string `json:"query"`
	TookMS int64  `json:"took_ms"`
}

type searchResponse struct {
	Data  []model.Host    `json:"data"`
	Page  searchPage      `json:"page"`
	Query searchQueryMeta `json:"query"`
	Hints []string        `json:"hints,omitempty"`
}

type searchRequest struct {
	Query  string `json:"query,omitempty"`
	Q      string `json:"q,omitempty"`
	Limit  int    `json:"limit,omitempty"`
	Cursor string `json:"cursor,omitempty"`
	Sort   string `json:"sort,omitempty"`
	Order  string `json:"order,omitempty"`
	Detail string `json:"detail,omitempty"`
}

func (s *Server) handleSearchGet(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	req := searchRequest{
		Query:  q.Get("q"),
		Limit:  limit,
		Cursor: q.Get("cursor"),
		Sort:   q.Get("sort"),
		Order:  q.Get("order"),
		Detail: q.Get("detail"),
	}
	if req.Query == "" {
		req.Query = q.Get("query")
	}
	s.runSearch(w, r, req)
}

func (s *Server) handleSearch(w http.ResponseWriter, r *http.Request) {
	var req searchRequest
	if err := decodeJSON(w, r, &req, 1<<20); err != nil {
		writeDecodeErr(w, r, err)
		return
	}
	if req.Query == "" {
		req.Query = req.Q
	}
	s.runSearch(w, r, req)
}

func (s *Server) runSearch(w http.ResponseWriter, r *http.Request, req searchRequest) {
	orgID, ok := s.optionalRequestOrg(w, r)
	if !ok {
		return
	}
	detail := req.Detail
	if detail == "" {
		detail = "summary"
	}
	if req.Limit <= 0 {
		req.Limit = 50
	}
	if req.Limit > 1000 {
		req.Limit = 1000
	}
	if max := s.cfg.QueryMaxLength; max > 0 && len(req.Query) > max {
		writeErr(w, r, http.StatusBadRequest, "query_too_long",
			"query exceeds the configured length limit", "shorten the query or split it into multiple requests")
		return
	}
	cost, err := query.Cost(req.Query)
	if err != nil {
		writeQueryErr(w, r, err)
		return
	}
	// Page size contributes a small amount of cost because full detail pages
	// hydrate services for every returned host.
	cost += req.Limit / 200
	if max := s.cfg.QueryMaxCost; max > 0 && cost > max {
		writeErr(w, r, http.StatusBadRequest, "query_too_expensive",
			"query is too expensive to evaluate", "remove OR/NOT branches or narrow the time range")
		return
	}
	ctx := r.Context()
	cancel := func() {}
	if s.cfg.QueryTimeout > 0 {
		ctx, cancel = context.WithTimeout(ctx, s.cfg.QueryTimeout)
	}
	defer cancel()
	res, err := s.store.SearchHosts(ctx, store.SearchOptions{
		OrgID: orgID, Query: req.Query, Limit: req.Limit, Cursor: req.Cursor,
		Sort: req.Sort, Order: req.Order, Detail: detail,
	})
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			writeErr(w, r, http.StatusGatewayTimeout, "query_timeout",
				"query exceeded the time budget", "narrow the query and retry")
			return
		}
		if _, ok := errors.AsType[*store.InvalidSearchError](err); ok {
			writeErr(w, r, http.StatusBadRequest, "invalid_request", err.Error(), "see /v1/schema for valid sort, order, and detail values")
			return
		}
		writeStoreErr(w, r, s.log, err)
		return
	}
	var hints []string
	if len(res.Hosts) == 0 {
		hints = append(hints, "No hosts matched. Try removing a filter, widening last_seen, or call /v1/schema.")
	}
	if res.ServicePredicate {
		hints = append(hints, "Positive service filters must match one open service per host. Use /v1/hosts/{ip} for every service on a host.")
	}
	if res.NextCursor != "" {
		hints = append(hints, "Pass page.next_cursor as cursor to fetch the next page.")
	}
	writeJSON(w, http.StatusOK, searchResponse{
		Data:  res.Hosts,
		Page:  searchPage{Limit: req.Limit, Returned: len(res.Hosts), Total: res.Total, NextCursor: res.NextCursor},
		Query: searchQueryMeta{Query: res.Query, TookMS: res.TookMS},
		Hints: hints,
	})
}

func (s *Server) handleHost(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.optionalRequestOrg(w, r)
	if !ok {
		return
	}
	ip := r.PathValue("ip")
	if ip == "" {
		writeErr(w, r, http.StatusBadRequest, "invalid_request", "missing IP", "")
		return
	}
	if _, err := netip.ParseAddr(ip); err != nil {
		writeErr(w, r, http.StatusBadRequest, "invalid_ip", "invalid IP address", "use an IPv4 or IPv6 address")
		return
	}
	h, err := s.store.GetHostForOrg(r.Context(), orgID, ip)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": h})
}

func (s *Server) handleFacets(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.optionalRequestOrg(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	field := q.Get("field")
	if field == "" {
		writeErr(w, r, http.StatusBadRequest, "invalid_request", "field is required", "for example /v1/facets?field=port")
		return
	}
	if f := query.Lookup(field); f == nil || f.Kind == query.KindHas {
		writeErr(w, r, http.StatusBadRequest, "invalid_field", "field is not facetable", "try port, product, protocol, http.server, tls.issuer_cn, country, asn, org, tag, or os")
		return
	}
	limit, _ := strconv.Atoi(q.Get("limit"))
	if max := s.cfg.QueryMaxLength; max > 0 && len(q.Get("q")) > max {
		writeErr(w, r, http.StatusBadRequest, "query_too_long", "query exceeds the configured length limit", "shorten the query")
		return
	}
	if cost, err := query.Cost(q.Get("q")); err != nil {
		writeQueryErr(w, r, err)
		return
	} else if max := s.cfg.QueryMaxCost; max > 0 && cost > max {
		writeErr(w, r, http.StatusBadRequest, "query_too_expensive", "query is too expensive to evaluate", "narrow the query")
		return
	}
	ctx := r.Context()
	cancel := func() {}
	if s.cfg.QueryTimeout > 0 {
		ctx, cancel = context.WithTimeout(ctx, s.cfg.QueryTimeout)
	}
	defer cancel()
	res, err := s.store.Facets(ctx, store.FacetOptions{OrgID: orgID, Query: q.Get("q"), Field: field, Limit: limit})
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			writeErr(w, r, http.StatusGatewayTimeout, "query_timeout", "query exceeded the time budget", "narrow the query and retry")
			return
		}
		writeStoreErr(w, r, s.log, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"data":  res,
		"query": searchQueryMeta{Query: q.Get("q")},
	})
}

func (s *Server) handleStats(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.optionalRequestOrg(w, r)
	if !ok {
		return
	}
	st, err := s.store.StatsForOrg(r.Context(), orgID)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": st})
}

func (s *Server) handleChanges(w http.ResponseWriter, r *http.Request) {
	orgID, ok := s.optionalRequestOrg(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	since, _ := strconv.ParseInt(q.Get("since_id"), 10, 64)
	limit, _ := strconv.Atoi(q.Get("limit"))
	changes, err := s.store.ListChangesForOrg(r.Context(), orgID, since, limit)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	var next int64 = since
	if len(changes) > 0 {
		next = changes[len(changes)-1].ID
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": changes, "next_since_id": next})
}

func readBody(w http.ResponseWriter, r *http.Request, maxBytes int64) ([]byte, error) {
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	return io.ReadAll(r.Body)
}
func (s *Server) handleIngestHosts(w http.ResponseWriter, r *http.Request) {
	body, err := readBody(w, r, 64<<20)
	if err != nil {
		writeBodyReadErr(w, r, err, 64<<20)
		return
	}
	var hosts []model.Host
	source := "api"
	trimmed := strings.TrimSpace(string(body))
	if strings.HasPrefix(trimmed, "[") {
		if err := json.Unmarshal(body, &hosts); err != nil {
			writeErr(w, r, http.StatusBadRequest, "invalid_request", "invalid host array: "+err.Error(), "")
			return
		}
	} else {
		var req struct {
			Hosts  []model.Host `json:"hosts"`
			Source string       `json:"source,omitempty"`
		}
		if err := json.Unmarshal(body, &req); err != nil {
			writeErr(w, r, http.StatusBadRequest, "invalid_request", "invalid body: "+err.Error(), "")
			return
		}
		hosts = req.Hosts
		if req.Source != "" {
			source = req.Source
		}
	}
	if len(hosts) == 0 {
		writeErr(w, r, http.StatusBadRequest, "invalid_request", "no hosts in request", "")
		return
	}
	if len(hosts) > 10000 {
		writeErr(w, r, http.StatusRequestEntityTooLarge, "too_many_hosts", "at most 10000 hosts per request", "split the batch")
		return
	}
	hs, ss, err := s.store.UpsertResults(r.Context(), "", hosts, source)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	s.store.Audit(r.Context(), actorFrom(r.Context()), "ingest.hosts", "", map[string]any{"hosts": hs, "services": ss, "source": source})
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"hosts": hs, "services": ss, "source": source}})
}

func (s *Server) handleIngestNmap(w http.ResponseWriter, r *http.Request) {
	body, err := readBody(w, r, 128<<20)
	if err != nil {
		writeBodyReadErr(w, r, err, 128<<20)
		return
	}
	hosts, err := ingest.Nmap(strings.NewReader(string(body)), "nmap")
	if err != nil {
		writeErr(w, r, http.StatusBadRequest, "invalid_nmap", err.Error(), "expected Nmap/Masscan -oX XML")
		return
	}
	hs, ss, err := s.store.UpsertResults(r.Context(), "", hosts, "nmap")
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	s.store.Audit(r.Context(), actorFrom(r.Context()), "ingest.nmap", "", map[string]any{"hosts": hs, "services": ss})
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"hosts": hs, "services": ss, "source": "nmap"}})
}

func (s *Server) handleIngestJSONL(w http.ResponseWriter, r *http.Request) {
	body, err := readBody(w, r, 128<<20)
	if err != nil {
		writeBodyReadErr(w, r, err, 128<<20)
		return
	}
	hosts, err := ingest.JSONL(strings.NewReader(string(body)), "jsonl")
	if err != nil {
		writeErr(w, r, http.StatusBadRequest, "invalid_jsonl", err.Error(), "one host JSON object per line")
		return
	}
	hs, ss, err := s.store.UpsertResults(r.Context(), "", hosts, "jsonl")
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	s.store.Audit(r.Context(), actorFrom(r.Context()), "ingest.jsonl", "", map[string]any{"hosts": hs, "services": ss})
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"hosts": hs, "services": ss, "source": "jsonl"}})
}
