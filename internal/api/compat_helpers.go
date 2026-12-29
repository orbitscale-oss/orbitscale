package api

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/orbitscale-oss/orbitscale/internal/store"
)

func pageParams(r *http.Request, def, maxLimit int) (int, int) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 {
		limit = def
	}
	if limit > maxLimit {
		limit = maxLimit
	}
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	if offset < 0 {
		offset = 0
	}
	return limit, offset
}

func firstText(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func (s *Server) resolveScope(r *http.Request, orgID, scopeID, domain string) (*store.CheckupScope, error) {
	if strings.TrimSpace(scopeID) != "" {
		return s.store.GetCheckupScope(r.Context(), orgID, scopeID)
	}
	domain = strings.TrimSpace(domain)
	if domain == "" {
		return nil, errors.New("scope_id or domain is required")
	}
	return s.store.GetCheckupScopeByDomain(r.Context(), orgID, domain)
}
