package api

import (
	"net/http"
	"regexp"
	"strconv"
	"strings"
)

type waitlistJoinRequest struct {
	Email  string `json:"email"`
	Source string `json:"source,omitempty"`
}

var waitlistEmailPattern = regexp.MustCompile(`^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$`)

func normalizeWaitlistSource(v string) string {
	v = strings.ToLower(strings.TrimSpace(v))
	var b strings.Builder
	for _, r := range v {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
			if b.Len() >= 32 {
				break
			}
		}
	}
	if b.Len() == 0 {
		return "landing"
	}
	return b.String()
}

// handleWaitlistJoin is the public landing-page waitlist endpoint.
func (s *Server) handleWaitlistJoin(w http.ResponseWriter, r *http.Request) {
	if !limiterFor("waitlist-ip:"+s.clientIP(r), 20).Allow() {
		w.Header().Set("Retry-After", "60")
		writeErr(w, r, http.StatusTooManyRequests, "rate_limited", "too many waitlist requests", "wait a minute and try again")
		return
	}
	var req waitlistJoinRequest
	if err := decodeJSON(w, r, &req, 1<<20); err != nil {
		writeDecodeErr(w, r, err)
		return
	}
	email := strings.ToLower(strings.TrimSpace(req.Email))
	if len(email) == 0 || len(email) > 254 || !waitlistEmailPattern.MatchString(email) {
		writeErr(w, r, http.StatusBadRequest, "invalid_email", "enter a valid email address", "")
		return
	}
	source := normalizeWaitlistSource(req.Source)
	signup, created, err := s.store.AddWaitlistSignup(r.Context(), email, source)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	s.store.Audit(r.Context(), "anonymous", "waitlist.join", email, map[string]any{
		"source": source, "created": created, "request_ip": s.clientIP(r),
	})
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	writeJSON(w, status, map[string]any{"data": map[string]any{
		"email": signup.Email, "status": "joined", "created": created,
	}})
}

// handleListWaitlist is the authenticated admin view of captured emails.
func (s *Server) handleListWaitlist(w http.ResponseWriter, r *http.Request) {
	limit := 200
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			limit = n
		}
	}
	signups, total, err := s.store.ListWaitlistSignups(r.Context(), limit)
	if err != nil {
		writeStoreErr(w, r, s.log, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{
		"signups": signups, "total": total,
	}})
}
