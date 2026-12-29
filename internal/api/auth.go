package api

import (
	"context"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"github.com/orbitscale-oss/orbitscale/internal/store"
)

type principal struct {
	KeyID        string
	Name         string
	OrgID        string
	RateLimit    int
	Scopes       map[string]bool
	AllowedCIDRs []string
}

func (p *principal) has(scope string) bool {
	if p == nil {
		return false
	}
	return p.Scopes[store.ScopeAdmin] || p.Scopes[scope]
}

type principalCtxKey struct{}

func withPrincipal(ctx context.Context, p *principal) context.Context {
	return context.WithValue(ctx, principalCtxKey{}, p)
}

func principalFrom(ctx context.Context) *principal {
	p, _ := ctx.Value(principalCtxKey{}).(*principal)
	return p
}

func actorFrom(ctx context.Context) string {
	if id := identityFrom(ctx); id != nil {
		if label := id.label(); label != "" {
			return label
		}
	}
	if p := principalFrom(ctx); p != nil {
		if p.Name != "" {
			return p.Name
		}
		return p.KeyID
	}
	return ""
}

type limiterEntry struct {
	limiter  *rate.Limiter
	lastSeen time.Time
}

var (
	limiterMu        sync.Mutex
	limiters         = map[string]*limiterEntry{}
	lastLimiterSweep time.Time
)

func limiterFor(keyID string, perMinute int) *rate.Limiter {
	if perMinute <= 0 {
		perMinute = 600
	}
	now := time.Now()
	limiterMu.Lock()
	defer limiterMu.Unlock()
	if len(limiters) > 4096 && now.Sub(lastLimiterSweep) > time.Minute {
		lastLimiterSweep = now
		for k, e := range limiters {
			if now.Sub(e.lastSeen) > 10*time.Minute {
				delete(limiters, k)
			}
		}
	}
	if len(limiters) >= 50000 {
		for k, e := range limiters {
			if now.Sub(e.lastSeen) > 10*time.Minute {
				delete(limiters, k)
			}
		}
		if len(limiters) >= 50000 {
			limiters = map[string]*limiterEntry{}
		}
	}
	if e, ok := limiters[keyID]; ok {
		e.lastSeen = now
		return e.limiter
	}
	interval := time.Minute / time.Duration(perMinute)
	if interval <= 0 {
		interval = time.Millisecond
	}
	l := rate.NewLimiter(rate.Every(interval), max(5, perMinute/6))
	limiters[keyID] = &limiterEntry{limiter: l, lastSeen: now}
	return l
}

func allowedForKey(rec *store.KeyRecord, remote string) bool {
	if len(rec.AllowedCIDRs) == 0 {
		return true
	}
	addr, err := netip.ParseAddr(remote)
	if err != nil {
		return false
	}
	for _, raw := range rec.AllowedCIDRs {
		// Stored as cidr[]::text[], e.g. "10.0.0.0/8".
		if p, err := netip.ParsePrefix(strings.TrimSpace(raw)); err == nil && p.Contains(addr.Unmap()) {
			return true
		}
	}
	return false
}

// auth wraps a handler with API-key authentication, optional scope checking,
// CIDR allow-listing, and a per-key token bucket.
func (s *Server) auth(scope string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if inner, ok := r.Context().Value(mcpInnerKey{}).(*principal); ok && inner != nil {
			if scope != "" && !inner.has(scope) {
				writeErr(w, r, http.StatusForbidden, "forbidden", "API key lacks the "+scope+" scope", "create a key with the required scope")
				return
			}
			if !limiterFor(inner.KeyID, inner.RateLimit).Allow() {
				writeErr(w, r, http.StatusTooManyRequests, "rate_limited", "request rate exceeded", "slow down or raise the key's rate_limit")
				return
			}
			if inner.OrgID != "" && !limiterFor("org:"+inner.OrgID, s.cfg.RateLimitPerOrg).Allow() {
				writeErr(w, r, http.StatusTooManyRequests, "rate_limited", "organization request rate exceeded", "slow down or raise ORBITSCALE_ORG_RATE_LIMIT")
				return
			}
			ctx := withPrincipal(r.Context(), inner)
			next.ServeHTTP(w, r.WithContext(ctx))
			return
		}
		rec, p, err := s.authenticateAPIKey(r, scope)
		if err != nil {
			s.writeIdentityError(w, r, err)
			return
		}
		release, ok := s.acquirePrincipalLimits(w, r, p)
		if !ok {
			return
		}
		defer release()
		id := &identity{method: "api_key", key: rec, principal: p}
		ctx := withPrincipal(r.Context(), p)
		ctx = withIdentity(ctx, id)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

type authError struct {
	status  int
	code    string
	message string
	hint    string
}

func (e *authError) Error() string { return e.message }

func (s *Server) authenticateAPIKey(r *http.Request, scope string) (*store.KeyRecord, *principal, error) {
	key := bearerToken(r)
	if key == "" {
		return nil, nil, &authError{status: http.StatusUnauthorized, code: "unauthorized",
			message: "missing API key", hint: "send Authorization: Bearer <key>"}
	}
	rec, err := s.store.LookupKey(r.Context(), key)
	if err != nil {
		return nil, nil, &authError{status: http.StatusUnauthorized, code: "unauthorized",
			message: "invalid or revoked API key", hint: ""}
	}
	if !allowedForKey(rec, s.clientIP(r)) {
		return nil, nil, &authError{status: http.StatusForbidden, code: "forbidden",
			message: "API key is not allowed from this address", hint: ""}
	}
	p := &principal{KeyID: rec.ID, Name: rec.Name, OrgID: rec.OrgID, RateLimit: rec.RateLimit, Scopes: map[string]bool{}, AllowedCIDRs: rec.AllowedCIDRs}
	for _, sc := range rec.Scopes {
		p.Scopes[sc] = true
	}
	if scope != "" && !p.has(scope) {
		return nil, nil, &authError{status: http.StatusForbidden, code: "forbidden",
			message: "API key lacks the " + scope + " scope", hint: "create a key with the required scope"}
	}
	if !limiterFor(rec.ID, rec.RateLimit).Allow() {
		return nil, nil, &authError{status: http.StatusTooManyRequests, code: "rate_limited",
			message: "request rate exceeded", hint: "slow down or raise the key's rate_limit"}
	}
	if rec.OrgID != "" {
		if !limiterFor("org:"+rec.OrgID, s.cfg.RateLimitPerOrg).Allow() {
			return nil, nil, &authError{status: http.StatusTooManyRequests, code: "rate_limited",
				message: "organization request rate exceeded", hint: "slow down or raise ORBITSCALE_ORG_RATE_LIMIT"}
		}
	}
	return rec, p, nil
}

// authSession is retained as a name for API-key authenticated routes.
func (s *Server) authSession(scope string, next http.Handler) http.Handler {
	return s.auth(scope, next)
}

// requireGlobalAdmin restricts instance-wide operator routes to keys without
// an org binding while keeping unbound keys working.
func (s *Server) requireGlobalAdmin(scope string, next http.Handler) http.Handler {
	return s.auth(scope, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if p := principalFrom(r.Context()); p != nil && p.OrgID != "" {
			writeErr(w, r, http.StatusForbidden, "org_forbidden", "org-bound keys cannot access global operator routes", "use an operator key without an org binding")
			return
		}
		next.ServeHTTP(w, r)
	}))
}
