package api

import (
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// parseTrustedProxies converts configured CIDRs or single addresses into
// prefixes. Invalid entries are ignored; startup logging happens in New.
func parseTrustedProxies(values []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(values))
	for _, raw := range values {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if prefix, err := netip.ParsePrefix(raw); err == nil {
			out = append(out, prefix.Masked())
			continue
		}
		if ip, err := netip.ParseAddr(raw); err == nil {
			ip = ip.Unmap()
			out = append(out, netip.PrefixFrom(ip, ip.BitLen()))
		}
	}
	return out
}

func isTrustedProxy(remote netip.Addr, trusted []netip.Prefix) bool {
	for _, prefix := range trusted {
		if prefix.Contains(remote) {
			return true
		}
	}
	return false
}

// clientIP returns the address used for CIDR allow-lists and rate limits. It
// only honors forwarding headers when the direct peer is a configured trusted
// proxy, then walks X-Forwarded-For from right to left so a client cannot
// spoof an allowed address by prepending entries.
func (s *Server) clientIP(r *http.Request) string {
	remote := r.RemoteAddr
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		remote = host
	}
	remoteAddr, err := netip.ParseAddr(remote)
	if err != nil {
		return remote
	}
	remoteAddr = remoteAddr.Unmap()
	if !s.cfg.TrustProxy || len(s.trustedProxies) == 0 || !isTrustedProxy(remoteAddr, s.trustedProxies) {
		return remoteAddr.String()
	}
	chain := make([]string, 0, 4)
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		for _, item := range strings.Split(xff, ",") {
			if item = strings.TrimSpace(item); item != "" {
				chain = append(chain, item)
			}
		}
	}
	if real := strings.TrimSpace(r.Header.Get("X-Real-IP")); real != "" && len(chain) == 0 {
		chain = append(chain, real)
	}
	chain = append(chain, remoteAddr.String())
	for i := len(chain) - 1; i >= 0; i-- {
		addr, err := netip.ParseAddr(chain[i])
		if err != nil {
			continue
		}
		addr = addr.Unmap()
		if i == len(chain)-1 || isTrustedProxy(addr, s.trustedProxies) {
			// The immediate peer is trusted; continue left to find the
			// first hop that is not a trusted proxy.
			continue
		}
		return addr.String()
	}
	// Every hop was trusted (or unparseable). Return the leftmost parseable
	// address for observability.
	for _, item := range chain {
		if addr, err := netip.ParseAddr(item); err == nil {
			return addr.Unmap().String()
		}
	}
	return remoteAddr.String()
}

func (s *Server) requestIsHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	if !s.cfg.TrustProxy || len(s.trustedProxies) == 0 {
		return false
	}
	remote := r.RemoteAddr
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		remote = host
	}
	addr, err := netip.ParseAddr(remote)
	if err != nil || !isTrustedProxy(addr.Unmap(), s.trustedProxies) {
		return false
	}
	proto, _, _ := strings.Cut(r.Header.Get("X-Forwarded-Proto"), ",")
	proto = strings.ToLower(strings.TrimSpace(proto))
	return proto == "https"
}

// securityHeaders sets conservative defaults for every response, including
// errors and the embedded UI. The CSP allows the UI's bundled assets and the
// inline styles used by auth/report HTML but no inline or third-party scripts.
func (s *Server) securityHeaders(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Security-Policy",
		"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "+
			"img-src 'self' data:; font-src 'self' data:; connect-src 'self'; "+
			"frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
	if s.cfg.HSTS || s.requestIsHTTPS(r) || strings.EqualFold(s.cfg.Env, "production") {
		h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
	}
}

// corsOrigin returns the allowed origin and whether credentials may be sent.
func (s *Server) corsOrigin(r *http.Request) (string, bool) {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return "", false
	}
	for _, allowed := range s.cfg.CORSAllowedOrigins {
		if allowed == "*" {
			return "*", false
		}
		if strings.EqualFold(strings.TrimSpace(allowed), origin) {
			return origin, true
		}
	}
	return "", false
}

func (s *Server) corsPreflight(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodOptions || r.Header.Get("Access-Control-Request-Method") == "" {
		return false
	}
	origin, credentials := s.corsOrigin(r)
	if origin == "" {
		w.Header().Set("Vary", "Origin")
		writeErr(w, r, http.StatusForbidden, "cors_denied", "origin is not allowed", "add it to ORBITSCALE_CORS_ALLOWED_ORIGINS")
		return true
	}
	h := w.Header()
	h.Set("Access-Control-Allow-Origin", origin)
	h.Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
	h.Set("Access-Control-Allow-Headers", "Authorization, Content-Type, X-API-Key, X-Orbitscale-Org, Traceparent")
	h.Set("Access-Control-Max-Age", "600")
	h.Set("Vary", "Origin, Access-Control-Request-Method, Access-Control-Request-Headers")
	if credentials {
		h.Set("Access-Control-Allow-Credentials", "true")
	}
	w.WriteHeader(http.StatusNoContent)
	return true
}

func (s *Server) applyCORS(w http.ResponseWriter, r *http.Request) {
	origin, credentials := s.corsOrigin(r)
	if origin == "" {
		return
	}
	h := w.Header()
	h.Set("Access-Control-Allow-Origin", origin)
	h.Set("Vary", "Origin")
	if credentials {
		h.Set("Access-Control-Allow-Credentials", "true")
	}
}
