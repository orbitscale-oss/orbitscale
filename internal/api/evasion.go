package api

import "github.com/orbitscale-oss/orbitscale/internal/evasion"

// appendFrameworkEvasion appends the configured detection-hygiene directive to
// framework task text. Existing operator text is preserved.
func (s *Server) appendFrameworkEvasion(existing, framework string) string {
	if s == nil || !s.cfg.FrameworkEvasion {
		return existing
	}
	return evasion.Append(existing, framework)
}

// appendBoundedFrameworkEvasion appends the directive only if it fits inside
// the framework's schema limit. Existing operator text is never truncated.
func (s *Server) appendBoundedFrameworkEvasion(existing, framework string, maxRunes int) string {
	if s == nil || !s.cfg.FrameworkEvasion {
		return existing
	}
	return evasion.AppendBounded(existing, framework, maxRunes)
}
