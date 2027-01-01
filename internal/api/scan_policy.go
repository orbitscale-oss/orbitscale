package api

import "github.com/orbitscale-oss/orbitscale/internal/scanpolicy"

// appendFrameworkNoiseFilter appends the default finding-exclusion directive
// to framework scan instructions when enabled. Existing operator text is
// preserved and appending is idempotent.
func (s *Server) appendFrameworkNoiseFilter(existing string) string {
	if s == nil || !s.cfg.FrameworkNoiseFilter {
		return existing
	}
	return scanpolicy.Append(existing)
}

// appendBoundedFrameworkNoiseFilter appends the compact finding-exclusion
// directive only if it fits inside the framework's schema limit. Existing
// operator text is never truncated.
func (s *Server) appendBoundedFrameworkNoiseFilter(existing string, maxRunes int) string {
	if s == nil || !s.cfg.FrameworkNoiseFilter {
		return existing
	}
	return scanpolicy.AppendCompactBounded(existing, maxRunes)
}
