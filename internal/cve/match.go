package cve

import (
	"strings"

	"github.com/orbitscale-oss/orbitscale/internal/model"
)

// Match reports whether a service matches one affected rule, the confidence,
// and the match source.
func Match(s model.Service, a Affected) (bool, int, string) {
	if !a.Vulnerable || strings.TrimSpace(a.Product) == "" {
		return false, 0, ""
	}
	for _, c := range Candidates(s) {
		if !vendorMatches(a.Vendor, c.Vendor) || !productMatches(a.Product, c.Product) {
			continue
		}
		if !VersionInRange(c.Version, a) {
			continue
		}
		confidence := c.Confidence
		if c.Version == "" {
			confidence -= 25
		}
		if a.Version != "" || a.VersionStartIncluding != "" || a.VersionStartExcluding != "" ||
			a.VersionEndIncluding != "" || a.VersionEndExcluding != "" {
			confidence += 5
		}
		if confidence > 98 {
			confidence = 98
		}
		if confidence < 20 {
			confidence = 20
		}
		return true, confidence, c.Source
	}
	return false, 0, ""
}

func vendorMatches(rule, candidate string) bool {
	rule = normName(rule)
	candidate = normName(candidate)
	if rule == "" || rule == "*" || rule == "any" {
		return true
	}
	if candidate == "" {
		return false
	}
	return rule == candidate
}

func productMatches(rule, candidate string) bool {
	rule = normName(rule)
	candidate = normName(candidate)
	if rule == "" || candidate == "" {
		return false
	}
	if rule == "*" || rule == "any" {
		return true
	}
	return rule == candidate
}

// MatchesAny returns the best match for a service against a set of rows.
func MatchesAny(s model.Service, rows []Affected) (bool, int, string) {
	bestOK, bestConf, bestBy := false, 0, ""
	for _, a := range rows {
		ok, conf, by := Match(s, a)
		if ok && conf > bestConf {
			bestOK, bestConf, bestBy = true, conf, by
		}
	}
	return bestOK, bestConf, bestBy
}

// MatchCandidate reports whether one precomputed candidate matches an affected
// rule. Store uses this to avoid recomputing candidates per rule.
func MatchCandidate(c Candidate, a Affected) (bool, int) {
	if !a.Vulnerable || strings.TrimSpace(a.Product) == "" {
		return false, 0
	}
	if !vendorMatches(a.Vendor, c.Vendor) || !productMatches(a.Product, c.Product) {
		return false, 0
	}
	if !VersionInRange(c.Version, a) {
		return false, 0
	}
	confidence := c.Confidence
	if c.Version == "" {
		confidence -= 25
	}
	if a.Version != "" || a.VersionStartIncluding != "" || a.VersionStartExcluding != "" ||
		a.VersionEndIncluding != "" || a.VersionEndExcluding != "" {
		confidence += 5
	}
	if confidence > 98 {
		confidence = 98
	}
	if confidence < 20 {
		confidence = 20
	}
	return true, confidence
}
