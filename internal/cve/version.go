package cve

import (
	"regexp"
	"strconv"
	"strings"
)

var versionPatchRE = regexp.MustCompile(`(?i)(?:p|pl|patch|build|rev|r)(\d+)`)

type versionToken struct {
	num bool
	n   int64
	s   string
}

// CompareVersions compares two loosely-structured software versions. It is
// intentionally pragmatic: dotted numerics, SSH-style 9.6p1 patches, and
// prerelease suffixes are the cases that matter for CVE ranges.
func CompareVersions(a, b string) int {
	ta := tokenizeVersion(a)
	tb := tokenizeVersion(b)
	n := max(len(ta), len(tb))
	for i := range n {
		if i >= len(ta) {
			if i >= len(tb) {
				return 0
			}
			if tb[i].num && tb[i].n == 0 {
				continue
			}
			if !tb[i].num {
				// release is greater than a prerelease suffix
				return 1
			}
			return -1
		}
		if i >= len(tb) {
			if ta[i].num && ta[i].n == 0 {
				continue
			}
			if !ta[i].num {
				return -1
			}
			return 1
		}
		x, y := ta[i], tb[i]
		switch {
		case x.num && y.num:
			if x.n < y.n {
				return -1
			}
			if x.n > y.n {
				return 1
			}
		case x.num && !y.num:
			return 1
		case !x.num && y.num:
			return -1
		default:
			if x.s < y.s {
				return -1
			}
			if x.s > y.s {
				return 1
			}
		}
	}
	return 0
}

func tokenizeVersion(v string) []versionToken {
	v = strings.TrimSpace(strings.ToLower(v))
	v = strings.TrimPrefix(v, "v")
	// Treat OpenSSH/OpenSSL style pN as a numeric patch component.
	v = versionPatchRE.ReplaceAllString(v, ".$1")
	repl := strings.NewReplacer("_", ".", "-", ".", "+", ".", "~", ".", " ", ".")
	v = repl.Replace(v)
	var out []versionToken
	for i := 0; i < len(v); {
		c := v[i]
		if c == '.' {
			i++
			continue
		}
		if c >= '0' && c <= '9' {
			j := i
			for j < len(v) && v[j] >= '0' && v[j] <= '9' {
				j++
			}
			n, _ := strconv.ParseInt(v[i:j], 10, 64)
			out = append(out, versionToken{num: true, n: n})
			i = j
			continue
		}
		j := i
		for j < len(v) && !(v[j] >= '0' && v[j] <= '9') && v[j] != '.' && v[j] != '_' && v[j] != '-' && v[j] != '+' && v[j] != '~' && v[j] != ' ' {
			j++
		}
		if j == i {
			i++
			continue
		}
		out = append(out, versionToken{s: v[i:j]})
		i = j
	}
	return out
}

// VersionInRange reports whether a service version is covered by an affected
// rule. An empty service version can only match a rule with no constraints.
func VersionInRange(version string, a Affected) bool {
	version = strings.TrimSpace(version)
	hasRanges := a.VersionStartIncluding != "" || a.VersionStartExcluding != "" ||
		a.VersionEndIncluding != "" || a.VersionEndExcluding != ""
	if a.Version != "" && a.Version != "*" && a.Version != "-" {
		if version == "" {
			return false
		}
		return cpeVersionMatch(version, a.Version)
	}
	if version == "" {
		return !hasRanges
	}
	if a.VersionStartIncluding != "" && CompareVersions(version, a.VersionStartIncluding) < 0 {
		return false
	}
	if a.VersionStartExcluding != "" && CompareVersions(version, a.VersionStartExcluding) <= 0 {
		return false
	}
	if a.VersionEndIncluding != "" && CompareVersions(version, a.VersionEndIncluding) > 0 {
		return false
	}
	if a.VersionEndExcluding != "" && CompareVersions(version, a.VersionEndExcluding) >= 0 {
		return false
	}
	return true
}

func cpeVersionMatch(version, pattern string) bool {
	pattern = strings.TrimSpace(pattern)
	if pattern == "" || pattern == "*" || pattern == "-" {
		return true
	}
	if strings.ContainsAny(pattern, "*?") {
		return wildcardMatch(strings.ToLower(pattern), strings.ToLower(version))
	}
	return CompareVersions(version, pattern) == 0
}

func wildcardMatch(pattern, s string) bool {
	// Small iterative glob matcher for * and ?.
	pi, si := 0, 0
	star, match := -1, 0
	for si < len(s) {
		if pi < len(pattern) && (pattern[pi] == '?' || pattern[pi] == s[si]) {
			pi++
			si++
			continue
		}
		if pi < len(pattern) && pattern[pi] == '*' {
			star = pi
			match = si
			pi++
			continue
		}
		if star >= 0 {
			pi = star + 1
			match++
			si = match
			continue
		}
		return false
	}
	for pi < len(pattern) && pattern[pi] == '*' {
		pi++
	}
	return pi == len(pattern)
}
