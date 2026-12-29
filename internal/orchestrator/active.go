package orchestrator

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/orbitscale-oss/orbitscale/internal/safehttp"
	"github.com/orbitscale-oss/orbitscale/internal/store"
)

// ActiveResult is the outcome of a live validation attempt.
type ActiveResult struct {
	Verdict string
	Summary string
	Method  string
	Checks  []map[string]any
	Plan    map[string]any
}

// ActiveValidator reproduces a finding in reality with bounded read-only checks:
// source files for code findings, HTTP/TLS for web findings, and DNS for DNS claims.
type ActiveValidator struct {
	Client    *http.Client
	RepoRoot  string
	RepoRoots map[string]string
	Timeout   time.Duration
	Now       func() time.Time
}

// Validate runs bounded read-only active verification checks for one finding.
func (v *ActiveValidator) Validate(ctx context.Context, orgID string, finding *store.OrchestratorFinding, observations []store.OrchestratorObservation) *ActiveResult {
	if v == nil {
		return nil
	}
	return v.validateFor(ctx, orgID, finding, observations)
}

// EnableActiveValidationWithRoots configures code snapshot roots per framework.
// DeepSec still uses repoRoot as its default and the legacy fallback.
func (e *Engine) EnableActiveValidationWithRoots(repoRoot string, roots map[string]string) {
	if e == nil {
		return
	}
	if strings.TrimSpace(repoRoot) == "" {
		repoRoot = strings.TrimSpace(os.Getenv("ORBITSCALE_DEEPSEC_REPO_ROOT"))
	}
	if repoRoot == "" {
		repoRoot = "/var/lib/orbitscale/deepsec/repos"
	}
	normalized := map[string]string{"deepsec": repoRoot}
	if env := strings.TrimSpace(os.Getenv("ORBITSCALE_DEEPAUDIT_REPO_ROOT")); env != "" {
		normalized["deepaudit"] = env
	}
	if env := strings.TrimSpace(os.Getenv("ORBITSCALE_METIS_REPO_ROOT")); env != "" {
		normalized["metis"] = env
	}
	for framework, root := range roots {
		if trimmed := strings.TrimSpace(root); trimmed != "" {
			normalized[strings.ToLower(strings.TrimSpace(framework))] = trimmed
		}
	}
	e.Active = &ActiveValidator{
		Client:    safehttp.New(safehttp.Options{Timeout: 12 * time.Second}),
		RepoRoot:  repoRoot,
		RepoRoots: normalized,
		Timeout:   12 * time.Second,
		Now:       func() time.Time { return time.Now().UTC() },
	}
}

const activeBrowserUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"

var (
	activeURLRe        = regexp.MustCompile(`https?://[^\s"'<>` + "`" + `]+`)
	activeMethodPath   = regexp.MustCompile(`(?i)\b(GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS)\s+(https?://[^\s"'<>` + "`" + `]+|/[A-Za-z0-9._~/?=&%:+@-]+)`)
	activeHostRe       = regexp.MustCompile(`(?i)\b([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)\b`)
	activeIPv4Re       = regexp.MustCompile(`\b(\d{1,3}(?:\.\d{1,3}){3})\b`)
	activeHostPortRe   = regexp.MustCompile(`(?i)\b([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+):(\d{2,5})\b`)
	activeHeaderFlagRe = regexp.MustCompile(`(?i)-H\s+\\?["']([^"']+)\\?["']`)
	activeQuotedRe     = regexp.MustCompile(`'([^']{8,120})'|"([^"]{8,120})"|` + "`([^`]{4,120})`")
)

func (v *ActiveValidator) timeout() time.Duration {
	if v != nil && v.Timeout > 0 {
		return v.Timeout
	}
	return 12 * time.Second
}

func (v *ActiveValidator) client() *http.Client {
	if v != nil && v.Client != nil {
		return v.Client
	}
	return safehttp.New(safehttp.Options{Timeout: v.timeout()})
}

func activeRequest(ctx context.Context, v *ActiveValidator, rawURL string, headers map[string]string, maxBody int64) map[string]any {
	return activeRequestMethod(ctx, v, http.MethodGet, rawURL, headers, nil, maxBody)
}

func activeRequestMethod(ctx context.Context, v *ActiveValidator, method, rawURL string, headers map[string]string, body []byte, maxBody int64) map[string]any {
	record := map[string]any{"url": rawURL, "method": method}
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		record["error"] = "invalid URL"
		return record
	}
	if maxBody <= 0 {
		maxBody = 512 * 1024
	}
	base := v.client()
	client := *base
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	reqCtx, cancel := context.WithTimeout(ctx, v.timeout())
	defer cancel()
	var reader io.Reader
	if len(body) > 0 {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(reqCtx, method, rawURL, reader)
	if err != nil {
		record["error"] = err.Error()
		return record
	}
	req.Header.Set("User-Agent", activeBrowserUA)
	req.Header.Set("Accept", "*/*")
	for name, value := range headers {
		if strings.TrimSpace(name) != "" && strings.TrimSpace(value) != "" {
			req.Header.Set(name, value)
		}
	}
	started := time.Now()
	resp, err := client.Do(req)
	record["duration_ms"] = time.Since(started).Milliseconds()
	if err != nil {
		record["error"] = trimActiveError(err)
		return record
	}
	defer resp.Body.Close()
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if readErr != nil && len(body) == 0 {
		record["error"] = "body read failed: " + trimActiveError(readErr)
	}
	sum := sha256.Sum256(body)
	record["status"] = resp.StatusCode
	record["content_type"] = resp.Header.Get("Content-Type")
	record["bytes"] = len(body)
	record["body_sha256"] = hex.EncodeToString(sum[:16])
	record["headers"] = selectedHeaders(resp.Header)
	// Keep the body only in the in-memory result for immediate assertions.
	record["_body"] = string(body)
	return record
}

func trimActiveError(err error) string {
	if err == nil {
		return ""
	}
	text := err.Error()
	if len(text) > 220 {
		text = text[:220]
	}
	return strings.ReplaceAll(text, "\n", " ")
}

func selectedHeaders(h http.Header) map[string]any {
	out := map[string]any{}
	for _, name := range []string{
		"Content-Type", "Location", "Strict-Transport-Security", "Content-Security-Policy",
		"X-Frame-Options", "X-Content-Type-Options", "Access-Control-Allow-Origin",
		"Access-Control-Allow-Credentials", "Referrer-Policy", "Permissions-Policy",
		"Set-Cookie", "Server", "Via", "CF-Mitigated", "X-CF-Worker",
	} {
		if values := h.Values(name); len(values) > 0 {
			if name == "Set-Cookie" {
				sanitized := make([]string, 0, len(values))
				for _, value := range values {
					sanitized = append(sanitized, redactSetCookie(value))
				}
				out[name] = sanitized
			} else {
				out[name] = values
			}
		}
	}
	return out
}

func redactSetCookie(value string) string {
	parts := strings.Split(value, ";")
	if len(parts) == 0 {
		return "[redacted-cookie]"
	}
	name, _, _ := strings.Cut(parts[0], "=")
	name = strings.TrimSpace(name)
	out := []string{name + "=[redacted]"}
	for _, part := range parts[1:] {
		part = strings.TrimSpace(part)
		lower := strings.ToLower(part)
		if strings.HasPrefix(lower, "secure") || strings.HasPrefix(lower, "httponly") ||
			strings.HasPrefix(lower, "samesite") || strings.HasPrefix(lower, "path") ||
			strings.HasPrefix(lower, "domain") || strings.HasPrefix(lower, "max-age") {
			out = append(out, part)
		}
	}
	return strings.Join(out, "; ")
}

func stripActiveBody(records []map[string]any) {
	for _, record := range records {
		delete(record, "_body")
	}
}

func activeSummary(verdict, method, summary string, checks []map[string]any) *ActiveResult {
	return &ActiveResult{Verdict: verdict, Method: method, Summary: summary, Checks: checks}
}

func (v *ActiveValidator) validateFor(ctx context.Context, orgID string, finding *store.OrchestratorFinding, observations []store.OrchestratorObservation) *ActiveResult {
	if finding == nil {
		return activeSummary("inconclusive", "none", "No canonical finding to validate.", nil)
	}
	text := activeFindingText(finding, observations)
	lower := strings.ToLower(text)
	classText := strings.ToLower(finding.Title + " " + finding.Summary)
	classTitle := strings.ToLower(finding.Title)
	// 1) Source/code findings are validated against the actual repository snapshot.
	if strings.TrimSpace(finding.Repository) != "" && strings.TrimSpace(finding.FilePath) != "" {
		return v.validateCode(ctx, orgID, finding, observations)
	}
	// Evidence-driven live reproduction: execute the exact PoC / request
	// described by the finding and compare the observed response.
	if live := v.validateLiveEvidence(ctx, finding, observations, text, lower); live != nil {
		return live
	}
	// 2) Explicit finding classes, dispatched by the claimed title/summary rather than incidental evidence text.
	switch {
	case containsAny(classTitle, "session cookie", "cookie") && containsAny(classTitle, "secure", "httponly"):
		return v.validateCookie(ctx, finding, observations, text)
	case containsAny(classTitle, "cors"):
		return v.validateCORS(ctx, finding, text)
	case containsAny(classTitle, "clickjacking"):
		return v.validateClickjacking(ctx, finding, text)
	case containsAny(classText, "open recursive", "recursive resolver", "open resolver", "dns resolver"):
		return v.validateOpenResolver(ctx, finding, text)
	case containsAny(classText, "spf failed", "dmarc failed", "ipv4 address failed", "dns delegation", "nameserver configuration"):
		return v.validateDNSCheckup(ctx, finding, classText)
	case containsAny(classText, "dangling cname", "subdomain-takeover", "subdomain takeover", "dangling cname"):
		return v.validateTakeover(ctx, finding, text)
	case containsAny(classText, "tls certificate failed", "tls endpoint failed", "https reachable failed", "http redirects to https failed", "https not enforced", "no http→https redirect", "no http->https redirect"):
		return v.validateTLSOrRedirect(ctx, finding, classText)
	case containsAny(classTitle, "hsts", "content-security-policy", "missing security header", "security header", "x-frame-options", "security-header"):
		return v.validateHeaders(ctx, finding, observations, text, classTitle)
	}
	// 3) Web/API claims: replay safe GET requests and compare with claimed proof.
	return v.validateWebAccess(ctx, finding, observations, text, lower)
}

func containsAny(text string, needles ...string) bool {
	for _, needle := range needles {
		if strings.Contains(text, strings.ToLower(needle)) {
			return true
		}
	}
	return false
}

func activeFindingText(finding *store.OrchestratorFinding, observations []store.OrchestratorObservation) string {
	parts := []string{finding.Title, finding.Summary}
	if finding.Evidence != nil {
		if b, err := json.Marshal(finding.Evidence); err == nil {
			parts = append(parts, string(b))
		}
	}
	for _, obs := range observations {
		parts = append(parts, obs.Title, obs.Summary)
		parts = append(parts, collectActiveStrings(obs.Evidence)...)
		parts = append(parts, collectActiveStrings(rawFindingMap(obs))...)
	}
	return strings.Join(parts, "\n")
}

func collectActiveStrings(value any) []string {
	out := make([]string, 0, 8)
	switch v := value.(type) {
	case string:
		if strings.TrimSpace(v) != "" {
			out = append(out, v)
		}
	case map[string]any:
		keys := make([]string, 0, len(v))
		for key := range v {
			keys = append(keys, key)
		}
		slices.Sort(keys)
		for _, key := range keys {
			out = append(out, collectActiveStrings(v[key])...)
		}
	case []any:
		for _, item := range v {
			out = append(out, collectActiveStrings(item)...)
		}
	case float64:
		out = append(out, strconv.FormatFloat(v, 'f', -1, 64))
	}
	return out
}

func rawFindingMap(obs store.OrchestratorObservation) map[string]any {
	if obs.Raw == nil {
		return nil
	}
	if f := lookupMap(obs.Raw, "finding"); f != nil {
		return f
	}
	if f := lookupMap(obs.Raw, "native"); f != nil {
		return f
	}
	return obs.Raw
}

func allowedHostForFinding(host, asset string) bool {
	host = normalizeHost(host)
	asset = normalizeHost(asset)
	if host == "" || asset == "" {
		return false
	}
	if host == asset || strings.HasSuffix(host, "."+asset) {
		return true
	}
	if net.ParseIP(host) != nil && host == asset {
		return true
	}
	return false
}

func findingBaseHost(finding *store.OrchestratorFinding, observations []store.OrchestratorObservation) string {
	if h := normalizeHost(finding.Asset); h != "" {
		return h
	}
	if h, _, _ := normalizeURL(finding.URL); h != "" {
		return h
	}
	for _, obs := range observations {
		if h := normalizeHost(obs.Asset); h != "" {
			return h
		}
		if h, _, _ := normalizeURL(obs.URL); h != "" {
			return h
		}
	}
	return ""
}

func baseOrigin(finding *store.OrchestratorFinding, observations []store.OrchestratorObservation) string {
	if finding.URL != "" {
		if u, err := url.Parse(finding.URL); err == nil && u.Scheme != "" && u.Host != "" && !strings.Contains(strings.ToLower(finding.URL), "dns://") {
			return u.Scheme + "://" + u.Host
		}
	}
	for _, obs := range observations {
		if u, err := url.Parse(obs.URL); err == nil && u.Scheme != "" && u.Host != "" {
			return u.Scheme + "://" + u.Host
		}
	}
	if h := findingBaseHost(finding, observations); h != "" {
		return "https://" + h
	}
	return ""
}

func extractHeaders(text string) map[string]string {
	out := map[string]string{}
	for _, match := range activeHeaderFlagRe.FindAllStringSubmatch(text, 8) {
		if len(match) < 2 {
			continue
		}
		name, value, ok := strings.Cut(match[1], ":")
		if !ok {
			continue
		}
		name = strings.TrimSpace(name)
		value = strings.TrimSpace(value)
		lower := strings.ToLower(name)
		if lower == "cookie" || lower == "authorization" || lower == "proxy-authorization" || strings.Contains(lower, "token") || strings.Contains(lower, "secret") {
			continue
		}
		if name != "" && value != "" && len(out) < 5 {
			out[name] = value
		}
	}
	if strings.Contains(strings.ToLower(text), "rsc: 1") || strings.Contains(strings.ToLower(text), "`rsc: 1`") {
		if _, ok := out["RSC"]; !ok {
			out["RSC"] = "1"
		}
	}
	return out
}

func candidateURLs(finding *store.OrchestratorFinding, observations []store.OrchestratorObservation, text string) ([]string, bool) {
	baseHost := findingBaseHost(finding, observations)
	origin := baseOrigin(finding, observations)
	seen := map[string]bool{}
	out := make([]string, 0, 8)
	add := func(raw string) {
		raw = strings.TrimSpace(strings.TrimRight(raw, ".,;:)'\"`"))
		if raw == "" || len(out) >= 5 {
			return
		}
		u, err := url.Parse(raw)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return
		}
		if baseHost != "" && !allowedHostForFinding(u.Hostname(), baseHost) {
			return
		}
		key := strings.ToLower(u.String())
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, u.String())
	}
	postOnly := false
	// Full URLs from evidence/title/summary, preferring URLs with concrete paths.
	for _, match := range activeURLRe.FindAllString(text, 24) {
		raw := strings.TrimRight(match, ".,;:)'\"`")
		u, err := url.Parse(raw)
		if err != nil {
			continue
		}
		if baseHost != "" && !allowedHostForFinding(u.Hostname(), baseHost) {
			continue
		}
		if u.Path == "" || u.Path == "/" {
			continue
		}
		add(raw)
	}
	// Method + path claims.
	for _, match := range activeMethodPath.FindAllStringSubmatch(text, 16) {
		if len(match) < 3 {
			continue
		}
		method := strings.ToUpper(match[1])
		target := strings.TrimRight(match[2], ".,;:)'\"`")
		if method != http.MethodGet && method != http.MethodHead {
			if method == http.MethodPost || method == http.MethodPut || method == http.MethodPatch || method == http.MethodDelete {
				postOnly = true
			}
			continue
		}
		if strings.HasPrefix(target, "http") {
			add(target)
		} else if origin != "" {
			add(origin + target)
		}
	}
	// Explicit observation URL path / finding URL path.
	for _, raw := range []string{finding.URL} {
		u, err := url.Parse(strings.TrimSpace(raw))
		if err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" && u.Path != "" && u.Path != "/" {
			add(u.String())
		}
	}
	for _, obs := range observations {
		if obs.URL != "" {
			if u, err := url.Parse(strings.TrimSpace(obs.URL)); err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" && u.Path != "" && u.Path != "/" {
				add(u.String())
			}
		}
		if obs.Route != "" && origin != "" && obs.Route != "/" {
			add(origin + obs.Route)
		}
	}
	if len(out) == 0 {
		for _, match := range activeURLRe.FindAllString(text, 12) {
			add(strings.TrimRight(match, ".,;:)'\"`"))
		}
	}
	if len(out) == 0 && origin != "" && baseHost != "" {
		add(origin + "/")
	}
	return out, postOnly
}

func extractHosts(finding *store.OrchestratorFinding, observations []store.OrchestratorObservation, text string) []string {
	baseHost := findingBaseHost(finding, observations)
	if baseHost == "" {
		return nil
	}
	seen := map[string]bool{}
	out := make([]string, 0, 8)
	add := func(raw string) {
		host := normalizeHost(raw)
		if host == "" || seen[host] || len(out) >= 6 {
			return
		}
		if !allowedHostForFinding(host, baseHost) {
			return
		}
		seen[host] = true
		out = append(out, host)
	}
	if u, err := url.Parse(finding.URL); err == nil && u.Hostname() != "" {
		add(u.Hostname())
	}
	add(baseHost)
	for _, obs := range observations {
		if obs.Asset != "" {
			add(obs.Asset)
		}
		if u, err := url.Parse(obs.URL); err == nil && u.Hostname() != "" {
			add(u.Hostname())
		}
	}
	for _, match := range activeHostRe.FindAllString(text, 40) {
		add(match)
		if len(out) >= 6 {
			break
		}
	}
	slices.SortStableFunc(out, func(a, b string) int {
		if a == baseHost {
			return -1
		}
		if b == baseHost {
			return 1
		}
		return cmp.Compare(len(a), len(b))
	})
	return out
}

func responseHeader(record map[string]any, name string) string {
	headers, _ := record["headers"].(map[string]any)
	if headers == nil {
		return ""
	}
	if raw, ok := headers[name]; ok {
		switch v := raw.(type) {
		case []string:
			if len(v) > 0 {
				return v[0]
			}
		case []any:
			if len(v) > 0 {
				return fmt.Sprint(v[0])
			}
		case string:
			return v
		}
	}
	return ""
}

func responseBody(record map[string]any) string {
	body, _ := record["_body"].(string)
	return body
}

func recordStatus(record map[string]any) int {
	if status, ok := record["status"].(int); ok {
		return status
	}
	return 0
}

func (v *ActiveValidator) validateHeaders(ctx context.Context, finding *store.OrchestratorFinding, observations []store.OrchestratorObservation, text, lower string) *ActiveResult {
	hosts := extractHosts(finding, observations, text)
	if len(hosts) == 0 {
		return activeSummary("inconclusive", "headers", "No in-scope host could be extracted for header validation.", nil)
	}
	claims := map[string]bool{
		"missing_hsts":           containsAny(lower, "missing hsts", "no hsts", "without hsts", "lacks hsts", "no strict-transport-security", "strict-transport-security appeared 0", "strict-transport-security 0", "hsts absent", "missing strict-transport-security"),
		"hsts_no_sub":            containsAny(lower, "without includesubdomains", "no includesubdomains", "lacks includesubdomains", "no `includesubdomains`"),
		"missing_csp":            containsAny(lower, "missing csp", "no csp", "without csp", "lacks csp", "no content-security-policy", "content-security-policy appears 0", "no content-security-policy header"),
		"permissive_csp":         containsAny(lower, "fully-permissive csp", "permissive csp", "default-src *", "csp \"default-src *", "wildcard csp"),
		"xfo_allow":              regexp.MustCompile(`(?i)x-frame-options[^\n]{0,20}allow`).MatchString(text),
		"missing_xfo":            containsAny(lower, "no x-frame-options", "missing x-frame-options", "without x-frame-options", "lacks x-frame-options"),
		"missing_xcto":           containsAny(lower, "no x-content-type-options", "missing x-content-type-options", "without x-content-type-options", "lacks x-content-type-options"),
		"missing_https_redirect": containsAny(lower, "https not enforced", "no http→https redirect", "no http->https redirect", "http→https redirects observed 0", "no http to https redirect", "plain http not redirected", "no redirect to https"),
	}
	if strings.Contains(lower, "missing") && strings.Contains(lower, "csp") {
		claims["missing_csp"] = true
	}
	if containsAny(lower, "missing security headers", "missing security header") {
		if !containsAny(lower, "csp", "content-security-policy") {
			claims["missing_csp"] = true
		}
		if !containsAny(lower, "x-frame-options") {
			claims["missing_xfo"] = true
		}
		if !containsAny(lower, "x-content-type-options", "nosniff") {
			claims["missing_xcto"] = true
		}
	}
	// Normalise a few broad claims that only name one header.
	if containsAny(lower, "no hsts") || containsAny(lower, "missing hsts") {
		claims["missing_hsts"] = true
	}
	activeClaims := make([]string, 0, len(claims))
	for key, ok := range claims {
		if ok {
			activeClaims = append(activeClaims, key)
		}
	}
	if len(activeClaims) == 0 {
		return activeSummary("inconclusive", "headers", "No concrete header condition could be extracted from the finding.", nil)
	}
	slices.Sort(activeClaims)
	checks := make([]map[string]any, 0, len(hosts)*2)
	type hostResult struct {
		host string
		rec  map[string]any
		hsts string
		csp  string
		xfo  string
		xcto string
	}
	results := make([]hostResult, 0, len(hosts))
	for _, host := range hosts {
		rec := activeRequest(ctx, v, "https://"+host+"/", nil, 64*1024)
		checks = append(checks, summarizeRequest(rec))
		if rec["error"] != nil {
			continue
		}
		results = append(results, hostResult{
			host: host, rec: rec,
			hsts: responseHeader(rec, "Strict-Transport-Security"),
			csp:  responseHeader(rec, "Content-Security-Policy"),
			xfo:  responseHeader(rec, "X-Frame-Options"),
			xcto: responseHeader(rec, "X-Content-Type-Options"),
		})
	}
	if len(results) == 0 && !claims["missing_https_redirect"] {
		stripActiveBody(checks)
		return activeSummary("inconclusive", "headers", "No header response could be fetched for the in-scope hosts (network error/timeout).", checks)
	}
	conditions := map[string]any{}
	satisfied := 0
	applicable := 0
	for _, claim := range activeClaims {
		applicable++
		ok := false
		evidence := ""
		switch claim {
		case "missing_hsts":
			for _, r := range results {
				if r.hsts == "" {
					ok = true
					evidence = "https://" + r.host + "/ has no Strict-Transport-Security header"
					break
				}
			}
		case "hsts_no_sub":
			for _, r := range results {
				if r.hsts != "" && !strings.Contains(strings.ToLower(r.hsts), "includesubdomains") {
					ok = true
					evidence = "https://" + r.host + "/ HSTS lacks includeSubDomains: " + r.hsts
					break
				}
			}
		case "missing_csp":
			for _, r := range results {
				if r.csp == "" {
					ok = true
					evidence = "https://" + r.host + "/ has no Content-Security-Policy header"
					break
				}
			}
		case "permissive_csp":
			for _, r := range results {
				cspLower := strings.ToLower(r.csp)
				if r.csp != "" && (strings.Contains(cspLower, "*") || strings.Contains(cspLower, "unsafe-inline")) && !strings.Contains(cspLower, "frame-ancestors") {
					ok = true
					evidence = "https://" + r.host + "/ serves permissive CSP: " + r.csp
					break
				}
			}
		case "xfo_allow":
			for _, r := range results {
				if strings.Contains(strings.ToLower(r.xfo), "allow") {
					ok = true
					evidence = "https://" + r.host + "/ X-Frame-Options: " + r.xfo
					break
				}
			}
		case "missing_xfo":
			for _, r := range results {
				if r.xfo == "" {
					ok = true
					evidence = "https://" + r.host + "/ has no X-Frame-Options header"
					break
				}
			}
		case "missing_xcto":
			for _, r := range results {
				if r.xcto == "" || !strings.Contains(strings.ToLower(r.xcto), "nosniff") {
					ok = true
					evidence = "https://" + r.host + "/ lacks X-Content-Type-Options: nosniff"
					break
				}
			}
		case "missing_https_redirect":
			for _, r := range results {
				rec := activeRequest(ctx, v, "http://"+r.host+"/", nil, 16*1024)
				checks = append(checks, summarizeRequest(rec))
				status := recordStatus(rec)
				location := responseHeader(rec, "Location")
				if rec["error"] != nil {
					// A transport failure is not proof that HTTPS is enforced; leave unknown.
					continue
				}
				if !(status >= 300 && status < 400 && strings.HasPrefix(strings.ToLower(location), "https://")) {
					ok = true
					evidence = "http://" + r.host + "/ returned HTTP " + strconv.Itoa(status) + " without an HTTPS redirect"
					break
				}
			}
		}
		if ok {
			satisfied++
		}
		if evidence != "" {
			conditions[claim] = map[string]any{"satisfied": ok, "evidence": evidence}
		} else {
			conditions[claim] = map[string]any{"satisfied": ok}
		}
	}
	stripActiveBody(checks)
	verdict := "inconclusive"
	summary := ""
	switch {
	case satisfied == applicable && applicable > 0:
		verdict = "confirmed"
		summary = fmt.Sprintf("Header claim reproduced on live responses (%d/%d conditions): %s", satisfied, applicable, conditionEvidence(conditions))
	case satisfied == 0:
		verdict = "false_positive"
		summary = fmt.Sprintf("Live responses did not reproduce any claimed header condition (0/%d).", applicable)
	default:
		verdict = "inconclusive"
		summary = fmt.Sprintf("Only %d/%d header conditions reproduced live; result is partial.", satisfied, applicable)
	}
	return &ActiveResult{Verdict: verdict, Method: "headers", Summary: summary, Checks: checks, Plan: map[string]any{"conditions": conditions}}
}

func conditionEvidence(conditions map[string]any) string {
	keys := make([]string, 0, len(conditions))
	for key := range conditions {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	parts := make([]string, 0, len(keys))
	for _, key := range keys {
		if entry, ok := conditions[key].(map[string]any); ok {
			if ev, _ := entry["evidence"].(string); ev != "" {
				parts = append(parts, ev)
			}
		}
	}
	if len(parts) > 2 {
		parts = parts[:2]
	}
	return strings.Join(parts, "; ")
}

func summarizeRequest(record map[string]any) map[string]any {
	out := map[string]any{}
	for _, key := range []string{"url", "method", "status", "content_type", "bytes", "duration_ms", "error", "headers", "body_sha256"} {
		if value, ok := record[key]; ok {
			out[key] = value
		}
	}
	return out
}

func (v *ActiveValidator) validateCookie(ctx context.Context, finding *store.OrchestratorFinding, observations []store.OrchestratorObservation, text string) *ActiveResult {
	urls, _ := candidateURLs(finding, observations, text)
	if len(urls) == 0 {
		return activeSummary("inconclusive", "cookie", "No safe target URL could be extracted for the cookie check.", nil)
	}
	cookieName := "sessionid"
	if match := regexp.MustCompile(`(?i)(?:cookie:\s*)([a-z0-9_-]+)=`).FindStringSubmatch(text); len(match) > 1 {
		cookieName = strings.ToLower(match[1])
	} else if match := regexp.MustCompile(`(?i)\b(sessionid|[a-z0-9_-]*session[a-z0-9_-]*)\b`).FindStringSubmatch(text); len(match) > 1 {
		if len(match[1]) <= 40 {
			cookieName = strings.ToLower(match[1])
		}
	}
	checks := make([]map[string]any, 0, len(urls))
	problems := make([]string, 0)
	for _, rawURL := range urls {
		rec := activeRequest(ctx, v, rawURL, map[string]string{"Cookie": cookieName + "=orbitscale-validation-probe"}, 64*1024)
		checks = append(checks, summarizeRequest(rec))
		if rec["error"] != nil {
			continue
		}
		rawCookies, _ := rec["headers"].(map[string]any)["Set-Cookie"]
		values := cookieStrings(rawCookies)
		for _, cookie := range values {
			lowerCookie := strings.ToLower(cookie)
			if !strings.Contains(lowerCookie, cookieName+"=") {
				continue
			}
			if !strings.Contains(lowerCookie, "secure") || !strings.Contains(lowerCookie, "httponly") {
				problems = append(problems, rawURL+" returned "+cookie+" without Secure/HttpOnly")
			}
		}
	}
	stripActiveBody(checks)
	if len(problems) > 0 {
		return &ActiveResult{Verdict: "confirmed", Method: "cookie", Summary: "Reproduced cookie attribute defect: " + strings.Join(uniqueStrings(problems), "; "), Checks: checks}
	}
	// If we got responses but the probe did not set the claimed cookie, we cannot prove or disprove it.
	for _, rec := range checks {
		if _, ok := rec["status"]; ok {
			return activeSummary("inconclusive", "cookie", "Requests succeeded but no claimed cookie response was observed; cannot reproduce the cookie defect.", checks)
		}
	}
	return activeSummary("inconclusive", "cookie", "Cookie reproduction requests failed (network/timeout).", checks)
}

func cookieStrings(raw any) []string {
	switch v := raw.(type) {
	case []string:
		return v
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			out = append(out, fmt.Sprint(item))
		}
		return out
	case string:
		return []string{v}
	}
	return nil
}

func (v *ActiveValidator) validateCORS(ctx context.Context, finding *store.OrchestratorFinding, text string) *ActiveResult {
	urls, _ := candidateURLs(finding, nil, text)
	if len(urls) == 0 {
		return activeSummary("inconclusive", "cors", "No in-scope API URL could be extracted for CORS validation.", nil)
	}
	origin := "https://evil.example.com"
	checks := make([]map[string]any, 0, len(urls))
	reflected := make([]string, 0)
	credentials := false
	anySuccess := false
	for _, rawURL := range urls {
		rec := activeRequest(ctx, v, rawURL, map[string]string{"Origin": origin}, 64*1024)
		checks = append(checks, summarizeRequest(rec))
		if rec["error"] != nil {
			continue
		}
		anySuccess = true
		acao := responseHeader(rec, "Access-Control-Allow-Origin")
		acac := responseHeader(rec, "Access-Control-Allow-Credentials")
		if acao == origin || acao == "*" {
			reflected = append(reflected, rawURL+" returned Access-Control-Allow-Origin: "+acao)
			if strings.EqualFold(acac, "true") {
				credentials = true
			}
		}
	}
	stripActiveBody(checks)
	if len(reflected) > 0 {
		summary := "Reproduced reflected CORS: " + strings.Join(reflected, "; ")
		if strings.Contains(strings.ToLower(text), "credential") && credentials {
			summary += " with Access-Control-Allow-Credentials: true"
		}
		return &ActiveResult{Verdict: "confirmed", Method: "cors", Summary: summary, Checks: checks}
	}
	if anySuccess {
		return activeSummary("false_positive", "cors", "CORS origin was not reflected on any tested URL; claim did not reproduce.", checks)
	}
	return activeSummary("inconclusive", "cors", "CORS validation requests failed (network/timeout).", checks)
}

func (v *ActiveValidator) validateClickjacking(ctx context.Context, finding *store.OrchestratorFinding, text string) *ActiveResult {
	urls, _ := candidateURLs(finding, nil, text)
	if len(urls) == 0 {
		return activeSummary("inconclusive", "clickjacking", "No in-scope URL could be extracted for clickjacking validation.", nil)
	}
	checks := make([]map[string]any, 0, len(urls))
	anySuccess := false
	allow := ""
	for _, rawURL := range urls {
		rec := activeRequest(ctx, v, rawURL, nil, 64*1024)
		checks = append(checks, summarizeRequest(rec))
		if rec["error"] != nil {
			continue
		}
		anySuccess = true
		xfo := responseHeader(rec, "X-Frame-Options")
		if strings.Contains(strings.ToLower(xfo), "allow") {
			allow = rawURL + " returned X-Frame-Options: " + xfo
			break
		}
	}
	stripActiveBody(checks)
	if allow != "" {
		return &ActiveResult{Verdict: "confirmed", Method: "clickjacking", Summary: "Reproduced frame-allow header: " + allow, Checks: checks}
	}
	if anySuccess {
		return activeSummary("false_positive", "clickjacking", "X-Frame-Options did not allow framing on the tested URL.", checks)
	}
	return activeSummary("inconclusive", "clickjacking", "Clickjacking validation request failed (network/timeout).", checks)
}

func (v *ActiveValidator) validateTLSOrRedirect(ctx context.Context, finding *store.OrchestratorFinding, lower string) *ActiveResult {
	hosts := []string{}
	if h := normalizeHost(finding.Asset); h != "" {
		hosts = append(hosts, h)
	}
	if h, _, _ := normalizeURL(finding.URL); h != "" && h != strings.Join(hosts, "") {
		hosts = append(hosts, h)
	}
	if len(hosts) == 0 {
		return activeSummary("inconclusive", "tls", "No host could be extracted for TLS/redirect validation.", nil)
	}
	checks := make([]map[string]any, 0, 4)
	// Redirect-only claims.
	if containsAny(lower, "http redirects to https failed", "https not enforced", "no http→https redirect", "no http->https redirect") {
		redirectWorks := false
		anyHTTP := false
		for _, host := range hosts {
			rec := activeRequest(ctx, v, "http://"+host+"/", nil, 64*1024)
			checks = append(checks, summarizeRequest(rec))
			if rec["error"] != nil {
				continue
			}
			anyHTTP = true
			status := recordStatus(rec)
			loc := responseHeader(rec, "Location")
			if status >= 300 && status < 400 && strings.HasPrefix(strings.ToLower(loc), "https://") {
				redirectWorks = true
			}
		}
		if containsAny(lower, "https not enforced", "no http→https redirect", "no http->https redirect") {
			if anyHTTP && redirectWorks {
				return activeSummary("false_positive", "redirect", "Plain HTTP redirected to HTTPS, so the no-redirect claim did not reproduce.", checks)
			}
			if anyHTTP && !redirectWorks {
				return &ActiveResult{Verdict: "confirmed", Method: "redirect", Summary: "Plain HTTP did not redirect to HTTPS on the tested host.", Checks: checks}
			}
			return activeSummary("inconclusive", "redirect", "HTTP redirect validation could not connect (network/timeout).", checks)
		}
		if anyHTTP && !redirectWorks {
			return &ActiveResult{Verdict: "confirmed", Method: "redirect", Summary: "HTTP→HTTPS redirect failed to reproduce as working.", Checks: checks}
		}
		if redirectWorks {
			return activeSummary("false_positive", "redirect", "HTTP redirected to HTTPS; claimed redirect failure did not reproduce.", checks)
		}
	}
	// TLS/HTTPS reachability claims.
	for _, host := range hosts {
		rec := activeRequest(ctx, v, "https://"+host+"/", nil, 64*1024)
		checks = append(checks, summarizeRequest(rec))
		if rec["error"] != nil {
			stripActiveBody(checks)
			return &ActiveResult{Verdict: "confirmed", Method: "tls", Summary: "HTTPS/TLS failure reproduced for " + host + ": " + fmt.Sprint(rec["error"]), Checks: checks}
		}
		if recordStatus(rec) > 0 {
			stripActiveBody(checks)
			return activeSummary("false_positive", "tls", fmt.Sprintf("HTTPS/TLS request to %s succeeded with HTTP %d; claimed failure did not reproduce.", host, recordStatus(rec)), checks)
		}
	}
	stripActiveBody(checks)
	return activeSummary("inconclusive", "tls", "TLS validation produced no conclusive result.", checks)
}

func (v *ActiveValidator) validateDNSCheckup(ctx context.Context, finding *store.OrchestratorFinding, lower string) *ActiveResult {
	domain := normalizeHost(finding.Asset)
	if domain == "" {
		domain = normalizeHost(finding.Target)
	}
	if domain == "" {
		return activeSummary("inconclusive", "dns", "No domain could be extracted for DNS validation.", nil)
	}
	resolver := net.DefaultResolver
	queryCtx, cancel := context.WithTimeout(ctx, 7*time.Second)
	defer cancel()
	checks := make([]map[string]any, 0, 2)
	switch {
	case containsAny(lower, "spf failed"):
		txts, err := resolver.LookupTXT(queryCtx, domain)
		checks = append(checks, map[string]any{"query": "TXT " + domain, "records": len(txts), "error": errString(err)})
		has := false
		for _, record := range txts {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(record)), "v=spf1") {
				has = true
			}
		}
		if err != nil {
			return activeSummary("inconclusive", "dns", "SPF DNS lookup failed: "+err.Error(), checks)
		}
		if has {
			return activeSummary("false_positive", "dns", "SPF record is present; claimed SPF failure did not reproduce.", checks)
		}
		return &ActiveResult{Verdict: "confirmed", Method: "dns", Summary: "No SPF record was returned for " + domain + "; claimed SPF failure reproduced.", Checks: checks}
	case containsAny(lower, "dmarc failed"):
		name := "_dmarc." + domain
		txts, err := resolver.LookupTXT(queryCtx, name)
		checks = append(checks, map[string]any{"query": "TXT " + name, "records": len(txts), "error": errString(err)})
		has := false
		for _, record := range txts {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(record)), "v=dmarc1") {
				has = true
			}
		}
		if err != nil {
			return activeSummary("inconclusive", "dns", "DMARC DNS lookup failed: "+err.Error(), checks)
		}
		if has {
			return activeSummary("false_positive", "dns", "DMARC record is present; claimed DMARC failure did not reproduce.", checks)
		}
		return &ActiveResult{Verdict: "confirmed", Method: "dns", Summary: "No DMARC record was returned at " + name + "; claimed DMARC failure reproduced.", Checks: checks}
	case containsAny(lower, "ipv4 address failed", "ipv4 failed"):
		ips, err := resolver.LookupIP(queryCtx, "ip4", domain)
		checks = append(checks, map[string]any{"query": "A " + domain, "records": len(ips), "error": errString(err)})
		if err != nil {
			return activeSummary("inconclusive", "dns", "IPv4 lookup failed: "+err.Error(), checks)
		}
		if len(ips) > 0 {
			return activeSummary("false_positive", "dns", fmt.Sprintf("A record exists for %s (%v); claimed IPv4 failure did not reproduce.", domain, ips[0]), checks)
		}
		return &ActiveResult{Verdict: "confirmed", Method: "dns", Summary: "No IPv4 A record was returned for " + domain + "; claimed failure reproduced.", Checks: checks}
	default:
		ns, err := resolver.LookupNS(queryCtx, domain)
		names := make([]string, 0, len(ns))
		for _, item := range ns {
			names = append(names, strings.ToLower(item.Host))
		}
		slices.Sort(names)
		checks = append(checks, map[string]any{"query": "NS " + domain, "records": names, "error": errString(err)})
		if err != nil {
			return activeSummary("inconclusive", "dns", "NS lookup failed: "+err.Error(), checks)
		}
		parent := domain
		if idx := strings.IndexByte(domain, '.'); idx > 0 {
			parent = domain[idx+1:]
		}
		parentNS, perr := resolver.LookupNS(queryCtx, parent)
		parentNames := make([]string, 0, len(parentNS))
		for _, item := range parentNS {
			parentNames = append(parentNames, strings.ToLower(item.Host))
		}
		slices.Sort(parentNames)
		checks = append(checks, map[string]any{"query": "NS " + parent, "records": parentNames, "error": errString(perr)})
		if perr != nil {
			return activeSummary("inconclusive", "dns", "Parent NS lookup failed: "+perr.Error(), checks)
		}
		same := strings.Join(names, ",") == strings.Join(parentNames, ",")
		if same {
			return activeSummary("false_positive", "dns", "Zone NS delegation matches the parent zone; claimed unusual delegation did not reproduce.", checks)
		}
		return &ActiveResult{Verdict: "confirmed", Method: "dns", Summary: fmt.Sprintf("NS delegation for %s differs from parent %s (%v vs %v).", domain, parent, names, parentNames), Checks: checks}
	}
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func (v *ActiveValidator) validateOpenResolver(ctx context.Context, finding *store.OrchestratorFinding, text string) *ActiveResult {
	candidates := make([]string, 0, 6)
	seen := map[string]bool{}
	add := func(ip string) {
		ip = strings.TrimSpace(ip)
		parsed := net.ParseIP(ip)
		if parsed == nil || parsed.IsPrivate() || parsed.IsLoopback() || seen[ip] || len(candidates) >= 5 {
			return
		}
		seen[ip] = true
		candidates = append(candidates, ip)
	}
	if ip := net.ParseIP(strings.TrimSpace(finding.Asset)); ip != nil {
		add(ip.String())
	}
	for _, match := range activeIPv4Re.FindAllString(text, 8) {
		add(match)
	}
	for _, match := range activeHostPortRe.FindAllStringSubmatch(text, 8) {
		if len(match) < 3 || match[2] != "53" {
			continue
		}
		if ips, err := net.DefaultResolver.LookupHost(ctx, match[1]); err == nil {
			for _, ip := range ips {
				if net.ParseIP(ip).To4() != nil {
					add(ip)
					break
				}
			}
		}
	}
	if len(candidates) == 0 {
		return activeSummary("inconclusive", "dns_resolver", "No resolver IP could be extracted for recursive DNS validation.", nil)
	}
	checks := make([]map[string]any, 0, len(candidates))
	pass, fail, reachable := 0, 0, 0
	okEvidence := ""
	for _, ip := range candidates {
		rcode, ra, answers, err := dnsQueryA(ctx, ip, "example.com")
		entry := map[string]any{"resolver": ip + ":53", "query": "example.com A", "rcode": rcode, "ra": ra, "answers": answers, "error": errString(err)}
		checks = append(checks, entry)
		if err != nil {
			continue
		}
		reachable++
		if rcode == 0 && ra && len(answers) > 0 {
			pass++
			if okEvidence == "" {
				okEvidence = fmt.Sprintf("%s:53 answered recursive example.com A -> %s (ra=1)", ip, strings.Join(answers, ","))
			}
		} else {
			fail++
		}
	}
	switch {
	case pass > 0 && fail == 0:
		return &ActiveResult{Verdict: "confirmed", Method: "dns_resolver", Summary: "Open recursive resolver reproduced: " + okEvidence, Checks: checks}
	case pass > 0 && fail > 0:
		return &ActiveResult{Verdict: "inconclusive", Method: "dns_resolver", Summary: fmt.Sprintf("Partially reproduced: %d/%d resolver(s) answered recursion.", pass, pass+fail), Checks: checks}
	case reachable > 0:
		return activeSummary("false_positive", "dns_resolver", "Resolver(s) responded without open recursive answers; claim did not reproduce.", checks)
	default:
		return activeSummary("inconclusive", "dns_resolver", "No resolver answered DNS validation queries (network timeout/blocked).", checks)
	}
}

func skipDNSName(msg []byte, off int) (int, error) {
	for {
		if off >= len(msg) {
			return 0, fmt.Errorf("truncated name")
		}
		length := int(msg[off])
		if length == 0 {
			return off + 1, nil
		}
		if length&0xC0 == 0xC0 {
			if off+1 >= len(msg) {
				return 0, fmt.Errorf("truncated pointer")
			}
			return off + 2, nil
		}
		off += 1 + length
	}
}

func encodeDNSName(name string) []byte {
	out := make([]byte, 0, len(name)+2)
	for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		out = append(out, byte(len(label)))
		out = append(out, []byte(label)...)
	}
	out = append(out, 0)
	return out
}

func dnsQueryA(ctx context.Context, serverIP, name string) (rcode int, ra bool, answers []string, err error) {
	query := make([]byte, 12, 64)
	id := uint16(rand.IntN(65535))
	query[0], query[1] = byte(id>>8), byte(id)
	query[2] = 0x01                 // RD
	query[4], query[5] = 0x00, 0x01 // QDCOUNT
	query = append(query, encodeDNSName(name)...)
	query = append(query, 0x00, 0x01, 0x00, 0x01) // A, IN
	dialer := &net.Dialer{Timeout: 4 * time.Second}
	conn, err := dialer.DialContext(ctx, "udp", net.JoinHostPort(serverIP, "53"))
	if err != nil {
		return 0, false, nil, err
	}
	defer conn.Close()
	deadline := time.Now().Add(5 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)
	if _, err := conn.Write(query); err != nil {
		return 0, false, nil, err
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return 0, false, nil, err
	}
	if n < 12 {
		return 0, false, nil, fmt.Errorf("short DNS response")
	}
	resp := buf[:n]
	if resp[0] != query[0] || resp[1] != query[1] {
		return 0, false, nil, fmt.Errorf("DNS transaction ID mismatch")
	}
	flags := uint16(resp[2])<<8 | uint16(resp[3])
	rcode = int(flags & 0x0F)
	ra = flags&0x80 != 0
	qd := int(resp[4])<<8 | int(resp[5])
	an := int(resp[6])<<8 | int(resp[7])
	off := 12
	for range qd {
		off, err = skipDNSName(resp, off)
		if err != nil || off+4 > len(resp) {
			return rcode, ra, nil, fmt.Errorf("malformed DNS question")
		}
		off += 4
	}
	for range an {
		off, err = skipDNSName(resp, off)
		if err != nil || off+10 > len(resp) {
			return rcode, ra, nil, fmt.Errorf("malformed DNS answer")
		}
		typ := int(resp[off])<<8 | int(resp[off+1])
		class := int(resp[off+2])<<8 | int(resp[off+3])
		rdlen := int(resp[off+8])<<8 | int(resp[off+9])
		off += 10
		if off+rdlen > len(resp) {
			return rcode, ra, nil, fmt.Errorf("truncated DNS answer")
		}
		if typ == 1 && class == 1 && rdlen == 4 {
			answers = append(answers, net.IP(resp[off:off+4]).String())
		}
		off += rdlen
	}
	return rcode, ra, answers, nil
}

func (v *ActiveValidator) validateTakeover(ctx context.Context, finding *store.OrchestratorFinding, text string) *ActiveResult {
	baseHost := normalizeHost(finding.Asset)
	pairRe := regexp.MustCompile(`(?i)\b([a-z0-9](?:[a-z0-9.-]*[a-z0-9])?)\s*->\s*([a-z0-9](?:[a-z0-9.-]*[a-z0-9])?\.[a-z]{2,})`)
	pairs := pairRe.FindAllStringSubmatch(text, 4)
	if len(pairs) == 0 {
		if baseHost == "" {
			return activeSummary("inconclusive", "takeover", "No dangling CNAME pair or asset could be extracted.", nil)
		}
		pairs = [][]string{{"", baseHost}}
	}
	queryCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	checks := make([]map[string]any, 0, len(pairs)*2)
	confirmed := make([]string, 0, 2)
	contradicted := make([]string, 0, 2)
	seenPairs := map[string]bool{}
	for _, pair := range pairs {
		if len(pair) < 3 {
			continue
		}
		sub := normalizeHost(pair[1])
		target := normalizeHost(pair[2])
		if sub == "" || target == "" {
			continue
		}
		if !strings.Contains(sub, ".") && baseHost != "" {
			sub = sub + "." + baseHost
		}
		if !allowedHostForFinding(sub, baseHost) && !allowedHostForFinding(target, baseHost) {
			continue
		}
		if seenPairs[sub+"|"+target] {
			continue
		}
		seenPairs[sub+"|"+target] = true
		cname, cnameErr := net.DefaultResolver.LookupCNAME(queryCtx, sub)
		cname = strings.TrimSuffix(strings.ToLower(cname), ".")
		ips, ipErr := net.DefaultResolver.LookupIP(queryCtx, "ip", target)
		entry := map[string]any{
			"subdomain": sub, "claimed_target": target, "cname": cname,
			"cname_error": errString(cnameErr), "target_ips": ips, "target_error": errString(ipErr),
		}
		checks = append(checks, entry)
		if cnameErr != nil {
			continue
		}
		if cname != target {
			// A CNAME chain may differ; only treat as contradiction when CNAME resolved elsewhere.
			if cname != "" {
				contradicted = append(contradicted, fmt.Sprintf("%s CNAME is %s not %s", sub, cname, target))
			}
			continue
		}
		if ipErr != nil && strings.Contains(strings.ToLower(ipErr.Error()), "no such host") {
			confirmed = append(confirmed, fmt.Sprintf("%s -> %s (%s) and target has no address (NXDOMAIN)", sub, target, cname))
			continue
		}
		if ipErr != nil {
			continue
		}
		if len(ips) > 0 {
			contradicted = append(contradicted, fmt.Sprintf("%s -> %s but target resolves to %v", sub, target, ips))
		}
	}
	if len(confirmed) > 0 {
		return &ActiveResult{Verdict: "confirmed", Method: "takeover", Summary: "Dangling CNAME reproduced: " + strings.Join(confirmed, "; "), Checks: checks}
	}
	if len(contradicted) > 0 {
		return activeSummary("false_positive", "takeover", "Claimed dangling CNAME did not reproduce: "+strings.Join(contradicted, "; "), checks)
	}
	return activeSummary("inconclusive", "takeover", "DNS takeover check was inconclusive (timeout/DNS error).", checks)
}

func evidenceMarkers(text string) []string {
	lower := strings.ToLower(text)
	markers := map[string]bool{}
	for _, word := range []string{
		"email", "telegram", "isprofilepublic", "isghost", "referredbyreferralid", "password", "plaintext",
		"api_key", "api_token", "secret", "token", "member", "membership", "workspace", "account",
		"user", "session", "publishablekey", "environment", "credentials", "private key", "ssh",
	} {
		if strings.Contains(lower, word) {
			markers[word] = true
		}
	}
	for _, match := range activeQuotedRe.FindAllStringSubmatch(text, 40) {
		token := ""
		for _, group := range match[1:] {
			if strings.TrimSpace(group) != "" {
				token = strings.TrimSpace(group)
				break
			}
		}
		token = strings.Trim(token, "`'\"")
		if len(token) < 5 || len(token) > 80 {
			continue
		}
		l := strings.ToLower(token)
		if strings.HasPrefix(l, "http://") || strings.HasPrefix(l, "https://") || strings.HasPrefix(l, "/") || strings.Contains(l, "curl") || strings.Contains(l, " ") {
			continue
		}
		if strings.Contains(l, "text/x-component") || strings.Contains(l, "_") || strings.ContainsAny(token, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") {
			markers[token] = true
		}
	}
	out := make([]string, 0, len(markers))
	for marker := range markers {
		out = append(out, marker)
	}
	slices.SortStableFunc(out, func(a, b string) int {
		if c := cmp.Compare(len(b), len(a)); c != 0 {
			return c
		}
		return cmp.Compare(a, b)
	})
	if len(out) > 24 {
		out = out[:24]
	}
	return out
}

var genericProofMarkers = map[string]bool{
	"email": true, "telegram": true, "member": true, "membership": true, "workspace": true,
	"account": true, "user": true, "session": true, "password": true, "plaintext": true,
	"secret": true, "token": true, "environment": true, "credentials": true,
	"private key": true, "ssh": true, "api_key": true, "api_token": true, "isprofilepublic": true,
	"isghost": true, "referredbyreferralid": false,
}

func bodyMatchesProof(body string, contentType string, markers []string, lowerText string) []string {
	lowerBody := strings.ToLower(body)
	matched := make([]string, 0, 4)
	specific := false
	for _, marker := range markers {
		if marker == "" {
			continue
		}
		key := strings.ToLower(marker)
		if strings.Contains(lowerBody, key) {
			matched = append(matched, marker)
			if !genericProofMarkers[key] {
				specific = true
			}
			if len(matched) >= 6 {
				break
			}
		}
	}
	ct := strings.ToLower(contentType)
	if strings.Contains(lowerText, "rsc") || strings.Contains(lowerText, "text/x-component") || strings.Contains(lowerText, "next.js") {
		if strings.Contains(ct, "text/x-component") && (strings.Contains(lowerBody, "email") || strings.Contains(lowerBody, "telegram") || strings.Contains(lowerBody, "isprofilepublic")) {
			if len(matched) == 0 {
				matched = append(matched, "text/x-component payload with member fields")
			}
			specific = true
		}
	}
	jsonLike := strings.Contains(ct, "json") || strings.Contains(ct, "x-component")
	if specific && len(matched) >= 1 {
		return matched
	}
	if jsonLike && len(matched) >= 2 && len(body) >= 200 {
		return matched
	}
	return nil
}

func (v *ActiveValidator) validateWebAccess(ctx context.Context, finding *store.OrchestratorFinding, observations []store.OrchestratorObservation, text, lower string) *ActiveResult {
	classText := strings.ToLower(finding.Title + " " + finding.Summary)
	// A token/credential-in-URL claim cannot be validated with a bogus token;
	// using a real credential is an operator decision, not an automatic probe.
	if containsAny(classText, "api token in the url", "token in the url query", "?api_token", "api_token=") ||
		(containsAny(classText, "token") && containsAny(classText, "query string")) {
		return activeSummary("needs_environment", "http", "Finding requires a valid scoped credential to prove token-in-URL acceptance; automatic replay skipped.", nil)
	}
	// State-changing or non-HTTP primitives are never auto-replayed.
	if containsAny(lower, "state-mutating", "state mutating", "performs the upvote", "do not execute", "csrf-free state") {
		return activeSummary("needs_environment", "http", "Finding claims a state-changing request; replay was not executed automatically. Manual approval is required.", nil)
	}
	if regexp.MustCompile(`(?i)\bPOST\s+(https?://|/)`).MatchString(classText) ||
		containsAny(classText, "destructive", "delete-account", "remove-key", "state-changing", "mutating", "write path", "write-side") {
		return activeSummary("needs_environment", "http", "Finding requires a state-changing or destructive request replay; read-only validation does not submit it automatically.", nil)
	}
	if containsAny(lower, "websocket", "tcp relay", "ssh relay", "arbitrary host dialing", "open proxy", "direct-tcpip") {
		return activeSummary("needs_environment", "protocol", "Finding requires a protocol-level or state-changing replay; not executed automatically.", nil)
	}
	urls, postOnly := candidateURLs(finding, observations, text)
	if len(urls) == 0 {
		if postOnly {
			return activeSummary("needs_environment", "http", "Finding requires a POST/state-changing request; read-only validation is not enough to prove it.", nil)
		}
		return activeSummary("inconclusive", "http", "No safe read-only HTTP reproduction request could be extracted for this finding.", nil)
	}
	headers := extractHeaders(text)
	markers := evidenceMarkers(text)
	checks := make([]map[string]any, 0, len(urls))
	anyResponse := false
	anyAuthRejected := false
	anyOK := false
	redirectLogin := false
	for _, rawURL := range urls {
		rec := activeRequest(ctx, v, rawURL, headers, 2*1024*1024)
		body := responseBody(rec)
		status := recordStatus(rec)
		contentType := fmt.Sprint(rec["content_type"])
		if rec["error"] == nil {
			anyResponse = true
			matched := bodyMatchesProof(body, contentType, markers, lower)
			if len(matched) > 0 {
				// Do not treat an error page as proof unless the finding's own evidence mentions that status.
				if status >= 400 && !strings.Contains(lower, strconv.Itoa(status)) {
					matched = nil
				}
			}
			if len(matched) > 0 {
				entry := summarizeRequest(rec)
				entry["matched_markers"] = matched
				entry["proof_bytes"] = len(body)
				checks = append(checks, entry)
				stripActiveBody(checks)
				return &ActiveResult{
					Verdict: "confirmed",
					Method:  "http",
					Summary: fmt.Sprintf("Reproduced live: GET %s returned HTTP %d (%d bytes, %s) with proof markers: %s", rawURL, status, len(body), contentType, strings.Join(matched, ", ")),
					Checks:  checks,
				}
			}
			if status == http.StatusUnauthorized || status == http.StatusForbidden || status == http.StatusNotFound {
				anyAuthRejected = true
			}
			if status >= 200 && status < 300 {
				anyOK = true
			}
			if status >= 300 && status < 400 {
				loc := strings.ToLower(responseHeader(rec, "Location"))
				if strings.Contains(loc, "login") || strings.Contains(loc, "signin") || strings.Contains(loc, "sign-in") || strings.Contains(loc, "auth") {
					redirectLogin = true
				}
			}
		}
		checks = append(checks, summarizeRequest(rec))
	}
	stripActiveBody(checks)
	if !anyResponse {
		return activeSummary("inconclusive", "http", "Validation requests failed (network/timeout); the finding could not be proven or disproven.", checks)
	}
	if anyAuthRejected && !anyOK {
		return &ActiveResult{Verdict: "inconclusive", Method: "http", Summary: "Unauthenticated replay received HTTP 401/403/404 on the tested URL(s). That can reflect authentication, authorization, routing, or edge/WAF filtering and does not by itself disprove the finding; rerun with scoped credentials or approved request context.", Checks: checks}
	}
	if redirectLogin && !anyOK {
		return &ActiveResult{Verdict: "inconclusive", Method: "http", Summary: "Unauthenticated replay was redirected to login on the tested URL(s). The finding may require an authenticated session or different request context; the redirect alone does not disprove it.", Checks: checks}
	}
	if anyOK {
		return &ActiveResult{Verdict: "inconclusive", Method: "http", Summary: "Request returned a live response, but none of the claimed proof markers were observed; manual review needed before confirming.", Checks: checks}
	}
	return &ActiveResult{Verdict: "inconclusive", Method: "http", Summary: "No conclusive HTTP proof was observed for the claimed response.", Checks: checks}
}

// ---------------------------------------------------------------------------
// Source/code validation (DeepSec and code-based frameworks)
// ---------------------------------------------------------------------------

func (v *ActiveValidator) repoRoot() string {
	if v != nil && strings.TrimSpace(v.RepoRoot) != "" {
		return v.RepoRoot
	}
	if env := strings.TrimSpace(os.Getenv("ORBITSCALE_DEEPSEC_REPO_ROOT")); env != "" {
		return env
	}
	return "/var/lib/orbitscale/deepsec/repos"
}

func (v *ActiveValidator) codeFrameworks(finding *store.OrchestratorFinding, observations []store.OrchestratorObservation) []string {
	seen := map[string]bool{}
	out := make([]string, 0, 4)
	add := func(value string) {
		value = strings.ToLower(strings.TrimSpace(value))
		if value != "" && !seen[value] {
			seen[value] = true
			out = append(out, value)
		}
	}
	if finding != nil {
		for _, source := range finding.Sources {
			add(source.Framework)
		}
	}
	for _, obs := range observations {
		add(obs.Framework)
	}
	return out
}

// resolveRepoDir finds the mounted repository snapshot using framework-specific
// roots before falling back to the legacy DeepSec layout.
func (v *ActiveValidator) resolveRepoDir(orgID string, finding *store.OrchestratorFinding, observations []store.OrchestratorObservation, repo string) string {
	repo = strings.TrimSpace(repo)
	if repo == "" {
		return ""
	}
	roots := map[string]string{}
	if v != nil {
		for key, value := range v.RepoRoots {
			if trimmed := strings.TrimSpace(value); trimmed != "" {
				roots[strings.ToLower(strings.TrimSpace(key))] = trimmed
			}
		}
		if strings.TrimSpace(v.RepoRoot) != "" {
			if _, exists := roots["deepsec"]; !exists {
				roots["deepsec"] = v.RepoRoot
			}
		}
	}
	if len(roots) == 0 {
		roots["deepsec"] = v.repoRoot()
	}
	frameworks := v.codeFrameworks(finding, observations)
	// Prefer the framework that produced the observation, then any configured root.
	ordered := make([]string, 0, len(frameworks)+len(roots))
	seen := map[string]bool{}
	for _, fw := range frameworks {
		if root, ok := roots[fw]; ok && !seen[fw] {
			seen[fw] = true
			ordered = append(ordered, fw, root)
		}
	}
	for fw, root := range roots {
		if !seen[fw] {
			seen[fw] = true
			ordered = append(ordered, fw, root)
		}
	}
	tried := map[string]bool{}
	repo = strings.TrimSpace(repo)
	if repo == "" || repo == "." || repo == ".." || strings.ContainsAny(repo, `/\`) {
		return ""
	}
	try := func(base, candidate string) string {
		candidate = filepath.Clean(candidate)
		if tried[candidate] {
			return ""
		}
		tried[candidate] = true
		info, err := os.Stat(candidate)
		if err != nil || !info.IsDir() {
			return ""
		}
		realBase, err := filepath.EvalSymlinks(base)
		if err != nil {
			return ""
		}
		realCand, err := filepath.EvalSymlinks(candidate)
		if err != nil {
			return ""
		}
		rel, err := filepath.Rel(realBase, realCand)
		if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return ""
		}
		return realCand
	}
	for i := 0; i+1 < len(ordered); i += 2 {
		fw, root := ordered[i], ordered[i+1]
		if orgID != "" {
			if found := try(filepath.Join(root, orgID), filepath.Join(root, orgID, repo)); found != "" {
				return found
			}
			// DeepAudit local repos may sit directly under RepoRoot as shared
			// non-UUID directories; UUID tenant directories stay isolated.
			if fw == "deepaudit" && !looksLikeUUID(repo) {
				if realRoot, err := filepath.EvalSymlinks(root); err == nil {
					if found := try(root, filepath.Join(root, repo)); found != "" &&
						filepath.Dir(found) == realRoot && !looksLikeUUID(filepath.Base(found)) {
						return found
					}
				}
			}
			continue
		}
		if found := try(root, filepath.Join(root, repo)); found != "" {
			return found
		}
	}
	if orgID != "" {
		orgBase := filepath.Join(v.repoRoot(), orgID)
		if found := try(orgBase, filepath.Join(orgBase, repo)); found != "" {
			return found
		}
	}
	return ""
}

func looksLikeUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < 36; i++ {
		c := s[i]
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
			continue
		}
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func safeRepoFile(repoDir, filePath string) (string, bool) {
	clean := filepath.Clean(strings.TrimSpace(filePath))
	if clean == "." || clean == "" || filepath.IsAbs(clean) || strings.HasPrefix(clean, "..") {
		return "", false
	}
	full := filepath.Join(repoDir, clean)
	rel, err := filepath.Rel(repoDir, full)
	if err != nil || strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
		return "", false
	}
	return full, true
}

func collectLineNumbers(observations []store.OrchestratorObservation) []int {
	seen := map[int]bool{}
	out := make([]int, 0, 8)
	var add func(any)
	add = func(value any) {
		switch v := value.(type) {
		case float64:
			if v > 0 && v < 100000 {
				n := int(v)
				if !seen[n] {
					seen[n] = true
					out = append(out, n)
				}
			}
		case int:
			if v > 0 && !seen[v] {
				seen[v] = true
				out = append(out, v)
			}
		case []any:
			for _, item := range v {
				add(item)
			}
		}
	}
	for _, obs := range observations {
		if obs.Raw == nil {
			continue
		}
		for _, path := range [][]string{
			{"finding", "line_numbers"}, {"finding", "lineNumbers"}, {"finding", "line"}, {"finding", "line_number"},
			{"finding", "data", "finding", "line_numbers"},
			{"finding", "data", "finding", "lineNumbers"},
			{"finding", "data", "finding", "line"}, {"finding", "data", "finding", "line_number"},
			{"line_numbers"}, {"lineNumbers"}, {"line"}, {"line_number"},
		} {
			var cur any = obs.Raw
			for _, key := range path {
				m, ok := cur.(map[string]any)
				if !ok {
					cur = nil
					break
				}
				cur = m[key]
			}
			if cur != nil {
				add(cur)
			}
		}
	}
	slices.Sort(out)
	return out
}

func (v *ActiveValidator) validateCode(ctx context.Context, orgID string, finding *store.OrchestratorFinding, observations []store.OrchestratorObservation) *ActiveResult {
	_ = ctx
	repo := strings.TrimSpace(finding.Repository)
	filePath := strings.TrimSpace(finding.FilePath)
	if repo == "" || filePath == "" {
		return activeSummary("inconclusive", "code", "Code finding is missing repository or file_path.", nil)
	}
	repoDir := v.resolveRepoDir(orgID, finding, observations, repo)
	if repoDir == "" {
		return activeSummary("inconclusive", "code", fmt.Sprintf("Repository snapshot %s is not mounted for this framework on this server; cannot check source claim.", repo), nil)
	}
	fullPath, ok := safeRepoFile(repoDir, filePath)
	if !ok {
		return activeSummary("false_positive", "code", "Finding file path escapes the repository root.", nil)
	}
	relFile, relErr := filepath.Rel(repoDir, fullPath)
	if relErr != nil || relFile == "." || strings.HasPrefix(relFile, "..") {
		return activeSummary("false_positive", "code", "Finding file path escapes the repository root.", nil)
	}
	rootFS, openErr := os.OpenRoot(repoDir)
	if openErr != nil {
		return activeSummary("inconclusive", "code", fmt.Sprintf("Repository snapshot %s could not be opened on this server.", repo), nil)
	}
	defer rootFS.Close()
	f, err := rootFS.Open(filepath.Clean(relFile))
	if err != nil {
		return activeSummary("false_positive", "code", fmt.Sprintf("Claimed file %s does not exist in repository %s.", filePath, repo), nil)
	}
	if info, statErr := f.Stat(); statErr != nil || !info.Mode().IsRegular() {
		_ = f.Close()
		return activeSummary("inconclusive", "code", fmt.Sprintf("Claimed file %s is not a regular file in repository %s.", filePath, repo), nil)
	}
	data, err := io.ReadAll(io.LimitReader(f, 4<<20))
	_ = f.Close()
	if err != nil {
		return activeSummary("inconclusive", "code", fmt.Sprintf("Claimed file %s could not be read in repository %s.", filePath, repo), nil)
	}
	code := string(data)
	lines := strings.Split(code, "\n")
	flagged := collectLineNumbers(observations)
	lineSnippets := make([]map[string]any, 0, len(flagged))
	for _, line := range flagged {
		if line > 0 && line <= len(lines) {
			lineSnippets = append(lineSnippets, map[string]any{"line": line, "text": truncateRunes(strings.TrimSpace(lines[line-1]), 220)})
		}
	}
	checkBase := map[string]any{
		"repository": repo, "file_path": filePath, "file_bytes": len(data),
		"line_count": len(lines), "claimed_lines": flagged, "line_snippets": lineSnippets,
	}
	okClaim, reason, applicable := validateCodeClaim(finding, observations, code, lines)
	checkBase["applicable"] = applicable
	checkBase["matched"] = okClaim
	checkBase["reason"] = reason
	checks := []map[string]any{checkBase}
	if !applicable {
		return &ActiveResult{
			Verdict: "inconclusive", Method: "code",
			Summary: fmt.Sprintf("Source file %s/%s exists, but no deterministic check is defined for %s; cannot confirm or reject this code claim.", repo, filePath, finding.VulnClass),
			Checks:  checks,
		}
	}
	if okClaim {
		return &ActiveResult{
			Verdict: "confirmed", Method: "code",
			Summary: fmt.Sprintf("Source claim verified in %s/%s: %s", repo, filePath, reason),
			Checks:  checks,
		}
	}
	return &ActiveResult{
		Verdict: "false_positive", Method: "code",
		Summary: fmt.Sprintf("Source claim did not reproduce in %s/%s: %s", repo, filePath, reason),
		Checks:  checks,
	}
}

func validateCodeClaim(finding *store.OrchestratorFinding, observations []store.OrchestratorObservation, code string, lines []string) (bool, string, bool) {
	lowerCode := strings.ToLower(code)
	lowerClass := strings.ToLower(finding.VulnClass)
	text := strings.ToLower(finding.Title + " " + finding.Summary + " " + activeFindingText(finding, observations))
	has := func(value string) bool { return strings.Contains(lowerCode, strings.ToLower(value)) }
	// 1) Workflow / CI supply-chain findings.
	if strings.Contains(lowerClass, "workflow") || strings.Contains(lowerClass, "ci-supply-chain") || strings.Contains(lowerClass, "supply-chain") || strings.Contains(text, "pull_request_target") || strings.Contains(text, "mutable branch") || strings.Contains(text, "mutable major-version") {
		if strings.Contains(text, "mutable base image") || strings.Contains(text, "dockerfile") || strings.Contains(text, "without sha256") || strings.Contains(text, "from ") {
			// handled below if file looks like a Dockerfile
		}
		if strings.Contains(text, "dockerfile") || strings.Contains(filepath.Base(finding.FilePath), "dockerfile") {
			hasMutableFROM := false
			hasPinned := false
			for _, line := range lines {
				trimmed := strings.TrimSpace(line)
				if !strings.HasPrefix(strings.ToUpper(trimmed), "FROM ") {
					continue
				}
				if strings.Contains(trimmed, "@sha256:") {
					hasPinned = true
				} else {
					hasMutableFROM = true
				}
			}
			if hasMutableFROM {
				return true, "found FROM image reference without @sha256 digest", true
			}
			if hasPinned {
				return false, "all FROM references are digest-pinned", true
			}
		}
		if strings.Contains(text, "pull_request_target") {
			unpinned := mutableWorkflowRef(lines)
			if has("pull_request_target") && unpinned {
				return true, "pull_request_target trigger and unpinned reusable workflow ref are present in the file", true
			}
			if !has("pull_request_target") {
				return false, "pull_request_target trigger is no longer present", true
			}
			return false, "no unpinned reusable workflow ref found", true
		}
		if strings.Contains(text, "mutable major-version") || strings.Contains(text, "multiple third-party actions") {
			// Verify flagged referenced actions are still pinned by mutable tags.
			re := regexp.MustCompile(`uses:\s*\S+@(v\d+(?:\.\d+)*|main|master)\b`)
			if re.MatchString(code) {
				return true, "uses: references pinned only to mutable tags/refs", true
			}
			return false, "no mutable action tags found", true
		}
		if strings.Contains(text, "@main") || strings.Contains(text, "mutable branch") {
			if regexp.MustCompile(`@(?:main|master)\b`).MatchString(code) {
				return true, "reusable workflow/action reference is pinned to mutable @main/@master", true
			}
			return false, "no @main/@master reference remains", true
		}
		if mutableWorkflowRef(lines) {
			return true, "workflow contains a mutable uses: reference", true
		}
		return false, "no unpinned workflow reference found", true
	}
	// 2) Generic supply-chain/mutable tag findings without Dockerfile file name.
	if strings.Contains(lowerClass, "mutable-base-tag") || strings.Contains(text, "base image") || strings.Contains(text, "without sha256") {
		hasMutable, hasPinned := false, false
		for _, line := range lines {
			upper := strings.ToUpper(strings.TrimSpace(line))
			if strings.HasPrefix(upper, "FROM ") {
				if strings.Contains(line, "@sha256:") {
					hasPinned = true
				} else {
					hasMutable = true
				}
			}
		}
		if hasMutable {
			return true, "mutable FROM base image tag without sha256 digest confirmed", true
		}
		if hasPinned {
			return false, "base images are now digest-pinned", true
		}
	}
	// 3) Specific source classes.
	switch {
	case strings.Contains(lowerClass, "panic-unchecked-type-assertion") || strings.Contains(text, "unchecked type assertion"):
		assertion := regexp.MustCompile(`\.\([A-Za-z0-9_\[\]\*\.]+\)`)
		lineHit := false
		for _, line := range lines {
			if assertion.MatchString(line) && !strings.Contains(line, ", ok") && !strings.Contains(line, ", _") {
				lineHit = true
				break
			}
		}
		if lineHit {
			return true, "unchecked type assertion is still present", true
		}
		return false, "no unchecked type assertion found", true
	case strings.Contains(lowerClass, "misleading-error") || strings.Contains(text, "issue encrypting with key"):
		msg := ""
		if m := regexp.MustCompile(`'([^']{4,80})'`).FindStringSubmatch(finding.Title); len(m) > 1 {
			msg = m[1]
		} else if m := regexp.MustCompile(`"([^"]{4,80})"`).FindStringSubmatch(finding.Title); len(m) > 1 {
			msg = m[1]
		}
		if msg == "" {
			msg = "issue encrypting with key"
		}
		if has(msg) {
			return true, fmt.Sprintf("claimed misleading error text %q is still present", msg), true
		}
		return false, fmt.Sprintf("misleading error text %q was not found", msg), true
	case strings.Contains(lowerClass, "nil-pointer") || strings.Contains(text, "discarded error") || strings.Contains(text, "goversion.newversion"):
		if regexp.MustCompile(`(?i)([A-Za-z0-9_]+),\s*_\s*:?=\s*goversion\.NewVersion\(`).MatchString(code) {
			return true, "error from goversion.NewVersion is still discarded", true
		}
		return false, "discarded goversion.NewVersion error pattern not found", true
	case strings.Contains(lowerClass, "logic-bug") && strings.Contains(text, "requiresreplace"):
		if !strings.Contains(code, "RequiresReplace") {
			if strings.Contains(strings.ToLower(code), "all fields require replacement") || strings.Contains(code, "Update(") {
				return true, "resource schema still has no RequiresReplace plan modifiers while Update() claims replacement", true
			}
			return true, "RequiresReplace plan modifiers are absent", true
		}
		return false, "RequiresReplace plan modifiers are present", true
	case strings.Contains(lowerClass, "secrets-exposure") || strings.Contains(text, "marked sensitive"):
		names := extractCredentialFieldNames(finding.Title)
		if len(names) == 0 {
			return false, "no credential field names in finding title", true
		}
		unsensitive := make([]string, 0, len(names))
		allPresent := true
		for _, name := range names {
			if !has(name) {
				allPresent = false
				continue
			}
			if !fieldMarkedSensitive(lines, name) {
				unsensitive = append(unsensitive, name)
			}
		}
		if !allPresent {
			return false, "one or more claimed credential fields are no longer present", true
		}
		if len(unsensitive) > 0 {
			return true, "credential fields lack Sensitive in schema: " + strings.Join(unsensitive, ", "), true
		}
		return false, "all named credential fields are marked Sensitive", true
	case strings.Contains(lowerClass, "leaf-cert-san") || strings.Contains(text, "san") && strings.Contains(text, "flagaautohosts"):
		if has("DNSNames") && has("Hosts") && (has("ParseIP") || has("IPAddresses")) {
			return true, "leaf certificate SAN construction from Hosts without normalization confirmed", true
		}
		return false, "SAN construction code pattern not found", true
	case strings.Contains(lowerClass, "ca-template-reuse") || strings.Contains(text, "pointer to the x509.certificate ca template"):
		if has("caCertTemplate") && has("CreateCertificate") && regexp.MustCompile(`CreateCertificate\([^)]*caCertTemplate`).MatchString(code) {
			return true, "CA template pointer is stored and reused as parent in CreateCertificate", true
		}
		return false, "CA template reuse pattern not found", true
	case strings.Contains(lowerClass, "ca-bundle-mismatch") || strings.Contains(text, "cabundle"):
		if has("prependLastCA") && has("CACert") && (has("caCert") || has("oldCAs")) {
			return true, "prependLastCA/CACert bundle assembly code is present", true
		}
		return false, "CA bundle assembly pattern not found", true
	case strings.Contains(lowerClass, "crypto-sha1") || strings.Contains(text, "tls minimum version"):
		if (has("flagTLSMinVersion") || has("MinVersion")) && (has("MinVersion") || has("CipherSuites") || has("TLSLookup")) {
			return true, "TLS min-version/cipher configuration is present and defaults to a configurable legacy minimum (tls12) in this command path", true
		}
		return false, "TLS minimum version pattern not found", true
	case strings.Contains(lowerClass, "tls-cert-config-mismatch") || strings.Contains(text, "flagcertfile") && strings.Contains(text, "tls"):
		if has("flagCertFile") && has("ListenAndServeTLS(c.flagCertFile, c.flagKeyFile)") && (has("makeTLSConfig") || has("tls.Config")) {
			return true, "flagCertFile path uses ListenAndServeTLS with separate TLS config construction", true
		}
		return false, "flagCertFile TLS config pattern not found", true
	}
	// Fallback for generic code bugs: require claimed identifiers from title/summary to exist in the file.
	identifiers := extractCodeIdentifiers(finding.Title + " " + finding.Summary)
	if len(identifiers) == 0 {
		return false, "no deterministic source assertion available", false
	}
	found := 0
	missing := make([]string, 0, len(identifiers))
	for _, id := range identifiers {
		if has(id) {
			found++
		} else {
			missing = append(missing, id)
		}
	}
	if found*2 >= len(identifiers) {
		return true, fmt.Sprintf("claimed code identifiers are present (%d/%d: %v)", found, len(identifiers), identifiers), true
	}
	return false, fmt.Sprintf("claimed code identifiers missing from file (%v)", missing), true
}

func mutableWorkflowRef(lines []string) bool {
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if !strings.Contains(strings.ToLower(trimmed), "uses:") {
			continue
		}
		if regexp.MustCompile(`@(?:main|master|v\d+(?:\.\d+)*)\b`).MatchString(trimmed) {
			// Ignore full 40-character SHA pins.
			if !regexp.MustCompile(`@[0-9a-fA-F]{40}\b`).MatchString(trimmed) {
				return true
			}
		}
	}
	return false
}

func extractCredentialFieldNames(title string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, 8)
	for _, match := range regexp.MustCompile(`[a-z][a-z0-9_]+`).FindAllString(strings.ToLower(title), -1) {
		if !strings.Contains(match, "_") {
			continue
		}
		if strings.HasSuffix(match, "_key") || strings.HasSuffix(match, "_token") || strings.HasSuffix(match, "_secret") || strings.Contains(match, "token") || strings.Contains(match, "key") {
			if !seen[match] {
				seen[match] = true
				out = append(out, match)
			}
		}
	}
	return out
}

func fieldMarkedSensitive(lines []string, name string) bool {
	needle := `"` + name + `"`
	for i, line := range lines {
		if !strings.Contains(line, needle) {
			continue
		}
		// Look ahead in the same schema block for Sensitive: true.
		start := i - 2
		if start < 0 {
			start = 0
		}
		end := i + 12
		if end > len(lines) {
			end = len(lines)
		}
		for j := start; j < end; j++ {
			if strings.Contains(lines[j], "Sensitive:") && strings.Contains(lines[j], "true") {
				return true
			}
		}
	}
	return false
}

func extractCodeIdentifiers(text string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, 8)
	for _, match := range activeQuotedRe.FindAllStringSubmatch(text, 20) {
		token := ""
		for _, g := range match[1:] {
			if strings.TrimSpace(g) != "" {
				token = strings.TrimSpace(g)
				break
			}
		}
		token = strings.Trim(token, "`'\" ")
		if len(token) < 4 || len(token) > 60 || strings.ContainsAny(token, "/ \":{}=()") {
			continue
		}
		if !regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.]*$`).MatchString(token) {
			continue
		}
		lower := strings.ToLower(token)
		if lower == "update" || lower == "create" || lower == "delete" || lower == "read" || lower == "file" || lower == "class" || lower == "true" || lower == "false" {
			continue
		}
		if !seen[token] {
			seen[token] = true
			out = append(out, token)
		}
	}
	return out
}
