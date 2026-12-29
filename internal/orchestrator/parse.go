// Package orchestrator implements the cross-framework control plane on top of
// stored framework traces, findings, and observations. Parsing and dedup keys
// are deterministic; the LLM is never allowed to invent identity or evidence.
package orchestrator

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/orbitscale-oss/orbitscale/internal/store"
)

var (
	cveRe      = regexp.MustCompile(`(?i)\bCVE-\d{4}-\d{4,7}\b`)
	cweRe      = regexp.MustCompile(`(?i)\bCWE-\d{1,5}\b`)
	domainRe   = regexp.MustCompile(`(?i)\b([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)\b`)
	pathRe     = regexp.MustCompile(`(?:^|[\s` + "`" + `"'(\[])(/[A-Za-z0-9_.~:-]{1,80}(?:/[A-Za-z0-9_.~:-]{1,80}){0,6})`)
	hostPortRe = regexp.MustCompile(`^[a-z0-9_.:-]+$`)
)

// NormalizedObservation is a parsed source claim ready for persistence.
type NormalizedObservation struct {
	Input   store.OrchestratorObservationInput
	Aliases []string
}

func anyString(value any) string {
	switch v := value.(type) {
	case string:
		return strings.TrimSpace(v)
	case json.Number:
		return v.String()
	case float64:
		if v == float64(int64(v)) {
			return strconv.FormatInt(int64(v), 10)
		}
		return strconv.FormatFloat(v, 'f', -1, 64)
	case int:
		return strconv.Itoa(v)
	case int64:
		return strconv.FormatInt(v, 10)
	case bool:
		if v {
			return "true"
		}
		return "false"
	}
	return ""
}

func anyMap(value any) map[string]any {
	if m, ok := value.(map[string]any); ok {
		return m
	}
	return nil
}

func lookupString(m map[string]any, keys ...string) string {
	for _, key := range keys {
		if m == nil {
			break
		}
		if value, ok := m[key]; ok {
			if s := anyString(value); s != "" {
				return s
			}
		}
	}
	return ""
}

func lookupMap(m map[string]any, keys ...string) map[string]any {
	for _, key := range keys {
		if m == nil {
			return nil
		}
		if value, ok := m[key]; ok {
			if out := anyMap(value); out != nil {
				return out
			}
		}
	}
	return nil
}

func lookupFloat(m map[string]any, keys ...string) float64 {
	if m == nil {
		return 0
	}
	for _, key := range keys {
		value, ok := m[key]
		if !ok || value == nil {
			continue
		}
		switch v := value.(type) {
		case float64:
			return v
		case int:
			return float64(v)
		case int64:
			return float64(v)
		case json.Number:
			if f, err := v.Float64(); err == nil {
				return f
			}
		case string:
			if f, err := strconv.ParseFloat(strings.TrimSpace(v), 64); err == nil {
				return f
			}
		}
	}
	return 0
}

func truncateRunes(value string, max int) string {
	value = strings.TrimSpace(value)
	if max <= 0 || len(value) <= max {
		return value
	}
	runes := []rune(value)
	if len(runes) <= max {
		return value
	}
	return strings.TrimSpace(string(runes[:max])) + "…"
}

func normalizeHost(raw string) string {
	raw = strings.TrimSpace(strings.ToLower(raw))
	raw = strings.Trim(raw, "`\"'()[]{}<>,;")
	if raw == "" {
		return ""
	}
	fields := strings.Fields(raw)
	for _, field := range fields {
		if strings.Contains(field, "://") {
			raw = field
			break
		}
	}
	if strings.Contains(raw, "://") {
		if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
			return strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
		}
	}
	raw = strings.TrimPrefix(raw, "//")
	if slash := strings.IndexByte(raw, '/'); slash >= 0 {
		raw = raw[:slash]
	}
	if at := strings.LastIndexByte(raw, '@'); at >= 0 {
		raw = raw[at+1:]
	}
	if colon := strings.LastIndexByte(raw, ':'); colon > 0 && !strings.Contains(raw, "]") {
		if _, err := strconv.Atoi(raw[colon+1:]); err == nil {
			raw = raw[:colon]
		}
	}
	raw = strings.TrimSuffix(strings.TrimSpace(raw), ".")
	if !hostPortRe.MatchString(raw) {
		return ""
	}
	return raw
}

func normalizeURL(raw string) (string, string, string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", ""
	}
	fields := strings.Fields(raw)
	for _, field := range fields {
		if strings.HasPrefix(strings.ToLower(field), "http://") || strings.HasPrefix(strings.ToLower(field), "https://") {
			raw = field
			break
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return normalizeHost(raw), "", ""
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "" {
		return "", "", ""
	}
	u.Host = host
	route := normalizeRoute(u.Path)
	if route == "" {
		route = "/"
	}
	u.RawQuery = ""
	u.Fragment = ""
	return host, u.String(), route
}

func normalizeRoute(route string) string {
	route = strings.TrimSpace(route)
	if route == "" {
		return ""
	}
	if idx := strings.IndexAny(route, "?#"); idx >= 0 {
		route = route[:idx]
	}
	if !strings.HasPrefix(route, "/") {
		route = "/" + route
	}
	for strings.Contains(route, "//") {
		route = strings.ReplaceAll(route, "//", "/")
	}
	route = strings.ToLower(route)
	route = strings.TrimRight(route, "/")
	if route == "" {
		return "/"
	}
	return route
}

func routeFromText(text string) string {
	text = strings.TrimSpace(text)
	if text == "" {
		return ""
	}
	if m := pathRe.FindStringSubmatch(text); len(m) > 1 {
		route := normalizeRoute(m[1])
		if route != "/" && len(route) <= 160 && !strings.Contains(route, "://") {
			return route
		}
	}
	return ""
}

func parameterFromURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.RawQuery == "" {
		return ""
	}
	keys := make([]string, 0)
	for key := range u.Query() {
		if strings.TrimSpace(key) != "" {
			keys = append(keys, strings.ToLower(strings.TrimSpace(key)))
		}
	}
	slices.Sort(keys)
	if len(keys) > 0 {
		return keys[0]
	}
	return ""
}

func normalizeClass(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" {
		return ""
	}
	if m := cweRe.FindString(value); m != "" {
		return strings.ToLower(m)
	}
	var b strings.Builder
	lastDash := false
	for _, r := range value {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			b.WriteRune(r)
			lastDash = false
		default:
			if !lastDash {
				b.WriteByte('-')
				lastDash = true
			}
		}
	}
	out := strings.Trim(b.String(), "-")
	if len(out) > 64 {
		out = strings.Trim(out[:64], "-")
	}
	return out
}

func normalizeTitle(value string) string {
	value = strings.ToLower(strings.Join(strings.Fields(strings.TrimSpace(value)), " "))
	return truncateRunes(value, 180)
}

func parseConfidence(value any) int {
	switch v := value.(type) {
	case float64:
		if v > 0 && v <= 1 {
			return int(v * 100)
		}
		return clampInt(int(v), 0, 100)
	case int:
		if v > 0 && v <= 1 {
			return v * 100
		}
		return clampInt(v, 0, 100)
	case string:
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "certain", "verified", "confirmed", "high":
			return 82
		case "medium", "moderate":
			return 65
		case "low":
			return 45
		default:
			if f, err := strconv.ParseFloat(strings.TrimSpace(v), 64); err == nil {
				return parseConfidence(f)
			}
		}
	}
	return 0
}

func clampInt(value, lo, hi int) int {
	if value < lo {
		return lo
	}
	if value > hi {
		return hi
	}
	return value
}

func aliasHash(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:16])
}

// BuildAliasesAndFingerprint computes layered strong identities for an observation.
func BuildAliasesAndFingerprint(in *store.OrchestratorObservationInput) ([]string, string) {
	asset := normalizeHost(in.Asset)
	if asset == "" {
		host, _, _ := normalizeURL(in.Asset)
		asset = host
	}
	class := normalizeClass(in.VulnClass)
	cwe := strings.ToLower(strings.TrimSpace(in.CWE))
	if m := cweRe.FindString(cwe); m != "" {
		cwe = strings.ToLower(m)
	}
	if class == "" {
		class = cwe
	}
	repo := strings.ToLower(strings.TrimSpace(in.Repository))
	file := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(in.FilePath, "./")))
	route := normalizeRoute(in.Route)
	if route == "/" {
		route = ""
	}
	aliases := make([]string, 0, 12)
	add := func(kind, value string) {
		value = strings.ToLower(strings.TrimSpace(value))
		if value != "" {
			aliases = append(aliases, kind+":"+value)
		}
	}
	framework := strings.ToLower(strings.TrimSpace(in.Framework))
	source := strings.ToLower(strings.TrimSpace(in.SourceFindingID))
	if source != "" {
		add("source", framework+"|"+strings.ToLower(strings.TrimSpace(in.TaskID))+"|"+source)
	} else {
		add("fallback", framework+"|"+strings.ToLower(strings.TrimSpace(in.TaskID))+"|"+aliasHash(in.Title+"|"+in.Summary))
	}
	if id := lookupString(in.RawRef, "exposure_finding_id"); id != "" {
		add("exposure", id)
	}
	if file != "" {
		repoKey := repo
		if repoKey == "" {
			repoKey = asset
		}
		if repoKey != "" {
			add("code", repoKey+"|"+file+"|"+firstNonEmpty(class, cwe, "unknown"))
		}
	}
	cve := strings.ToUpper(strings.TrimSpace(in.CVEID))
	pkg := strings.ToLower(strings.TrimSpace(in.PackageName))
	if in.PackageVersion != "" {
		pkg += "@" + strings.ToLower(strings.TrimSpace(in.PackageVersion))
	}
	if cve != "" {
		if asset != "" && pkg != "" {
			add("cve", cve+"|"+asset+"|"+pkg)
		} else if asset != "" {
			add("cve", cve+"|"+asset)
		} else if pkg != "" {
			add("cve", cve+"|"+pkg)
		} else {
			add("cve", cve)
		}
		if asset != "" {
			add("cveasset", cve+"|"+asset)
		}
		if pkg != "" {
			add("cvepkg", cve+"|"+pkg)
		}
	}
	if asset != "" {
		if route != "" && (class != "" || cwe != "") {
			add("web", asset+"|"+route+"|"+firstNonEmpty(cwe, class))
			if cwe != "" {
				add("webcwe", asset+"|"+route+"|"+cwe)
			}
		} else if class != "" || cwe != "" {
			add("class", asset+"|"+firstNonEmpty(cwe, class))
		}
		if title := normalizeTitle(in.Title); title != "" {
			add("title", asset+"|"+title)
		}
	}
	aliases = uniqueStrings(aliases)
	priority := func(alias string) int {
		switch {
		case strings.HasPrefix(alias, "code:"):
			return 10
		case strings.HasPrefix(alias, "cve:"):
			return 20
		case strings.HasPrefix(alias, "cveasset:"):
			return 21
		case strings.HasPrefix(alias, "cvepkg:"):
			return 22
		case strings.HasPrefix(alias, "web:"), strings.HasPrefix(alias, "webcwe:"):
			return 30
		case strings.HasPrefix(alias, "class:"):
			return 40
		case strings.HasPrefix(alias, "exposure:"):
			return 45
		case strings.HasPrefix(alias, "title:"):
			return 50
		case strings.HasPrefix(alias, "source:"):
			return 70
		default:
			return 80
		}
	}
	primaryAlias := aliases[0]
	for _, alias := range aliases[1:] {
		if priority(alias) < priority(primaryAlias) {
			primaryAlias = alias
		} else if priority(alias) == priority(primaryAlias) && alias < primaryAlias {
			primaryAlias = alias
		}
	}
	return aliases, aliasHash(primaryAlias)
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func uniqueStrings(values []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(values))
	for _, value := range values {
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		out = append(out, value)
	}
	slices.Sort(out)
	return out
}

func findAssetFromFinding(fw string, f, data, nested, traceRaw map[string]any, scopeDomain string) (asset, target, fullURL, route, param, repository, commitRef, filePath, symbol string) {
	repository = firstNonEmpty(lookupString(f, "repository", "repo"), lookupString(data, "repository", "repo"), lookupString(traceRaw, "repository", "repo"))
	commitRef = firstNonEmpty(lookupString(f, "commit", "commit_ref", "sha"), lookupString(data, "commit", "commit_ref"), lookupString(traceRaw, "commit", "commit_ref"))
	filePath = firstNonEmpty(lookupString(f, "file_path", "path", "file"), lookupString(data, "file_path", "path", "file"), lookupString(nested, "file_path", "path", "file"))
	symbol = firstNonEmpty(lookupString(f, "symbol", "function", "class_name"), lookupString(data, "symbol", "function", "class_name"), lookupString(nested, "symbol", "function", "class_name"))

	if list, ok := f["assets"].([]any); ok {
		for _, item := range list {
			m := anyMap(item)
			if m == nil {
				continue
			}
			raw := firstNonEmpty(anyString(m["label"]), anyString(m["url"]), anyString(m["value"]), anyString(m["domain"]), anyString(m["ip"]))
			if raw == "" {
				continue
			}
			host, u, r := normalizeURL(raw)
			if host == "" {
				host = normalizeHost(raw)
			}
			if host != "" {
				asset = host
				fullURL = u
				route = r
				if fullURL != "" {
					param = parameterFromURL(fullURL)
				}
				break
			}
		}
	}
	if asset == "" {
		raw := firstNonEmpty(
			lookupString(data, "target", "url", "endpoint", "host", "domain", "asset"),
			lookupString(nested, "target", "url", "endpoint", "host", "domain", "asset"),
			lookupString(f, "target", "url", "endpoint", "host", "domain", "asset"),
		)
		if raw != "" {
			host, u, r := normalizeURL(raw)
			if host == "" {
				host = normalizeHost(raw)
			}
			asset = host
			fullURL = u
			route = r
			if fullURL != "" {
				param = parameterFromURL(fullURL)
			}
		}
	}
	if route == "/" {
		route = ""
	}
	if repository != "" {
		if asset == "" || awsLikeCodeFinding(fw, filePath) {
			asset = repository
			if fullURL == "" {
				target = repository
				if filePath != "" {
					target = repository + ":" + filePath
				}
			}
		}
	}
	if route == "" {
		if p := lookupString(data, "path"); p != "" {
			route = normalizeRoute(p)
		}
	}
	if route == "" {
		route = routeFromText(firstNonEmpty(lookupString(f, "title", "name"), lookupString(data, "title")))
	}
	if route == "" {
		route = routeFromText(lookupString(f, "summary", "description"))
	}
	if param == "" {
		param = firstNonEmpty(lookupString(f, "parameter", "param"), lookupString(data, "parameter", "param"))
	}
	if asset == "" {
		if scopeDomain != "" {
			asset = normalizeHost(scopeDomain)
		} else if m := domainRe.FindStringSubmatch(lookupString(f, "summary") + " " + lookupString(f, "title") + " " + lookupString(data, "description")); len(m) > 1 {
			asset = normalizeHost(m[1])
		}
	}
	if target == "" {
		target = firstNonEmpty(fullURL, asset, repository)
	}
	return
}

func awsLikeCodeFinding(framework, filePath string) bool {
	if strings.EqualFold(framework, "deepsec") {
		return true
	}
	return filePath != ""
}

func parseTraceTokens(traceDoc map[string]any) (input, output, total int64, cost float64) {
	tokens := lookupMap(traceDoc, "tokens")
	if tokens == nil {
		return
	}
	input = int64(lookupFloat(tokens, "input_tokens", "input"))
	output = int64(lookupFloat(tokens, "output_tokens", "output"))
	total = int64(lookupFloat(tokens, "total_tokens", "total", "tokens"))
	cost = lookupFloat(tokens, "cost_usd", "cost")
	if total == 0 {
		total = input + output
	}
	return
}

// ParseTraceFindings converts one stored framework trace into normalized observations.
func ParseTraceFindings(bundle store.OrchestratorTraceBundle) ([]NormalizedObservation, error) {
	var doc map[string]any
	if len(bundle.Trace) == 0 {
		return nil, nil
	}
	if err := json.Unmarshal(bundle.Trace, &doc); err != nil {
		return nil, fmt.Errorf("decode %s trace %s: %w", bundle.Framework, bundle.TaskID, err)
	}
	findingsRaw, _ := doc["findings"].([]any)
	if len(findingsRaw) == 0 {
		return nil, nil
	}
	traceRaw := anyMap(doc["raw"])
	scopeDomain := normalizeHost(bundle.ScopeDomain)
	out := make([]NormalizedObservation, 0, len(findingsRaw))
	for index, item := range findingsRaw {
		f := anyMap(item)
		if f == nil {
			continue
		}
		data := anyMap(f["data"])
		nested := lookupMap(data, "finding")
		if nested == nil {
			nested = data
		}
		title := firstNonEmpty(lookupString(f, "title", "name"), lookupString(data, "title", "name"), lookupString(nested, "title", "name"))
		summary := firstNonEmpty(lookupString(f, "summary", "description", "impact"), lookupString(data, "summary", "description", "impact"), lookupString(nested, "description", "summary", "impact"))
		if title == "" {
			title = truncateRunes(firstNonEmpty(summary, "Untitled finding"), 160)
		}
		summary = truncateRunes(summary, 4000)
		severityRaw := firstNonEmpty(lookupString(f, "severity"), lookupString(data, "severity"), lookupString(nested, "severity"))
		severity := store.NormalizeOrchestratorSeverity(severityRaw)
		cvss := lookupFloat(f, "cvss")
		if cvss == 0 {
			cvss = lookupFloat(data, "cvss")
		}
		if cvss == 0 {
			cvss = lookupFloat(nested, "cvss")
		}
		if cvss < 0 {
			cvss = 0
		}
		if cvss > 10 {
			cvss = 10
		}
		vulnClass := firstNonEmpty(
			lookupString(f, "vuln_class", "vulnclass", "category", "vulnerability_type"),
			lookupString(data, "vuln_class", "vulnclass", "category", "finding_class", "type", "vulnerability_type"),
			lookupString(nested, "vulnSlug", "vuln_class", "category", "vulnerability_type"),
		)
		cve := firstNonEmpty(lookupString(f, "cve_id", "cve"), lookupString(data, "cve_id", "cve"), lookupString(nested, "cve_id", "cve"))
		if cve == "" {
			if m := cveRe.FindString(title + " " + summary + " " + lookupString(data, "description")); m != "" {
				cve = m
			}
		}
		cwe := firstNonEmpty(lookupString(f, "cwe", "cwe_id"), lookupString(data, "cwe", "cwe_id"), lookupString(nested, "cwe", "cwe_id"))
		if cwe == "" {
			if m := cweRe.FindString(vulnClass + " " + title + " " + summary); m != "" {
				cwe = m
			}
		}
		if vulnClass == "" {
			vulnClass = firstNonEmpty(cwe, "finding")
		}
		asset, target, fullURL, route, param, repository, commitRef, filePath, symbol := findAssetFromFinding(
			bundle.Framework, f, data, nested, traceRaw, scopeDomain,
		)
		if asset == "" && bundle.ScopeDomain != "" {
			asset = scopeDomain
		}
		packageName := firstNonEmpty(lookupString(f, "package", "package_name"), lookupString(data, "package", "package_name"), lookupString(nested, "package"))
		packageVersion := firstNonEmpty(lookupString(f, "package_version", "version"), lookupString(data, "package_version", "version"), lookupString(nested, "version"))

		status := firstNonEmpty(lookupString(f, "status"), lookupString(data, "status"))
		verification := firstNonEmpty(lookupString(f, "verification", "verification_status"), lookupString(data, "verification"), lookupString(nested, "verification"))
		validationState := "candidate"
		switch strings.ToLower(status) {
		case "false_positive", "rejected":
			validationState = "false_positive"
		case "confirmed", "verified", "validated":
			validationState = "confirmed"
		}
		switch strings.ToLower(verification) {
		case "confirmed", "verified", "validated", "cairn_fact":
			if validationState != "false_positive" {
				validationState = "confirmed"
			}
		}
		confidence := parseConfidence(firstNonEmpty(
			lookupString(f, "confidence"), lookupString(data, "confidence"), lookupString(nested, "confidence"),
			lookupString(f, "verification"), lookupString(data, "verification"),
		))
		if confidence == 0 {
			confidence = 60
			if validationState == "confirmed" {
				confidence = 82
			}
		}
		if validationState == "confirmed" && confidence < 80 {
			confidence = 80
		}
		evidenceText := firstNonEmpty(lookupString(f, "evidence"), lookupString(data, "evidence"), lookupString(nested, "evidence"))
		poc := firstNonEmpty(lookupString(data, "poc_description"), lookupString(data, "poc_script_code"), lookupString(f, "poc"))
		sourceID := firstNonEmpty(lookupString(f, "external_id", "id", "source_fact_id"), lookupString(f, "fact_id"))
		if sourceID == "" {
			sourceID = fmt.Sprintf("finding-%s", aliasHash(title)[:12])
		}
		rawFindingID := firstNonEmpty(lookupString(f, "id"), lookupString(f, "external_id"), sourceID)
		sourceKey := fmt.Sprintf("%s:%s:%s", strings.ToLower(bundle.Framework), bundle.TaskID, sourceID)
		evidence := map[string]any{
			"framework": bundle.Framework, "task_id": bundle.TaskID,
			"source_finding_id": sourceID, "trace_id": bundle.ID,
			"trace_sha256": bundle.SHA256, "severity": severity,
			"evidence_text": truncateRunes(evidenceText, 6000),
		}
		if summary != "" {
			evidence["summary"] = truncateRunes(summary, 1200)
		}
		if poc != "" {
			evidence["poc"] = truncateRunes(poc, 3000)
		}
		if verification != "" {
			evidence["verification"] = verification
		}
		if status != "" {
			evidence["source_status"] = status
		}
		rawRef := map[string]any{
			"framework": bundle.Framework, "task_id": bundle.TaskID,
			"trace_id": bundle.ID, "trace_sha256": bundle.SHA256,
			"trace_revision": 0, "raw_finding_id": rawFindingID,
			"source_finding_id": sourceID, "source_key": sourceKey,
			"scope_id": bundle.ScopeID, "repository": repository,
			"file_path": filePath, "collected_at": bundle.CollectedAt.UTC().Format(time.RFC3339),
		}
		raw := map[string]any{
			"finding": f, "framework": bundle.Framework, "task_id": bundle.TaskID,
			"task_name": bundle.TaskName, "index": index,
		}
		input := store.OrchestratorObservationInput{
			ScopeID: bundle.ScopeID, SourceKey: sourceKey, SourceKind: "framework",
			Framework: bundle.Framework, TaskID: bundle.TaskID, TaskName: bundle.TaskName,
			TraceID: bundle.ID, SourceFindingID: sourceID, Title: truncateRunes(title, 500),
			Summary: summary, Severity: severity, CVSS: cvss, CVEID: strings.ToUpper(cve),
			CWE: strings.ToUpper(cwe), VulnClass: truncateRunes(vulnClass, 200), Asset: asset,
			Target: target, URL: fullURL, Route: route, Parameter: param,
			Repository: repository, CommitRef: commitRef, FilePath: filePath, Symbol: symbol,
			PackageName: packageName, PackageVersion: packageVersion, Status: status,
			ValidationState: validationState, Confidence: confidence, Evidence: evidence,
			RawRef: rawRef, Raw: raw,
		}
		aliases, fingerprint := BuildAliasesAndFingerprint(&input)
		input.Aliases = aliases
		input.Fingerprint = fingerprint
		out = append(out, NormalizedObservation{Input: input, Aliases: aliases})
	}
	return out, nil
}

// ParseExposureFinding converts a canonical checkup/campaign exposure into a source observation.
func ParseExposureFinding(f store.ExposureFinding) NormalizedObservation {
	framework := "checkup"
	for _, source := range f.Sources {
		if strings.EqualFold(source, "campaign") {
			framework = "campaign"
			break
		}
	}
	asset, fullURL, route := normalizeURL(f.URL)
	if asset == "" {
		asset, fullURL, route = normalizeURL(f.Target)
	}
	if asset == "" {
		asset = normalizeHost(f.Asset)
	}
	if asset == "" {
		asset = normalizeHost(f.Target)
	}
	route = normalizeRoute(route)
	if route == "/" {
		route = ""
	}
	if route == "" {
		route = routeFromText(f.URL + " " + f.Target)
	}
	param := parameterFromURL(f.URL)
	title := truncateRunes(f.Title, 500)
	summary := truncateRunes(f.Summary, 4000)
	sourceID := f.ID
	sourceKey := fmt.Sprintf("%s:%s", framework, f.ID)
	evidence := map[string]any{}
	for k, v := range f.Evidence {
		evidence[k] = v
	}
	evidence["framework"] = framework
	evidence["exposure_finding_id"] = f.ID
	rawRef := map[string]any{
		"framework": framework, "source_kind": "exposure",
		"exposure_finding_id": f.ID, "fingerprint": f.Fingerprint,
		"scope_id": f.ScopeID, "sources": f.Sources, "source_key": sourceKey,
	}
	raw := map[string]any{
		"exposure_finding_id": f.ID, "source": framework, "sources": f.Sources,
		"native": f.Native, "evidence": f.Evidence,
	}
	input := store.OrchestratorObservationInput{
		ScopeID: f.ScopeID, SourceKey: sourceKey, SourceKind: "checkup",
		Framework: framework, TaskID: f.ID, SourceFindingID: sourceID,
		Title: title, Summary: summary, Severity: f.Severity, CVSS: f.CVSS,
		CVEID: f.CVEID, CWE: f.CWE, VulnClass: firstNonEmpty(f.Kind, f.CWE, "exposure"),
		Asset: asset, Target: firstNonEmpty(f.Target, f.URL, asset),
		URL: fullURL, Route: route, Parameter: param,
		Status: f.Status, ValidationState: f.ValidationState, Confidence: f.Confidence,
		Evidence: evidence, RawRef: rawRef, Raw: raw,
	}
	aliases, fingerprint := BuildAliasesAndFingerprint(&input)
	input.Aliases = aliases
	input.Fingerprint = fingerprint
	return NormalizedObservation{Input: input, Aliases: aliases}
}
