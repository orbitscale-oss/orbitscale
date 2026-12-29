package pentagi

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var (
	urlPattern  = regexp.MustCompile(`(?i)\bhttps?://[^\s<>"'` + "`" + `]+`)
	ipPattern   = regexp.MustCompile(`\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}(?::\d{1,5})?\b`)
	hostPattern = regexp.MustCompile(`(?i)\b(?:[a-z0-9](?:[a-z0-9_-]{0,62})\.)+[a-z0-9](?:[a-z0-9_-]{0,62})\b`)
	ansiPattern = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]`)
)

// Extract normalizes structured PentAGI output and conservative observations
// found in task, agent, and terminal text. The parser never treats model prose
// as a confirmed finding; findings require an explicit structured record.
func Extract(detail *Detail) ([]Asset, []Finding) {
	return ExtractScoped(detail, "")
}

// ExtractScoped applies the tenant scope to heuristic URL, hostname, and IP
// observations. Structured assets/findings emitted by the framework are
// retained, except URLs/domains that clearly belong to a third-party source.
func ExtractScoped(detail *Detail, scopeDomain string) ([]Asset, []Finding) {
	if detail == nil {
		return nil, nil
	}
	assets := map[string]Asset{}
	findings := map[string]Finding{}
	add := func(a Asset, source string) {
		a = normalizeAsset(a, source)
		if a.Value == "" || isPlaceholderAsset(a) {
			return
		}
		if a.Type == "ip" && a.Port == nil {
			for _, existing := range assets {
				if existing.Type != "ip" && existing.IP == a.IP && existing.Domain == a.Domain {
					return
				}
			}
		}
		if _, ok := assets[a.ExternalID]; !ok {
			assets[a.ExternalID] = a
		}
	}
	addFinding := func(f Finding, source string) {
		if !isSubstantiveFinding(f) {
			return
		}
		f = normalizeFinding(f, source)
		if !IsValidFinding(f) {
			return
		}
		if _, ok := findings[f.ExternalID]; !ok {
			findings[f.ExternalID] = f
		}
	}

	texts := collectTexts(detail)
	for _, text := range texts {
		for _, value := range jsonValues(text.Value) {
			walkStructured(value, text.Source, add, addFinding)
		}
		walkTextObservations(text.Value, text.Source, scopeDomain, add)
	}

	assetList := make([]Asset, 0, len(assets))
	for _, a := range assets {
		if assetInScope(a, scopeDomain) {
			assetList = append(assetList, a)
		}
	}
	slices.SortFunc(assetList, func(a, b Asset) int {
		if a.Type != b.Type {
			return cmp.Compare(a.Type, b.Type)
		}
		return cmp.Compare(a.Value, b.Value)
	})
	findingList := make([]Finding, 0, len(findings))
	for _, f := range findings {
		findingList = append(findingList, f)
	}
	slices.SortFunc(findingList, func(a, b Finding) int {
		return cmp.Compare(a.ExternalID, b.ExternalID)
	})
	return assetList, findingList
}

// TerminalTaskFailure reports the terminal error PentAGI writes when its task
// runner gives up but leaves the parent flow in a non-terminal state such as
// "waiting". The report row is authoritative; ordinary tool or model errors
// are ignored because PentAGI may retry them.
func TerminalTaskFailure(detail *Detail) string {
	if detail == nil {
		return ""
	}
	for i := len(detail.MsgLogs) - 1; i >= 0; i-- {
		row := detail.MsgLogs[i]
		if !strings.EqualFold(stringAt(row, "type"), "report") {
			continue
		}
		message := stringAt(row, "message", "result")
		if strings.HasPrefix(strings.ToLower(message), "the task stopped on an error:") {
			return message
		}
	}
	return ""
}

type sourceText struct {
	Source string
	Value  string
}

func collectTexts(d *Detail) []sourceText {
	out := make([]sourceText, 0, 64)
	add := func(source, value string) {
		if value = strings.TrimSpace(value); value != "" {
			out = append(out, sourceText{Source: source, Value: value})
		}
	}
	for _, task := range d.Tasks {
		add(fmt.Sprintf("task:%d:result", task.ID), task.Result)
		for _, sub := range task.Subtasks {
			add(fmt.Sprintf("subtask:%d:result", sub.ID), sub.Result)
		}
	}
	for i, row := range d.AgentLogs {
		add(fmt.Sprintf("agentlog:%d:result", i), stringAt(row, "result"))
	}
	for i, row := range d.MsgLogs {
		add(fmt.Sprintf("msglog:%d:result", i), stringAt(row, "result"))
	}
	for i, row := range d.TermLogs {
		add(fmt.Sprintf("termlog:%d:text", i), stringAt(row, "text"))
	}
	return out
}

func jsonValues(text string) []any {
	out := make([]any, 0)
	for i := 0; i < len(text); i++ {
		if text[i] != '{' && text[i] != '[' {
			continue
		}
		dec := json.NewDecoder(strings.NewReader(text[i:]))
		var value any
		if err := dec.Decode(&value); err == nil {
			out = append(out, value)
			if off := int(dec.InputOffset()); off > 1 {
				i += off - 1
			}
		}
	}
	return out
}

func walkStructured(value any, source string, add func(Asset, string), addFinding func(Finding, string)) {
	switch v := value.(type) {
	case []any:
		for _, item := range v {
			walkStructured(item, source, add, addFinding)
		}
	case map[string]any:
		if rawAssets, ok := lookup(v, "assets"); ok {
			if list, ok := rawAssets.([]any); ok {
				for _, item := range list {
					if row, ok := item.(map[string]any); ok {
						add(assetFromMap(row), source)
					}
				}
			}
		}
		if rawFindings, ok := lookup(v, "findings", "vulnerabilities", "vulns"); ok {
			if list, ok := rawFindings.([]any); ok {
				for _, item := range list {
					if row, ok := item.(map[string]any); ok {
						addFinding(findingFromMap(row), source)
					}
				}
			}
		}
		if _, hasType := lookup(v, "type", "asset_type"); hasType {
			add(assetFromMap(v), source)
		}
		if _, hasSeverity := lookup(v, "severity"); hasSeverity {
			if _, hasName := lookup(v, "name", "title", "vulnerability"); hasName {
				addFinding(findingFromMap(v), source)
			}
		}
		for key, child := range v {
			if key == "assets" || key == "findings" || key == "vulnerabilities" || key == "vulns" {
				continue
			}
			walkStructured(child, source, add, addFinding)
		}
	}
}

func assetFromMap(row map[string]any) Asset {
	typ := strings.ToLower(strings.TrimSpace(stringAt(row, "type", "asset_type", "kind")))
	value := stringAt(row, "value", "target", "host", "hostname")
	rawURL := stringAt(row, "url", "endpoint")
	rawIP := stringAt(row, "ip", "address")
	domain := stringAt(row, "domain", "hostname", "fqdn")
	if rawURL == "" && typ == "url" && (strings.HasPrefix(value, "http://") || strings.HasPrefix(value, "https://")) {
		rawURL = value
	}
	if typ == "service" && domain == "" {
		if host, _, err := net.SplitHostPort(value); err == nil {
			domain = strings.Trim(host, "[]")
			if rawIP == "" && net.ParseIP(domain) != nil {
				rawIP = domain
			}
		}
	}
	if rawURL != "" {
		if value == "" {
			value = rawURL
		}
		if typ == "" {
			typ = "url"
		}
		if u, err := url.Parse(rawURL); err == nil {
			if domain == "" {
				domain = u.Hostname()
			}
			if rawIP == "" && net.ParseIP(u.Hostname()) != nil {
				rawIP = u.Hostname()
			}
		}
	}
	if rawIP != "" {
		if typ == "" {
			typ = "ip"
		}
		if value == "" {
			value = rawIP
		}
	}
	if domain != "" {
		if typ == "" {
			typ = "domain"
		}
		if value == "" {
			value = domain
		}
	}
	var port *int
	if n := intAt(row, "port", "port_number"); n > 0 && n <= 65535 {
		port = new(int(n))
	}
	service := stringAt(row, "service", "protocol", "product")
	if typ == "" {
		typ = "observation"
	}
	return Asset{
		Type: typ, Value: value, IP: rawIP, Domain: domain, URL: rawURL,
		Port: port, Service: service, Evidence: stringAt(row, "evidence", "detail", "description"),
		Data: row,
	}
}

func findingFromMap(row map[string]any) Finding {
	rawSeverity := stringAt(row, "severity", "risk", "level")
	if isTemplateEnum(rawSeverity) {
		return Finding{}
	}
	if isNegativeVerdict(stringAt(row, "verdict", "finding_status", "result_type")) {
		return Finding{}
	}
	name := stringAt(row, "name", "title", "vulnerability", "vuln", "issue")
	if isPlaceholderText(name) {
		return Finding{}
	}
	summary := cleanFieldText(textAt(row,
		"summary", "description", "details", "detail", "impact",
		"observation", "reason", "finding", "message", "notes",
	))
	if summary == "" {
		summary = cleanFieldText(textAt(row, "hypothesis", "method", "remediation", "recommendation", "mitigation"))
	}
	evidence := cleanFieldText(textAt(row,
		"key_evidence", "evidence", "proof", "reproduction",
		"poc", "poc_description", "poc_script_code",
		"output", "request", "response", "command",
	))
	if filesText := cleanFieldText(textAt(row, "evidence_files")); filesText != "" {
		if evidence == "" {
			evidence = filesText
		} else if !strings.Contains(evidence, filesText) {
			evidence += "\n\nEvidence files:\n" + filesText
		}
	}
	return Finding{
		Name:     name,
		Severity: normalizeSeverity(rawSeverity),
		Status:   stringAt(row, "status", "state", "verification_status"),
		Summary:  summary,
		Evidence: evidence,
		Data:     row,
	}
}

func walkTextObservations(text, source, scopeDomain string, add func(Asset, string)) {
	text = ansiPattern.ReplaceAllString(text, "")
	for _, raw := range urlPattern.FindAllString(text, -1) {
		raw = strings.TrimRight(raw, ".,;:)]}")
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" {
			continue
		}
		if !hostInScope(u.Hostname(), scopeDomain) {
			continue
		}
		port := 0
		if p := u.Port(); p != "" {
			port, _ = strconv.Atoi(p)
		} else if u.Scheme == "https" {
			port = 443
		} else if u.Scheme == "http" {
			port = 80
		}
		var portPtr *int
		if port > 0 {
			portPtr = new(port)
		}
		host := u.Hostname()
		a := Asset{Type: "url", Value: raw, URL: raw, Domain: host, Port: portPtr, Evidence: source}
		if net.ParseIP(host) != nil {
			a.IP = host
		}
		add(a, source)
		add(Asset{Type: "domain", Value: host, Domain: host, Evidence: source}, source)
		if portPtr != nil {
			add(Asset{
				Type: "service", Value: fmt.Sprintf("%s:%d", host, *portPtr),
				IP: a.IP, Domain: host, URL: raw, Port: portPtr,
				Service: u.Scheme, Evidence: source,
			}, source)
		}
	}
	if scope := normalizeScopeDomain(scopeDomain); scope != "" {
		mappingPattern := regexp.MustCompile(`(?im)(?:^|\s)((?:[a-z0-9](?:[a-z0-9_-]{0,62})\.)*` +
			regexp.QuoteMeta(scope) + `)\s+.*\bA=\[\s*([0-9a-f:. ]+)\s*\]`)
		for _, match := range mappingPattern.FindAllStringSubmatch(text, -1) {
			host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(match[1]), "."))
			add(Asset{Type: "domain", Value: host, Domain: host, Evidence: source}, source)
			for _, rawIP := range strings.Fields(match[2]) {
				addr, err := netip.ParseAddr(rawIP)
				if err != nil || !isPublicAddr(addr) {
					continue
				}
				add(Asset{Type: "ip", Value: addr.String(), IP: addr.String(), Domain: host, Evidence: source}, source)
			}
		}
	}
	for _, line := range strings.Split(text, "\n") {
		if scope := normalizeScopeDomain(scopeDomain); scope != "" && !strings.Contains(strings.ToLower(line), scope) {
			continue
		}
		lineHost := scopedHostInLine(line, scopeDomain)
		for _, raw := range ipPattern.FindAllString(line, -1) {
			host, portText, _ := strings.Cut(raw, ":")
			addr, err := netip.ParseAddr(host)
			if err != nil || !isPublicAddr(addr) {
				continue
			}
			a := Asset{Type: "ip", Value: addr.String(), IP: addr.String(), Domain: lineHost, Evidence: source}
			if portText != "" {
				if p, err := strconv.Atoi(portText); err == nil && p > 0 && p <= 65535 {
					a.Port = new(p)
					a.Type = "service"
					a.Value = fmt.Sprintf("%s:%d", addr.String(), *a.Port)
				}
			}
			add(a, source)
		}
	}
}

func scopedHostInLine(line, scopeDomain string) string {
	scope := normalizeScopeDomain(scopeDomain)
	if scope == "" {
		return ""
	}
	for _, host := range hostPattern.FindAllString(line, -1) {
		host = strings.TrimSuffix(strings.ToLower(host), ".")
		if hostInScope(host, scope) {
			return host
		}
	}
	return ""
}

func assetInScope(asset Asset, scopeDomain string) bool {
	scope := normalizeScopeDomain(scopeDomain)
	if scope == "" {
		return true
	}
	host := asset.Domain
	if host == "" && asset.URL != "" {
		if parsed, err := url.Parse(asset.URL); err == nil {
			host = parsed.Hostname()
		}
	}
	if host != "" {
		return hostInScope(host, scope)
	}
	if asset.Type == "domain" && hostInScope(asset.Value, scope) {
		return true
	}
	if asset.IP != "" {
		return addressInScope(asset.IP, scope)
	}
	if asset.Type == "ip" || asset.Type == "service" {
		if strings.Contains(asset.Value, ":") {
			if host, _, err := net.SplitHostPort(asset.Value); err == nil {
				return addressInScope(host, scope)
			}
		}
		return addressInScope(asset.Value, scope)
	}
	if asset.Type == "url" {
		return false
	}
	if host, _, err := net.SplitHostPort(asset.Value); err == nil {
		return addressInScope(host, scope)
	}
	if _, err := netip.ParseAddr(asset.Value); err == nil {
		return addressInScope(asset.Value, scope)
	}
	if strings.Contains(asset.Value, ".") {
		return hostInScope(asset.Value, scope)
	}
	return true
}

func addressInScope(value, scope string) bool {
	host := strings.TrimSpace(value)
	if host == "" {
		return false
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return hostInScope(host, scope)
	}
	if want, err := netip.ParseAddr(scope); err == nil {
		return addr.Unmap() == want.Unmap()
	}
	if prefix, err := netip.ParsePrefix(scope); err == nil {
		return prefix.Contains(addr.Unmap())
	}
	return false
}

func hostInScope(host, scopeDomain string) bool {
	scope := normalizeScopeDomain(scopeDomain)
	if scope == "" {
		return true
	}
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	return host == scope || strings.HasSuffix(host, "."+scope)
}

func normalizeScopeDomain(scope string) string {
	scope = strings.ToLower(strings.TrimSpace(scope))
	scope = strings.TrimPrefix(scope, "http://")
	scope = strings.TrimPrefix(scope, "https://")
	scope = strings.TrimSuffix(scope, ".")
	if host, _, ok := strings.Cut(scope, "/"); ok {
		scope = host
	}
	return scope
}

func normalizeAsset(a Asset, source string) Asset {
	a.Type = strings.ToLower(strings.TrimSpace(a.Type))
	if a.Type == "" {
		a.Type = "observation"
	}
	a.Value = strings.TrimSpace(a.Value)
	a.IP = strings.TrimSpace(a.IP)
	a.Domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(a.Domain)), ".")
	a.URL = strings.TrimSpace(a.URL)
	a.Service = strings.TrimSpace(a.Service)
	if a.Data == nil {
		a.Data = map[string]any{}
	}
	a.Data["source"] = source
	if a.Evidence != "" {
		a.Data["evidence"] = a.Evidence
	}
	port := ""
	if a.Port != nil {
		port = strconv.Itoa(*a.Port)
	}
	a.ExternalID = stableID("asset", a.Type, strings.ToLower(a.Value), a.IP, port)
	return a
}

func normalizeFinding(f Finding, source string) Finding {
	f.Name = strings.TrimSpace(f.Name)
	f.Severity = normalizeSeverity(f.Severity)
	if f.Status == "" {
		f.Status = "observed"
	}
	f.Summary = cleanFieldText(f.Summary)
	f.Evidence = cleanFieldText(f.Evidence)
	if f.Data == nil {
		f.Data = map[string]any{}
	}
	f.Data["source"] = source
	f.ExternalID = stableID("finding", strings.ToLower(f.Name), strings.ToLower(f.Severity), f.Summary, f.Evidence)
	return f
}

// HydrateFinding fills empty Summary or Evidence fields from structured Data
// keys so historical rows persisted before parser improvements still render cleanly.
func HydrateFinding(f Finding) Finding {
	if len(f.Data) == 0 {
		return f
	}
	parsed := findingFromMap(f.Data)
	if cleanFieldText(f.Summary) == "" && parsed.Summary != "" {
		f.Summary = parsed.Summary
	}
	if cleanFieldText(f.Evidence) == "" && parsed.Evidence != "" {
		f.Evidence = parsed.Evidence
	}
	return f
}

// IsValidFinding reports whether a finding carries a real title and substance
// rather than an echoed prompt schema placeholder or a negative check verdict.
func IsValidFinding(f Finding) bool {
	if isPlaceholderText(f.Name) {
		return false
	}
	if f.Data != nil {
		if isTemplateEnum(stringAt(f.Data, "severity", "risk", "level")) {
			return false
		}
		if isNegativeVerdict(stringAt(f.Data, "verdict", "finding_status", "result_type")) {
			return false
		}
	}
	if cleanFieldText(f.Summary) == "" && cleanFieldText(f.Evidence) == "" {
		return false
	}
	return true
}

func isSubstantiveFinding(f Finding) bool {
	if isPlaceholderText(f.Name) {
		return false
	}
	return cleanFieldText(f.Summary) != "" || cleanFieldText(f.Evidence) != ""
}

func isPlaceholderAsset(a Asset) bool {
	if isPlaceholderText(a.Value) || isTemplateEnum(a.Type) || isTemplateEnum(a.Value) {
		return true
	}
	return false
}

func isTemplateEnum(value string) bool {
	value = strings.TrimSpace(value)
	return strings.Contains(value, "|")
}

func isNegativeVerdict(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "negative", "false_positive", "false positive", "refuted",
		"not_vulnerable", "not vulnerable", "clean", "pass", "passed",
		"not_applicable", "not applicable", "n/a":
		return true
	default:
		return false
	}
}

func isPlaceholderText(value string) bool {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return true
	}
	if isTemplateEnum(trimmed) {
		return true
	}
	if (strings.HasPrefix(trimmed, "<") && strings.HasSuffix(trimmed, ">")) ||
		(strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") && !strings.Contains(trimmed, " ")) {
		return true
	}
	switch strings.ToLower(trimmed) {
	case "...", "…", "..", "-", "--", "—", "string", "optional", "example",
		"tbd", "todo", "n/a", "none", "null", "placeholder", "name", "title",
		"summary", "evidence", "finding", "description":
		return true
	}
	return false
}

func cleanFieldText(value string) string {
	trimmed := strings.TrimSpace(value)
	if isPlaceholderText(trimmed) {
		return ""
	}
	return trimmed
}

func textAt(m map[string]any, keys ...string) string {
	for _, key := range keys {
		value, ok := m[key]
		if !ok || value == nil {
			continue
		}
		if formatted := formatAnyText(value); formatted != "" {
			return formatted
		}
	}
	return ""
}

func formatAnyText(value any) string {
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
	case []any:
		lines := make([]string, 0, len(v))
		for _, item := range v {
			switch elem := item.(type) {
			case string:
				if s := strings.TrimSpace(elem); s != "" {
					lines = append(lines, s)
				}
			case map[string]any:
				if line := formatEvidenceRef(elem); line != "" {
					lines = append(lines, line)
				} else if encoded, err := json.Marshal(elem); err == nil {
					lines = append(lines, string(encoded))
				}
			default:
				if s := formatAnyText(elem); s != "" {
					lines = append(lines, s)
				}
			}
		}
		return strings.Join(lines, "\n")
	case map[string]any:
		if line := formatEvidenceRef(v); line != "" {
			return line
		}
		if encoded, err := json.MarshalIndent(v, "", "  "); err == nil {
			return string(encoded)
		}
	}
	return ""
}

func formatEvidenceRef(row map[string]any) string {
	path := stringAt(row, "path", "file", "url", "endpoint")
	if path == "" {
		return ""
	}
	kind := stringAt(row, "kind", "type")
	var meta []string
	if bytes := intAt(row, "bytes", "size"); bytes > 0 {
		meta = append(meta, fmt.Sprintf("%d B", bytes))
	}
	if count := intAt(row, "entry_count", "count"); count > 0 {
		meta = append(meta, fmt.Sprintf("%d entries", count))
	}
	if md5 := stringAt(row, "md5", "sha256"); md5 != "" {
		meta = append(meta, "hash "+md5)
	}
	prefix := ""
	if kind != "" {
		prefix = kind + ": "
	}
	if len(meta) > 0 {
		return fmt.Sprintf("%s%s (%s)", prefix, path, strings.Join(meta, ", "))
	}
	return prefix + path
}

func normalizeSeverity(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "critical", "crit":
		return "critical"
	case "high":
		return "high"
	case "medium", "moderate":
		return "medium"
	case "low":
		return "low"
	case "info", "informational", "none":
		return "info"
	default:
		return "info"
	}
}

func stableID(parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(sum[:16])
}

func lookup(m map[string]any, keys ...string) (any, bool) {
	for _, key := range keys {
		if value, ok := m[key]; ok {
			return value, true
		}
	}
	return nil, false
}

func stringAt(m map[string]any, keys ...string) string {
	for _, key := range keys {
		value, ok := m[key]
		if !ok || value == nil {
			continue
		}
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
		}
	}
	return ""
}

func intAt(m map[string]any, keys ...string) int64 {
	for _, key := range keys {
		if value, ok := m[key]; ok {
			switch v := value.(type) {
			case float64:
				return int64(v)
			case json.Number:
				n, _ := v.Int64()
				return n
			case string:
				n, _ := strconv.ParseInt(v, 10, 64)
				return n
			}
		}
	}
	return 0
}

func isPublicAddr(addr netip.Addr) bool {
	addr = addr.Unmap()
	return addr.IsValid() && addr.IsGlobalUnicast() && !addr.IsPrivate() && !addr.IsLoopback() && !addr.IsLinkLocalUnicast()
}
