package shannon

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// ParseReport accepts the canonical report.json shape and remains tolerant of
// fields Shannon adds over time. The report's JSON types are validated by the
// worker, but Orbitscale treats every optional field as optional while importing.
func ParseReport(raw []byte) (map[string]any, []Finding, []Asset, error) {
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, nil, nil, err
	}
	findingsRaw := asSlice(obj["findings"])
	findings := make([]Finding, 0, len(findingsRaw))
	assets := map[string]Asset{}
	meta := asMap(obj["report_meta"])
	target := str(asMap(meta)["target"])
	if u, ok := normalizeURL(target); ok {
		addAsset(assets, Asset{
			ExternalID: "target:" + u, Type: "web_target", Value: u, URL: u,
			Domain: hostname(u), Port: port(u), Source: "shannon",
			Data: map[string]any{"target": target},
		})
	}
	for _, value := range findingsRaw {
		item := asMap(value)
		if len(item) == 0 {
			continue
		}
		f := findingFromMap(item)
		findings = append(findings, f)
		httpLocation := asMap(item["http_location"])
		if u, ok := normalizeURL(str(httpLocation["url"])); ok {
			method := strings.ToUpper(str(httpLocation["method"]))
			addAsset(assets, Asset{
				ExternalID: "endpoint:" + method + ":" + u,
				Type:       "endpoint", Value: u, URL: u, Domain: hostname(u),
				Port: port(u), Method: method, Source: "shannon",
				Data: map[string]any{"finding_id": f.ExternalID, "parameter": str(httpLocation["parameter"])},
			})
		}
		if u, ok := firstURL(str(item["vulnerable_location"])); ok {
			addAsset(assets, Asset{
				ExternalID: "location:" + u, Type: "endpoint", Value: u, URL: u,
				Domain: hostname(u), Port: port(u), Source: "shannon",
				Data: map[string]any{"finding_id": f.ExternalID},
			})
		}
	}
	outAssets := make([]Asset, 0, len(assets))
	for _, asset := range assets {
		outAssets = append(outAssets, asset)
	}
	slices.SortFunc(outAssets, func(a, b Asset) int { return cmp.Compare(a.ExternalID, b.ExternalID) })
	return obj, findings, outAssets, nil
}

// ParseSARIF normalizes the Shannon exploit SARIF output. SARIF is a fallback:
// report.json is preferred because it contains evidence and remediation text.
func ParseSARIF(raw []byte) (map[string]any, []Finding, []Asset, error) {
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, nil, nil, err
	}
	var findings []Finding
	assets := map[string]Asset{}
	for _, runValue := range asSlice(obj["runs"]) {
		run := asMap(runValue)
		rules := map[string]map[string]any{}
		driver := asMap(asMap(run["tool"])["driver"])
		for _, ruleValue := range asSlice(driver["rules"]) {
			rule := asMap(ruleValue)
			rules[str(rule["id"])] = rule
		}
		for _, resultValue := range asSlice(run["results"]) {
			result := asMap(resultValue)
			ruleID := str(result["ruleId"])
			rule := rules[ruleID]
			props := asMap(result["properties"])
			message := asMap(result["message"])
			title := str(asMap(rule["shortDescription"])["text"])
			if title == "" {
				title = ruleID
			}
			id := str(props["findingId"])
			if id == "" {
				id = stableID(ruleID + "|" + str(message["text"]))
			}
			location := ""
			for _, locValue := range asSlice(result["locations"]) {
				physical := asMap(asMap(locValue)["physicalLocation"])
				location = str(asMap(physical["artifactLocation"])["uri"])
				if location != "" {
					break
				}
			}
			f := Finding{
				ExternalID: id, Title: title, Category: strings.TrimPrefix(ruleID, "shannon/"),
				Severity: sarifSeverity(str(result["level"])), Status: str(props["status"]),
				Location: location, Summary: str(message["text"]), Evidence: str(message["markdown"]),
				Data: result,
			}
			if f.Status == "" {
				f.Status = "exploited"
			}
			findings = append(findings, f)
			if web := asMap(result["webRequest"]); len(web) > 0 {
				if u, ok := normalizeURL(str(web["target"])); ok {
					method := strings.ToUpper(str(web["method"]))
					addAsset(assets, Asset{
						ExternalID: "endpoint:" + method + ":" + u, Type: "endpoint",
						Value: u, URL: u, Domain: hostname(u), Port: port(u),
						Method: method, Source: "shannon",
						Data: map[string]any{"finding_id": id},
					})
				}
			}
		}
	}
	outAssets := make([]Asset, 0, len(assets))
	for _, asset := range assets {
		outAssets = append(outAssets, asset)
	}
	slices.SortFunc(outAssets, func(a, b Asset) int { return cmp.Compare(a.ExternalID, b.ExternalID) })
	return obj, findings, outAssets, nil
}

// ParseReconMarkdown extracts Shannon's structured API endpoint inventory
// from the deterministic recon deliverable. The Markdown is intentionally the
// only persisted recon contract, so Orbitscale resolves each path against the task's
// authorized target URL and preserves the remaining inventory columns as data.
func ParseReconMarkdown(targetURL, raw string) []Asset {
	base, ok := normalizeURL(targetURL)
	if !ok {
		return nil
	}
	baseURL, err := url.Parse(base)
	if err != nil {
		return nil
	}
	inSection := false
	headers := []string{}
	assets := map[string]Asset{}
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "## 4. API Endpoint Inventory") {
			inSection = true
			continue
		}
		if inSection && strings.HasPrefix(trimmed, "## ") {
			break
		}
		if !inSection || !strings.HasPrefix(trimmed, "|") {
			continue
		}
		cells := markdownCells(trimmed)
		if len(cells) < 2 || strings.EqualFold(cells[0], "Method") || isMarkdownSeparator(cells[0]) {
			if len(cells) >= 2 && strings.EqualFold(cells[0], "Method") {
				headers = cells
			}
			continue
		}
		method := strings.ToUpper(cells[0])
		path := cells[1]
		switch method {
		case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "WS":
		default:
			continue
		}
		resolved := path
		parsed, err := url.Parse(path)
		if err != nil || parsed.Scheme == "" {
			ref := path
			if !strings.HasPrefix(ref, "/") {
				ref = "/" + ref
			}
			resolved = baseURL.ResolveReference(&url.URL{Path: ref}).String()
		} else if !HostAllowed(baseURL.Hostname(), resolved) {
			continue
		}
		data := map[string]any{"source": "recon_deliverable.md"}
		for i := 2; i < len(cells) && i < len(headers); i++ {
			if strings.TrimSpace(headers[i]) != "" {
				data[headers[i]] = cells[i]
			}
		}
		assets[method+"|"+resolved] = Asset{
			ExternalID: "recon:" + method + ":" + resolved,
			Type:       "endpoint", Value: resolved, URL: resolved,
			Domain: hostname(resolved), Port: port(resolved), Method: method,
			Source: "shannon", Data: data,
		}
	}
	out := make([]Asset, 0, len(assets))
	for _, asset := range assets {
		out = append(out, asset)
	}
	slices.SortFunc(out, func(a, b Asset) int { return cmp.Compare(a.ExternalID, b.ExternalID) })
	return out
}

func markdownCells(line string) []string {
	line = strings.Trim(strings.TrimSpace(line), "|")
	parts := strings.Split(line, "|")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		out = append(out, strings.TrimSpace(strings.ReplaceAll(part, `\|`, "|")))
	}
	return out
}

func isMarkdownSeparator(value string) bool {
	value = strings.TrimSpace(value)
	if value == "" {
		return false
	}
	for _, r := range value {
		if r != '-' && r != ':' && r != ' ' {
			return false
		}
	}
	return true
}

func findingFromMap(item map[string]any) Finding {
	id := str(item["finding_id"])
	title := str(item["title"])
	if id == "" {
		id = stableID(title + "|" + str(item["vulnerable_location"]))
	}
	evidence := strings.TrimSpace(strings.Join([]string{
		"Overview: " + str(item["overview"]),
		"Impact: " + str(item["impact"]),
		"Proof of impact: " + stepItemsText(item["proof_of_impact"]),
	}, "\n\n"))
	return Finding{
		ExternalID: id, Title: title, Category: str(item["category"]),
		Severity: strings.ToLower(str(item["severity"])), Status: str(item["status"]),
		Confidence: strings.ToLower(str(item["confidence"])), OWASP: str(item["owasp_category"]),
		Location: str(item["vulnerable_location"]), Summary: str(item["overview"]),
		Impact: str(item["impact"]), Evidence: evidence, Remediation: str(item["remediation"]),
		AuthState: str(item["auth_state"]), Data: item,
	}
}

func stepItemsText(v any) string {
	var parts []string
	for _, itemValue := range asSlice(v) {
		item := asMap(itemValue)
		if text := str(item["text"]); text != "" {
			parts = append(parts, text)
		}
		if block := asMap(item["block"]); len(block) > 0 {
			parts = append(parts, "```"+str(block["language"])+"\n"+str(block["content"])+"\n```")
		}
	}
	return strings.Join(parts, "\n\n")
}

func sarifSeverity(level string) string {
	switch strings.ToLower(level) {
	case "error":
		return "high"
	case "warning":
		return "medium"
	default:
		return "low"
	}
}

func normalizeURL(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", false
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return "", false
	}
	u.Fragment = ""
	return u.String(), true
}

func firstURL(raw string) (string, bool) {
	for _, field := range strings.Fields(raw) {
		field = strings.Trim(field, "\"'`,;()[]{}<>")
		if normalized, ok := normalizeURL(field); ok {
			return normalized, true
		}
	}
	return "", false
}

func hostname(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

func port(raw string) int {
	u, err := url.Parse(raw)
	if err != nil {
		return 0
	}
	if p, err := strconv.Atoi(u.Port()); err == nil {
		return p
	}
	if u.Scheme == "https" {
		return 443
	}
	if u.Scheme == "http" {
		return 80
	}
	return 0
}

func addAsset(assets map[string]Asset, asset Asset) {
	if asset.ExternalID == "" || asset.Value == "" {
		return
	}
	assets[asset.ExternalID] = asset
}

func dedupeAssets(assets []Asset) []Asset {
	out := make([]Asset, 0, len(assets))
	seen := map[string]int{}
	for _, asset := range assets {
		key := asset.ExternalID
		if asset.Method != "" && asset.URL != "" {
			key = asset.Method + "|" + asset.URL
		}
		if index, ok := seen[key]; ok {
			merged := out[index].Data
			if merged == nil {
				merged = map[string]any{}
			}
			for k, v := range asset.Data {
				merged[k] = v
			}
			out[index].Data = merged
			continue
		}
		seen[key] = len(out)
		out = append(out, asset)
	}
	slices.SortFunc(out, func(a, b Asset) int { return cmp.Compare(a.ExternalID, b.ExternalID) })
	return out
}

func stableID(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:12])
}

func asMap(v any) map[string]any {
	if v == nil {
		return map[string]any{}
	}
	if out, ok := v.(map[string]any); ok {
		return out
	}
	return map[string]any{}
}

func asSlice(v any) []any {
	if v == nil {
		return nil
	}
	if out, ok := v.([]any); ok {
		return out
	}
	return nil
}

func str(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}
