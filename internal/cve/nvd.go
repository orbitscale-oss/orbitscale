package cve

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"
)

type nvdEnvelope struct {
	ResultsPerPage  int `json:"resultsPerPage"`
	StartIndex      int `json:"startIndex"`
	TotalResults    int `json:"totalResults"`
	Vulnerabilities []struct {
		CVE nvdCVE `json:"cve"`
	} `json:"vulnerabilities"`
}

type nvdCVE struct {
	ID           string `json:"id"`
	SourceID     string `json:"sourceIdentifier"`
	Published    string `json:"published"`
	LastModified string `json:"lastModified"`
	VulnStatus   string `json:"vulnStatus"`
	Descriptions []struct {
		Lang  string `json:"lang"`
		Value string `json:"value"`
	} `json:"descriptions"`
	Metrics struct {
		V40 []nvdMetric `json:"cvssMetricV40"`
		V31 []nvdMetric `json:"cvssMetricV31"`
		V30 []nvdMetric `json:"cvssMetricV30"`
		V2  []nvdMetric `json:"cvssMetricV2"`
	} `json:"metrics"`
	Weaknesses []struct {
		Source       string `json:"source"`
		Type         string `json:"type"`
		Descriptions []struct {
			Lang  string `json:"lang"`
			Value string `json:"value"`
		} `json:"description"`
	} `json:"weaknesses"`
	Configurations []nvdConfig `json:"configurations"`
	References     []struct {
		URL    string   `json:"url"`
		Source string   `json:"source"`
		Tags   []string `json:"tags"`
	} `json:"references"`
}

type nvdMetric struct {
	Source   string `json:"source"`
	Type     string `json:"type"`
	CVSSData struct {
		Version      string  `json:"version"`
		VectorString string  `json:"vectorString"`
		BaseScore    float64 `json:"baseScore"`
		BaseSeverity string  `json:"baseSeverity"`
	} `json:"cvssData"`
	BaseSeverity string `json:"baseSeverity"`
}

type nvdConfig struct {
	Operator string    `json:"operator"`
	Negate   bool      `json:"negate"`
	Nodes    []nvdNode `json:"nodes"`
}

type nvdNode struct {
	Operator string        `json:"operator"`
	Negate   bool          `json:"negate"`
	CPEMatch []nvdCPEMatch `json:"cpeMatch"`
	Children []nvdNode     `json:"children"`
}

type nvdCPEMatch struct {
	Vulnerable            bool   `json:"vulnerable"`
	Criteria              string `json:"criteria"`
	VersionStartIncluding string `json:"versionStartIncluding"`
	VersionStartExcluding string `json:"versionStartExcluding"`
	VersionEndIncluding   string `json:"versionEndIncluding"`
	VersionEndExcluding   string `json:"versionEndExcluding"`
	MatchCriteriaID       string `json:"matchCriteriaId"`
}

// ParseNVD parses one page or a complete NVD 2.0 JSON document.
func ParseNVD(r io.Reader) ([]Record, error) {
	var env nvdEnvelope
	dec := json.NewDecoder(r)
	if err := dec.Decode(&env); err != nil {
		return nil, fmt.Errorf("parse NVD JSON: %w", err)
	}
	out := make([]Record, 0, len(env.Vulnerabilities))
	for _, v := range env.Vulnerabilities {
		if strings.EqualFold(strings.TrimSpace(v.CVE.VulnStatus), "Rejected") {
			continue
		}
		out = append(out, convertNVD(v.CVE))
	}
	return out, nil
}

func convertNVD(n nvdCVE) Record {
	rec := Record{ID: strings.ToUpper(strings.TrimSpace(n.ID)), Source: "nvd", Status: strings.TrimSpace(n.VulnStatus)}
	for _, d := range n.Descriptions {
		if d.Lang == "en" || rec.Description == "" {
			rec.Description = strings.TrimSpace(d.Value)
			if d.Lang == "en" {
				break
			}
		}
	}
	rec.Published = parseNVDTime(n.Published)
	rec.Modified = parseNVDTime(n.LastModified)
	applyMetric := func(m nvdMetric) {
		if m.CVSSData.BaseScore == 0 && m.CVSSData.BaseSeverity == "" {
			return
		}
		if rec.CVSSScore > 0 {
			return
		}
		rec.CVSSScore = m.CVSSData.BaseScore
		rec.Severity = strings.ToLower(strings.TrimSpace(firstNonEmpty(m.CVSSData.BaseSeverity, m.BaseSeverity)))
		rec.CVSSVector = m.CVSSData.VectorString
	}
	for _, m := range n.Metrics.V40 {
		applyMetric(m)
	}
	for _, m := range n.Metrics.V31 {
		applyMetric(m)
	}
	for _, m := range n.Metrics.V30 {
		applyMetric(m)
	}
	for _, m := range n.Metrics.V2 {
		applyMetric(m)
	}
	if rec.Severity == "" && rec.CVSSScore > 0 {
		rec.Severity = severityFromScore(rec.CVSSScore)
	}
	cweSeen := map[string]struct{}{}
	for _, w := range n.Weaknesses {
		for _, d := range w.Descriptions {
			v := strings.TrimSpace(d.Value)
			if v == "" || strings.HasPrefix(v, "NVD-CWE-") {
				continue
			}
			if _, ok := cweSeen[v]; ok {
				continue
			}
			cweSeen[v] = struct{}{}
			rec.CWE = append(rec.CWE, v)
		}
	}
	for _, ref := range n.References {
		if ref.URL == "" {
			continue
		}
		rec.References = append(rec.References, Reference{URL: ref.URL, Source: ref.Source, Tags: ref.Tags})
	}
	for _, cfg := range n.Configurations {
		flattenNode(cfg.Nodes, &rec.Affected)
	}
	return rec
}

func flattenNode(nodes []nvdNode, out *[]Affected) {
	for _, node := range nodes {
		for _, m := range node.CPEMatch {
			if !m.Vulnerable {
				continue
			}
			vendor, product, version, targetSW := extractCPE(m.Criteria)
			if product == "" {
				continue
			}
			*out = append(*out, Affected{
				Vendor: vendor, Product: product, Version: version,
				VersionStartIncluding: strings.TrimSpace(m.VersionStartIncluding),
				VersionStartExcluding: strings.TrimSpace(m.VersionStartExcluding),
				VersionEndIncluding:   strings.TrimSpace(m.VersionEndIncluding),
				VersionEndExcluding:   strings.TrimSpace(m.VersionEndExcluding),
				Criteria:              m.Criteria, TargetSW: targetSW, Vulnerable: true,
			})
		}
		flattenNode(node.Children, out)
	}
}

func parseNVDTime(s string) *time.Time {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05.000"} {
		if t, err := time.Parse(layout, s); err == nil {
			t = t.UTC()
			return &t
		}
	}
	return nil
}

func severityFromScore(score float64) string {
	switch {
	case score >= 9:
		return "critical"
	case score >= 7:
		return "high"
	case score >= 4:
		return "medium"
	case score > 0:
		return "low"
	}
	return ""
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if strings.TrimSpace(s) != "" {
			return s
		}
	}
	return ""
}

// extractCPE parses CPE 2.3 and 2.2 strings into vendor, product, version,
// target software. It intentionally tolerates malformed vendor data.
func extractCPE(criteria string) (vendor, product, version, targetSW string) {
	criteria = strings.TrimSpace(criteria)
	if criteria == "" {
		return
	}
	if strings.HasPrefix(criteria, "cpe:2.3:") {
		parts := splitEscaped(criteria, ':')
		if len(parts) >= 6 {
			vendor = unescapeCPE(parts[3])
			product = unescapeCPE(parts[4])
			version = cleanCPEVersion(unescapeCPE(parts[5]))
			if len(parts) > 10 {
				targetSW = unescapeCPE(parts[10])
			}
		}
		return
	}
	if strings.HasPrefix(criteria, "cpe:/") {
		rest := strings.TrimPrefix(criteria, "cpe:/")
		parts := splitEscaped(rest, ':')
		if len(parts) >= 3 {
			vendor = unescapeCPE(parts[1])
			product = unescapeCPE(parts[2])
			if len(parts) >= 4 {
				version = cleanCPEVersion(unescapeCPE(parts[3]))
			}
		}
	}
	return
}

func splitEscaped(s string, sep rune) []string {
	var out []string
	var b strings.Builder
	escaped := false
	for _, r := range s {
		if escaped {
			b.WriteRune('\\')
			b.WriteRune(r)
			escaped = false
			continue
		}
		if r == '\\' {
			escaped = true
			continue
		}
		if r == sep {
			out = append(out, b.String())
			b.Reset()
			continue
		}
		b.WriteRune(r)
	}
	if escaped {
		b.WriteRune('\\')
	}
	out = append(out, b.String())
	return out
}

func unescapeCPE(s string) string {
	s = strings.TrimSpace(s)
	if s == "*" || s == "-" || strings.EqualFold(s, "ANY") {
		return ""
	}
	replacer := strings.NewReplacer(`\:`, ":", `\\`, `\`, `\.`, ".", `\-`, "-", `\_`, "_")
	return replacer.Replace(s)
}

func cleanCPEVersion(v string) string {
	if v == "*" || v == "-" {
		return ""
	}
	return v
}
