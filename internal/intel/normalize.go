package intel

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
)

var cvePattern = regexp.MustCompile(`(?i)\bCVE-\d{4}-\d{4,8}\b`)

// ExtractCVEs finds CVE identifiers in any text and returns sorted, unique,
// upper-case ids. A CVE may appear in a title, summary, tag, or reference URL.
func ExtractCVEs(texts ...string) []string {
	seen := map[string]struct{}{}
	for _, text := range texts {
		for _, match := range cvePattern.FindAllString(text, -1) {
			id := strings.ToUpper(strings.TrimSpace(match))
			if id != "" {
				seen[id] = struct{}{}
			}
		}
	}
	out := make([]string, 0, len(seen))
	for id := range seen {
		out = append(out, id)
	}
	slices.Sort(out)
	return out
}

// NormalizeSeverity maps vendor wording to the four Orbitscale severities. Unknown
// values are returned as an empty string rather than invented.
func NormalizeSeverity(raw string, cvss float64) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "critical", "crit":
		return "critical"
	case "high", "important":
		return "high"
	case "medium", "moderate":
		return "medium"
	case "low", "minor":
		return "low"
	case "none", "informational", "info":
		return "info"
	}
	switch {
	case cvss >= 9:
		return "critical"
	case cvss >= 7:
		return "high"
	case cvss >= 4:
		return "medium"
	case cvss > 0:
		return "low"
	}
	return ""
}

// Normalize cleans an item, extracts CVEs, infers severity, and computes a
// content hash. Source-specific parsers call this before handing items to the
// syncer so every source shares the same semantics.
func Normalize(item Item) Item {
	item.Source = strings.ToLower(strings.TrimSpace(item.Source))
	item.SourceID = strings.TrimSpace(item.SourceID)
	item.URL = sanitizeHTTPURL(item.URL)
	item.Title = collapseSpace(html.UnescapeString(item.Title))
	item.Summary = collapseSpace(html.UnescapeString(stripTags(item.Summary)))
	item.Author = collapseSpace(html.UnescapeString(item.Author))
	maxValidTime := time.Now().UTC().Add(24 * time.Hour)
	if item.Published != nil && item.Published.After(maxValidTime) {
		item.Published = nil
	}
	if item.Modified != nil && item.Modified.After(maxValidTime) {
		item.Modified = nil
	}
	if item.Title == "" {
		item.Title = item.SourceID
	}
	item.CVEIDs = mergeStrings(item.CVEIDs, ExtractCVEs(item.Title, item.Summary, item.URL, strings.Join(item.Tags, " ")))
	if item.CVSS <= 0 {
		item.CVSS = extractCVSS(item.Title + " " + item.Summary)
	}
	if item.Severity == "" {
		item.Severity = extractSeverity(item.Title + " " + item.Summary)
	}
	item.Severity = NormalizeSeverity(item.Severity, item.CVSS)
	if item.Severity == "" && item.CVSS > 0 {
		item.Severity = NormalizeSeverity("", item.CVSS)
	}
	item.Tags = cleanStrings(item.Tags)
	seenRefs := map[string]bool{}
	refs := make([]Reference, 0, len(item.Refs))
	for _, ref := range item.Refs {
		ref.URL = sanitizeHTTPURL(ref.URL)
		if ref.URL == "" || seenRefs[ref.URL] {
			continue
		}
		seenRefs[ref.URL] = true
		ref.Title = collapseSpace(ref.Title)
		ref.Tags = cleanStrings(ref.Tags)
		refs = append(refs, ref)
	}
	item.Refs = refs
	if len(item.Raw) > 0 && !json.Valid(item.Raw) {
		item.Raw = nil
	}
	hashInput := strings.Join([]string{
		item.Source, item.SourceID, item.URL, item.Title, item.Summary,
		item.Severity, strconv.FormatBool(item.ExploitAvailable),
		strings.Join(item.CVEIDs, ","), strings.Join(item.Tags, ","), item.Author,
	}, "\x00")
	sum := sha256.Sum256([]byte(hashInput))
	item.ContentHash = hex.EncodeToString(sum[:])
	return item
}

func sanitizeHTTPURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	if (scheme != "http" && scheme != "https") || u.Host == "" {
		return ""
	}
	return raw
}

func cleanStrings(values []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(values))
	for _, value := range values {
		value = collapseSpace(html.UnescapeString(value))
		if value == "" || seen[strings.ToLower(value)] {
			continue
		}
		seen[strings.ToLower(value)] = true
		out = append(out, value)
	}
	slices.SortFunc(out, func(a, b string) int { return cmp.Compare(strings.ToLower(a), strings.ToLower(b)) })
	return out
}

func mergeStrings(a, b []string) []string {
	return cleanStrings(append(append([]string{}, a...), b...))
}

func collapseSpace(value string) string {
	return strings.Join(strings.Fields(strings.TrimSpace(value)), " ")
}

var tagPattern = regexp.MustCompile(`<[^>]*>`)
var cvssPattern = regexp.MustCompile(`(?i)\bcvss(?:\s*(?:v?\d(?:\.\d)?)?\s*(?:base\s*)?(?:score)?)?\s*[:=]?\s*(10(?:\.0)?|[0-9](?:\.[0-9])?)`)
var severityPattern = regexp.MustCompile(`(?i)\bseverity\s*[:=]?\s*(critical|high|medium|moderate|low|important|informational)`)

func extractCVSS(text string) float64 {
	if m := cvssPattern.FindStringSubmatch(text); len(m) == 2 {
		if score, err := strconv.ParseFloat(m[1], 64); err == nil && score >= 0 && score <= 10 {
			return score
		}
	}
	return 0
}

func extractSeverity(text string) string {
	if m := severityPattern.FindStringSubmatch(text); len(m) == 2 {
		return NormalizeSeverity(m[1], 0)
	}
	return ""
}

func stripTags(value string) string {
	return collapseSpace(tagPattern.ReplaceAllString(value, " "))
}

// ParseTime accepts the date shapes used by feeds and mailing-list archives.
func ParseTime(value string) *time.Time {
	value = strings.Join(strings.Fields(strings.TrimSpace(value)), " ")
	if value == "" {
		return nil
	}
	layouts := []string{
		time.RFC3339Nano, time.RFC3339,
		"2006-01-02T15:04:05-0700",
		time.RFC1123Z, time.RFC1123,
		"Mon, 02 Jan 2006 15:04:05 Z", "Mon, 2 Jan 2006 15:04:05 Z",
		"Mon, 2 Jan 2006 15:04:05 -0700", "Mon, 2 Jan 2006 15:04:05 MST",
		"Mon, 02 Jan 06 15:04:05 -0700", "Mon, 2 Jan 06 15:04:05 -0700",
		"Mon, 02 Jan 06 15:04:05 MST", "Mon, 2 Jan 06 15:04:05 MST",
		"02 Jan 2006 15:04:05 -0700", "2 Jan 2006 15:04:05 -0700",
		"02 Jan 2006 15:04:05 MST", "2 Jan 2006 15:04:05 MST",
		time.RFC822Z, time.RFC822, time.RFC850, time.ANSIC,
		"2006-01-02 15:04:05 -0700", "2006-01-02 15:04:05 MST",
		"2006-01-02 15:04:05Z", "2006-01-02T15:04:05", "2006-01-02 15:04:05", "2006-01-02",
		"02 Jan 2006", "2 Jan 2006", "Jan 2, 2006", "January 2, 2006",
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, value); err == nil {
			t = t.UTC()
			return &t
		}
	}
	// Mailing-list indexes commonly render "Jan 02, 2026" or "2026/01/02".
	cleaned := strings.TrimPrefix(value, "Posted ")
	cleaned = strings.TrimSuffix(cleaned, " UTC")
	for _, layout := range []string{"Jan 2, 2006", "January 2, 2006", "2006/01/02", "02 Jan 2006", "2 Jan 2006"} {
		if t, err := time.Parse(layout, cleaned); err == nil {
			t = t.UTC()
			return &t
		}
	}
	return nil
}

// Slug turns an arbitrary upstream id into a stable short identifier when a
// feed does not expose one. It is only used for archives, never for CVEs.
func Slug(value string) string {
	value = strings.TrimSpace(value)
	var b strings.Builder
	lastDash := false
	for _, r := range strings.ToLower(value) {
		switch {
		case unicode.IsLetter(r) || unicode.IsDigit(r):
			b.WriteRune(r)
			lastDash = false
		default:
			if !lastDash && b.Len() > 0 {
				b.WriteByte('-')
				lastDash = true
			}
		}
	}
	return strings.Trim(b.String(), "-")
}

// ValidateSource checks a runtime-registered source. Only public feed kinds
// are accepted; this is not a generic web crawler.
func ValidateSource(def SourceDef) error {
	def.ID = strings.TrimSpace(def.ID)
	if def.ID == "" || Slug(def.ID) != def.ID {
		return fmt.Errorf("source id must be a lowercase slug")
	}
	if strings.TrimSpace(def.Name) == "" {
		return fmt.Errorf("source name is required")
	}
	if strings.TrimSpace(def.URL) == "" {
		return fmt.Errorf("source url is required")
	}
	switch def.Kind {
	case KindGitHubAdvisories, KindOpenwall, KindSeclists, KindRSS, KindPacketStorm,
		KindJSONFeed, KindRedHatCVE, KindPaloAltoJSON, KindOSVList, KindRockyErrata,
		KindCISAKEV, KindGoVulnDB:
	default:
		return fmt.Errorf("unsupported source kind %q", def.Kind)
	}
	return nil
}
