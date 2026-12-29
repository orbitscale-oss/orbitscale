package intel

import (
	"cmp"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// sourceDefaultTags maps vendor/ecosystem feeds to canonical vendor/product
// tags so direct PSIRT pre-CVE advisories remain searchable by vendor and
// product even when the advisory title omits the vendor name.
var sourceDefaultTags = map[string][]string{
	"msrc-updates":        {"microsoft"},
	"cisco-psirt":         {"cisco"},
	"paloalto-psirt":      {"paloaltonetworks", "pan-os"},
	"fortinet-psirt":      {"fortinet", "fortios"},
	"oracle-cpu":          {"oracle"},
	"splunk-advisories":   {"splunk"},
	"grafana-advisories":  {"grafana"},
	"hashicorp-security":  {"hashicorp"},
	"elastic-security":    {"elastic", "elasticsearch"},
	"mongodb-alerts":      {"mongodb"},
	"gitlab-security":     {"gitlab"},
	"jenkins-advisories":  {"jenkins"},
	"drupal-security":     {"drupal"},
	"wordpress-security":  {"wordpress"},
	"spring-security":     {"vmware", "spring_framework", "spring"},
	"chrome-releases":     {"google", "chrome"},
	"apple-releases":      {"apple"},
	"aws-bulletins":       {"aws", "amazon"},
	"kubernetes-cve":      {"kubernetes"},
	"cloudflare-security": {"cloudflare"},
	"nodejs-vulns":        {"nodejs", "node.js"},
	"python-security":     {"python"},
	"rails-security":      {"rubyonrails", "rails"},
	"rustsec":             {"rust", "rustsec"},
	"curl-vulns":          {"haxx", "curl"},
	"govulndb":            {"golang", "go"},
	"redhat-cve":          {"redhat", "enterprise_linux"},
	"rocky-errata":        {"rocky", "rocky_linux"},
	"debian-dsa":          {"debian", "debian_linux"},
	"ubuntu-usn":          {"canonical", "ubuntu_linux", "ubuntu"},
	"freebsd-sa":          {"freebsd"},
	"gentoo-glsa":         {"gentoo"},
	"arch-asa":            {"archlinux", "arch"},
	"opensuse-security":   {"suse", "opensuse"},
	"fedora-security":     {"fedoraproject", "fedora"},
	"cisa-kev":            {"cisa-kev", "kev", "exploited"},
	"cisa-ics":            {"ics", "ot", "cisa"},
	"poc-in-github":       {"poc", "exploit"},
}

func defaultTagsForSource(source string) []string {
	tags := sourceDefaultTags[strings.ToLower(strings.TrimSpace(source))]
	if len(tags) == 0 {
		return nil
	}
	return append([]string{}, tags...)
}

// ParseJSONFeed parses a standard JSON Feed 1.0/1.1 document such as the
// official Kubernetes SIG Security CVE feed.
func ParseJSONFeed(body []byte, source string) ([]Item, error) {
	var feed struct {
		Title       string `json:"title"`
		HomePageURL string `json:"home_page_url"`
		Items       []struct {
			ID            string   `json:"id"`
			URL           string   `json:"url"`
			ExternalURL   string   `json:"external_url"`
			Title         string   `json:"title"`
			Summary       string   `json:"summary"`
			ContentText   string   `json:"content_text"`
			ContentHTML   string   `json:"content_html"`
			DatePublished string   `json:"date_published"`
			DateModified  string   `json:"date_modified"`
			Tags          []string `json:"tags"`
			Authors       []struct {
				Name string `json:"name"`
			} `json:"authors"`
		} `json:"items"`
	}
	if err := json.Unmarshal(body, &feed); err != nil {
		return nil, fmt.Errorf("parse JSON feed: %w", err)
	}
	items := make([]Item, 0, len(feed.Items))
	baseTags := defaultTagsForSource(source)
	for _, entry := range feed.Items {
		link := firstNonEmpty(entry.URL, entry.ExternalURL, feed.HomePageURL)
		if link == "" {
			continue
		}
		summary := firstNonEmpty(entry.Summary, entry.ContentText, entry.ContentHTML)
		if len(summary) > 1200 {
			summary = summary[:1200]
		}
		author := ""
		if len(entry.Authors) > 0 {
			author = entry.Authors[0].Name
		}
		tags := append(append([]string{}, baseTags...), entry.Tags...)
		raw, _ := json.Marshal(entry)
		item := Normalize(Item{
			Source:           source,
			SourceID:         firstNonEmpty(entry.ID, link),
			URL:              link,
			Title:            firstNonEmpty(entry.Title, entry.ID),
			Summary:          summary,
			Published:        ParseTime(firstNonEmpty(entry.DatePublished, entry.DateModified)),
			Modified:         ParseTime(entry.DateModified),
			Author:           author,
			Tags:             tags,
			ExploitAvailable: exploitSource(source),
			Raw:              raw,
		})
		items = append(items, item)
	}
	return items, nil
}

// ParseRedHatCVE parses the Red Hat Security Data API /cve.json feed.
func ParseRedHatCVE(body []byte, source string) ([]Item, error) {
	var rows []struct {
		CVE                 string   `json:"CVE"`
		Severity            string   `json:"severity"`
		PublicDate          string   `json:"public_date"`
		Advisories          []string `json:"advisories"`
		Bugzilla            string   `json:"bugzilla"`
		BugzillaDescription string   `json:"bugzilla_description"`
		CVSS3Score          any      `json:"cvss3_score"`
		CVSSScore           any      `json:"cvss_score"`
		CWE                 string   `json:"CWE"`
		AffectedPackages    []string `json:"affected_packages"`
		ResourceURL         string   `json:"resource_url"`
	}
	if err := json.Unmarshal(body, &rows); err != nil {
		return nil, fmt.Errorf("parse Red Hat CVE JSON: %w", err)
	}
	baseTags := defaultTagsForSource(source)
	items := make([]Item, 0, len(rows))
	for _, row := range rows {
		cveID := strings.ToUpper(strings.TrimSpace(row.CVE))
		if cveID == "" {
			continue
		}
		link := "https://access.redhat.com/security/cve/" + cveID
		cvss := anyFloat(row.CVSS3Score)
		if cvss <= 0 {
			cvss = anyFloat(row.CVSSScore)
		}
		title := strings.TrimSpace(row.BugzillaDescription)
		if title == "" {
			title = cveID
		} else if !strings.Contains(strings.ToUpper(title), cveID) {
			title = cveID + ": " + title
		}
		tags := append([]string{}, baseTags...)
		if row.CWE != "" {
			tags = append(tags, row.CWE)
		}
		for _, pkg := range row.AffectedPackages {
			if p := strings.TrimSpace(pkg); p != "" {
				tags = append(tags, p)
			}
		}
		summaryParts := []string{}
		if row.BugzillaDescription != "" {
			summaryParts = append(summaryParts, row.BugzillaDescription)
		}
		if len(row.Advisories) > 0 {
			summaryParts = append(summaryParts, "Advisories: "+strings.Join(row.Advisories, ", "))
		}
		raw, _ := json.Marshal(row)
		item := Normalize(Item{
			Source:    source,
			SourceID:  cveID,
			URL:       link,
			Title:     title,
			Summary:   strings.Join(summaryParts, " | "),
			Published: ParseTime(row.PublicDate),
			CVEIDs:    []string{cveID},
			Severity:  row.Severity,
			CVSS:      cvss,
			Tags:      tags,
			Raw:       raw,
		})
		items = append(items, item)
	}
	return items, nil
}

// ParsePaloAltoJSON parses Palo Alto Networks PSIRT advisory JSON.
func ParsePaloAltoJSON(body []byte, source string) ([]Item, error) {
	var rows []struct {
		ID             string   `json:"ID"`
		Title          string   `json:"title"`
		BaseSeverity   string   `json:"baseSeverity"`
		ThreatSeverity string   `json:"threatSeverity"`
		BaseScore      float64  `json:"baseScore"`
		Product        []string `json:"product"`
		Affected       []string `json:"affected"`
		Fixed          []string `json:"fixed"`
		Date           string   `json:"date"`
		Updated        string   `json:"updated"`
		Problem        []struct {
			Lang  string `json:"lang"`
			Value string `json:"value"`
		} `json:"problem"`
	}
	if err := json.Unmarshal(body, &rows); err != nil {
		return nil, fmt.Errorf("parse Palo Alto JSON: %w", err)
	}
	baseTags := defaultTagsForSource(source)
	items := make([]Item, 0, len(rows))
	for _, row := range rows {
		id := strings.TrimSpace(row.ID)
		if id == "" {
			continue
		}
		link := "https://security.paloaltonetworks.com/" + id
		summary := ""
		for _, p := range row.Problem {
			if p.Value != "" {
				summary = p.Value
				if p.Lang == "en" {
					break
				}
			}
		}
		if len(summary) > 1200 {
			summary = summary[:1200]
		}
		tags := append([]string{}, baseTags...)
		for _, prod := range row.Product {
			if prod = strings.TrimSpace(prod); prod != "" {
				tags = append(tags, prod)
			}
		}
		sev := firstNonEmpty(row.BaseSeverity, row.ThreatSeverity)
		raw, _ := json.Marshal(row)
		item := Normalize(Item{
			Source:    source,
			SourceID:  id,
			URL:       link,
			Title:     firstNonEmpty(row.Title, id),
			Summary:   summary,
			Published: ParseTime(row.Date),
			Modified:  ParseTime(row.Updated),
			Severity:  sev,
			CVSS:      row.BaseScore,
			Tags:      tags,
			Raw:       raw,
		})
		items = append(items, item)
	}
	return items, nil
}

// ParseOSVList parses an OSV-format JSON array (such as cURL's official
// https://curl.se/docs/vuln.json database).
func ParseOSVList(body []byte, source string) ([]Item, error) {
	var rows []struct {
		ID               string   `json:"id"`
		Aliases          []string `json:"aliases"`
		Summary          string   `json:"summary"`
		Details          string   `json:"details"`
		Published        string   `json:"published"`
		Modified         string   `json:"modified"`
		DatabaseSpecific struct {
			Package  string `json:"package"`
			URL      string `json:"URL"`
			WWW      string `json:"www"`
			Severity string `json:"severity"`
			CWE      struct {
				ID   string `json:"id"`
				Desc string `json:"desc"`
			} `json:"CWE"`
		} `json:"database_specific"`
		References []struct {
			Type string `json:"type"`
			URL  string `json:"url"`
		} `json:"references"`
	}
	if err := json.Unmarshal(body, &rows); err != nil {
		return nil, fmt.Errorf("parse OSV JSON list: %w", err)
	}
	// Limit to the 120 newest entries so historical backlogs don't bloat a sync.
	slices.SortFunc(rows, func(a, b struct {
		ID               string   `json:"id"`
		Aliases          []string `json:"aliases"`
		Summary          string   `json:"summary"`
		Details          string   `json:"details"`
		Published        string   `json:"published"`
		Modified         string   `json:"modified"`
		DatabaseSpecific struct {
			Package  string `json:"package"`
			URL      string `json:"URL"`
			WWW      string `json:"www"`
			Severity string `json:"severity"`
			CWE      struct {
				ID   string `json:"id"`
				Desc string `json:"desc"`
			} `json:"CWE"`
		} `json:"database_specific"`
		References []struct {
			Type string `json:"type"`
			URL  string `json:"url"`
		} `json:"references"`
	}) int {
		return cmp.Compare(firstNonEmpty(b.Published, b.Modified), firstNonEmpty(a.Published, a.Modified))
	})
	if len(rows) > 120 {
		rows = rows[:120]
	}
	baseTags := defaultTagsForSource(source)
	items := make([]Item, 0, len(rows))
	for _, row := range rows {
		id := strings.TrimSpace(row.ID)
		if id == "" {
			continue
		}
		link := firstNonEmpty(row.DatabaseSpecific.WWW, row.DatabaseSpecific.URL)
		refs := make([]Reference, 0, len(row.References))
		for _, ref := range row.References {
			if ref.URL == "" {
				continue
			}
			if link == "" {
				link = ref.URL
			}
			refs = append(refs, Reference{URL: ref.URL, Title: ref.Type})
		}
		if link == "" {
			continue
		}
		tags := append([]string{}, baseTags...)
		if row.DatabaseSpecific.Package != "" {
			tags = append(tags, row.DatabaseSpecific.Package)
		}
		if row.DatabaseSpecific.CWE.ID != "" {
			tags = append(tags, row.DatabaseSpecific.CWE.ID)
		}
		title := firstNonEmpty(row.Summary, id)
		if len(row.Aliases) > 0 && !strings.Contains(strings.ToUpper(title), strings.ToUpper(row.Aliases[0])) {
			title = row.Aliases[0] + ": " + title
		}
		summary := firstNonEmpty(row.Details, row.Summary)
		if len(summary) > 1200 {
			summary = summary[:1200]
		}
		raw, _ := json.Marshal(row)
		item := Normalize(Item{
			Source:    source,
			SourceID:  id,
			URL:       link,
			Title:     title,
			Summary:   summary,
			Published: ParseTime(row.Published),
			Modified:  ParseTime(row.Modified),
			CVEIDs:    ExtractCVEs(strings.Join(row.Aliases, " "), id),
			Severity:  row.DatabaseSpecific.Severity,
			Tags:      tags,
			Refs:      refs,
			Raw:       raw,
		})
		items = append(items, item)
	}
	return items, nil
}

// ParseRockyErrata parses Rocky Linux Apollo v2 security advisories JSON.
func ParseRockyErrata(body []byte, source string) ([]Item, error) {
	var env struct {
		Advisories []struct {
			Type        string `json:"type"`
			Name        string `json:"name"`
			Synopsis    string `json:"synopsis"`
			Severity    string `json:"severity"`
			Topic       string `json:"topic"`
			Description string `json:"description"`
			PublishedAt string `json:"publishedAt"`
			CVEs        []struct {
				Name       string `json:"name"`
				CVSS3Score string `json:"cvss3BaseScore"`
			} `json:"cves"`
		} `json:"advisories"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		return nil, fmt.Errorf("parse Rocky errata JSON: %w", err)
	}
	baseTags := defaultTagsForSource(source)
	items := make([]Item, 0, len(env.Advisories))
	for _, adv := range env.Advisories {
		if strings.TrimSpace(adv.Name) == "" {
			continue
		}
		if adv.Type != "" && !strings.EqualFold(adv.Type, "TYPE_SECURITY") {
			continue
		}
		cves := make([]string, 0, len(adv.CVEs))
		var maxCVSS float64
		for _, c := range adv.CVEs {
			if c.Name != "" {
				cves = append(cves, c.Name)
			}
			if score, err := strconv.ParseFloat(strings.TrimSpace(c.CVSS3Score), 64); err == nil && score > maxCVSS {
				maxCVSS = score
			}
		}
		sev := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(adv.Severity)), "severity_")
		summary := firstNonEmpty(adv.Description, adv.Topic)
		if len(summary) > 1200 {
			summary = summary[:1200]
		}
		link := "https://errata.rockylinux.org/" + adv.Name
		raw, _ := json.Marshal(adv)
		item := Normalize(Item{
			Source:    source,
			SourceID:  adv.Name,
			URL:       link,
			Title:     firstNonEmpty(adv.Synopsis, adv.Name),
			Summary:   summary,
			Published: ParseTime(adv.PublishedAt),
			CVEIDs:    cves,
			Severity:  sev,
			CVSS:      maxCVSS,
			Tags:      baseTags,
			Raw:       raw,
		})
		items = append(items, item)
	}
	return items, nil
}

// ParseCISAKEV parses the CISA Known Exploited Vulnerabilities catalog JSON
// into normalized intel items with exploit_available=true.
func ParseCISAKEV(body []byte, source string) ([]Item, error) {
	var env struct {
		Vulnerabilities []struct {
			CVEID             string   `json:"cveID"`
			VendorProject     string   `json:"vendorProject"`
			Product           string   `json:"product"`
			VulnerabilityName string   `json:"vulnerabilityName"`
			DateAdded         string   `json:"dateAdded"`
			ShortDescription  string   `json:"shortDescription"`
			RequiredAction    string   `json:"requiredAction"`
			DueDate           string   `json:"dueDate"`
			KnownRansomware   string   `json:"knownRansomwareCampaignUse"`
			CWEs              []string `json:"cwes"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		return nil, fmt.Errorf("parse CISA KEV JSON: %w", err)
	}
	rows := env.Vulnerabilities
	slices.SortFunc(rows, func(a, b struct {
		CVEID             string   `json:"cveID"`
		VendorProject     string   `json:"vendorProject"`
		Product           string   `json:"product"`
		VulnerabilityName string   `json:"vulnerabilityName"`
		DateAdded         string   `json:"dateAdded"`
		ShortDescription  string   `json:"shortDescription"`
		RequiredAction    string   `json:"requiredAction"`
		DueDate           string   `json:"dueDate"`
		KnownRansomware   string   `json:"knownRansomwareCampaignUse"`
		CWEs              []string `json:"cwes"`
	}) int {
		return cmp.Compare(b.DateAdded, a.DateAdded)
	})
	if len(rows) > 250 {
		rows = rows[:250]
	}
	baseTags := defaultTagsForSource(source)
	items := make([]Item, 0, len(rows))
	for _, v := range rows {
		cveID := strings.ToUpper(strings.TrimSpace(v.CVEID))
		if cveID == "" {
			continue
		}
		tags := append([]string{}, baseTags...)
		if vp := strings.TrimSpace(v.VendorProject); vp != "" {
			tags = append(tags, vp)
		}
		if prod := strings.TrimSpace(v.Product); prod != "" {
			tags = append(tags, prod)
		}
		if strings.EqualFold(strings.TrimSpace(v.KnownRansomware), "known") {
			tags = append(tags, "ransomware")
		}
		tags = append(tags, v.CWEs...)
		summary := strings.TrimSpace(v.ShortDescription)
		if v.RequiredAction != "" {
			summary = strings.TrimSpace(summary + " Required action: " + v.RequiredAction)
		}
		title := strings.TrimSpace(v.VulnerabilityName)
		if title == "" {
			title = cveID + " (" + v.VendorProject + " " + v.Product + ")"
		} else if !strings.Contains(strings.ToUpper(title), cveID) {
			title = cveID + ": " + title
		}
		raw, _ := json.Marshal(v)
		item := Normalize(Item{
			Source:           source,
			SourceID:         cveID,
			URL:              "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=" + cveID,
			Title:            title,
			Summary:          summary,
			Published:        ParseTime(v.DateAdded),
			CVEIDs:           []string{cveID},
			Severity:         "high",
			ExploitAvailable: true,
			Tags:             tags,
			Raw:              raw,
		})
		items = append(items, item)
	}
	return items, nil
}

// ParseGoVulnDB parses the Go Vulnerability Database index/vulns.json feed.
func ParseGoVulnDB(body []byte, source string) ([]Item, error) {
	var rows []struct {
		ID       string   `json:"id"`
		Modified string   `json:"modified"`
		Aliases  []string `json:"aliases"`
	}
	if err := json.Unmarshal(body, &rows); err != nil {
		return nil, fmt.Errorf("parse Go VulnDB JSON: %w", err)
	}
	slices.SortFunc(rows, func(a, b struct {
		ID       string   `json:"id"`
		Modified string   `json:"modified"`
		Aliases  []string `json:"aliases"`
	}) int {
		return cmp.Compare(b.Modified, a.Modified)
	})
	if len(rows) > 150 {
		rows = rows[:150]
	}
	baseTags := defaultTagsForSource(source)
	items := make([]Item, 0, len(rows))
	for _, r := range rows {
		id := strings.TrimSpace(r.ID)
		if id == "" {
			continue
		}
		title := id + " Go ecosystem vulnerability"
		if len(r.Aliases) > 0 {
			title = id + " (" + strings.Join(r.Aliases, ", ") + ")"
		}
		summary := "Official Go vulnerability advisory " + id
		if len(r.Aliases) > 0 {
			summary += " tracking " + strings.Join(r.Aliases, ", ")
		}
		raw, _ := json.Marshal(r)
		item := Normalize(Item{
			Source:    source,
			SourceID:  id,
			URL:       "https://pkg.go.dev/vuln/" + id,
			Title:     title,
			Summary:   summary,
			Published: ParseTime(r.Modified),
			Modified:  ParseTime(r.Modified),
			CVEIDs:    ExtractCVEs(strings.Join(r.Aliases, " ")),
			Tags:      append(append([]string{}, baseTags...), r.Aliases...),
			Raw:       raw,
		})
		items = append(items, item)
	}
	return items, nil
}

func anyFloat(v any) float64 {
	switch x := v.(type) {
	case float64:
		return x
	case int:
		return float64(x)
	case string:
		f, _ := strconv.ParseFloat(strings.TrimSpace(x), 64)
		return f
	}
	return 0
}
