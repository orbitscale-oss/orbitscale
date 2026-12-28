package intel

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/html"
)

// ParseSource parses a response body with the parser selected by source kind.
func ParseSource(kind string, body []byte, source SourceState) ([]Item, error) {
	body = bytes.TrimPrefix(body, []byte{0xEF, 0xBB, 0xBF})
	switch kind {
	case KindGitHubAdvisories:
		return ParseGitHubAdvisories(body, source.ID)
	case KindOpenwall:
		return ParseMailingList(body, source.URL, source.ID, "oss-security")
	case KindSeclists:
		return ParseMailingList(body, source.URL, source.ID, "full-disclosure")
	case KindRSS, "":
		return ParseRSS(body, source.ID)
	case KindPacketStorm:
		return ParsePacketStorm(body, source.ID)
	case KindJSONFeed:
		return ParseJSONFeed(body, source.ID)
	case KindRedHatCVE:
		return ParseRedHatCVE(body, source.ID)
	case KindPaloAltoJSON:
		return ParsePaloAltoJSON(body, source.ID)
	case KindOSVList:
		return ParseOSVList(body, source.ID)
	case KindRockyErrata:
		return ParseRockyErrata(body, source.ID)
	case KindCISAKEV:
		return ParseCISAKEV(body, source.ID)
	case KindGoVulnDB:
		return ParseGoVulnDB(body, source.ID)
	default:
		return nil, fmt.Errorf("unsupported source kind %q", kind)
	}
}

type githubAdvisory struct {
	GHSAID      string `json:"ghsa_id"`
	CVEID       string `json:"cve_id"`
	HTMLURL     string `json:"html_url"`
	Summary     string `json:"summary"`
	Description string `json:"description"`
	Severity    string `json:"severity"`
	PublishedAt string `json:"published_at"`
	UpdatedAt   string `json:"updated_at"`
	WithdrawnAt string `json:"withdrawn_at"`
	CVSS        struct {
		Score        float64 `json:"score"`
		VectorString string  `json:"vector_string"`
	} `json:"cvss"`
	References []githubReference `json:"references"`
	CWEs       []struct {
		CWEID string `json:"cwe_id"`
		Name  string `json:"name"`
	} `json:"cwes"`
	Identifiers []struct {
		Type  string `json:"type"`
		Value string `json:"value"`
	} `json:"identifiers"`
	Vulnerabilities []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
		VulnerableVersionRange string `json:"vulnerable_version_range"`
	} `json:"vulnerabilities"`
	Credits []struct {
		User struct {
			Login string `json:"login"`
		} `json:"user"`
		Type string `json:"type"`
	} `json:"credits"`
}

// githubReference accepts both GitHub advisory reference shapes: a bare URL
// string and a {url,title} object. The public API has returned both.
type githubReference struct {
	URL   string `json:"url"`
	Title string `json:"title"`
}

func (r *githubReference) UnmarshalJSON(data []byte) error {
	var raw string
	if err := json.Unmarshal(data, &raw); err == nil {
		r.URL = strings.TrimSpace(raw)
		return nil
	}
	var obj struct {
		URL   string `json:"url"`
		Title string `json:"title"`
	}
	if err := json.Unmarshal(data, &obj); err != nil {
		return err
	}
	r.URL = strings.TrimSpace(obj.URL)
	r.Title = strings.TrimSpace(obj.Title)
	return nil
}

// ParseGitHubAdvisories parses the public GitHub advisories REST response.
// The endpoint returns a JSON array, not a paged envelope.
func ParseGitHubAdvisories(body []byte, source string) ([]Item, error) {
	var advisories []githubAdvisory
	if err := json.Unmarshal(body, &advisories); err != nil {
		return nil, fmt.Errorf("parse GitHub advisories: %w", err)
	}
	items := make([]Item, 0, len(advisories))
	for _, a := range advisories {
		if strings.TrimSpace(a.GHSAID) == "" || strings.TrimSpace(a.WithdrawnAt) != "" {
			continue
		}
		itemURL := strings.TrimSpace(a.HTMLURL)
		if itemURL == "" {
			itemURL = "https://github.com/advisories/" + a.GHSAID
		}
		cves := []string{a.CVEID}
		for _, id := range a.Identifiers {
			if strings.EqualFold(id.Type, "CVE") {
				cves = append(cves, id.Value)
			}
		}
		tags := make([]string, 0, len(a.CWEs)+len(a.Vulnerabilities)+1)
		for _, c := range a.CWEs {
			if c.CWEID != "" {
				tags = append(tags, c.CWEID)
			}
			if c.Name != "" {
				tags = append(tags, c.Name)
			}
		}
		for _, v := range a.Vulnerabilities {
			if v.Package.Ecosystem != "" {
				tags = append(tags, v.Package.Ecosystem)
			}
			if v.Package.Name != "" {
				tags = append(tags, v.Package.Name)
			}
		}
		refs := make([]Reference, 0, len(a.References)+1)
		for _, ref := range a.References {
			refs = append(refs, Reference{URL: ref.URL, Title: ref.Title})
		}
		refs = append(refs, Reference{URL: itemURL, Title: "GitHub advisory", Tags: []string{"advisory"}})
		author := ""
		if len(a.Credits) > 0 {
			author = a.Credits[0].User.Login
		}
		raw, _ := json.Marshal(a)
		item := Normalize(Item{
			Source: source, SourceID: a.GHSAID, URL: itemURL,
			Title: a.Summary, Summary: a.Description,
			Published: ParseTime(a.PublishedAt), Modified: ParseTime(a.UpdatedAt),
			CVEIDs: cves, Severity: a.Severity, CVSS: a.CVSS.Score,
			Tags: tags, Author: author, Refs: refs, Raw: raw,
		})
		items = append(items, item)
	}
	return items, nil
}

var openwallPath = regexp.MustCompile(`/lists/oss-security/(\d{4})/(\d{2})/(\d{2})/(\d+)/?$`)
var seclistsPath = regexp.MustCompile(`/fulldisclosure/(\d{4})/([A-Za-z]{3})/(\d+)/?$`)
var seclistsDatePattern = regexp.MustCompile(`\(([A-Z][a-z]{2})\s+(\d{1,2})\)`)

// ParseMailingList parses an Openwall or seclists monthly archive page. Only
// message links are accepted: index links to months, threads, and authors are
// ignored so the feed never fills with navigation.
func ParseMailingList(body []byte, baseURL, source, list string) ([]Item, error) {
	doc, err := html.Parse(bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("parse %s archive: %w", list, err)
	}
	base, err := url.Parse(baseURL)
	if err != nil {
		return nil, fmt.Errorf("parse source base url: %w", err)
	}
	seen := map[string]bool{}
	items := []Item{}
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode && n.Data == "a" {
			href := attr(n, "href")
			title := nodeText(n)
			if href != "" && title != "" {
				if item, ok := mailingItem(base, href, title, n, source); ok && !seen[item.URL] {
					seen[item.URL] = true
					items = append(items, item)
				}
			}
		}
		for child := n.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(doc)
	return items, nil
}

func mailingItem(base *url.URL, href, title string, anchor *html.Node, source string) (Item, bool) {
	u, err := url.Parse(href)
	if err != nil {
		return Item{}, false
	}
	absolute := base.ResolveReference(u)
	path := absolute.Path
	item := Item{
		Source: source, URL: absolute.String(), Title: title,
		Tags: []string{"mailing-list"}, Summary: parentText(anchor, title),
	}
	now := time.Now().UTC()
	switch {
	case openwallPath.MatchString(path):
		m := openwallPath.FindStringSubmatch(path)
		item.SourceID = strings.Trim(path, "/")
		y, _ := strconv.Atoi(m[1])
		mo, _ := strconv.Atoi(m[2])
		d, _ := strconv.Atoi(m[3])
		item.Published = new(time.Date(y, time.Month(mo), d, 0, 0, 0, 0, time.UTC))
		item.Tags = append(item.Tags, "oss-security")
	case seclistsPath.MatchString(path):
		m := seclistsPath.FindStringSubmatch(path)
		item.SourceID = strings.Trim(path, "/")
		// The final path segment on seclists.org is a monthly message sequence
		// number (0..N), not a calendar day. Read the real date from sibling
		// "(Mon DD)" metadata when present; otherwise anchor to the 1st of the month.
		if dm := seclistsDatePattern.FindStringSubmatch(item.Summary); len(dm) == 3 {
			if t, err := time.Parse("2006 Jan 2", fmt.Sprintf("%s %s %s", m[1], dm[1], dm[2])); err == nil {
				item.Published = new(t.UTC())
			}
		}
		if item.Published == nil {
			if t, err := time.Parse("2006/Jan", fmt.Sprintf("%s/%s", m[1], m[2])); err == nil {
				item.Published = new(time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, time.UTC))
			}
		}
		item.Tags = append(item.Tags, "full-disclosure")
	default:
		return Item{}, false
	}
	if item.Published == nil {
		item.Published = new(now)
	}
	return Normalize(item), true
}

func attr(n *html.Node, key string) string {
	for _, a := range n.Attr {
		if strings.EqualFold(a.Key, key) {
			return strings.TrimSpace(a.Val)
		}
	}
	return ""
}

func nodeText(n *html.Node) string {
	var b strings.Builder
	var walk func(*html.Node)
	walk = func(node *html.Node) {
		if node.Type == html.TextNode {
			b.WriteString(node.Data)
			b.WriteByte(' ')
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(n)
	return collapseSpace(b.String())
}

func parentText(n *html.Node, title string) string {
	for p := n.Parent; p != nil; p = p.Parent {
		if p.Type != html.ElementNode {
			continue
		}
		switch p.Data {
		case "ul", "ol", "table", "tbody", "body":
			return ""
		}
		text := nodeText(p)
		text = collapseSpace(strings.TrimSpace(strings.Replace(text, title, " ", 1)))
		if text != "" && len(text) <= 800 {
			return text
		}
	}
	return ""
}

type rssEnvelope struct {
	Channel struct {
		Title string    `xml:"title"`
		Items []rssItem `xml:"item"`
	} `xml:"channel"`
}

// rdfEnvelope parses RSS 1.0 / RDF feeds (e.g., Debian DSA) where <item>
// elements are top-level children of <rdf:RDF> rather than inside <channel>.
type rdfEnvelope struct {
	Items []rssItem `xml:"item"`
}

type rssItem struct {
	About       string   `xml:"http://www.w3.org/1999/02/22-rdf-syntax-ns# about,attr"`
	Title       string   `xml:"title"`
	Link        string   `xml:"link"`
	GUID        string   `xml:"guid"`
	Description string   `xml:"description"`
	Summary     string   `xml:"summary"`
	Content     string   `xml:"encoded"`
	Author      string   `xml:"author"`
	Creator     string   `xml:"http://purl.org/dc/elements/1.1/ creator"`
	DCDate      string   `xml:"http://purl.org/dc/elements/1.1/ date"`
	DCTIssued   string   `xml:"http://purl.org/dc/terms/ issued"`
	DCTModified string   `xml:"http://purl.org/dc/terms/ modified"`
	PubDate     string   `xml:"pubDate"`
	Published   string   `xml:"published"`
	Updated     string   `xml:"updated"`
	Categories  []string `xml:"category"`
}

type atomEnvelope struct {
	Entries []atomEntry `xml:"entry"`
}

type atomEntry struct {
	ID         string     `xml:"id"`
	Title      string     `xml:"title"`
	Links      []atomLink `xml:"link"`
	Summary    string     `xml:"summary"`
	Content    string     `xml:"content"`
	Published  string     `xml:"published"`
	Updated    string     `xml:"updated"`
	Author     string     `xml:"author>name"`
	Categories []struct {
		Term string `xml:"term,attr"`
	} `xml:"category"`
}

type atomLink struct {
	Href string `xml:"href,attr"`
	Rel  string `xml:"rel,attr"`
}

var trailingID = regexp.MustCompile(`/(\d+)/?$`)
var yearPathSegment = regexp.MustCompile(`/\d{4}/`)

// ParseRSS parses RSS 2.0, RSS 1.0/RDF, and Atom feeds. Exploit archives are
// marked exploit_available; news feeds are not, because the feed itself does
// not prove that an exploit is public.
func ParseRSS(body []byte, source string) ([]Item, error) {
	body = bytes.TrimPrefix(body, []byte{0xEF, 0xBB, 0xBF})
	var rss rssEnvelope
	if err := xml.Unmarshal(body, &rss); err == nil && len(rss.Channel.Items) > 0 {
		linkCounts := make(map[string]int, len(rss.Channel.Items))
		for _, r := range rss.Channel.Items {
			if l := strings.TrimSpace(firstNonEmpty(r.Link, r.About)); l != "" {
				linkCounts[l]++
			}
		}
		items := make([]Item, 0, len(rss.Channel.Items))
		for _, r := range rss.Channel.Items {
			items = append(items, normalizeRSSItem(r, source, linkCounts[strings.TrimSpace(firstNonEmpty(r.Link, r.About))] > 1))
		}
		return items, nil
	}
	var rdf rdfEnvelope
	if err := xml.Unmarshal(body, &rdf); err == nil && len(rdf.Items) > 0 {
		items := make([]Item, 0, len(rdf.Items))
		for _, r := range rdf.Items {
			items = append(items, normalizeRSSItem(r, source, false))
		}
		return items, nil
	}
	var atom atomEnvelope
	if err := xml.Unmarshal(body, &atom); err == nil && len(atom.Entries) > 0 {
		baseTags := defaultTagsForSource(source)
		items := make([]Item, 0, len(atom.Entries))
		for _, a := range atom.Entries {
			link := a.ID
			for _, l := range a.Links {
				if l.Href != "" && (l.Rel == "" || l.Rel == "alternate") {
					link = l.Href
					break
				}
			}
			tags := make([]string, 0, len(a.Categories)+len(baseTags))
			tags = append(tags, baseTags...)
			for _, c := range a.Categories {
				tags = append(tags, c.Term)
			}
			raw, _ := json.Marshal(a)
			item := Normalize(Item{
				Source: source, SourceID: feedID(link, a.ID), URL: link,
				Title: a.Title, Summary: firstNonEmpty(a.Summary, a.Content),
				Published: ParseTime(firstNonEmpty(a.Published, a.Updated)),
				Modified:  ParseTime(a.Updated), Author: a.Author,
				Tags: tags, ExploitAvailable: exploitSource(source) || hasTag(tags, "exploit"),
				Raw: raw,
			})
			items = append(items, item)
		}
		return items, nil
	}
	return nil, fmt.Errorf("parse RSS/Atom: no feed items")
}

func normalizeRSSItem(r rssItem, source string, sharedLink bool) Item {
	link := strings.TrimSpace(firstNonEmpty(r.Link, r.About))
	guid := strings.TrimSpace(r.GUID)
	// Some feeds (e.g. ZDI Upcoming) point every item at one index page URL
	// while giving each advisory a unique non-URL <guid>. Attach the guid as a
	// fragment so links remain clickable and unique per advisory.
	if sharedLink && link != "" && guid != "" && !strings.Contains(link, "#") {
		link = link + "#" + url.PathEscape(guid)
	}
	tags := append(defaultTagsForSource(source), r.Categories...)
	raw, _ := json.Marshal(r)
	item := Normalize(Item{
		Source: source, SourceID: feedID(link, guid), URL: link,
		Title: r.Title, Summary: firstNonEmpty(r.Description, r.Summary, r.Content),
		Published: ParseTime(firstNonEmpty(r.PubDate, r.Published, r.DCTIssued, r.DCDate, r.DCTModified, r.Updated)),
		Modified:  ParseTime(firstNonEmpty(r.DCTModified, r.Updated)), Author: firstNonEmpty(r.Creator, r.Author),
		Tags: tags, ExploitAvailable: exploitSource(source) || hasTag(tags, "exploit"),
		Raw: raw,
	})
	return item
}

func feedID(link, guid string) string {
	for _, candidate := range []string{guid, link} {
		candidate = strings.TrimSpace(candidate)
		if candidate == "" {
			continue
		}
		// Only collapse trailing numeric IDs when the URL is not a dated
		// archive (e.g. seclists /2026/Dec/78 or /2026/q4/272), where the
		// trailing number resets every period and would collide over time.
		if !yearPathSegment.MatchString(candidate) {
			if m := trailingID.FindStringSubmatch(candidate); len(m) == 2 {
				return m[1]
			}
		}
		return candidate
	}
	return ""
}

func exploitSource(source string) bool {
	switch strings.ToLower(strings.TrimSpace(source)) {
	case "exploit-db", "metasploit-releases", "poc-in-github", "cisa-kev":
		return true
	}
	return false
}

func hasTag(tags []string, want string) bool {
	for _, tag := range tags {
		if strings.EqualFold(strings.TrimSpace(tag), want) {
			return true
		}
	}
	return false
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}
