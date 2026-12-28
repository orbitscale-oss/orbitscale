package intel

import (
	"cmp"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

type packetStormEnvelope struct {
	API     string                     `json:"api_version"`
	Page    int                        `json:"page"`
	Files   map[string]packetStormFile `json:"files"`
	Total   int                        `json:"total_findings"`
	Section string                     `json:"section"`
}

type packetStormFile struct {
	ID   int64           `json:"id"`
	Meta packetStormMeta `json:"meta"`
}

type packetStormMeta struct {
	Posted  string                       `json:"posted"`
	Title   string                       `json:"title"`
	Detail  string                       `json:"detail"`
	Credits map[string]packetStormCredit `json:"credits"`
	Tags    map[string]packetStormTag    `json:"tags"`
	CVEs    map[string]packetStormCVE    `json:"cves"`
}

type packetStormCredit struct {
	Name string `json:"name"`
	URL  string `json:"url"`
}

type packetStormTag struct {
	Name string `json:"name"`
	URL  string `json:"url"`
}

type packetStormCVE struct {
	ID  string `json:"id"`
	URL string `json:"url"`
}

// ParsePacketStorm parses the authorized Packet Storm API file-list response.
// The public RSS feeds were retired in 2025, so no HTML scraping is performed.
func ParsePacketStorm(body []byte, source string) ([]Item, error) {
	var env packetStormEnvelope
	if err := json.Unmarshal(body, &env); err != nil {
		return nil, fmt.Errorf("parse Packet Storm API: %w", err)
	}
	if env.Files == nil {
		return []Item{}, nil
	}
	items := make([]Item, 0, len(env.Files))
	files := make([]packetStormFile, 0, len(env.Files))
	for _, file := range env.Files {
		files = append(files, file)
	}
	// The API returns a JSON object in arbitrary key order. Sort by id so the
	// normalized output (and its content hash) is stable across runs.
	slices.SortFunc(files, func(a, b packetStormFile) int { return cmp.Compare(a.ID, b.ID) })
	for _, file := range files {
		if file.ID == 0 || strings.TrimSpace(file.Meta.Title) == "" {
			continue
		}
		url := fmt.Sprintf("https://packetstorm.news/files/id/%d", file.ID)
		tags := make([]string, 0, len(file.Meta.Tags))
		for _, tag := range file.Meta.Tags {
			tags = append(tags, tag.Name)
		}
		cves := make([]string, 0, len(file.Meta.CVEs))
		for _, cve := range file.Meta.CVEs {
			cves = append(cves, cve.ID)
		}
		author := ""
		for _, credit := range file.Meta.Credits {
			if credit.Name != "" {
				author = credit.Name
				break
			}
		}
		exploit := hasTag(tags, "exploit") || strings.Contains(strings.ToLower(file.Meta.Title), "exploit")
		raw, _ := json.Marshal(file)
		item := Normalize(Item{
			Source: source, SourceID: fmt.Sprint(file.ID), URL: url,
			Title: file.Meta.Title, Summary: file.Meta.Detail,
			Published: ParseTime(file.Meta.Posted),
			CVEIDs:    cves, Tags: tags, Author: author,
			ExploitAvailable: exploit,
			Refs:             []Reference{{URL: url, Title: "Packet Storm entry", Tags: []string{"packetstorm"}}},
			Raw:              raw,
		})
		items = append(items, item)
	}
	return items, nil
}

// packetStormPages returns the page count for one API section. The API returns
// 25 entries per page; backfill walks a small bounded prefix.
func packetStormPages(mode string) int {
	if mode == "backfill" {
		return 3
	}
	return 1
}
