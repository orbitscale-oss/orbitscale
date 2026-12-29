// Package cve parses NVD/KEV/EPSS feeds and matches affected version ranges
// against Orbitscale services. It is deliberately feed-agnostic so the importer can
// be swapped or extended without touching the store.
package cve

import "time"

// Record is one CVE with its affected-version rules.
type Record struct {
	ID             string      `json:"id"`
	Description    string      `json:"description,omitempty"`
	Published      *time.Time  `json:"published,omitempty"`
	Modified       *time.Time  `json:"modified,omitempty"`
	CVSSScore      float64     `json:"cvss_score,omitempty"`
	Severity       string      `json:"severity,omitempty"`
	CVSSVector     string      `json:"cvss_vector,omitempty"`
	CWE            []string    `json:"cwe,omitempty"`
	References     []Reference `json:"references,omitempty"`
	Affected       []Affected  `json:"affected,omitempty"`
	Source         string      `json:"source,omitempty"`
	Status         string      `json:"status,omitempty"`
	KEV            bool        `json:"kev,omitempty"`
	KEVAdded       *time.Time  `json:"kev_added,omitempty"`
	KEVDue         *time.Time  `json:"kev_due,omitempty"`
	EPSS           float64     `json:"epss,omitempty"`
	EPSSPercentile float64     `json:"epss_percentile,omitempty"`

	// Read-side counters, populated by the API where useful.
	AffectedCount int `json:"affected_count,omitempty"`
	ServiceCount  int `json:"service_count,omitempty"`
	HostCount     int `json:"host_count,omitempty"`
}

// Reference is a vendor advisory or other CVE reference.
type Reference struct {
	URL    string   `json:"url"`
	Source string   `json:"source,omitempty"`
	Tags   []string `json:"tags,omitempty"`
}

// Affected is one CPE-match rule from NVD. All populated range fields are
// ANDed; empty fields mean unbounded.
type Affected struct {
	Vendor                string `json:"vendor,omitempty"`
	Product               string `json:"product,omitempty"`
	Version               string `json:"version,omitempty"`
	VersionStartIncluding string `json:"version_start_including,omitempty"`
	VersionStartExcluding string `json:"version_start_excluding,omitempty"`
	VersionEndIncluding   string `json:"version_end_including,omitempty"`
	VersionEndExcluding   string `json:"version_end_excluding,omitempty"`
	Criteria              string `json:"criteria,omitempty"`
	TargetSW              string `json:"target_sw,omitempty"`
	Vulnerable            bool   `json:"vulnerable"`
}

// KEV is one CISA Known Exploited Vulnerability entry.
type KEV struct {
	CVEID       string     `json:"cve_id"`
	Vendor      string     `json:"vendor,omitempty"`
	Product     string     `json:"product,omitempty"`
	Name        string     `json:"name,omitempty"`
	DateAdded   *time.Time `json:"date_added,omitempty"`
	DueDate     *time.Time `json:"due_date,omitempty"`
	Ransomware  string     `json:"known_ransomware_campaign_use,omitempty"`
	Description string     `json:"description,omitempty"`
}

// EPSS is one FIRST EPSS score.
type EPSS struct {
	CVEID      string  `json:"cve_id"`
	Score      float64 `json:"epss"`
	Percentile float64 `json:"percentile"`
}

// Product is a normalized CPE vendor/product pair used for candidate lookup.
type Product struct {
	Vendor  string
	Product string
}
