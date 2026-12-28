// Package model defines the wire and storage shapes used across Orbitscale.
package model

import "time"

// Host is a consolidated IP-centric record. It is both the scanner result
// shape and the shape returned by the API.
type Host struct {
	IP          string         `json:"ip"`
	Hostnames   []string       `json:"hostnames,omitempty"`
	Domains     []string       `json:"domains,omitempty"`
	Country     string         `json:"country,omitempty"`
	CountryName string         `json:"country_name,omitempty"`
	Region      string         `json:"region,omitempty"`
	City        string         `json:"city,omitempty"`
	ASN         int64          `json:"asn,omitempty"`
	ASName      string         `json:"as_name,omitempty"`
	Org         string         `json:"org,omitempty"`
	OS          string         `json:"os,omitempty"`
	Tags        []string       `json:"tags,omitempty"`
	FirstSeen   time.Time      `json:"first_seen,omitempty"`
	LastSeen    time.Time      `json:"last_seen,omitempty"`
	LastScanID  string         `json:"last_scan_id,omitempty"`
	CVECount    int            `json:"cve_count,omitempty"`
	CVEMaxCVSS  float64        `json:"cve_max_cvss,omitempty"`
	CVEHasKEV   bool           `json:"cve_has_kev,omitempty"`
	Services    []Service      `json:"services,omitempty"`
	Extra       map[string]any `json:"extra,omitempty"`
}

// Service is one open (or explicitly observed closed) port on a host.
type Service struct {
	ID           string         `json:"-"`
	Port         int            `json:"port"`
	Transport    string         `json:"transport,omitempty"`
	State        string         `json:"state,omitempty"`
	Protocol     string         `json:"protocol,omitempty"`
	Product      string         `json:"product,omitempty"`
	Version      string         `json:"version,omitempty"`
	CPE          string         `json:"cpe,omitempty"`
	Banner       string         `json:"banner,omitempty"`
	BannerHash   string         `json:"banner_hash,omitempty"`
	BannerBase64 string         `json:"banner_base64,omitempty"`
	TLS          *TLS           `json:"tls,omitempty"`
	HTTP         *HTTP          `json:"http,omitempty"`
	SSH          *SSH           `json:"ssh,omitempty"`
	FaviconHash  *int64         `json:"favicon_hash,omitempty"`
	JARM         string         `json:"jarm,omitempty"`
	HASSH        string         `json:"hassh,omitempty"`
	Scripts      []Script       `json:"scripts,omitempty"`
	Source       string         `json:"source,omitempty"`
	Confidence   int            `json:"confidence,omitempty"`
	FirstSeen    time.Time      `json:"first_seen,omitempty"`
	LastSeen     time.Time      `json:"last_seen,omitempty"`
	LastScanID   string         `json:"last_scan_id,omitempty"`
	CVECount     int            `json:"cve_count,omitempty"`
	CVEMaxCVSS   float64        `json:"cve_max_cvss,omitempty"`
	CVEHasKEV    bool           `json:"cve_has_kev,omitempty"`
	CVEs         []ServiceCVE   `json:"cves,omitempty"`
	Extra        map[string]any `json:"extra,omitempty"`
}

// ServiceCVE is one CVE matched to a service.
type ServiceCVE struct {
	ID         string  `json:"id"`
	Severity   string  `json:"severity,omitempty"`
	CVSS       float64 `json:"cvss,omitempty"`
	KEV        bool    `json:"kev,omitempty"`
	EPSS       float64 `json:"epss,omitempty"`
	MatchedBy  string  `json:"matched_by,omitempty"`
	Confidence int     `json:"confidence,omitempty"`
}

// TLS is the subset of certificate and handshake data worth indexing.
type TLS struct {
	Version    string    `json:"version,omitempty"`
	Cipher     string    `json:"cipher,omitempty"`
	Subject    string    `json:"subject,omitempty"`
	SubjectCN  string    `json:"subject_cn,omitempty"`
	Issuer     string    `json:"issuer,omitempty"`
	IssuerCN   string    `json:"issuer_cn,omitempty"`
	SANs       []string  `json:"sans,omitempty"`
	NotBefore  time.Time `json:"not_before,omitempty"`
	NotAfter   time.Time `json:"not_after,omitempty"`
	Serial     string    `json:"serial,omitempty"`
	SHA256     string    `json:"sha256,omitempty"`
	KeyType    string    `json:"key_type,omitempty"`
	KeyBits    int       `json:"key_bits,omitempty"`
	SelfSigned bool      `json:"self_signed,omitempty"`
	Expired    bool      `json:"expired,omitempty"`
}

// HTTP is the fingerprint of one HTTP response.
type HTTP struct {
	URL         string              `json:"url,omitempty"`
	FinalURL    string              `json:"final_url,omitempty"`
	Status      int                 `json:"status,omitempty"`
	StatusLine  string              `json:"status_line,omitempty"`
	Title       string              `json:"title,omitempty"`
	Server      string              `json:"server,omitempty"`
	ContentType string              `json:"content_type,omitempty"`
	Headers     map[string][]string `json:"headers,omitempty"`
	BodyHash    string              `json:"body_hash,omitempty"`
	BodyPreview string              `json:"body_preview,omitempty"`
	FaviconHash *int64              `json:"favicon_hash,omitempty"`
	Redirects   []string            `json:"redirects,omitempty"`
}

// SSH carries the parsed SSH identification string and HASSH fingerprint.
type SSH struct {
	Banner  string `json:"banner,omitempty"`
	Product string `json:"product,omitempty"`
	Version string `json:"version,omitempty"`
	OS      string `json:"os,omitempty"`
	HASSH   string `json:"hassh,omitempty"`
}

// Script is a named auxiliary finding (NSE, nuclei, custom probes).
type Script struct {
	ID     string         `json:"id"`
	Output string         `json:"output,omitempty"`
	Data   map[string]any `json:"data,omitempty"`
}

// Scan describes a crawl or import job.
type Scan struct {
	ID         string         `json:"id"`
	Name       string         `json:"name,omitempty"`
	Targets    []string       `json:"targets"`
	Ports      []int          `json:"ports,omitempty"`
	Modules    []string       `json:"modules,omitempty"`
	Status     string         `json:"status"`
	Kind       string         `json:"kind,omitempty"`
	CheckupID  string         `json:"checkup_id,omitempty"`
	Options    map[string]any `json:"options,omitempty"`
	CreatedBy  string         `json:"created_by,omitempty"`
	CreatedAt  time.Time      `json:"created_at"`
	StartedAt  *time.Time     `json:"started_at,omitempty"`
	FinishedAt *time.Time     `json:"finished_at,omitempty"`
	Error      string         `json:"error,omitempty"`
	Progress   ScanProgress   `json:"progress"`
}

// ScanProgress is cheap to compute and useful to both humans and agents.
type ScanProgress struct {
	Total      int64 `json:"total"`
	HostsTotal int64 `json:"hosts_total"`
	Pending    int64 `json:"pending"`
	Leased     int64 `json:"leased"`
	Done       int64 `json:"done"`
	Failed     int64 `json:"failed"`
	HostsSeen  int64 `json:"hosts_seen"`
	Services   int64 `json:"services"`
}

// Task is a unit of work leased by a scanning agent.
type Task struct {
	ID        string         `json:"id"`
	ScanID    string         `json:"scan_id"`
	CheckupID string         `json:"checkup_id,omitempty"`
	Kind      string         `json:"kind,omitempty"`
	IP        string         `json:"ip"`
	IPs       []string       `json:"ips,omitempty"`
	Ports     []int          `json:"ports"`
	Modules   []string       `json:"modules"`
	Options   map[string]any `json:"options,omitempty"`
	Attempts  int            `json:"attempts"`
	LeaseTTL  int            `json:"lease_ttl_seconds,omitempty"`
}

// SchemaField documents one searchable field.
type SchemaField struct {
	Name        string   `json:"name"`
	Type        string   `json:"type"`
	Scope       string   `json:"scope"`
	Description string   `json:"description"`
	Aliases     []string `json:"aliases,omitempty"`
	Examples    []string `json:"examples,omitempty"`
}

// Facet is one aggregation bucket.
type Facet struct {
	Value any   `json:"value"`
	Count int64 `json:"count"`
}

// FacetResult is a single facet response.
type FacetResult struct {
	Field  string  `json:"field"`
	Scope  string  `json:"scope"`
	Values []Facet `json:"values"`
}

// Change is an append-only event used by integrations such as FailFast.
type Change struct {
	ID     int64          `json:"id"`
	At     time.Time      `json:"at"`
	Type   string         `json:"type"`
	IP     string         `json:"ip,omitempty"`
	Port   int            `json:"port,omitempty"`
	ScanID string         `json:"scan_id,omitempty"`
	Data   map[string]any `json:"data,omitempty"`
}

// Agent is a registered scanning worker.
type Agent struct {
	ID           string         `json:"id"`
	EgressID     string         `json:"egress_id,omitempty"`
	Version      string         `json:"version,omitempty"`
	Country      string         `json:"country,omitempty"`
	ASN          int64          `json:"asn,omitempty"`
	ExitIP       string         `json:"exit_ip,omitempty"`
	Capabilities map[string]any `json:"capabilities,omitempty"`
	State        string         `json:"state"`
	StartedAt    time.Time      `json:"started_at"`
	LastSeen     time.Time      `json:"last_seen"`
	TasksDone    int64          `json:"tasks_done"`
	ServicesSeen int64          `json:"services_seen"`
}
