// Package intel aggregates public exploit and vulnerability intelligence from
// vendor advisories, mailing lists, and exploit archives. It normalizes every
// item into one shape, extracts CVE identifiers, and leaves persistence and
// cross-source merging to the store.
package intel

import (
	"context"
	"encoding/json"
	"time"
)

// Source kinds. The kind selects the parser and endpoint strategy.
const (
	KindGitHubAdvisories = "github_advisories"
	KindOpenwall         = "openwall"
	KindSeclists         = "seclists"
	KindRSS              = "rss"
	KindPacketStorm      = "packetstorm"
	KindJSONFeed         = "json_feed"
	KindRedHatCVE        = "redhat_cve"
	KindPaloAltoJSON     = "paloalto_json"
	KindOSVList          = "osv_list"
	KindRockyErrata      = "rocky_errata"
	KindCISAKEV          = "cisa_kev"
	KindGoVulnDB         = "govulndb"
)

// Reference is an upstream link attached to an item.
type Reference struct {
	URL   string   `json:"url"`
	Title string   `json:"title,omitempty"`
	Tags  []string `json:"tags,omitempty"`
}

// Item is one normalized intelligence record.
type Item struct {
	ID               string          `json:"id,omitempty"`
	OrgID            string          `json:"org_id,omitempty"`
	Source           string          `json:"source"`
	SourceID         string          `json:"source_id,omitempty"`
	URL              string          `json:"url"`
	Title            string          `json:"title"`
	Summary          string          `json:"summary,omitempty"`
	Published        *time.Time      `json:"published,omitempty"`
	Modified         *time.Time      `json:"modified,omitempty"`
	CVEIDs           []string        `json:"cve_ids"`
	Severity         string          `json:"severity,omitempty"`
	CVSS             float64         `json:"cvss,omitempty"`
	ExploitAvailable bool            `json:"exploit_available"`
	Tags             []string        `json:"tags"`
	Author           string          `json:"author,omitempty"`
	Refs             []Reference     `json:"refs"`
	Raw              json.RawMessage `json:"raw,omitempty"`
	ContentHash      string          `json:"content_hash,omitempty"`
	MergedInto       string          `json:"merged_into,omitempty"`
	FirstSeen        *time.Time      `json:"first_seen,omitempty"`
	LastSeen         *time.Time      `json:"last_seen,omitempty"`
	Related          []Item          `json:"related,omitempty"`
	CatalogCVEs      []string        `json:"catalog_cves,omitempty"`
	Resolved         bool            `json:"cve_resolved,omitempty"`
}

// SourceDef is a public feed definition. Sources are code-seeded but the
// registry is stored in Postgres so operators can add another RSS feed.
type SourceDef struct {
	ID                 string `json:"id"`
	Name               string `json:"name"`
	Kind               string `json:"kind"`
	Category           string `json:"category,omitempty"`
	URL                string `json:"url"`
	Homepage           string `json:"homepage,omitempty"`
	Description        string `json:"description,omitempty"`
	License            string `json:"license,omitempty"`
	Enabled            bool   `json:"enabled"`
	MinIntervalSeconds int    `json:"min_interval_seconds"`
}

// SourceState is the stored definition plus fetch and health state.
type SourceState struct {
	SourceDef
	ETag                string            `json:"etag,omitempty"`
	LastModified        string            `json:"last_modified,omitempty"`
	Cursor              map[string]string `json:"cursor,omitempty"`
	LastSyncAt          *time.Time        `json:"last_sync_at,omitempty"`
	LastSuccessAt       *time.Time        `json:"last_success_at,omitempty"`
	LastError           string            `json:"last_error,omitempty"`
	ConsecutiveFailures int               `json:"consecutive_failures"`
	NextSyncAt          *time.Time        `json:"next_sync_at,omitempty"`
	ItemCount           int64             `json:"item_count"`
	LastRun             *SyncRun          `json:"last_run,omitempty"`
}

// Filters selects feed rows. Sources are ORed. An empty Severity means all.
type Filters struct {
	Sources       []string
	CVE           string
	Exploit       *bool
	Severity      string
	Since         *time.Time
	Query         string
	IncludeMerged bool
	Limit         int
	Offset        int
}

// Count is one facet bucket.
type Count struct {
	Value string `json:"value"`
	Count int64  `json:"count"`
}

// Stats is the feed summary used by the UI.
type Stats struct {
	Total           int64      `json:"total"`
	Exploit         int64      `json:"exploit"`
	Critical        int64      `json:"critical"`
	High            int64      `json:"high"`
	Medium          int64      `json:"medium"`
	Low             int64      `json:"low"`
	WithCVE         int64      `json:"with_cve"`
	Last24h         int64      `json:"last_24h"`
	Last7d          int64      `json:"last_7d"`
	Sources         int64      `json:"sources"`
	SyncRuns        int64      `json:"sync_runs"`
	LastSyncAt      *time.Time `json:"last_sync_at,omitempty"`
	LastSuccessAt   *time.Time `json:"last_success_at,omitempty"`
	BySource        []Count    `json:"by_source"`
	BySeverity      []Count    `json:"by_severity"`
	FailingSources  int64      `json:"failing_sources"`
	DisabledSources int64      `json:"disabled_sources"`
}

// SyncRun is one source synchronization attempt.
type SyncRun struct {
	ID          int64      `json:"id"`
	Source      string     `json:"source"`
	Mode        string     `json:"mode"`
	Status      string     `json:"status"`
	StartedAt   time.Time  `json:"started_at"`
	FinishedAt  *time.Time `json:"finished_at,omitempty"`
	Fetched     int        `json:"fetched"`
	Imported    int        `json:"imported"`
	Updated     int        `json:"updated"`
	Deduped     int        `json:"deduped"`
	NotModified bool       `json:"not_modified"`
	Error       string     `json:"error,omitempty"`
}

// SyncResult is the in-process result of synchronizing one source.
type SyncResult struct {
	Source      string        `json:"source"`
	Mode        string        `json:"mode"`
	Status      string        `json:"status"`
	Fetched     int           `json:"fetched"`
	Imported    int           `json:"imported"`
	Updated     int           `json:"updated"`
	Deduped     int           `json:"deduped"`
	NotModified bool          `json:"not_modified"`
	Error       string        `json:"error,omitempty"`
	Duration    time.Duration `json:"duration_ms,omitempty"`
}

// UpsertResult summarizes a batch merge.
type UpsertResult struct {
	Imported int `json:"imported"`
	Updated  int `json:"updated"`
	Deduped  int `json:"deduped"`
}

// FetchResult is one HTTP fetch. NotModified is true for a 304 conditional
// response and no body is returned in that case.
type FetchResult struct {
	NotModified  bool
	StatusCode   int
	ETag         string
	LastModified string
	Body         []byte
	URL          string
	FetchedAt    time.Time
}

// ExploitAlertSink is an optional extension: the store uses it to raise
// asset-specific alerts when exploit intel references a matching CVE.
type ExploitAlertSink interface {
	SyncExploitAlerts(ctx context.Context, source string, items []Item) error
}

// Sink is the persistence contract used by the syncer. The store implements
// it; tests use an in-memory fake.
type Sink interface {
	ListSources(ctx context.Context) ([]SourceState, error)
	GetSource(ctx context.Context, id string) (SourceState, error)
	RecordSourceFetch(ctx context.Context, id, etag, lastModified string, cursor map[string]string, next time.Time) error
	RecordSourceSuccess(ctx context.Context, id string, at time.Time) error
	RecordSourceFailure(ctx context.Context, id, message string, failures int, next time.Time) error
	StartSyncRun(ctx context.Context, source, mode string) (int64, error)
	FinishSyncRun(ctx context.Context, runID int64, res SyncResult) error
	UpsertIntelItems(ctx context.Context, items []Item) (UpsertResult, error)
}

// DefaultSources returns the built-in feed registry. The migration seeds the
// same ids; this function is used for validation and tests.
func DefaultSources() []SourceDef {
	return []SourceDef{
		// Core databases & mailing lists
		{ID: "ghsa", Name: "GitHub Security Advisories", Kind: KindGitHubAdvisories, Category: "ecosystem",
			URL: "https://api.github.com/advisories", Homepage: "https://github.com/advisories",
			Description: "Reviewed open-source security advisories published by GitHub across npm, PyPI, Maven, Go, Cargo, and more.",
			License:     "CC-BY-4.0", Enabled: true, MinIntervalSeconds: 300},
		{ID: "cisa-kev", Name: "CISA Known Exploited Vulnerabilities", Kind: KindCISAKEV, Category: "cert",
			URL: "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", Homepage: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
			Description: "Authoritative catalog of vulnerabilities actively exploited in the wild.",
			License:     "Public Domain", Enabled: true, MinIntervalSeconds: 600},
		{ID: "oss-security", Name: "Openwall oss-security", Kind: KindRSS, Category: "mailing_list",
			URL: "https://seclists.org/rss/oss-sec.rss", Homepage: "https://www.openwall.com/lists/oss-security/",
			Description: "Real-time oss-security mailing list feed with exact timestamps and CVE disclosures.",
			License:     "List archive terms", Enabled: true, MinIntervalSeconds: 300},
		{ID: "full-disclosure", Name: "Full Disclosure", Kind: KindRSS, Category: "mailing_list",
			URL: "https://seclists.org/rss/fulldisclosure.rss", Homepage: "https://seclists.org/fulldisclosure/",
			Description: "Real-time Full Disclosure mailing list feed with exact timestamps and advisories.",
			License:     "List archive terms", Enabled: true, MinIntervalSeconds: 300},

		// Direct vendor PSIRTs & enterprise products
		{ID: "msrc-updates", Name: "Microsoft MSRC Security Updates", Kind: KindRSS, Category: "vendor_psirt",
			URL: "https://api.msrc.microsoft.com/update-guide/rss", Homepage: "https://msrc.microsoft.com/update-guide",
			Description: "Official Microsoft Security Response Center advisories for Windows, Exchange, Azure, and .NET.",
			License:     "Public RSS", Enabled: true, MinIntervalSeconds: 600},
		{ID: "cisco-psirt", Name: "Cisco PSIRT Security Advisories", Kind: KindRSS, Category: "vendor_psirt",
			URL: "https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml", Homepage: "https://sec.cloudapps.cisco.com/security/center/publicationListing.x",
			Description: "Direct Cisco PSIRT advisories for IOS XE, ASA, FTD, ISE, and enterprise networking.",
			License:     "Public RSS", Enabled: true, MinIntervalSeconds: 600},
		{ID: "paloalto-psirt", Name: "Palo Alto Networks Advisories", Kind: KindPaloAltoJSON, Category: "vendor_psirt",
			URL: "https://security.paloaltonetworks.com/json/?limit=100", Homepage: "https://security.paloaltonetworks.com/",
			Description: "Official Palo Alto Networks PAN-OS, GlobalProtect, Cortex, and Prisma security advisories.",
			License:     "Public JSON", Enabled: true, MinIntervalSeconds: 600},
		{ID: "fortinet-psirt", Name: "Fortinet FortiGuard PSIRT", Kind: KindRSS, Category: "vendor_psirt",
			URL: "https://filestore.fortinet.com/fortiguard/rss/ir.xml", Homepage: "https://www.fortiguard.com/psirt",
			Description: "Direct Fortinet PSIRT advisories for FortiOS, FortiManager, FortiAnalyzer, and FortiWeb.",
			License:     "Public RSS", Enabled: true, MinIntervalSeconds: 600},
		{ID: "oracle-cpu", Name: "Oracle Critical Patch Updates", Kind: KindRSS, Category: "vendor_psirt",
			URL: "https://www.oracle.com/ocom/groups/public/@otn/documents/webcontent/rss-otn-sec.xml", Homepage: "https://www.oracle.com/security-alerts/",
			Description: "Oracle Critical Patch Updates and Security Alerts for Java, MySQL, WebLogic, and Database.",
			License:     "Public RSS", Enabled: true, MinIntervalSeconds: 1800},
		{ID: "splunk-advisories", Name: "Splunk Security Advisories", Kind: KindRSS, Category: "vendor_psirt",
			URL: "https://advisory.splunk.com/feed.xml", Homepage: "https://advisory.splunk.com/",
			Description: "Official Splunk Enterprise and Universal Forwarder security advisories.",
			License:     "Public RSS", Enabled: true, MinIntervalSeconds: 900},
		{ID: "grafana-advisories", Name: "Grafana Labs Security Advisories", Kind: KindRSS, Category: "vendor_psirt",
			URL: "https://grafana.com/security/security-advisories/index.xml", Homepage: "https://grafana.com/security/security-advisories/",
			Description: "Direct Grafana, Loki, Mimir, and Tempo security advisories.",
			License:     "Public RSS", Enabled: true, MinIntervalSeconds: 900},
		{ID: "hashicorp-security", Name: "HashiCorp Security Bulletins", Kind: KindRSS, Category: "vendor_psirt",
			URL: "https://discuss.hashicorp.com/c/security/52.rss", Homepage: "https://discuss.hashicorp.com/c/security/52",
			Description: "Official HashiCorp Vault, Terraform, Consul, Nomad, and Boundary security bulletins.",
			License:     "Public RSS", Enabled: true, MinIntervalSeconds: 900},
		{ID: "elastic-security", Name: "Elastic Security Announcements", Kind: KindRSS, Category: "vendor_psirt",
			URL: "https://discuss.elastic.co/c/announcements/security-announcements/31.rss", Homepage: "https://discuss.elastic.co/c/announcements/security-announcements/31",
			Description: "Official Elasticsearch, Kibana, Logstash, and Elastic Stack security announcements.",
			License:     "Public RSS", Enabled: true, MinIntervalSeconds: 900},
		{ID: "mongodb-alerts", Name: "MongoDB Security Alerts", Kind: KindRSS, Category: "vendor_psirt",
			URL: "https://www.mongodb.com/alerts/rss", Homepage: "https://www.mongodb.com/alerts",
			Description: "Official MongoDB Server, Ops Manager, and driver security alerts.",
			License:     "Public RSS", Enabled: true, MinIntervalSeconds: 1800},
		{ID: "gitlab-security", Name: "GitLab Security Releases", Kind: KindRSS, Category: "vendor_psirt",
			URL: "https://about.gitlab.com/security-releases.xml", Homepage: "https://about.gitlab.com/releases/categories/releases/",
			Description: "Direct GitLab CE/EE security patch release notes and CVE disclosures.",
			License:     "Public Atom", Enabled: true, MinIntervalSeconds: 600},
		{ID: "jenkins-advisories", Name: "Jenkins Security Advisories", Kind: KindRSS, Category: "vendor_psirt",
			URL: "https://www.jenkins.io/security/advisories/rss.xml", Homepage: "https://www.jenkins.io/security/advisories/",
			Description: "Official Jenkins core and plugin security advisories.",
			License:     "Public RSS", Enabled: true, MinIntervalSeconds: 900},
		{ID: "drupal-security", Name: "Drupal Security Advisories", Kind: KindRSS, Category: "vendor_psirt",
			URL: "https://www.drupal.org/security/rss.xml", Homepage: "https://www.drupal.org/security",
			Description: "Official Drupal core and contrib security advisories (SA-CORE / SA-CONTRIB).",
			License:     "Public RSS", Enabled: true, MinIntervalSeconds: 900},
		{ID: "wordpress-security", Name: "WordPress Security Releases", Kind: KindRSS, Category: "vendor_psirt",
			URL: "https://wordpress.org/news/category/security/feed/", Homepage: "https://wordpress.org/news/category/security/",
			Description: "Official WordPress core security and maintenance release announcements.",
			License:     "Public RSS", Enabled: true, MinIntervalSeconds: 1800},
		{ID: "spring-security", Name: "Spring Framework Security", Kind: KindRSS, Category: "vendor_psirt",
			URL: "https://spring.io/security.atom", Homepage: "https://spring.io/security",
			Description: "Direct Spring Framework, Spring Boot, and Spring Security CVE announcements.",
			License:     "Public RSS", Enabled: true, MinIntervalSeconds: 900},
		{ID: "chrome-releases", Name: "Google Chrome Security Releases", Kind: KindRSS, Category: "vendor_psirt",
			URL: "https://chromereleases.googleblog.com/feeds/posts/default", Homepage: "https://chromereleases.googleblog.com/",
			Description: "Official Chrome Stable, Desktop, and Android security update releases.",
			License:     "Public Atom", Enabled: true, MinIntervalSeconds: 600},
		{ID: "apple-releases", Name: "Apple Software & Security Releases", Kind: KindRSS, Category: "vendor_psirt",
			URL: "https://developer.apple.com/news/releases/rss/releases.rss", Homepage: "https://support.apple.com/en-us/100100",
			Description: "Apple macOS, iOS, iPadOS, Safari, and Xcode release notifications.",
			License:     "Public RSS", Enabled: true, MinIntervalSeconds: 1800},

		// Cloud & Container Infrastructure
		{ID: "kubernetes-cve", Name: "Kubernetes Official CVE Feed", Kind: KindJSONFeed, Category: "cloud",
			URL: "https://kubernetes.io/docs/reference/issues-security/official-cve-feed/index.json", Homepage: "https://kubernetes.io/docs/reference/issues-security/official-cve-feed/",
			Description: "Official Kubernetes SIG Security auto-refreshing CVE feed.",
			License:     "Apache-2.0", Enabled: true, MinIntervalSeconds: 600},
		{ID: "aws-bulletins", Name: "AWS Security Bulletins", Kind: KindRSS, Category: "cloud",
			URL: "https://aws.amazon.com/security/security-bulletins/rss/feed/", Homepage: "https://aws.amazon.com/security/security-bulletins/",
			Description: "Official Amazon Web Services security bulletins for AWS services and SDKs.",
			License:     "Public RSS", Enabled: true, MinIntervalSeconds: 900},
		{ID: "cloudflare-security", Name: "Cloudflare Security Advisories & Blog", Kind: KindRSS, Category: "cloud",
			URL: "https://blog.cloudflare.com/tag/security/rss/", Homepage: "https://blog.cloudflare.com/tag/security/",
			Description: "Cloudflare edge, TLS, HTTP/2, and protocol vulnerability disclosures.",
			License:     "Public RSS", Enabled: true, MinIntervalSeconds: 1800},

		// Language & Runtime Ecosystems
		{ID: "nodejs-vulns", Name: "Node.js Vulnerability Reports", Kind: KindRSS, Category: "ecosystem",
			URL: "https://nodejs.org/en/feed/vulnerability.xml", Homepage: "https://nodejs.org/en/blog/vulnerability",
			Description: "Official Node.js runtime security release and vulnerability announcements.",
			License:     "Public RSS", Enabled: true, MinIntervalSeconds: 900},
		{ID: "python-security", Name: "Python Security Announce", Kind: KindRSS, Category: "ecosystem",
			URL: "https://mail.python.org/archives/list/security-announce@python.org/feed/", Homepage: "https://mail.python.org/archives/list/security-announce@python.org/",
			Description: "Official CPython and PSF security announcement mailing list feed.",
			License:     "Public RSS", Enabled: true, MinIntervalSeconds: 900},
		{ID: "rails-security", Name: "Ruby on Rails Security", Kind: KindRSS, Category: "ecosystem",
			URL: "https://discuss.rubyonrails.org/c/rubyonrails-security/10.rss", Homepage: "https://discuss.rubyonrails.org/c/rubyonrails-security/10",
			Description: "Official Ruby on Rails security advisories and patch notices.",
			License:     "Public RSS", Enabled: true, MinIntervalSeconds: 1800},
		{ID: "rustsec", Name: "RustSec Advisory Database", Kind: KindRSS, Category: "ecosystem",
			URL: "https://rustsec.org/feed.xml", Homepage: "https://rustsec.org/",
			Description: "Official Rust crate security advisories (RUSTSEC).",
			License:     "CC0-1.0", Enabled: true, MinIntervalSeconds: 900},
		{ID: "curl-vulns", Name: "cURL Official Vulnerability DB", Kind: KindOSVList, Category: "ecosystem",
			URL: "https://curl.se/docs/vuln.json", Homepage: "https://curl.se/docs/security.html",
			Description: "Authoritative OSV-format vulnerability feed direct from the cURL project.",
			License:     "curl", Enabled: true, MinIntervalSeconds: 1800},
		{ID: "govulndb", Name: "Go Vulnerability Database", Kind: KindGoVulnDB, Category: "ecosystem",
			URL: "https://vuln.go.dev/index/vulns.json", Homepage: "https://pkg.go.dev/vuln/",
			Description: "Official Go standard library and module vulnerability database (GO-*).",
			License:     "CC-BY-4.0", Enabled: true, MinIntervalSeconds: 900},

		// OS & Linux Distributions
		{ID: "redhat-cve", Name: "Red Hat Security Data API", Kind: KindRedHatCVE, Category: "distro",
			URL: "https://access.redhat.com/hydra/rest/securitydata/cve.json?per_page=100", Homepage: "https://access.redhat.com/security/security-updates/cve",
			Description: "Direct Red Hat PSIRT CVE, CVSS3, and RHEL/OpenShift advisory stream.",
			License:     "Public API", Enabled: true, MinIntervalSeconds: 600},
		{ID: "rocky-errata", Name: "Rocky Linux Security Errata", Kind: KindRockyErrata, Category: "distro",
			URL: "https://errata.build.resf.org/api/v2/advisories?limit=100", Homepage: "https://errata.rockylinux.org/",
			Description: "Official Rocky Linux Security Advisories (RLSA) with CVSS and CVE mapping.",
			License:     "Public API", Enabled: true, MinIntervalSeconds: 900},
		{ID: "debian-dsa", Name: "Debian Security Advisories", Kind: KindRSS, Category: "distro",
			URL: "https://www.debian.org/security/dsa-long", Homepage: "https://www.debian.org/security/",
			Description: "Official Debian Security Advisory (DSA) long feed.",
			License:     "Public RDF", Enabled: true, MinIntervalSeconds: 600},
		{ID: "ubuntu-usn", Name: "Ubuntu Security Notices", Kind: KindRSS, Category: "distro",
			URL: "https://ubuntu.com/security/notices/rss.xml", Homepage: "https://ubuntu.com/security/notices",
			Description: "Official Canonical Ubuntu Security Notices (USN) RSS feed.",
			License:     "Public RSS", Enabled: true, MinIntervalSeconds: 600},
		{ID: "freebsd-sa", Name: "FreeBSD Security Advisories", Kind: KindRSS, Category: "distro",
			URL: "https://www.freebsd.org/security/feed.xml", Homepage: "https://www.freebsd.org/security/",
			Description: "Official FreeBSD kernel and base-system security advisories and errata.",
			License:     "BSD-2-Clause", Enabled: true, MinIntervalSeconds: 900},
		{ID: "gentoo-glsa", Name: "Gentoo Security Advisories", Kind: KindRSS, Category: "distro",
			URL: "https://security.gentoo.org/glsa/feed.rss", Homepage: "https://security.gentoo.org/glsa",
			Description: "Official Gentoo Linux Security Advisories (GLSA).",
			License:     "CC-BY-SA-4.0", Enabled: true, MinIntervalSeconds: 900},
		{ID: "arch-asa", Name: "Arch Linux Security Advisories", Kind: KindRSS, Category: "distro",
			URL: "https://security.archlinux.org/advisory/feed.atom", Homepage: "https://security.archlinux.org/",
			Description: "Official Arch Linux Security Advisories (ASA) Atom feed.",
			License:     "Public Atom", Enabled: true, MinIntervalSeconds: 900},
		{ID: "opensuse-security", Name: "openSUSE Security Announce", Kind: KindRSS, Category: "distro",
			URL: "https://lists.opensuse.org/archives/list/security-announce@lists.opensuse.org/feed/", Homepage: "https://lists.opensuse.org/archives/list/security-announce@lists.opensuse.org/",
			Description: "Official SUSE and openSUSE security update announcements.",
			License:     "Public RSS", Enabled: true, MinIntervalSeconds: 900},
		{ID: "fedora-security", Name: "Fedora Security Updates", Kind: KindRSS, Category: "distro",
			URL: "https://bodhi.fedoraproject.org/rss/updates/?type=security", Homepage: "https://bodhi.fedoraproject.org/",
			Description: "Fedora Bodhi security update advisories (FEDORA-*).",
			License:     "Public RSS", Enabled: true, MinIntervalSeconds: 900},

		// National CERTs & Coordinated Disclosure
		{ID: "cert-cc", Name: "CERT/CC Vulnerability Notes", Kind: KindRSS, Category: "cert",
			URL: "https://kb.cert.org/vulfeed/", Homepage: "https://kb.cert.org/vuls/",
			Description: "Coordinated multi-vendor vulnerability notes from CERT/CC.",
			License:     "Public RSS", Enabled: true, MinIntervalSeconds: 600},
		{ID: "cisa-advisories", Name: "CISA Advisories", Kind: KindRSS, Category: "cert",
			URL: "https://www.cisa.gov/cybersecurity-advisories/all.xml", Homepage: "https://www.cisa.gov/news-events/cybersecurity-advisories",
			Description: "CISA cybersecurity alerts, ICS advisories, and active exploitation notices.",
			License:     "Public Domain", Enabled: true, MinIntervalSeconds: 600},
		{ID: "cisa-ics", Name: "CISA ICS / OT Advisories", Kind: KindRSS, Category: "cert",
			URL: "https://www.cisa.gov/cybersecurity-advisories/ics-advisories.xml", Homepage: "https://www.cisa.gov/news-events/cybersecurity-advisories?f%5B0%5D=advisory_type%3A95",
			Description: "CISA Industrial Control Systems (ICS) and OT device vulnerability advisories.",
			License:     "Public Domain", Enabled: true, MinIntervalSeconds: 900},
		{ID: "cert-eu", Name: "CERT-EU Security Advisories", Kind: KindRSS, Category: "cert",
			URL: "https://cert.europa.eu/publications/security-advisories-rss", Homepage: "https://cert.europa.eu/publications/security-advisories/",
			Description: "European Union Computer Emergency Response Team security advisories.",
			License:     "Public RSS", Enabled: true, MinIntervalSeconds: 900},
		{ID: "cert-fr", Name: "CERT-FR Avis de Sécurité", Kind: KindRSS, Category: "cert",
			URL: "https://www.cert.ssi.gouv.fr/avis/feed/", Homepage: "https://www.cert.ssi.gouv.fr/avis/",
			Description: "French ANSSI CERT-FR multi-vendor vulnerability advisories.",
			License:     "Public RSS", Enabled: true, MinIntervalSeconds: 900},
		{ID: "ncsc-nl", Name: "NCSC-NL Security Advisories", Kind: KindRSS, Category: "cert",
			URL: "https://advisories.ncsc.nl/rss/advisories", Homepage: "https://advisories.ncsc.nl/",
			Description: "Dutch National Cyber Security Centre high-signal vulnerability advisories.",
			License:     "Public RSS", Enabled: true, MinIntervalSeconds: 900},
		{ID: "jvn-en", Name: "JVNDB (Japan Vulnerability Notes)", Kind: KindRSS, Category: "cert",
			URL: "https://jvndb.jvn.jp/en/rss/jvndb_new.rdf", Homepage: "https://jvndb.jvn.jp/en/",
			Description: "Japan Vulnerability Notes iPedia English feed covering APAC & global software.",
			License:     "Public RDF", Enabled: true, MinIntervalSeconds: 900},

		// Exploit Archives, PoC Feeds & 0-Day Research Labs
		{ID: "exploit-db", Name: "Exploit-DB", Kind: KindRSS, Category: "exploit_lab",
			URL: "https://www.exploit-db.com/rss.xml", Homepage: "https://www.exploit-db.com/",
			Description: "Public exploit archive RSS feed.", License: "GPLv2",
			Enabled: true, MinIntervalSeconds: 300},
		{ID: "poc-in-github", Name: "PoC-in-GitHub (Live Exploits)", Kind: KindRSS, Category: "exploit_lab",
			URL: "https://github.com/nomi-sec/PoC-in-GitHub/commits/master.atom", Homepage: "https://github.com/nomi-sec/PoC-in-GitHub",
			Description: "Continuous stream of newly indexed public GitHub CVE proof-of-concept exploits.",
			License:     "MIT", Enabled: true, MinIntervalSeconds: 600},
		{ID: "metasploit-releases", Name: "Metasploit Releases", Kind: KindRSS, Category: "exploit_lab",
			URL: "https://github.com/rapid7/metasploit-framework/releases.atom", Homepage: "https://github.com/rapid7/metasploit-framework/releases",
			Description: "New weaponized Metasploit exploit module releases.",
			License:     "BSD-3-Clause", Enabled: true, MinIntervalSeconds: 900},
		{ID: "zdi-published", Name: "ZDI Published Advisories", Kind: KindRSS, Category: "exploit_lab",
			URL: "https://www.zerodayinitiative.com/rss/published/", Homepage: "https://www.zerodayinitiative.com/advisories/published/",
			Description: "Zero Day Initiative disclosed vulnerability advisories with CVSS and CVEs.",
			License:     "Public RSS", Enabled: true, MinIntervalSeconds: 600},
		{ID: "zdi-upcoming", Name: "ZDI Upcoming 0-Days", Kind: KindRSS, Category: "exploit_lab",
			URL: "https://www.zerodayinitiative.com/rss/upcoming/", Homepage: "https://www.zerodayinitiative.com/advisories/upcoming/",
			Description: "Pre-patch Zero Day Initiative advisories currently in vendor disclosure.",
			License:     "Public RSS", Enabled: true, MinIntervalSeconds: 600},
		{ID: "talos-vulns", Name: "Cisco Talos Vulnerability Reports", Kind: KindRSS, Category: "exploit_lab",
			URL: "https://talosintelligence.com/vulnerability_reports/feed", Homepage: "https://talosintelligence.com/vulnerability_reports",
			Description: "Original zero-day vulnerability disclosures discovered by Cisco Talos.",
			License:     "Public RSS", Enabled: true, MinIntervalSeconds: 900},
		{ID: "watchtowr-labs", Name: "watchTowr Labs", Kind: KindRSS, Category: "exploit_lab",
			URL: "https://labs.watchtowr.com/rss/", Homepage: "https://labs.watchtowr.com/",
			Description: "Rapid enterprise edge-appliance N-day and 0-day technical teardowns and PoCs.",
			License:     "Public RSS", Enabled: true, MinIntervalSeconds: 900},
		{ID: "assetnote-research", Name: "Assetnote Security Research", Kind: KindRSS, Category: "exploit_lab",
			URL: "https://www.assetnote.io/resources/research/rss.xml", Homepage: "https://www.assetnote.io/resources/research",
			Description: "Edge appliance, enterprise SaaS, and web pre-auth 0-day vulnerability write-ups.",
			License:     "Public RSS", Enabled: true, MinIntervalSeconds: 1800},
		{ID: "wiz-research", Name: "Wiz Security Research", Kind: KindRSS, Category: "exploit_lab",
			URL: "https://www.wiz.io/feed/rss.xml", Homepage: "https://www.wiz.io/blog",
			Description: "Cloud, Kubernetes, AI, and enterprise 0-day vulnerability research from Wiz.",
			License:     "Public RSS", Enabled: true, MinIntervalSeconds: 900},
		{ID: "portswigger-research", Name: "PortSwigger Research", Kind: KindRSS, Category: "exploit_lab",
			URL: "https://portswigger.net/research/rss", Homepage: "https://portswigger.net/research",
			Description: "Cutting-edge HTTP, parser, and web application vulnerability research.",
			License:     "Public RSS", Enabled: true, MinIntervalSeconds: 1800},
		{ID: "project-zero", Name: "Google Project Zero", Kind: KindRSS, Category: "exploit_lab",
			URL: "https://googleprojectzero.blogspot.com/feeds/posts/default", Homepage: "https://googleprojectzero.blogspot.com/",
			Description: "Deep browser, OS, and kernel 0-day vulnerability research from Project Zero.",
			License:     "Public Atom", Enabled: true, MinIntervalSeconds: 1800},
		{ID: "starlabs", Name: "STAR Labs Research", Kind: KindRSS, Category: "exploit_lab",
			URL: "https://starlabs.sg/blog/index.xml", Homepage: "https://starlabs.sg/blog/",
			Description: "Pwn2Own, kernel, router, and appliance 0-day research and advisories.",
			License:     "Public RSS", Enabled: true, MinIntervalSeconds: 1800},
		{ID: "doyensec", Name: "Doyensec Research", Kind: KindRSS, Category: "exploit_lab",
			URL: "https://blog.doyensec.com/atom.xml", Homepage: "https://blog.doyensec.com/",
			Description: "Niche application security, Electron, API, and cloud vulnerability write-ups.",
			License:     "Public Atom", Enabled: true, MinIntervalSeconds: 1800},
		{ID: "trailofbits", Name: "Trail of Bits Blog", Kind: KindRSS, Category: "exploit_lab",
			URL: "https://blog.trailofbits.com/index.xml", Homepage: "https://blog.trailofbits.com/",
			Description: "Cryptography, compiler, AI tooling, and memory-safety vulnerability research.",
			License:     "Public RSS", Enabled: true, MinIntervalSeconds: 1800},
		{ID: "unit42", Name: "Palo Alto Unit 42 Threat Research", Kind: KindRSS, Category: "exploit_lab",
			URL: "https://unit42.paloaltonetworks.com/feed/", Homepage: "https://unit42.paloaltonetworks.com/",
			Description: "Active exploitation campaigns, zero-day threat briefs, and cloud intrusion research.",
			License:     "Public RSS", Enabled: true, MinIntervalSeconds: 1800},
		{ID: "checkpoint-research", Name: "Check Point Research", Kind: KindRSS, Category: "exploit_lab",
			URL: "https://research.checkpoint.com/feed/", Homepage: "https://research.checkpoint.com/",
			Description: "In-the-wild vulnerability analysis, AI/IDE exploit chains, and threat intelligence.",
			License:     "Public RSS", Enabled: true, MinIntervalSeconds: 1800},
		{ID: "github-security", Name: "GitHub Security Lab & Blog", Kind: KindRSS, Category: "exploit_lab",
			URL: "https://github.blog/security/feed/", Homepage: "https://github.blog/security/",
			Description: "Open-source supply-chain disclosures and GitHub Security Lab vulnerability research.",
			License:     "Public RSS", Enabled: true, MinIntervalSeconds: 1800},
		{ID: "greynoise", Name: "GreyNoise Threat Intel", Kind: KindRSS, Category: "exploit_lab",
			URL: "https://www.greynoise.io/blog/rss.xml", Homepage: "https://www.greynoise.io/blog",
			Description: "Real-time internet-wide mass exploitation and opportunistic attack signals.",
			License:     "Public RSS", Enabled: true, MinIntervalSeconds: 900},
		{ID: "packetstorm", Name: "Packet Storm", Kind: KindPacketStorm, Category: "exploit_lab",
			URL: "https://api.packetstormsecurity.com/v31337.20240702/api", Homepage: "https://packetstorm.news/",
			Description: "Authorized Packet Storm API feed. Disabled until ORBITSCALE_INTEL_PACKETSTORM_SECRET is configured.",
			License:     "Commercial API agreement", Enabled: false, MinIntervalSeconds: 86400},
	}
}
