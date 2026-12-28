package query

import "strings"

// Kind describes how a field is parsed and compared.
type Kind string

const (
	KindText    Kind = "text"  // case-insensitive substring / glob
	KindExact   Kind = "exact" // case-insensitive equality / glob
	KindIP      Kind = "ip"    // address, CIDR, or wildcard
	KindInt     Kind = "int"
	KindTime    Kind = "time"
	KindBool    Kind = "bool"
	KindHas     Kind = "has" // existence predicate, e.g. has:http
	KindSpecial Kind = "special"
)

// Field is one searchable field. SQL is a template using {a} for the table
// alias (h for hosts, s for services). Only this registry is ever interpolated
// into SQL.
type Field struct {
	Name        string   `json:"name"`
	Scope       string   `json:"scope"`
	Kind        Kind     `json:"type"`
	SQL         string   `json:"-"`
	Description string   `json:"description"`
	Aliases     []string `json:"aliases,omitempty"`
	Examples    []string `json:"examples,omitempty"`
}

const (
	ScopeHost    = "host"
	ScopeService = "service"
)

// Fields is the authoritative search schema. Keep it small and obvious.
var Fields = []*Field{
	// Host identity and inventory.
	{Name: "ip", Scope: ScopeHost, Kind: KindIP, SQL: "{a}.ip",
		Description: "IPv4/IPv6 address, CIDR, or wildcard (10.0.0.0/8, 192.0.2.*)",
		Aliases:     []string{"net", "cidr"}, Examples: []string{"ip:192.0.2.0/24", "ip:10.0.0.*"}},
	{Name: "hostname", Scope: ScopeHost, Kind: KindText, SQL: "lower({a}.hostnames_text)",
		Description: "Any hostname/PTR known for the host (substring or glob)",
		Aliases:     []string{"host"}, Examples: []string{"hostname:example.com", "hostname:*.internal"}},
	{Name: "domain", Scope: ScopeHost, Kind: KindText, SQL: "lower({a}.domains_text)",
		Description: "Parent domains derived from hostnames",
		Examples:    []string{"domain:example.com"}},
	{Name: "country", Scope: ScopeHost, Kind: KindExact, SQL: "lower({a}.country)",
		Description: "Two-letter country code from enrichment",
		Examples:    []string{"country:DE", "country:US"}},
	{Name: "country_name", Scope: ScopeHost, Kind: KindText, SQL: "lower({a}.country_name)",
		Description: "Country name from enrichment", Examples: []string{"country_name:germany"}},
	{Name: "region", Scope: ScopeHost, Kind: KindText, SQL: "lower({a}.region)",
		Description: "Region/state from enrichment"},
	{Name: "city", Scope: ScopeHost, Kind: KindText, SQL: "lower({a}.city)",
		Description: "City from enrichment"},
	{Name: "asn", Scope: ScopeHost, Kind: KindInt, SQL: "{a}.asn",
		Description: "Autonomous system number", Examples: []string{"asn:13335", "asn:>64500"}},
	{Name: "as_name", Scope: ScopeHost, Kind: KindText, SQL: "lower({a}.as_name)",
		Description: "Autonomous system name", Aliases: []string{"isp"}, Examples: []string{"as_name:cloudflare"}},
	{Name: "org", Scope: ScopeHost, Kind: KindText, SQL: "lower({a}.org)",
		Description: "Organization name", Examples: []string{"org:example"}},
	{Name: "os", Scope: ScopeHost, Kind: KindText, SQL: "lower({a}.os)",
		Description: "Operating system inferred from scan data", Examples: []string{"os:linux"}},
	{Name: "tag", Scope: ScopeHost, Kind: KindText, SQL: "lower({a}.tags_text)",
		Description: "Host tag (cdn, cloud, ...)", Aliases: []string{"tags"},
		Examples: []string{"tag:cdn"}},
	{Name: "first_seen", Scope: ScopeHost, Kind: KindTime, SQL: "{a}.first_seen",
		Description: "First observation time (RFC3339, date, or duration such as 7d)",
		Examples:    []string{"first_seen:>7d", "first_seen:<2025-01-01"}},
	{Name: "last_seen", Scope: ScopeHost, Kind: KindTime, SQL: "{a}.last_seen",
		Description: "Last observation time (RFC3339, date, or duration such as 24h)",
		Examples:    []string{"last_seen:<1h", "last_seen:>30d"}},

	// Service basics.
	{Name: "port", Scope: ScopeService, Kind: KindInt, SQL: "{a}.port",
		Description: "TCP/UDP port number. Comma lists are accepted.", Examples: []string{"port:443", "port:80,443", "port:>1024"}},
	{Name: "transport", Scope: ScopeService, Kind: KindExact, SQL: "lower({a}.transport)",
		Description: "Transport protocol (tcp/udp)", Aliases: []string{"proto"}, Examples: []string{"transport:tcp"}},
	{Name: "protocol", Scope: ScopeService, Kind: KindExact, SQL: "lower({a}.protocol)",
		Description: "Detected application protocol (http, https, ssh, ftp, smtp, ...)",
		Examples:    []string{"protocol:https"}},
	{Name: "product", Scope: ScopeService, Kind: KindText, SQL: "lower({a}.product)",
		Description: "Product/vendor fingerprint", Examples: []string{"product:nginx", "product:openssh"}},
	{Name: "version", Scope: ScopeService, Kind: KindText, SQL: "lower({a}.version)",
		Description: "Product version string (substring or glob)", Examples: []string{"version:9.6", "version:1.24.*"}},
	{Name: "cpe", Scope: ScopeService, Kind: KindText, SQL: "lower({a}.cpe)",
		Description: "CPE identifier", Examples: []string{"cpe:cpe:/a:openbsd:openssh"}},
	{Name: "banner", Scope: ScopeService, Kind: KindText, SQL: "lower({a}.banner)",
		Description: "Raw service banner (sanitized, capped)", Examples: []string{"banner:openssh", "banner:*220*"}},
	{Name: "banner_hash", Scope: ScopeService, Kind: KindExact, SQL: "{a}.banner_hash",
		Description: "SHA-256 of the raw banner"},
	{Name: "state", Scope: ScopeService, Kind: KindExact, SQL: "lower({a}.state)",
		Description: "Port state; searches default to open", Examples: []string{"state:open"}},
	{Name: "confidence", Scope: ScopeService, Kind: KindInt, SQL: "{a}.confidence",
		Description: "Fingerprint confidence 0-100"},
	{Name: "source", Scope: ScopeService, Kind: KindExact, SQL: "lower({a}.source)",
		Description: "Data source (probe, nmap, zgrab2, jsonl)", Examples: []string{"source:nmap"}},

	// HTTP.
	{Name: "http.title", Scope: ScopeService, Kind: KindText, SQL: "lower(coalesce({a}.http->>'title',''))",
		Description: "HTML <title> of the response", Examples: []string{`http.title:"login"`}},
	{Name: "http.server", Scope: ScopeService, Kind: KindText, SQL: "lower(coalesce({a}.http->>'server',''))",
		Description: "HTTP Server header", Examples: []string{"http.server:nginx"}},
	{Name: "http.status", Scope: ScopeService, Kind: KindInt, SQL: "CASE WHEN ({a}.http->>'status') ~ '^[0-9]{1,9}$' THEN ({a}.http->>'status')::int END",
		Description: "HTTP status code", Examples: []string{"http.status:200", "http.status:>399"}},
	{Name: "http.content_type", Scope: ScopeService, Kind: KindText, SQL: "lower(coalesce({a}.http->>'content_type',''))",
		Description: "HTTP Content-Type", Examples: []string{"http.content_type:json"}},
	{Name: "http.url", Scope: ScopeService, Kind: KindText, SQL: "lower(coalesce({a}.http->>'final_url',''))",
		Description: "Final URL after redirects", Examples: []string{"http.url:https://example.com"}},
	{Name: "http.body_hash", Scope: ScopeService, Kind: KindExact, SQL: "coalesce({a}.http->>'body_hash','')",
		Description: "SHA-256 of the HTTP body"},
	{Name: "http.body", Scope: ScopeService, Kind: KindText, SQL: "lower(coalesce({a}.http->>'body_preview',''))",
		Description: "Truncated text preview of the HTTP body", Examples: []string{"http.body:admin"}},
	{Name: "favicon.hash", Scope: ScopeService, Kind: KindInt, SQL: "coalesce({a}.favicon_hash, 0)",
		Description: "Shodan-compatible MMH3 favicon hash (signed 32-bit)", Aliases: []string{"favicon", "http.favicon_hash"},
		Examples: []string{"favicon.hash:-123456"}},

	// TLS.
	{Name: "tls.subject", Scope: ScopeService, Kind: KindText, SQL: "lower(coalesce({a}.tls->>'subject',''))",
		Description: "Certificate subject DN", Aliases: []string{"cert.subject"}},
	{Name: "tls.subject_cn", Scope: ScopeService, Kind: KindText, SQL: "lower(coalesce({a}.tls->>'subject_cn',''))",
		Description: "Certificate subject common name", Aliases: []string{"cert.cn", "tls.cn"},
		Examples: []string{"tls.subject_cn:example.com"}},
	{Name: "tls.issuer", Scope: ScopeService, Kind: KindText, SQL: "lower(coalesce({a}.tls->>'issuer',''))",
		Description: "Certificate issuer DN", Aliases: []string{"cert.issuer"}},
	{Name: "tls.issuer_cn", Scope: ScopeService, Kind: KindText, SQL: "lower(coalesce({a}.tls->>'issuer_cn',''))",
		Description: "Certificate issuer common name", Aliases: []string{"cert.issuer_cn"},
		Examples: []string{"tls.issuer_cn:let's encrypt"}},
	{Name: "tls.sans", Scope: ScopeService, Kind: KindText, SQL: "lower(coalesce({a}.tls->>'sans',''))",
		Description: "Certificate subject alternative names", Aliases: []string{"cert.sans"},
		Examples: []string{"tls.sans:example.com"}},
	{Name: "tls.sha256", Scope: ScopeService, Kind: KindExact, SQL: "coalesce({a}.tls->>'sha256','')",
		Description: "SHA-256 fingerprint of the DER certificate", Aliases: []string{"cert.sha256", "cert.fingerprint"}},
	{Name: "tls.serial", Scope: ScopeService, Kind: KindExact, SQL: "coalesce({a}.tls->>'serial','')",
		Description: "Certificate serial number", Aliases: []string{"cert.serial"}},
	{Name: "tls.version", Scope: ScopeService, Kind: KindText, SQL: "lower(coalesce({a}.tls->>'version',''))",
		Description: "Negotiated TLS version", Examples: []string{"tls.version:tls1.3"}},
	{Name: "tls.cipher", Scope: ScopeService, Kind: KindText, SQL: "lower(coalesce({a}.tls->>'cipher',''))",
		Description: "Negotiated TLS cipher suite"},
	{Name: "tls.not_after", Scope: ScopeService, Kind: KindTime, SQL: "CASE WHEN ({a}.tls->>'not_after') ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}' THEN ({a}.tls->>'not_after')::timestamptz END",
		Description: "Certificate expiry time", Examples: []string{"tls.not_after:<30d"}},
	{Name: "tls.expired", Scope: ScopeService, Kind: KindBool, SQL: "coalesce(CASE WHEN lower({a}.tls->>'expired') IN ('true','false') THEN ({a}.tls->>'expired')::boolean END, false)",
		Description: "Certificate is expired", Examples: []string{"tls.expired:true"}},
	{Name: "tls.self_signed", Scope: ScopeService, Kind: KindBool, SQL: "coalesce(CASE WHEN lower({a}.tls->>'self_signed') IN ('true','false') THEN ({a}.tls->>'self_signed')::boolean END, false)",
		Description: "Certificate is self-signed", Examples: []string{"tls.self_signed:true"}},
	{Name: "tls.key_bits", Scope: ScopeService, Kind: KindInt, SQL: "coalesce(CASE WHEN ({a}.tls->>'key_bits') ~ '^[0-9]{1,9}$' THEN ({a}.tls->>'key_bits')::int END, 0)",
		Description: "Certificate public-key size in bits", Examples: []string{"tls.key_bits:<2048"}},

	// SSH.
	{Name: "ssh.banner", Scope: ScopeService, Kind: KindText, SQL: "lower(coalesce({a}.ssh->>'banner',''))",
		Description: "SSH identification string"},
	{Name: "ssh.product", Scope: ScopeService, Kind: KindText, SQL: "lower(coalesce({a}.ssh->>'product',''))",
		Description: "SSH server product", Examples: []string{"ssh.product:openssh"}},
	{Name: "ssh.version", Scope: ScopeService, Kind: KindText, SQL: "lower(coalesce({a}.ssh->>'version',''))",
		Description: "SSH server version"},
	{Name: "ssh.os", Scope: ScopeService, Kind: KindText, SQL: "lower(coalesce({a}.ssh->>'os',''))",
		Description: "OS hint from the SSH banner"},

	// CVE / vulnerability intelligence.
	{Name: "cve", Scope: ScopeService, Kind: KindSpecial, SQL: "",
		Description: "CVE identifier matched to this service", Aliases: []string{"cve.id", "cve_id"},
		Examples: []string{"cve:CVE-2024-6387", "cve:CVE-2021-44228"}},
	{Name: "cve.severity", Scope: ScopeService, Kind: KindSpecial, SQL: "",
		Description: "Highest CVSS severity of a matched CVE: critical, high, medium, low",
		Examples:    []string{"cve.severity:critical", "cve.severity:high"}},
	{Name: "cve.kev", Scope: ScopeService, Kind: KindSpecial, SQL: "",
		Description: "CVE is in CISA Known Exploited Vulnerabilities",
		Examples:    []string{"cve.kev:true"}},
	{Name: "cve.epss", Scope: ScopeService, Kind: KindSpecial, SQL: "",
		Description: "EPSS exploit probability (0-1) of a matched CVE",
		Examples:    []string{"cve.epss:>0.5", "cve.epss:>0.9"}},
	{Name: "cve.cvss", Scope: ScopeService, Kind: KindSpecial, SQL: "",
		Description: "CVSS base score of a matched CVE",
		Examples:    []string{"cve.cvss:>=9", "cve.cvss:>7"}},
	{Name: "cve.published", Scope: ScopeService, Kind: KindSpecial, SQL: "",
		Description: "CVE publication time (RFC3339, date, or duration)",
		Examples:    []string{"cve.published:>30d", "cve.published:>2025-01-01"}},
	{Name: "cve.kev_due", Scope: ScopeService, Kind: KindSpecial, SQL: "",
		Description: "CISA KEV remediation due date",
		Examples:    []string{"cve.kev_due:<7d"}},
	{Name: "cve.count", Scope: ScopeService, Kind: KindSpecial, SQL: "",
		Description: "Number of CVEs matched to this service",
		Examples:    []string{"cve.count:>0", "cve.count:>=5"}},
	{Name: "cve.max_cvss", Scope: ScopeService, Kind: KindSpecial, SQL: "",
		Description: "Maximum CVSS score on this service",
		Examples:    []string{"cve.max_cvss:>=9"}},
	{Name: "cve.has_kev", Scope: ScopeService, Kind: KindSpecial, SQL: "",
		Description: "This service has at least one KEV CVE", Examples: []string{"cve.has_kev:true"}},
	{Name: "vuln", Scope: ScopeService, Kind: KindSpecial, SQL: "",
		Description: "Service has any matched CVE (vuln:true or vuln:false)",
		Aliases:     []string{"vulnerable"}, Examples: []string{"vuln:true"}},

	// Advanced fingerprints.
	{Name: "jarm", Scope: ScopeService, Kind: KindExact, SQL: "{a}.jarm",
		Description: "JARM TLS server fingerprint", Examples: []string{"jarm:3fd21b20d0000000000000000000000000000000000000000000000000000000"}},
	{Name: "hassh", Scope: ScopeService, Kind: KindExact, SQL: "{a}.hassh",
		Description: "HASSH SSH server fingerprint", Examples: []string{"hassh:ec7378c1a92f5a8dde7ed..."}},

	// Reachability graph. These predicates resolve a host to the materialized
	// graph and use bounded, cycle-safe reachability; they never claim a path
	// that has no stored evidence/observation.
	{Name: "path.from", Scope: ScopeHost, Kind: KindSpecial, SQL: "",
		Description: "Host is reachable from a graph entity (internet, internet, kind:key, node id)",
		Examples:    []string{"path.from:internet", "path.from:domain:example.com"}},
	{Name: "path.to", Scope: ScopeHost, Kind: KindSpecial, SQL: "",
		Description: "Host can reach a graph entity (critical, admin, data_store, kind:key)",
		Examples:    []string{"path.to:critical", "path.to:admin", "path.to:data_store"}},
	{Name: "path.via", Scope: ScopeHost, Kind: KindSpecial, SQL: "",
		Description: "A reachable path through the host contains the named entity",
		Examples:    []string{"path.via:origin", "path.via:tool"}},
	{Name: "path.depth", Scope: ScopeHost, Kind: KindSpecial, SQL: "",
		Description: "Depth of a reachable path from the internet (max 6)",
		Examples:    []string{"path.depth:<=3", "path.depth:6"}},
	{Name: "path.auth", Scope: ScopeHost, Kind: KindSpecial, SQL: "",
		Description: "Authentication on a reachable endpoint: none, basic, apikey, unknown",
		Examples:    []string{"path.auth:none"}},
	{Name: "path.risk", Scope: ScopeHost, Kind: KindSpecial, SQL: "",
		Description: "Computed path risk: critical, high, medium, low, info",
		Examples:    []string{"path.risk:critical", "path.risk:>=high"}},
	{Name: "path.verified", Scope: ScopeHost, Kind: KindSpecial, SQL: "",
		Description: "Path is observed with evidence on every edge",
		Examples:    []string{"path.verified:true"}},
	{Name: "asset.criticality", Scope: ScopeHost, Kind: KindExact,
		SQL:         "lower(coalesce((SELECT oa.criticality FROM org_assets oa WHERE oa.host_id=h.id AND oa.criticality <> '' ORDER BY oa.last_seen DESC LIMIT 1),''))",
		Description: "Tenant-assigned asset criticality", Examples: []string{"asset.criticality:critical"}},
	{Name: "exposure.origin_bypass", Scope: ScopeHost, Kind: KindSpecial, SQL: "",
		Description: "Host has an observed direct-origin (WAF bypass) path",
		Examples:    []string{"exposure.origin_bypass:true"}},
	{Name: "exposure.unauth", Scope: ScopeHost, Kind: KindSpecial, SQL: "",
		Description: "Host exposes an unauthenticated reachable endpoint",
		Examples:    []string{"exposure.unauth:true"}},
	{Name: "exposure.agent_tool", Scope: ScopeHost, Kind: KindSpecial, SQL: "",
		Description: "Host exposes an MCP/tool capability reachable without auth",
		Examples:    []string{"exposure.agent_tool:true"}},

	// Scripts and existence.
	{Name: "script.id", Scope: ScopeService, Kind: KindText, SQL: "lower({a}.scripts::text)",
		Description: "NSE/auxiliary script identifier", Aliases: []string{"script"}},
	{Name: "script.output", Scope: ScopeService, Kind: KindText, SQL: "lower({a}.scripts::text)",
		Description: "Script output text"},
	{Name: "has", Scope: ScopeService, Kind: KindHas, SQL: "",
		Description: "Existence predicate: http, tls, cert, banner, favicon, jarm, hassh, ssh, script, product",
		Examples:    []string{"has:http", "has:tls", "has:favicon"}},
}

var fieldIndex = map[string]*Field{}

func init() {
	for _, f := range Fields {
		fieldIndex[f.Name] = f
		for _, a := range f.Aliases {
			fieldIndex[strings.ToLower(a)] = f
		}
	}
}

// Lookup resolves a field name or alias.
func Lookup(name string) *Field {
	return fieldIndex[strings.ToLower(strings.TrimSpace(name))]
}

// Schema returns a stable, serializable list of fields.
func Schema() []*Field {
	out := make([]*Field, len(Fields))
	copy(out, Fields)
	return out
}
