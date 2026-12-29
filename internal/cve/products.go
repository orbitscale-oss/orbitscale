package cve

import (
	"cmp"
	"slices"
	"strings"

	"github.com/orbitscale-oss/orbitscale/internal/model"
)

// Candidate is one possible CPE vendor/product/version for a service.
type Candidate struct {
	Vendor     string
	Product    string
	Version    string
	Source     string
	Confidence int
}

// ProductAliases maps scanner product names to NVD CPE vendor/product pairs.
// This is intentionally data, not heuristics. When a product is missing here,
// explicit Nmap CPEs still work; add aliases as new fingerprints appear.
var ProductAliases = map[string][]Product{
	"nginx":              {{"nginx", "nginx"}, {"f5", "nginx"}},
	"openresty":          {{"openresty", "openresty"}},
	"apache":             {{"apache", "http_server"}},
	"httpd":              {{"apache", "http_server"}},
	"apache_http_server": {{"apache", "http_server"}},
	"microsoft-iis":      {{"microsoft", "internet_information_services"}},
	"iis":                {{"microsoft", "internet_information_services"}},
	"openssh":            {{"openbsd", "openssh"}},
	"ssh":                {{"openbsd", "openssh"}},
	"openssl":            {{"openssl", "openssl"}},
	"php":                {{"php", "php"}},
	"mysql":              {{"oracle", "mysql"}},
	"mariadb":            {{"mariadb", "mariadb"}},
	"postgresql":         {{"postgresql", "postgresql"}},
	"postgres":           {{"postgresql", "postgresql"}},
	"redis":              {{"redis", "redis"}},
	"elasticsearch":      {{"elastic", "elasticsearch"}},
	"kibana":             {{"elastic", "kibana"}},
	"logstash":           {{"elastic", "logstash"}},
	"caddy":              {{"caddyserver", "caddy"}},
	"exim":               {{"exim", "exim"}},
	"postfix":            {{"postfix", "postfix"}},
	"sendmail":           {{"sendmail", "sendmail"}},
	"dovecot":            {{"dovecot", "dovecot"}},
	"vsftpd":             {{"vsftpd", "vsftpd"}},
	"proftpd":            {{"proftpd", "proftpd"}},
	"filezilla":          {{"filezilla-project", "filezilla_server"}},
	"pure-ftpd":          {{"pure-ftpd", "pure-ftpd"}},
	"jenkins":            {{"jenkins", "jenkins"}},
	"gitlab":             {{"gitlab", "gitlab"}},
	"github":             {{"github", "enterprise_server"}},
	"wordpress":          {{"wordpress", "wordpress"}},
	"drupal":             {{"drupal", "drupal"}},
	"joomla":             {{"joomla", "joomla"}},
	"tomcat":             {{"apache", "tomcat"}},
	"jetty":              {{"eclipse", "jetty"}},
	"kubernetes":         {{"kubernetes", "kubernetes"}},
	"docker":             {{"docker", "docker"}},
	"grafana":            {{"grafana", "grafana"}},
	"log4j":              {{"apache", "log4j"}},
	"log4j2":             {{"apache", "log4j"}},
	"spring":             {{"vmware", "spring_framework"}, {"pivotal_software", "spring_framework"}},
	"struts":             {{"apache", "struts"}},
	"samba":              {{"samba", "samba"}},
	"nextcloud":          {{"nextcloud", "nextcloud"}},
	"owncloud":           {{"owncloud", "owncloud"}},
	"exchange":           {{"microsoft", "exchange_server"}},
	"vcenter":            {{"vmware", "vcenter_server"}},
	"citrix":             {{"citrix", "adc"}},
	"fortios":            {{"fortinet", "fortios"}},
	"fortigate":          {{"fortinet", "fortios"}},
	"connect_secure":     {{"ivanti", "connect_secure"}},
	"confluence":         {{"atlassian", "confluence_data_center"}},
	"jira":               {{"atlassian", "jira"}},
	"solr":               {{"apache", "solr"}},
	"zookeeper":          {{"apache", "zookeeper"}},
	"kafka":              {{"apache", "kafka"}},
	"activemq":           {{"apache", "activemq"}},
	"rabbitmq":           {{"vmware", "rabbitmq"}},
	"mongodb":            {{"mongodb", "mongodb"}},
	"couchdb":            {{"apache", "couchdb"}},
	"minio":              {{"minio", "minio"}},
	"prometheus":         {{"prometheus", "prometheus"}},
	"node":               {{"nodejs", "node.js"}},
	"node.js":            {{"nodejs", "node.js"}},
	"express":            {{"expressjs", "express"}},
	"werkzeug":           {{"palletsprojects", "werkzeug"}},
	"flask":              {{"palletsprojects", "flask"}},
	"django":             {{"djangoproject", "django"}},
	"rails":              {{"rubyonrails", "rails"}},
	"varnish":            {{"varnish_cache_project", "varnish_cache"}},
	"haproxy":            {{"haproxy", "haproxy"}},
	"envoy":              {{"envoyproxy", "envoy"}},
	"traefik":            {{"traefik", "traefik"}},
	"consul":             {{"hashicorp", "consul"}},
	"nomad":              {{"hashicorp", "nomad"}},
	"vault":              {{"hashicorp", "vault"}},
	"terraform":          {{"hashicorp", "terraform"}},
	"etcd":               {{"etcd", "etcd"}},
	"zabbix":             {{"zabbix", "zabbix"}},
	"nagios":             {{"nagios", "nagios"}},
	"phpmyadmin":         {{"phpmyadmin", "phpmyadmin"}},
	"adminer":            {{"adminer", "adminer"}},
	"roundcube":          {{"roundcube", "roundcube"}},
	"zimbra":             {{"synacor", "zimbra_collaboration_suite"}},
}

// Candidates returns deduplicated CPE candidates for a service, using both
// explicit CPEs (from Nmap or importer) and the product alias table.
func Candidates(s model.Service) []Candidate {
	version := strings.TrimSpace(s.Version)
	seen := map[string]Candidate{}
	add := func(c Candidate) {
		c.Vendor = normName(c.Vendor)
		c.Product = normName(c.Product)
		if c.Product == "" {
			return
		}
		if c.Version == "" {
			c.Version = version
		}
		key := c.Vendor + "\x00" + c.Product
		if old, ok := seen[key]; ok {
			// Prefer explicit CPE over an alias and keep the fullest version.
			if old.Source == "cpe" && c.Source != "cpe" {
				return
			}
			if old.Version == "" && c.Version != "" {
				old.Version = c.Version
			}
			seen[key] = old
			return
		}
		seen[key] = c
	}
	for _, raw := range strings.Fields(s.CPE) {
		if !strings.HasPrefix(raw, "cpe:") {
			continue
		}
		vendor, product, cpeVersion, _ := extractCPE(raw)
		cand := Candidate{Vendor: vendor, Product: product, Version: cpeVersion, Source: "cpe", Confidence: 92}
		if version != "" {
			cand.Version = version
		}
		add(cand)
	}
	if s.Product != "" {
		key := aliasKey(s.Product)
		if list, ok := ProductAliases[key]; ok {
			for _, p := range list {
				add(Candidate{Vendor: p.Vendor, Product: p.Product, Source: "product", Confidence: 80})
			}
		}
	}
	return mapValues(seen)
}

func mapValues(m map[string]Candidate) []Candidate {
	out := make([]Candidate, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	slices.SortFunc(out, func(a, b Candidate) int {
		if a.Source != b.Source {
			if a.Source == "cpe" {
				return -1
			}
			return 1
		}
		if c := cmp.Compare(b.Confidence, a.Confidence); c != 0 {
			return c
		}
		return cmp.Compare(a.Product, b.Product)
	})
	return out
}

func aliasKey(s string) string {
	s = normName(s)
	// Strip common version noise if a fingerprint accidentally includes it.
	if i := strings.IndexAny(s, "/ "); i > 0 {
		s = s[:i]
	}
	return s
}

func normName(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.ReplaceAll(s, "-", "_")
	s = strings.ReplaceAll(s, " ", "_")
	s = strings.Trim(s, "_")
	return s
}

// CPEString renders a CPE 2.3 application identifier from a candidate. It is
// used to make alias-derived products searchable with `cpe:`.
func CPEString(c Candidate) string {
	clean := func(s string) string {
		s = normName(s)
		var b strings.Builder
		for _, r := range s {
			if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '-' || r == '.' {
				b.WriteRune(r)
			}
		}
		return b.String()
	}
	vendor, product := clean(c.Vendor), clean(c.Product)
	if vendor == "" || product == "" {
		return ""
	}
	version := clean(c.Version)
	if version == "" {
		version = "*"
	}
	return "cpe:2.3:a:" + vendor + ":" + product + ":" + version + ":*:*:*:*:*:*:*"
}
