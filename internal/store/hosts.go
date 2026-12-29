package store

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/orbitscale-oss/orbitscale/internal/model"
)

// UpsertResults merges one batch of host observations into the inventory.
// It is idempotent: repeated scans refresh last_seen but do not duplicate rows.
// Hosts and services are deduplicated and sorted before opening the transaction
// so concurrent writers always acquire row locks in a global canonical order.
func (s *Store) UpsertResults(ctx context.Context, scanID string, hosts []model.Host, defaultSource string) (hostsSeen, servicesSeen int, err error) {
	now := time.Now().UTC()
	ordered := canonicalizeHostsForUpsert(hosts, now)
	if len(ordered) == 0 {
		return 0, 0, nil
	}

	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return 0, 0, err
	}
	defer tx.Rollback(ctx)

	var sid any
	if scanID != "" {
		sid = scanID
	}
	for i := range ordered {
		h := &ordered[i].host
		hostID, inserted, err := upsertHost(ctx, tx, h, sid)
		if err != nil {
			return hostsSeen, servicesSeen, fmt.Errorf("upsert host %s: %w", h.IP, err)
		}
		hostsSeen++
		if inserted {
			_ = insertEvent(ctx, tx, "host.new", h.IP, 0, scanID, map[string]any{"hostnames": h.Hostnames})
		}
		for j := range h.Services {
			svc := &h.Services[j]
			if svc.Source == "" {
				svc.Source = defaultSource
			}
			if svc.Source == "" {
				svc.Source = "probe"
			}
			if svc.Confidence == 0 && svc.Product != "" {
				svc.Confidence = 60
			}
			if svc.BannerHash == "" && svc.Banner != "" {
				sum := sha256.Sum256([]byte(svc.Banner))
				svc.BannerHash = hex.EncodeToString(sum[:])
			}
			if svc.FirstSeen.IsZero() {
				svc.FirstSeen = now
			}
			if svc.LastSeen.IsZero() || svc.LastSeen.Before(svc.FirstSeen) {
				svc.LastSeen = now
			}
			serviceID, err := upsertService(ctx, tx, hostID, svc, sid)
			if err != nil {
				return hostsSeen, servicesSeen, fmt.Errorf("upsert service %s:%d: %w", h.IP, svc.Port, err)
			}
			if err := s.matchServiceCVEs(ctx, tx, serviceID, svc); err != nil {
				return hostsSeen, servicesSeen, fmt.Errorf("match CVEs %s:%d: %w", h.IP, svc.Port, err)
			}
			servicesSeen++
		}
	}
	if scanID != "" {
		if _, err := tx.Exec(ctx, `UPDATE scans SET hosts_seen=hosts_seen+$2, services_seen=services_seen+$3 WHERE id=$1`, scanID, hostsSeen, servicesSeen); err != nil {
			return hostsSeen, servicesSeen, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return hostsSeen, servicesSeen, err
	}
	return hostsSeen, servicesSeen, nil
}

type canonicalHost struct {
	addr netip.Addr
	host model.Host
}

type serviceKey struct {
	port      int
	transport string
}

func canonicalizeHostsForUpsert(hosts []model.Host, now time.Time) []canonicalHost {
	byAddr := make(map[netip.Addr]*canonicalHost, len(hosts))
	svcMaps := make(map[netip.Addr]map[serviceKey]model.Service, len(hosts))
	for i := range hosts {
		h := hosts[i]
		addr, err := netip.ParseAddr(strings.TrimSpace(h.IP))
		if err != nil {
			continue // invalid observations are ignored, not fatal
		}
		addr = addr.Unmap()
		h.IP = addr.String()
		normalizeHost(&h, now)
		existing := byAddr[addr]
		if existing == nil {
			svcs := h.Services
			h.Services = nil
			h.Hostnames = slices.Clone(h.Hostnames)
			h.Domains = slices.Clone(h.Domains)
			h.Tags = slices.Clone(h.Tags)
			if h.Extra != nil {
				h.Extra = maps.Clone(h.Extra)
			}
			existing = &canonicalHost{addr: addr, host: h}
			byAddr[addr] = existing
			svcMaps[addr] = make(map[serviceKey]model.Service, len(svcs))
			mergeServicesIntoMap(svcMaps[addr], svcs)
			continue
		}
		dst := &existing.host
		dst.Hostnames = normalizeStrings(append(dst.Hostnames, h.Hostnames...), true)
		dst.Domains = normalizeStrings(append(dst.Domains, h.Domains...), true)
		dst.Tags = normalizeStrings(append(dst.Tags, h.Tags...), false)
		dst.Country = firstNonEmptyString(dst.Country, h.Country)
		dst.CountryName = firstNonEmptyString(dst.CountryName, h.CountryName)
		dst.Region = firstNonEmptyString(dst.Region, h.Region)
		dst.City = firstNonEmptyString(dst.City, h.City)
		if dst.ASN == 0 {
			dst.ASN = h.ASN
		}
		dst.ASName = firstNonEmptyString(dst.ASName, h.ASName)
		dst.Org = firstNonEmptyString(dst.Org, h.Org)
		dst.OS = firstNonEmptyString(dst.OS, h.OS)
		if h.FirstSeen.Before(dst.FirstSeen) {
			dst.FirstSeen = h.FirstSeen
		}
		if h.LastSeen.After(dst.LastSeen) {
			dst.LastSeen = h.LastSeen
		}
		if dst.Extra == nil {
			dst.Extra = map[string]any{}
		}
		maps.Copy(dst.Extra, h.Extra)
		mergeServicesIntoMap(svcMaps[addr], h.Services)
	}
	ordered := make([]canonicalHost, 0, len(byAddr))
	for addr, ch := range byAddr {
		sm := svcMaps[addr]
		if len(sm) > 0 {
			svcs := make([]model.Service, 0, len(sm))
			for _, svc := range sm {
				svcs = append(svcs, svc)
			}
			slices.SortFunc(svcs, func(a, b model.Service) int {
				return cmp.Or(cmp.Compare(a.Port, b.Port), cmp.Compare(a.Transport, b.Transport))
			})
			ch.host.Services = svcs
		}
		ordered = append(ordered, *ch)
	}
	slices.SortFunc(ordered, func(a, b canonicalHost) int {
		return a.addr.Compare(b.addr)
	})
	return ordered
}

func mergeServicesIntoMap(dst map[serviceKey]model.Service, svcs []model.Service) {
	for _, svc := range svcs {
		if svc.Port <= 0 || svc.Port > 65535 {
			continue
		}
		if svc.Transport == "" {
			svc.Transport = "tcp"
		}
		svc.Transport = strings.ToLower(svc.Transport)
		if svc.State == "" {
			svc.State = "open"
		}
		svc.State = strings.ToLower(svc.State)
		k := serviceKey{port: svc.Port, transport: svc.Transport}
		prev, ok := dst[k]
		if !ok {
			if svc.Scripts != nil {
				svc.Scripts = slices.Clone(svc.Scripts)
			}
			if svc.Extra != nil {
				svc.Extra = maps.Clone(svc.Extra)
			}
			dst[k] = svc
			continue
		}
		if svc.State == "open" || (prev.State != "open" && svc.State != "") || (!svc.LastSeen.IsZero() && svc.LastSeen.After(prev.LastSeen)) {
			prev.State = svc.State
		}
		if svc.Protocol != "" {
			prev.Protocol = svc.Protocol
		}
		if svc.Product != "" {
			prev.Product = svc.Product
		}
		if svc.Version != "" {
			prev.Version = svc.Version
		}
		if svc.CPE != "" {
			prev.CPE = svc.CPE
		}
		if svc.Banner != "" {
			prev.Banner = svc.Banner
			prev.BannerHash = svc.BannerHash
			prev.BannerBase64 = svc.BannerBase64
		}
		if svc.TLS != nil {
			prev.TLS = svc.TLS
		}
		if svc.HTTP != nil {
			prev.HTTP = svc.HTTP
		}
		if svc.SSH != nil {
			prev.SSH = svc.SSH
		}
		if svc.FaviconHash != nil {
			prev.FaviconHash = svc.FaviconHash
		}
		if svc.JARM != "" {
			prev.JARM = svc.JARM
		}
		if svc.HASSH != "" {
			prev.HASSH = svc.HASSH
		}
		if len(svc.Scripts) > 0 {
			prev.Scripts = svc.Scripts
		}
		if svc.Source != "" {
			prev.Source = svc.Source
		}
		if svc.Confidence > prev.Confidence {
			prev.Confidence = svc.Confidence
		}
		if !svc.FirstSeen.IsZero() && (prev.FirstSeen.IsZero() || svc.FirstSeen.Before(prev.FirstSeen)) {
			prev.FirstSeen = svc.FirstSeen
		}
		if !svc.LastSeen.IsZero() && svc.LastSeen.After(prev.LastSeen) {
			prev.LastSeen = svc.LastSeen
		}
		if len(svc.Extra) > 0 {
			if prev.Extra == nil {
				prev.Extra = map[string]any{}
			}
			maps.Copy(prev.Extra, svc.Extra)
		}
		dst[k] = prev
	}
}

func normalizeHost(h *model.Host, now time.Time) {
	h.Hostnames = normalizeStrings(h.Hostnames, true)
	h.Domains = normalizeStrings(append(h.Domains, deriveDomains(h.Hostnames)...), true)
	h.Tags = normalizeStrings(h.Tags, false)
	h.Country = strings.ToUpper(strings.TrimSpace(h.Country))
	h.CountryName = strings.TrimSpace(h.CountryName)
	h.Region = strings.TrimSpace(h.Region)
	h.City = strings.TrimSpace(h.City)
	h.ASName = strings.TrimSpace(h.ASName)
	h.Org = strings.TrimSpace(h.Org)
	h.OS = strings.TrimSpace(h.OS)
	if h.FirstSeen.IsZero() {
		h.FirstSeen = now
	}
	if h.LastSeen.IsZero() || h.LastSeen.Before(h.FirstSeen) {
		h.LastSeen = now
	}
	if h.Extra == nil {
		h.Extra = map[string]any{}
	}
}

func normalizeStrings(in []string, lower bool) []string {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(in))
	for _, v := range in {
		v = strings.TrimSpace(strings.TrimSuffix(v, "."))
		if v == "" {
			continue
		}
		if lower {
			v = strings.ToLower(v)
		}
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	slices.Sort(out)
	return out
}

// deriveDomains returns parent domains for hostnames. "a.b.example.com"
// yields "b.example.com" and "example.com".
func deriveDomains(hostnames []string) []string {
	seen := map[string]struct{}{}
	var out []string
	for _, name := range hostnames {
		name = strings.ToLower(strings.TrimSuffix(name, "."))
		parts := strings.Split(name, ".")
		for i := 1; i < len(parts)-1; i++ {
			d := strings.Join(parts[i:], ".")
			if _, ok := seen[d]; ok {
				continue
			}
			seen[d] = struct{}{}
			out = append(out, d)
		}
	}
	return out
}

func upsertHost(ctx context.Context, tx pgx.Tx, h *model.Host, scanID any) (string, bool, error) {
	var id string
	var inserted bool
	err := tx.QueryRow(ctx, `
		INSERT INTO hosts (ip, hostnames, domains, country, country_name, region, city, asn, as_name, org, os, tags, first_seen, last_seen, last_scan_id, extra)
		VALUES ($1::inet,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)
		ON CONFLICT (ip) DO UPDATE SET
			hostnames = ARRAY(SELECT DISTINCT x FROM unnest(hosts.hostnames || EXCLUDED.hostnames) x ORDER BY x),
			domains = ARRAY(SELECT DISTINCT x FROM unnest(hosts.domains || EXCLUDED.domains) x ORDER BY x),
			country = CASE WHEN EXCLUDED.country <> '' THEN EXCLUDED.country ELSE hosts.country END,
			country_name = CASE WHEN EXCLUDED.country_name <> '' THEN EXCLUDED.country_name ELSE hosts.country_name END,
			region = CASE WHEN EXCLUDED.region <> '' THEN EXCLUDED.region ELSE hosts.region END,
			city = CASE WHEN EXCLUDED.city <> '' THEN EXCLUDED.city ELSE hosts.city END,
			asn = CASE WHEN EXCLUDED.asn <> 0 THEN EXCLUDED.asn ELSE hosts.asn END,
			as_name = CASE WHEN EXCLUDED.as_name <> '' THEN EXCLUDED.as_name ELSE hosts.as_name END,
			org = CASE WHEN EXCLUDED.org <> '' THEN EXCLUDED.org ELSE hosts.org END,
			os = CASE WHEN EXCLUDED.os <> '' THEN EXCLUDED.os ELSE hosts.os END,
			tags = ARRAY(SELECT DISTINCT x FROM unnest(hosts.tags || EXCLUDED.tags) x ORDER BY x),
			first_seen = LEAST(hosts.first_seen, EXCLUDED.first_seen),
			last_seen = GREATEST(hosts.last_seen, EXCLUDED.last_seen),
			last_scan_id = COALESCE(EXCLUDED.last_scan_id, hosts.last_scan_id),
			extra = hosts.extra || EXCLUDED.extra
		RETURNING id, (xmax = 0)`, h.IP, h.Hostnames, h.Domains, h.Country, h.CountryName, h.Region, h.City,
		h.ASN, h.ASName, h.Org, h.OS, h.Tags, h.FirstSeen, h.LastSeen, scanID, h.Extra).Scan(&id, &inserted)
	return id, inserted, err
}

func upsertService(ctx context.Context, tx pgx.Tx, hostID string, svc *model.Service, scanID any) (string, error) {
	tlsJSON := jsonOrNil(svc.TLS)
	httpJSON := jsonOrNil(svc.HTTP)
	sshJSON := jsonOrNil(svc.SSH)
	scripts := svc.Scripts
	if scripts == nil {
		scripts = []model.Script{}
	}
	scriptsJSON, _ := json.Marshal(scripts)
	if svc.Extra == nil {
		svc.Extra = map[string]any{}
	}
	var fav any
	if svc.FaviconHash != nil {
		fav = *svc.FaviconHash
	}
	var serviceID string
	err := tx.QueryRow(ctx, `
		INSERT INTO services (host_id, port, transport, state, protocol, product, version, cpe, banner, banner_hash, banner_base64, banner_truncated, tls, http, ssh, favicon_hash, jarm, hassh, scripts, source, confidence, first_seen, last_seen, last_scan_id, extra)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25)
		ON CONFLICT (host_id, port, transport) DO UPDATE SET
			state = EXCLUDED.state,
			protocol = CASE WHEN EXCLUDED.protocol <> '' THEN EXCLUDED.protocol ELSE services.protocol END,
			product = CASE WHEN EXCLUDED.product <> '' THEN EXCLUDED.product ELSE services.product END,
			version = CASE WHEN EXCLUDED.version <> '' THEN EXCLUDED.version ELSE services.version END,
			cpe = CASE WHEN EXCLUDED.cpe <> '' THEN EXCLUDED.cpe ELSE services.cpe END,
			banner = CASE WHEN EXCLUDED.banner <> '' THEN EXCLUDED.banner ELSE services.banner END,
			banner_hash = CASE WHEN EXCLUDED.banner_hash <> '' THEN EXCLUDED.banner_hash ELSE services.banner_hash END,
			banner_base64 = CASE WHEN EXCLUDED.banner_base64 <> '' THEN EXCLUDED.banner_base64 ELSE services.banner_base64 END,
			banner_truncated = EXCLUDED.banner_truncated OR services.banner_truncated,
			tls = COALESCE(EXCLUDED.tls, services.tls),
			http = COALESCE(EXCLUDED.http, services.http),
			ssh = COALESCE(EXCLUDED.ssh, services.ssh),
			favicon_hash = COALESCE(EXCLUDED.favicon_hash, services.favicon_hash),
			jarm = CASE WHEN EXCLUDED.jarm <> '' THEN EXCLUDED.jarm ELSE services.jarm END,
			hassh = CASE WHEN EXCLUDED.hassh <> '' THEN EXCLUDED.hassh ELSE services.hassh END,
			scripts = CASE WHEN jsonb_array_length(EXCLUDED.scripts) > 0 THEN EXCLUDED.scripts ELSE services.scripts END,
			source = CASE WHEN EXCLUDED.source <> '' THEN EXCLUDED.source ELSE services.source END,
			confidence = GREATEST(EXCLUDED.confidence, services.confidence),
			first_seen = LEAST(services.first_seen, EXCLUDED.first_seen),
			last_seen = GREATEST(services.last_seen, EXCLUDED.last_seen),
			last_scan_id = COALESCE(EXCLUDED.last_scan_id, services.last_scan_id),
			extra = services.extra || EXCLUDED.extra
		RETURNING id`,
		hostID, svc.Port, svc.Transport, svc.State, svc.Protocol, svc.Product, svc.Version, svc.CPE,
		svc.Banner, svc.BannerHash, svc.BannerBase64, false, tlsJSON, httpJSON, sshJSON, fav,
		svc.JARM, svc.HASSH, string(scriptsJSON),
		svc.Source, svc.Confidence, svc.FirstSeen, svc.LastSeen, scanID, svc.Extra).Scan(&serviceID)
	return serviceID, err
}

func jsonOrNil(v any) any {
	if v == nil {
		return nil
	}
	rv := reflect.ValueOf(v)
	if rv.Kind() == reflect.Ptr && rv.IsNil() {
		return nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	return string(b)
}

func insertEvent(ctx context.Context, tx pgx.Tx, typ, ip string, port int, scanID string, data map[string]any) error {
	if data == nil {
		data = map[string]any{}
	}
	var sid any
	if scanID != "" {
		sid = scanID
	}
	_, err := tx.Exec(ctx, `INSERT INTO events(type,ip,port,scan_id,data) VALUES ($1,$2::inet,$3,$4,$5)`, typ, ip, port, sid, data)
	return err
}

// GetHost returns one host with all open services.
func (s *Store) GetHost(ctx context.Context, ip string) (*model.Host, error) {
	return s.GetHostForOrg(ctx, "", ip)
}

// GetHostForOrg returns one host with all open services, restricted to the
// organization's linked assets when orgID is non-empty.
func (s *Store) GetHostForOrg(ctx context.Context, orgID, ip string) (*model.Host, error) {
	var h model.Host
	var extra []byte
	orgID = strings.TrimSpace(orgID)
	err := s.Pool.QueryRow(ctx, `
		SELECT host(h.ip), h.hostnames, h.domains, h.country, h.country_name, h.region, h.city,
		       h.asn, h.as_name, h.org, h.os, h.tags, h.first_seen, h.last_seen,
		       coalesce(h.last_scan_id::text,''), h.extra
		FROM hosts h
		WHERE h.ip=$1::inet
		  AND (NULLIF($2,'')::uuid IS NULL OR EXISTS (
		       SELECT 1 FROM org_assets oa WHERE oa.org_id=NULLIF($2,'')::uuid AND oa.host_id=h.id))`, ip, orgID).Scan(
		&h.IP, &h.Hostnames, &h.Domains, &h.Country, &h.CountryName, &h.Region, &h.City, &h.ASN,
		&h.ASName, &h.Org, &h.OS, &h.Tags, &h.FirstSeen, &h.LastSeen, &h.LastScanID, &extra)
	if err != nil {
		return nil, err
	}
	if len(extra) > 0 {
		_ = json.Unmarshal(extra, &h.Extra)
	}
	rows, err := s.Pool.Query(ctx, `
		SELECT id::text, port, transport, state, protocol, product, version, cpe, banner, banner_hash, banner_base64,
		       tls, http, ssh, favicon_hash, jarm, hassh, scripts, source, confidence, first_seen, last_seen,
		       coalesce(last_scan_id::text,''), extra
		FROM services WHERE host_id=(SELECT id FROM hosts WHERE ip=$1::inet)
		ORDER BY port, transport`, ip)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var svc model.Service
		var tlsB, httpB, sshB, scriptsB, extraB []byte
		var fav pgtype.Int8
		if err := rows.Scan(&svc.ID, &svc.Port, &svc.Transport, &svc.State, &svc.Protocol, &svc.Product, &svc.Version,
			&svc.CPE, &svc.Banner, &svc.BannerHash, &svc.BannerBase64, &tlsB, &httpB, &sshB, &fav,
			&svc.JARM, &svc.HASSH, &scriptsB, &svc.Source, &svc.Confidence,
			&svc.FirstSeen, &svc.LastSeen, &svc.LastScanID, &extraB); err != nil {
			return nil, err
		}
		if fav.Valid {
			v := fav.Int64
			svc.FaviconHash = &v
		}
		decodeJSON(tlsB, &svc.TLS)
		decodeJSON(httpB, &svc.HTTP)
		decodeJSON(sshB, &svc.SSH)
		if len(scriptsB) > 0 {
			_ = json.Unmarshal(scriptsB, &svc.Scripts)
		}
		if len(extraB) > 0 {
			_ = json.Unmarshal(extraB, &svc.Extra)
		}
		h.Services = append(h.Services, svc)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := s.attachHostCVEs(ctx, &h); err != nil {
		return nil, err
	}
	return &h, nil
}

func (s *Store) attachHostCVEs(ctx context.Context, h *model.Host) error {
	rows, err := s.Pool.Query(ctx, `
		SELECT sc.service_id::text, c.id, c.cvss_severity, c.cvss_score::float8, c.kev,
		       c.epss::float8, sc.matched_by, sc.confidence
		FROM service_cves sc
		JOIN cves c ON c.id=sc.cve_id
		JOIN services sv ON sv.id=sc.service_id
		WHERE sv.host_id=(SELECT id FROM hosts WHERE ip=$1::inet)
		ORDER BY c.kev DESC, c.cvss_score DESC, c.id`, h.IP)
	if err != nil {
		return err
	}
	defer rows.Close()
	byService := map[string][]model.ServiceCVE{}
	all := map[string]struct{}{}
	for rows.Next() {
		var serviceID string
		var sc model.ServiceCVE
		if err := rows.Scan(&serviceID, &sc.ID, &sc.Severity, &sc.CVSS, &sc.KEV, &sc.EPSS, &sc.MatchedBy, &sc.Confidence); err != nil {
			return err
		}
		byService[serviceID] = append(byService[serviceID], sc)
		all[sc.ID] = struct{}{}
		if sc.CVSS > h.CVEMaxCVSS {
			h.CVEMaxCVSS = sc.CVSS
		}
		if sc.KEV {
			h.CVEHasKEV = true
		}
	}
	h.CVECount = len(all)
	for i := range h.Services {
		h.Services[i].CVEs = byService[h.Services[i].ID]
		h.Services[i].CVECount = len(h.Services[i].CVEs)
		for _, sc := range h.Services[i].CVEs {
			if sc.CVSS > h.Services[i].CVEMaxCVSS {
				h.Services[i].CVEMaxCVSS = sc.CVSS
			}
			if sc.KEV {
				h.Services[i].CVEHasKEV = true
			}
		}
	}
	return rows.Err()
}

func decodeJSON(b []byte, dst any) {
	if len(b) == 0 || string(b) == "null" {
		return
	}
	_ = json.Unmarshal(b, dst)
}

// Stats is a cheap inventory summary.
type Stats struct {
	Hosts        int64       `json:"hosts"`
	Services     int64       `json:"services"`
	Products     int64       `json:"distinct_products"`
	Countries    int64       `json:"distinct_countries"`
	Ports        int64       `json:"distinct_ports"`
	Scans        int64       `json:"scans"`
	LastSeen     *time.Time  `json:"last_seen,omitempty"`
	LastIngest   *time.Time  `json:"last_ingest,omitempty"`
	OpenPorts    []PortCount `json:"top_ports,omitempty"`
	TopProducts  []Facet     `json:"top_products,omitempty"`
	TopCountries []Facet     `json:"top_countries,omitempty"`
	Vulns        *VulnStats  `json:"vulns,omitempty"`
}

type PortCount struct {
	Port  int   `json:"port"`
	Count int64 `json:"count"`
}

type Facet struct {
	Value string `json:"value"`
	Count int64  `json:"count"`
}

func (s *Store) Stats(ctx context.Context) (*Stats, error) {
	return s.StatsForOrg(ctx, "")
}

// StatsForOrg returns an inventory summary scoped to orgID when non-empty.
func (s *Store) StatsForOrg(ctx context.Context, orgID string) (*Stats, error) {
	orgID = strings.TrimSpace(orgID)
	if orgID == "" {
		var st Stats
		err := s.Pool.QueryRow(ctx, `
			SELECT (SELECT count(*) FROM hosts),
			       (SELECT count(*) FROM services WHERE state='open'),
			       (SELECT count(DISTINCT product) FROM services WHERE state='open' AND product <> ''),
			       (SELECT count(DISTINCT country) FROM hosts WHERE country <> ''),
			       (SELECT count(DISTINCT port) FROM services WHERE state='open'),
			       (SELECT count(*) FROM scans),
			       (SELECT max(last_seen) FROM hosts)`).Scan(&st.Hosts, &st.Services, &st.Products, &st.Countries, &st.Ports, &st.Scans, &st.LastSeen)
		if err != nil {
			return nil, err
		}
		_ = s.Pool.QueryRow(ctx, `SELECT max(at) FROM events`).Scan(&st.LastIngest)
		st.OpenPorts = s.topPorts(ctx, "")
		st.TopProducts = s.topProducts(ctx, "")
		st.TopCountries = s.topCountries(ctx, "")
		if v, err := s.VulnStats(ctx); err == nil {
			st.Vulns = v
		}
		return &st, nil
	}
	var st Stats
	err := s.Pool.QueryRow(ctx, `
		SELECT (SELECT count(*) FROM org_assets oa WHERE oa.org_id=$1::uuid),
		       (SELECT count(*) FROM services s JOIN org_assets oa ON oa.host_id=s.host_id WHERE oa.org_id=$1::uuid AND s.state='open'),
		       (SELECT count(DISTINCT s.product) FROM services s JOIN org_assets oa ON oa.host_id=s.host_id WHERE oa.org_id=$1::uuid AND s.state='open' AND s.product <> ''),
		       (SELECT count(DISTINCT h.country) FROM hosts h JOIN org_assets oa ON oa.host_id=h.id WHERE oa.org_id=$1::uuid AND h.country <> ''),
		       (SELECT count(DISTINCT s.port) FROM services s JOIN org_assets oa ON oa.host_id=s.host_id WHERE oa.org_id=$1::uuid AND s.state='open'),
		       (SELECT count(*) FROM scans WHERE org_id=$1::uuid),
		       (SELECT max(h.last_seen) FROM hosts h JOIN org_assets oa ON oa.host_id=h.id WHERE oa.org_id=$1::uuid)`, orgID).Scan(&st.Hosts, &st.Services, &st.Products, &st.Countries, &st.Ports, &st.Scans, &st.LastSeen)
	if err != nil {
		return nil, err
	}
	_ = s.Pool.QueryRow(ctx, `
		SELECT max(le.at) FROM org_assets oa
		JOIN hosts h ON h.id=oa.host_id
		CROSS JOIN LATERAL (
			SELECT e.at FROM events e WHERE e.ip=h.ip ORDER BY e.at DESC LIMIT 1
		) le
		WHERE oa.org_id=$1::uuid`, orgID).Scan(&st.LastIngest)
	st.OpenPorts = s.topPorts(ctx, orgID)
	st.TopProducts = s.topProducts(ctx, orgID)
	st.TopCountries = s.topCountries(ctx, orgID)
	if v, err := s.VulnStatsForOrg(ctx, orgID); err == nil {
		st.Vulns = v
	}
	return &st, nil
}

func (s *Store) topPorts(ctx context.Context, orgID string) []PortCount {
	var q string
	var args []any
	if orgID == "" {
		q = `SELECT port, count(*) FROM services WHERE state='open' GROUP BY port ORDER BY count(*) DESC, port LIMIT 10`
	} else {
		q = `SELECT s.port, count(*) FROM services s JOIN org_assets oa ON oa.host_id=s.host_id WHERE oa.org_id=$1::uuid AND s.state='open' GROUP BY s.port ORDER BY count(*) DESC, s.port LIMIT 10`
		args = []any{orgID}
	}
	rows, err := s.Pool.Query(ctx, q, args...)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []PortCount
	for rows.Next() {
		var p PortCount
		if rows.Scan(&p.Port, &p.Count) == nil {
			out = append(out, p)
		}
	}
	return out
}

func (s *Store) topProducts(ctx context.Context, orgID string) []Facet {
	var q string
	var args []any
	if orgID == "" {
		q = `SELECT product, count(*) FROM services WHERE state='open' AND product <> '' GROUP BY product ORDER BY count(*) DESC, product LIMIT 10`
	} else {
		q = `SELECT s.product, count(*) FROM services s JOIN org_assets oa ON oa.host_id=s.host_id WHERE oa.org_id=$1::uuid AND s.state='open' AND s.product <> '' GROUP BY s.product ORDER BY count(*) DESC, s.product LIMIT 10`
		args = []any{orgID}
	}
	rows, err := s.Pool.Query(ctx, q, args...)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []Facet
	for rows.Next() {
		var f Facet
		if rows.Scan(&f.Value, &f.Count) == nil {
			out = append(out, f)
		}
	}
	return out
}

func (s *Store) topCountries(ctx context.Context, orgID string) []Facet {
	var q string
	var args []any
	if orgID == "" {
		q = `SELECT country, count(*) FROM hosts WHERE country <> '' GROUP BY country ORDER BY count(*) DESC, country LIMIT 10`
	} else {
		q = `SELECT h.country, count(*) FROM hosts h JOIN org_assets oa ON oa.host_id=h.id WHERE oa.org_id=$1::uuid AND h.country <> '' GROUP BY h.country ORDER BY count(*) DESC, h.country LIMIT 10`
		args = []any{orgID}
	}
	rows, err := s.Pool.Query(ctx, q, args...)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []Facet
	for rows.Next() {
		var f Facet
		if rows.Scan(&f.Value, &f.Count) == nil {
			out = append(out, f)
		}
	}
	return out
}

// ListChanges returns events after the given cursor.
func (s *Store) ListChanges(ctx context.Context, sinceID int64, limit int) ([]model.Change, error) {
	return s.ListChangesForOrg(ctx, "", sinceID, limit)
}

// ListChangesForOrg returns events after the given cursor, restricted to hosts
// linked to orgID when non-empty.
func (s *Store) ListChangesForOrg(ctx context.Context, orgID string, sinceID int64, limit int) ([]model.Change, error) {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	orgID = strings.TrimSpace(orgID)
	var rows pgx.Rows
	var err error
	if orgID == "" {
		rows, err = s.Pool.Query(ctx, `
			SELECT id, at, type, coalesce(host(ip),''), coalesce(port,0), coalesce(scan_id::text,''), data
			FROM events WHERE id > $1 ORDER BY id LIMIT $2`, sinceID, limit)
	} else {
		rows, err = s.Pool.Query(ctx, `
			SELECT e.id, e.at, e.type, coalesce(host(e.ip),''), coalesce(e.port,0), coalesce(e.scan_id::text,''), e.data
			FROM events e
			JOIN hosts h ON h.ip=e.ip
			JOIN org_assets oa ON oa.host_id=h.id
			WHERE e.id > $1 AND oa.org_id=$2::uuid
			ORDER BY e.id LIMIT $3`, sinceID, orgID, limit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Change
	for rows.Next() {
		var c model.Change
		var data []byte
		if err := rows.Scan(&c.ID, &c.At, &c.Type, &c.IP, &c.Port, &c.ScanID, &data); err != nil {
			return nil, err
		}
		if len(data) > 0 {
			_ = json.Unmarshal(data, &c.Data)
		}
		out = append(out, c)
	}
	return out, rows.Err()
}
