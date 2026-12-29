package store

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/orbitscale-oss/orbitscale/internal/model"
	"github.com/orbitscale-oss/orbitscale/internal/query"
)

// SearchOptions controls host search.
type SearchOptions struct {
	OrgID    string
	Query    string
	Limit    int
	Cursor   string
	Sort     string // last_seen | first_seen | ip
	Order    string // asc | desc
	Detail   string // summary | full
	MaxPorts int
}

// SearchResult is a page of hosts plus pagination metadata.
type SearchResult struct {
	Hosts            []model.Host `json:"data"`
	Total            int64        `json:"total"`
	NextCursor       string       `json:"next_cursor,omitempty"`
	TookMS           int64        `json:"took_ms"`
	Query            string       `json:"query"`
	HasService       bool         `json:"-"`
	ServicePredicate bool         `json:"-"`
}

// InvalidSearchError marks invalid caller-supplied search options.
type InvalidSearchError struct{ Message string }

func (e *InvalidSearchError) Error() string { return e.Message }

func invalidSearch(message string) error { return &InvalidSearchError{Message: message} }

type cursorData struct {
	Sort  string   `json:"s"`
	Order string   `json:"o"`
	Keys  []string `json:"k"`
}

// SearchHosts compiles the DSL and returns a keyset-paginated host page.
func (s *Store) SearchHosts(ctx context.Context, opts SearchOptions) (*SearchResult, error) {
	start := time.Now()
	if opts.Limit <= 0 {
		opts.Limit = 50
	}
	if opts.Limit > 1000 {
		opts.Limit = 1000
	}
	if opts.Sort == "" {
		opts.Sort = "last_seen"
	}
	if opts.Order == "" {
		opts.Order = "desc"
	}
	opts.Order = strings.ToLower(opts.Order)
	if opts.Order != "asc" && opts.Order != "desc" {
		return nil, invalidSearch("order must be asc or desc")
	}
	if opts.Detail == "" {
		opts.Detail = "summary"
	}
	if opts.Detail != "summary" && opts.Detail != "full" {
		return nil, invalidSearch("detail must be summary or full")
	}
	switch opts.Sort {
	case "last_seen", "first_seen", "ip":
	default:
		return nil, invalidSearch("sort must be last_seen, first_seen, or ip")
	}
	if opts.MaxPorts <= 0 {
		opts.MaxPorts = 25
	}
	orgID := strings.TrimSpace(opts.OrgID)
	compiled, err := query.CompileWithOptions(opts.Query, query.CompileOptions{Now: time.Now(), OrgID: orgID})
	if err != nil {
		return nil, err
	}
	args := append([]any{}, compiled.Args...)
	baseWhere := "(" + compiled.SQL + ")"
	if orgID != "" {
		args = append(args, orgID)
		baseWhere += fmt.Sprintf(" AND EXISTS (SELECT 1 FROM org_assets oa WHERE oa.org_id=$%d::uuid AND oa.host_id=h.id)", len(args))
	}
	where := baseWhere
	var total int64
	if err := s.Pool.QueryRow(ctx, "SELECT count(*) FROM hosts h WHERE "+baseWhere, args...).Scan(&total); err != nil {
		return nil, fmt.Errorf("count query: %w", err)
	}

	// Cursor predicate is appended after the compiled predicate.
	if opts.Cursor != "" {
		cur, err := decodeCursor(opts.Cursor)
		if err != nil {
			return nil, fmt.Errorf("invalid cursor: %w", err)
		}
		if cur.Sort != opts.Sort || cur.Order != opts.Order {
			return nil, invalidSearch("cursor was issued for a different sort/order")
		}
		switch opts.Sort {
		case "last_seen", "first_seen":
			if len(cur.Keys) != 2 {
				return nil, invalidSearch("invalid cursor")
			}
			col := "h." + opts.Sort
			op := "<"
			if opts.Order == "asc" {
				op = ">"
			}
			args = append(args, cur.Keys[0], cur.Keys[1])
			where += fmt.Sprintf(" AND (%s, h.id) %s ($%d::timestamptz, $%d::uuid)", col, op, len(args)-1, len(args))
		case "ip":
			if len(cur.Keys) != 1 {
				return nil, invalidSearch("invalid cursor")
			}
			op := "<"
			if opts.Order == "asc" {
				op = ">"
			}
			args = append(args, cur.Keys[0])
			where += fmt.Sprintf(" AND h.ip %s $%d::inet", op, len(args))
		}
	}

	order := "DESC"
	if opts.Order == "asc" {
		order = "ASC"
	}
	var orderBy string
	switch opts.Sort {
	case "ip":
		orderBy = "h.ip " + order + ", h.id " + order
	default:
		orderBy = "h." + opts.Sort + " " + order + ", h.id " + order
	}

	svcExpr := serviceJSONExpr(opts.Detail)
	svcLimit := opts.MaxPorts
	if opts.Detail == "full" {
		svcLimit = min(svcLimit, 200)
	}
	if svcLimit > 200 {
		svcLimit = 200
	}
	args = append(args, svcLimit)
	limitArg := len(args)
	args = append(args, opts.Limit)
	limitArg2 := len(args)

	sql := fmt.Sprintf(`
		SELECT host(h.ip), h.hostnames, h.domains, h.country, h.country_name, h.region, h.city,
		       h.asn, h.as_name, h.org, h.os, h.tags, h.first_seen, h.last_seen,
		       coalesce(h.last_scan_id::text,''), h.extra,
		       (SELECT count(DISTINCT sc.cve_id) FROM service_cves sc JOIN services sv ON sv.id=sc.service_id WHERE sv.host_id=h.id),
		       (SELECT coalesce(max(c.cvss_score),0)::float8 FROM service_cves sc JOIN cves c ON c.id=sc.cve_id JOIN services sv ON sv.id=sc.service_id WHERE sv.host_id=h.id),
		       (SELECT EXISTS (SELECT 1 FROM service_cves sc JOIN cves c ON c.id=sc.cve_id JOIN services sv ON sv.id=sc.service_id WHERE sv.host_id=h.id AND c.kev)),
		       (SELECT coalesce(jsonb_agg(%s ORDER BY s.port), '[]'::jsonb)
		        FROM (SELECT * FROM services sx WHERE sx.host_id=h.id AND sx.state='open'
		              ORDER BY sx.port LIMIT $%d) s) AS services
		FROM hosts h
		WHERE %s
		ORDER BY %s
		LIMIT $%d`, svcExpr, limitArg, where, orderBy, limitArg2)

	rows, err := s.Pool.Query(ctx, sql, args...)
	if err != nil {
		return nil, fmt.Errorf("search query: %w", err)
	}
	defer rows.Close()
	res := &SearchResult{Query: opts.Query, HasService: compiled.HasService, ServicePredicate: compiled.ServicePredicate, Hosts: []model.Host{}, Total: total}
	for rows.Next() {
		var h model.Host
		var extra, services []byte
		var lastScan string
		if err := rows.Scan(&h.IP, &h.Hostnames, &h.Domains, &h.Country, &h.CountryName, &h.Region, &h.City,
			&h.ASN, &h.ASName, &h.Org, &h.OS, &h.Tags, &h.FirstSeen, &h.LastSeen, &lastScan, &extra,
			&h.CVECount, &h.CVEMaxCVSS, &h.CVEHasKEV, &services); err != nil {
			return nil, err
		}
		h.LastScanID = lastScan
		if len(extra) > 0 {
			_ = json.Unmarshal(extra, &h.Extra)
		}
		if len(services) > 0 {
			_ = json.Unmarshal(services, &h.Services)
		}
		res.Hosts = append(res.Hosts, h)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(res.Hosts) == opts.Limit {
		last := res.Hosts[len(res.Hosts)-1]
		var cur cursorData
		cur.Sort, cur.Order = opts.Sort, opts.Order
		// Re-query the internal UUID for the last host; it is not exposed.
		var id string
		if err := s.Pool.QueryRow(ctx, `SELECT id::text FROM hosts WHERE ip=$1::inet`, last.IP).Scan(&id); err == nil {
			switch opts.Sort {
			case "last_seen":
				cur.Keys = []string{last.LastSeen.UTC().Format(time.RFC3339Nano), id}
			case "first_seen":
				cur.Keys = []string{last.FirstSeen.UTC().Format(time.RFC3339Nano), id}
			case "ip":
				cur.Keys = []string{last.IP}
			}
			if b, err := json.Marshal(cur); err == nil {
				res.NextCursor = base64.RawURLEncoding.EncodeToString(b)
			}
		}
	}
	res.TookMS = time.Since(start).Milliseconds()
	return res, nil
}

func decodeCursor(s string) (*cursorData, error) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, err
	}
	var c cursorData
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, err
	}
	return &c, nil
}

func serviceJSONExpr(detail string) string {
	full := detail == "full"
	banner := `left(s.banner, 256)`
	cveLimit := 5
	if full {
		cveLimit = 100
	}
	cveExpr := fmt.Sprintf(`(SELECT coalesce(jsonb_agg(to_jsonb(x) ORDER BY x.kev DESC, x.cvss DESC, x.id), '[]'::jsonb)
		FROM (SELECT c.id, c.cvss_severity AS severity, c.cvss_score::float8 AS cvss, c.kev,
		             c.epss::float8 AS epss, sc.matched_by, sc.confidence
		      FROM service_cves sc JOIN cves c ON c.id=sc.cve_id
		      WHERE sc.service_id=s.id
		      ORDER BY c.kev DESC, c.cvss_score DESC, c.id LIMIT %d) x)`, cveLimit)
	tlsExpr := `CASE WHEN s.tls IS NULL THEN NULL ELSE jsonb_build_object(
		'subject_cn', s.tls->>'subject_cn', 'issuer_cn', s.tls->>'issuer_cn',
		'not_after', s.tls->>'not_after',
		'expired', coalesce(CASE WHEN lower(s.tls->>'expired') IN ('true','false') THEN (s.tls->>'expired')::boolean END, false),
		'self_signed', coalesce(CASE WHEN lower(s.tls->>'self_signed') IN ('true','false') THEN (s.tls->>'self_signed')::boolean END, false)) END`
	httpExpr := `CASE WHEN s.http IS NULL THEN NULL ELSE jsonb_build_object(
		'status', CASE WHEN (s.http->>'status') ~ '^[0-9]{1,9}$' THEN (s.http->>'status')::int END,
		'title', s.http->>'title', 'server', s.http->>'server',
		'final_url', s.http->>'final_url', 'content_type', s.http->>'content_type') END`
	sshExpr := `CASE WHEN s.ssh IS NULL THEN NULL ELSE jsonb_build_object(
		'banner', s.ssh->>'banner', 'product', s.ssh->>'product', 'version', s.ssh->>'version', 'os', s.ssh->>'os') END`
	extra := `NULL`
	if full {
		banner = `s.banner`
		tlsExpr = `s.tls`
		httpExpr = `s.http`
		sshExpr = `s.ssh`
		extra = `s.extra`
	}
	return fmt.Sprintf(`jsonb_build_object(
		'port', s.port, 'transport', s.transport, 'state', s.state,
		'protocol', nullif(s.protocol,''), 'product', nullif(s.product,''), 'version', nullif(s.version,''),
		'cpe', nullif(s.cpe,''), 'banner', nullif(%s,''), 'banner_hash', nullif(s.banner_hash,''),
		'tls', %s, 'http', %s, 'ssh', %s, 'favicon_hash', s.favicon_hash,
		'jarm', nullif(s.jarm,''), 'hassh', nullif(s.hassh,''),
		'scripts', CASE WHEN s.scripts='[]'::jsonb THEN NULL ELSE s.scripts END,
		'source', nullif(s.source,''), 'confidence', s.confidence,
		'cve_count', s.cve_count, 'cve_max_cvss', s.cve_max_cvss::float8, 'cve_has_kev', s.cve_has_kev,
		'cves', %s,
		'first_seen', s.first_seen, 'last_seen', s.last_seen, 'extra', %s)`,
		banner, tlsExpr, httpExpr, sshExpr, cveExpr, extra)
}

// FacetOptions controls aggregation.
type FacetOptions struct {
	OrgID string
	Query string
	Field string
	Limit int
}

// Facets aggregates one allowlisted field over matching hosts or services.
func (s *Store) Facets(ctx context.Context, opts FacetOptions) (*model.FacetResult, error) {
	f := query.Lookup(opts.Field)
	if f == nil || f.Kind == query.KindHas {
		return nil, fmt.Errorf("field %q is not facetable", opts.Field)
	}
	if opts.Limit <= 0 || opts.Limit > 200 {
		opts.Limit = 25
	}
	orgID := strings.TrimSpace(opts.OrgID)
	compiled, err := query.CompileWithOptions(opts.Query, query.CompileOptions{Now: time.Now(), OrgID: orgID})
	if err != nil {
		return nil, err
	}
	args := append([]any{}, compiled.Args...)
	baseWhere := "(" + compiled.SQL + ")"
	if orgID != "" {
		args = append(args, orgID)
		baseWhere += fmt.Sprintf(" AND EXISTS (SELECT 1 FROM org_assets oa WHERE oa.org_id=$%d::uuid AND oa.host_id=h.id)", len(args))
	}
	res := &model.FacetResult{Field: f.Name, Scope: f.Scope}

	facetExpr := strings.ReplaceAll(f.SQL, "{a}", "h")
	if f.Scope == query.ScopeService {
		facetExpr = strings.ReplaceAll(f.SQL, "{a}", "s")
	}
	switch f.Name {
	case "country":
		facetExpr = "h.country"
	case "asn":
		facetExpr = "h.asn"
	case "org":
		facetExpr = "h.org"
	case "os":
		facetExpr = "h.os"
	case "product":
		facetExpr = "s.product"
	case "protocol":
		facetExpr = "s.protocol"
	case "http.server":
		facetExpr = "s.http->>'server'"
	case "tls.issuer_cn":
		facetExpr = "s.tls->>'issuer_cn'"
	case "port":
		facetExpr = "s.port"
	case "favicon.hash":
		facetExpr = "s.favicon_hash"
	case "asset.criticality":
		if orgID := strings.TrimSpace(opts.OrgID); orgID != "" {
			args = append(args, orgID)
			facetExpr = fmt.Sprintf("(SELECT oa.criticality FROM org_assets oa WHERE oa.host_id=h.id AND oa.org_id=$%d::uuid AND oa.criticality <> '' ORDER BY oa.last_seen DESC LIMIT 1)", len(args))
		}
	}
	var sql string
	if f.Name == "cve.severity" || f.Name == "cve.id" {
		value := "c.cvss_severity"
		if f.Name == "cve.id" {
			value = "c.id"
		}
		sql = fmt.Sprintf(`
			SELECT (%s)::text AS value, count(*) FROM services s
			JOIN hosts h ON h.id=s.host_id
			JOIN service_cves sc ON sc.service_id=s.id
			JOIN cves c ON c.id=sc.cve_id
			WHERE s.state='open' AND (%s) AND (%s)::text <> ''
			GROUP BY 1 ORDER BY count(*) DESC, 1 LIMIT $%d`, value, baseWhere, value, len(args)+1)
	} else if f.Name == "tag" {
		sql = fmt.Sprintf(`
			SELECT tag, count(*) FROM hosts h, unnest(h.tags) tag
			WHERE (%s) AND tag <> ''
			GROUP BY tag ORDER BY count(*) DESC, tag LIMIT $%d`, baseWhere, len(args)+1)
	} else if f.Scope == query.ScopeHost {
		expr := facetExpr
		extra := ""
		if f.Name == "asn" {
			extra = fmt.Sprintf(" AND (%s) <> 0", expr)
		}
		sql = fmt.Sprintf(`
			SELECT (%s)::text AS value, count(*) FROM hosts h
			WHERE (%s) AND (%s) IS NOT NULL AND (%s)::text <> ''%s
			GROUP BY 1 ORDER BY count(*) DESC, 1 LIMIT $%d`, expr, baseWhere, expr, expr, extra, len(args)+1)
	} else {
		expr := facetExpr
		sql = fmt.Sprintf(`
			SELECT (%s)::text AS value, count(*) FROM services s JOIN hosts h ON h.id=s.host_id
			WHERE s.state='open' AND (%s) AND (%s) IS NOT NULL AND (%s)::text <> ''
			GROUP BY 1 ORDER BY count(*) DESC, 1 LIMIT $%d`, expr, baseWhere, expr, expr, len(args)+1)
	}
	args = append(args, opts.Limit)
	rows, err := s.Pool.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var raw *string
		var count int64
		if err := rows.Scan(&raw, &count); err != nil {
			return nil, err
		}
		if raw == nil {
			continue
		}
		var v any = *raw
		if f.Kind == query.KindInt {
			if n, err := strconv.ParseInt(*raw, 10, 64); err == nil {
				v = n
			}
		}
		res.Values = append(res.Values, model.Facet{Value: v, Count: count})
	}
	return res, rows.Err()
}
