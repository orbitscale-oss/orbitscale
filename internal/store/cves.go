package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/orbitscale-oss/orbitscale/internal/cve"
	"github.com/orbitscale-oss/orbitscale/internal/model"
)

func timePtr(t *time.Time) any {
	if t == nil {
		return nil
	}
	return *t
}

func datePtr(t *time.Time) any {
	if t == nil {
		return nil
	}
	return t.Format("2006-01-02")
}

// UpsertCVEs imports NVD records. KEV/EPSS fields are owned by their own
// feeds and are never overwritten here.
func (s *Store) UpsertCVEs(ctx context.Context, records []cve.Record) (int, error) {
	n, _, err := s.UpsertCVEsDetailed(ctx, records)
	return n, err
}

// UpsertCVEsDetailed is UpsertCVEs plus the IDs touched by the batch. Callers
// use the IDs to rematch only services whose products are affected by new or
// changed CVEs. Every ID in the batch is returned; it is a safe superset.
func (s *Store) UpsertCVEsDetailed(ctx context.Context, records []cve.Record) (int, []string, error) {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return 0, nil, err
	}
	defer tx.Rollback(ctx)
	n := 0
	changed := make([]string, 0, len(records))
	for _, r := range records {
		r.ID = strings.ToUpper(strings.TrimSpace(r.ID))
		if !strings.HasPrefix(r.ID, "CVE-") {
			continue
		}
		if r.Source == "" {
			r.Source = "nvd"
		}
		if r.CWE == nil {
			r.CWE = []string{}
		}
		refs, _ := json.Marshal(r.References)
		_, err := tx.Exec(ctx, `
			INSERT INTO cves (id, description, published, modified, cvss_score, cvss_severity, cvss_vector, cwe, refs, source)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
			ON CONFLICT (id) DO UPDATE SET
				description = CASE WHEN EXCLUDED.description <> '' THEN EXCLUDED.description ELSE cves.description END,
				published = COALESCE(EXCLUDED.published, cves.published),
				modified = COALESCE(EXCLUDED.modified, cves.modified),
				cvss_score = CASE WHEN EXCLUDED.cvss_score > 0 THEN EXCLUDED.cvss_score ELSE cves.cvss_score END,
				cvss_severity = CASE WHEN EXCLUDED.cvss_severity <> '' THEN EXCLUDED.cvss_severity ELSE cves.cvss_severity END,
				cvss_vector = CASE WHEN EXCLUDED.cvss_vector <> '' THEN EXCLUDED.cvss_vector ELSE cves.cvss_vector END,
				cwe = CASE WHEN array_length(EXCLUDED.cwe, 1) > 0 THEN EXCLUDED.cwe ELSE cves.cwe END,
				refs = CASE WHEN EXCLUDED.refs <> '[]'::jsonb THEN EXCLUDED.refs ELSE cves.refs END,
				source = CASE WHEN EXCLUDED.source <> '' THEN EXCLUDED.source ELSE cves.source END,
				updated_at = now()`,
			r.ID, r.Description, timePtr(r.Published), timePtr(r.Modified), r.CVSSScore,
			strings.ToLower(strings.TrimSpace(r.Severity)), r.CVSSVector, r.CWE, string(refs), r.Source)
		if err != nil {
			return n, changed, fmt.Errorf("upsert %s: %w", r.ID, err)
		}
		if _, err := tx.Exec(ctx, `DELETE FROM cve_affected WHERE cve_id=$1`, r.ID); err != nil {
			return n, changed, err
		}
		if len(r.Affected) > 0 {
			batch := &pgx.Batch{}
			for _, a := range r.Affected {
				if a.Product == "" {
					continue
				}
				batch.Queue(`
					INSERT INTO cve_affected (cve_id, vendor, product, version, version_start_including,
						version_start_excluding, version_end_including, version_end_excluding, criteria, target_sw, vulnerable)
					VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
					ON CONFLICT DO NOTHING`,
					r.ID, strings.ToLower(a.Vendor), strings.ToLower(a.Product), a.Version,
					a.VersionStartIncluding, a.VersionStartExcluding, a.VersionEndIncluding,
					a.VersionEndExcluding, a.Criteria, a.TargetSW, a.Vulnerable)
			}
			if batch.Len() > 0 {
				if err := tx.SendBatch(ctx, batch).Close(); err != nil {
					return n, changed, fmt.Errorf("affected %s: %w", r.ID, err)
				}
			}
		}
		n++
		changed = append(changed, r.ID)
	}
	if err := tx.Commit(ctx); err != nil {
		return n, changed, err
	}
	s.invalidateCVECaches()
	return n, changed, nil
}

// ApplyKEV replaces the KEV flag set with the current CISA list.
func (s *Store) ApplyKEV(ctx context.Context, entries []cve.KEV) (int, error) {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `UPDATE cves SET kev=false, kev_added=NULL, kev_due=NULL WHERE kev`); err != nil {
		return 0, err
	}
	n := 0
	for _, k := range entries {
		id := strings.ToUpper(strings.TrimSpace(k.CVEID))
		if !strings.HasPrefix(id, "CVE-") {
			continue
		}
		_, err := tx.Exec(ctx, `
			INSERT INTO cves (id, description, source, kev, kev_added, kev_due)
			VALUES ($1,$2,'cisa-kev',true,$3::date,$4::date)
			ON CONFLICT (id) DO UPDATE SET
				description = CASE WHEN cves.description = '' THEN EXCLUDED.description ELSE cves.description END,
				kev = true,
				kev_added = EXCLUDED.kev_added,
				kev_due = EXCLUDED.kev_due,
				updated_at = now()`,
			id, k.Description, datePtr(k.DateAdded), datePtr(k.DueDate))
		if err != nil {
			return n, fmt.Errorf("kev %s: %w", id, err)
		}
		n++
	}
	if err := tx.Commit(ctx); err != nil {
		return n, err
	}
	s.invalidateCVECaches()
	return n, nil
}

// ApplyEPSS updates EPSS scores in batches.
func (s *Store) ApplyEPSS(ctx context.Context, entries []cve.EPSS) (int, error) {
	const chunk = 2000
	updated := 0
	for start := 0; start < len(entries); start += chunk {
		end := min(start+chunk, len(entries))
		part := entries[start:end]
		ids := make([]string, 0, len(part))
		scores := make([]float64, 0, len(part))
		pcts := make([]float64, 0, len(part))
		for _, e := range part {
			id := strings.ToUpper(strings.TrimSpace(e.CVEID))
			if !strings.HasPrefix(id, "CVE-") {
				continue
			}
			ids = append(ids, id)
			scores = append(scores, e.Score)
			pcts = append(pcts, e.Percentile)
		}
		if len(ids) == 0 {
			continue
		}
		tag, err := s.Pool.Exec(ctx, `
			UPDATE cves c SET epss=u.epss, epss_percentile=u.pct, updated_at=now()
			FROM (SELECT unnest($1::text[]) AS id, unnest($2::float8[]) AS epss, unnest($3::float8[]) AS pct) u
			WHERE c.id=u.id`, ids, scores, pcts)
		if err != nil {
			return updated, err
		}
		updated += int(tag.RowsAffected())
	}
	return updated, nil
}

// matchServiceCVEs recomputes per-service CVE matches inside the caller's tx.
func (s *Store) matchServiceCVEs(ctx context.Context, tx pgx.Tx, serviceID string, svc *model.Service) error {
	candidates := cve.Candidates(*svc)
	products := make([]string, 0, len(candidates))
	seen := map[string]struct{}{}
	for _, c := range candidates {
		if c.Product == "" {
			continue
		}
		if _, ok := seen[c.Product]; ok {
			continue
		}
		seen[c.Product] = struct{}{}
		products = append(products, c.Product)
	}
	if strings.TrimSpace(svc.CPE) == "" {
		for _, cand := range candidates {
			if cpeStr := cve.CPEString(cand); cpeStr != "" {
				_, _ = tx.Exec(ctx, `UPDATE services SET cpe=$2 WHERE id=$1 AND cpe=''`, serviceID, cpeStr)
				break
			}
		}
	}
	type match struct {
		by         string
		confidence int
	}
	matches := map[string]match{}
	if len(products) > 0 {
		rows, err := tx.Query(ctx, `
			SELECT a.cve_id, a.vendor, a.product, a.version,
			       a.version_start_including, a.version_start_excluding,
			       a.version_end_including, a.version_end_excluding,
			       a.criteria, a.target_sw, a.vulnerable
			FROM cve_affected a
			WHERE a.vulnerable AND a.product = ANY($1)`, products)
		if err != nil {
			return err
		}
		for rows.Next() {
			var cveID string
			var a cve.Affected
			if err := rows.Scan(&cveID, &a.Vendor, &a.Product, &a.Version, &a.VersionStartIncluding,
				&a.VersionStartExcluding, &a.VersionEndIncluding, &a.VersionEndExcluding,
				&a.Criteria, &a.TargetSW, &a.Vulnerable); err != nil {
				rows.Close()
				return err
			}
			for _, cand := range candidates {
				ok, conf := cve.MatchCandidate(cand, a)
				if !ok {
					continue
				}
				if old, exists := matches[cveID]; !exists || conf > old.confidence {
					matches[cveID] = match{by: cand.Source, confidence: conf}
				}
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
	}
	ids := make([]string, 0, len(matches))
	for id := range matches {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	if len(ids) == 0 {
		if _, err := tx.Exec(ctx, `DELETE FROM service_cves WHERE service_id=$1`, serviceID); err != nil {
			return err
		}
	} else {
		batch := &pgx.Batch{}
		for _, id := range ids {
			m := matches[id]
			batch.Queue(`
				INSERT INTO service_cves (service_id, cve_id, matched_by, confidence)
				VALUES ($1,$2,$3,$4)
				ON CONFLICT (service_id, cve_id) DO UPDATE SET
					matched_by=EXCLUDED.matched_by,
					confidence=GREATEST(service_cves.confidence, EXCLUDED.confidence),
					last_seen=now()`, serviceID, id, m.by, m.confidence)
		}
		if err := tx.SendBatch(ctx, batch).Close(); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM service_cves WHERE service_id=$1 AND NOT (cve_id = ANY($2))`, serviceID, ids); err != nil {
			return err
		}
	}
	_, err := tx.Exec(ctx, `
		WITH stats AS (
			SELECT count(*)::int AS cnt,
			       COALESCE(max(c.cvss_score), 0) AS max_cvss,
			       COALESCE(bool_or(c.kev), false) AS has_kev
			FROM service_cves sc
			JOIN cves c ON c.id=sc.cve_id
			WHERE sc.service_id=$1
		)
		UPDATE services s SET
			cve_count = stats.cnt,
			cve_max_cvss = stats.max_cvss,
			cve_has_kev = stats.has_kev
		FROM stats
		WHERE s.id=$1
		  AND (s.cve_count IS DISTINCT FROM stats.cnt
		       OR s.cve_max_cvss IS DISTINCT FROM stats.max_cvss
		       OR s.cve_has_kev IS DISTINCT FROM stats.has_kev)`, serviceID)
	return err
}

// RematchServices recomputes CVE matches for existing services. limit <= 0
// means all services.
func (s *Store) RematchServices(ctx context.Context, limit int) (int, error) {
	return s.rematchServicesWhere(ctx, "", nil, limit)
}

// RematchCVEs recomputes matches for services whose product or explicit CPE is
// affected by any of the supplied CVEs. It is the cheap path for continuous
// sync: only inventory that could have changed is re-evaluated.
func (s *Store) RematchCVEs(ctx context.Context, ids []string, limit int) (int, error) {
	normalized := make([]string, 0, len(ids))
	seen := map[string]struct{}{}
	for _, id := range ids {
		id = strings.ToUpper(strings.TrimSpace(id))
		if !strings.HasPrefix(id, "CVE-") {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		normalized = append(normalized, id)
	}
	if len(normalized) == 0 {
		return 0, nil
	}
	rows, err := s.Pool.Query(ctx, `
		SELECT DISTINCT lower(product) FROM cve_affected
		WHERE cve_id = ANY($1::text[]) AND product <> ''`, normalized)
	if err != nil {
		return 0, err
	}
	affectedProducts := make([]string, 0)
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			rows.Close()
			return 0, err
		}
		affectedProducts = append(affectedProducts, p)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	keys := serviceProductKeys(affectedProducts)
	where := ` AND (
		lower(product) = ANY($2::text[])
		OR EXISTS (SELECT 1 FROM unnest($3::text[]) p WHERE cpe ILIKE '%:' || p || ':%')
		OR EXISTS (SELECT 1 FROM service_cves sc WHERE sc.service_id=services.id AND sc.cve_id = ANY($4::text[]))
	)`
	return s.rematchServicesWhere(ctx, where, []any{keys, affectedProducts, normalized}, limit)
}

// serviceProductKeys expands affected NVD products to the scanner product
// names that can map to them through the CPE alias table.
func serviceProductKeys(affected []string) []string {
	seen := map[string]struct{}{}
	add := func(s string) {
		s = strings.ToLower(strings.TrimSpace(s))
		s = strings.Trim(s, "_")
		if s == "" {
			return
		}
		seen[s] = struct{}{}
	}
	for _, p := range affected {
		p = strings.ToLower(strings.TrimSpace(p))
		add(p)
		add(strings.ReplaceAll(p, "-", "_"))
		add(strings.ReplaceAll(p, "_", "-"))
	}
	for alias, products := range cve.ProductAliases {
		for _, p := range products {
			for _, a := range affected {
				if strings.EqualFold(p.Product, a) {
					add(alias)
					add(strings.ReplaceAll(alias, "_", "-"))
					add(strings.ReplaceAll(alias, "-", "_"))
				}
			}
		}
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// RefreshServiceCVEStats recomputes service counters from service_cves without
// re-running version matching. KEV feed changes only change the flags and max
// score, so this keeps UI/search counters current cheaply.
func (s *Store) RefreshServiceCVEStats(ctx context.Context) (int64, error) {
	tag, err := s.Pool.Exec(ctx, `
		UPDATE services s SET
			cve_count = (SELECT count(*) FROM service_cves sc WHERE sc.service_id=s.id),
			cve_max_cvss = COALESCE((SELECT max(c.cvss_score) FROM service_cves sc JOIN cves c ON c.id=sc.cve_id WHERE sc.service_id=s.id), 0),
			cve_has_kev = EXISTS (SELECT 1 FROM service_cves sc JOIN cves c ON c.id=sc.cve_id WHERE sc.service_id=s.id AND c.kev)
		WHERE s.cve_count > 0 OR EXISTS (SELECT 1 FROM service_cves sc WHERE sc.service_id=s.id)`)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

func (s *Store) rematchServicesWhere(ctx context.Context, where string, params []any, limit int) (int, error) {
	last := "00000000-0000-0000-0000-000000000000"
	count := 0
	for {
		if limit > 0 && count >= limit {
			return count, nil
		}
		q := `
			SELECT id::text, product, version, cpe, port, transport
			FROM services WHERE id > $1::uuid` + where + ` ORDER BY id LIMIT 500`
		args := append([]any{last}, params...)
		rows, err := s.Pool.Query(ctx, q, args...)
		if err != nil {
			return count, err
		}
		type item struct {
			id, product, version, cpe string
			port                      int
			transport                 string
		}
		var items []item
		for rows.Next() {
			var it item
			if err := rows.Scan(&it.id, &it.product, &it.version, &it.cpe, &it.port, &it.transport); err != nil {
				rows.Close()
				return count, err
			}
			items = append(items, it)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return count, err
		}
		if len(items) == 0 {
			return count, nil
		}
		tx, err := s.Pool.Begin(ctx)
		if err != nil {
			return count, err
		}
		for _, it := range items {
			svc := &model.Service{Port: it.port, Transport: it.transport, Product: it.product, Version: it.version, CPE: it.cpe}
			if err := s.matchServiceCVEs(ctx, tx, it.id, svc); err != nil {
				tx.Rollback(ctx)
				return count, err
			}
			count++
			last = it.id
			if limit > 0 && count >= limit {
				break
			}
		}
		if err := tx.Commit(ctx); err != nil {
			return count, err
		}
	}
}

// CVEOptions filters the CVE list.
type CVEOptions struct {
	OrgID    string
	Query    string
	Severity string
	KEV      bool
	MinCVSS  float64
	Year     int
	Years    []int
	Sort     string
	Limit    int
	Offset   int
}

// CVEYearFacet is one published-year bucket.
type CVEYearFacet struct {
	Year  int   `json:"year"`
	Count int64 `json:"count"`
}

// CVEListPage is a CVE catalog page plus year facets for the active filters.
type CVEListPage struct {
	Data  []cve.Record   `json:"data"`
	Total int64          `json:"total"`
	Years []CVEYearFacet `json:"years"`
}

func normalizeCVEYears(year int, years []int) []int {
	seen := map[int]struct{}{}
	out := make([]int, 0, len(years)+1)
	add := func(y int) {
		if y < 1999 || y > 2100 {
			return
		}
		if _, ok := seen[y]; ok {
			return
		}
		seen[y] = struct{}{}
		out = append(out, y)
	}
	add(year)
	for _, y := range years {
		add(y)
	}
	slices.Sort(out)
	return out
}

func cveWhere(opts CVEOptions, includeYears bool) (string, []any) {
	where := []string{"TRUE"}
	var args []any
	if strings.TrimSpace(opts.Query) != "" {
		args = append(args, opts.Query)
		where = append(where, fmt.Sprintf("(search_tsv @@ websearch_to_tsquery('simple', $%d) OR search_text ILIKE '%%' || $%d || '%%')", len(args), len(args)))
	}
	if opts.Severity != "" {
		args = append(args, strings.ToLower(opts.Severity))
		where = append(where, fmt.Sprintf("cvss_severity = $%d", len(args)))
	}
	if opts.KEV {
		where = append(where, "kev")
	}
	if opts.MinCVSS > 0 {
		args = append(args, opts.MinCVSS)
		where = append(where, fmt.Sprintf("cvss_score >= $%d", len(args)))
	}
	if includeYears {
		if years := normalizeCVEYears(opts.Year, opts.Years); len(years) > 0 {
			args = append(args, years)
			where = append(where, fmt.Sprintf("(extract(year FROM published AT TIME ZONE 'UTC'))::integer = ANY($%d::integer[])", len(args)))
		}
	}
	return strings.Join(where, " AND "), args
}

// ListCVEs returns a catalog page. See ListCVEsPage for year facets.
func (s *Store) ListCVEs(ctx context.Context, opts CVEOptions) ([]cve.Record, int64, error) {
	page, err := s.ListCVEsPage(ctx, opts)
	if err != nil {
		return nil, 0, err
	}
	return page.Data, page.Total, nil
}

const cveSummaryTTL = 5 * time.Minute

func (s *Store) loadCVESummary(ctx context.Context) (*cveSummarySnapshot, error) {
	now := time.Now()
	s.cveSummaryMu.Lock()
	if s.cveSummary != nil && now.Before(s.cveSummary.expiresAt) {
		snap := s.cveSummary
		s.cveSummaryMu.Unlock()
		return snap, nil
	}
	s.cveSummaryMu.Unlock()

	val, err, _ := s.cveSummaryGroup.Do("summary", func() (any, error) {
		rctx := context.WithoutCancel(ctx)
		snap := &cveSummarySnapshot{}
		var minPub, maxPub pgtype.Timestamptz
		if err := s.Pool.QueryRow(rctx, `
			SELECT count(*), count(*) FILTER (WHERE kev), min(published), max(published)
			FROM cves`).Scan(&snap.total, &snap.kev, &minPub, &maxPub); err != nil {
			return nil, err
		}
		if minPub.Valid {
			t := minPub.Time.UTC()
			snap.publishedMin = &t
		}
		if maxPub.Valid {
			t := maxPub.Time.UTC()
			snap.publishedMax = &t
		}
		rows, err := s.Pool.Query(rctx, `
			SELECT (extract(year FROM published AT TIME ZONE 'UTC'))::integer, count(*)
			FROM cves WHERE published IS NOT NULL GROUP BY 1 ORDER BY 1`)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var f CVEYearFacet
			if err := rows.Scan(&f.Year, &f.Count); err != nil {
				rows.Close()
				return nil, err
			}
			snap.yearsAsc = append(snap.yearsAsc, f)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
		snap.yearsDesc = make([]CVEYearFacet, len(snap.yearsAsc))
		for i, f := range snap.yearsAsc {
			snap.yearsDesc[len(snap.yearsAsc)-1-i] = f
		}
		snap.expiresAt = time.Now().Add(cveSummaryTTL)
		s.cveSummaryMu.Lock()
		s.cveSummary = snap
		s.cveSummaryMu.Unlock()
		return snap, nil
	})
	if err != nil {
		return nil, err
	}
	return val.(*cveSummarySnapshot), nil
}

// ListCVEsPage returns filtered CVEs and published-year facets. Facets ignore
// the year filter so the UI can always offer every available year.
func (s *Store) ListCVEsPage(ctx context.Context, opts CVEOptions) (*CVEListPage, error) {
	if opts.Limit <= 0 || opts.Limit > 500 {
		opts.Limit = 100
	}
	clause, args := cveWhere(opts, true)
	page := &CVEListPage{Data: []cve.Record{}, Years: []CVEYearFacet{}}
	unfilteredBase := strings.TrimSpace(opts.Query) == "" && opts.Severity == "" && !opts.KEV && opts.MinCVSS <= 0
	if unfilteredBase {
		snap, err := s.loadCVESummary(ctx)
		if err != nil {
			return nil, err
		}
		page.Years = append(page.Years, snap.yearsDesc...)
		years := normalizeCVEYears(opts.Year, opts.Years)
		if len(years) == 0 {
			page.Total = snap.total
		} else {
			want := make(map[int]struct{}, len(years))
			for _, y := range years {
				want[y] = struct{}{}
			}
			for _, f := range snap.yearsDesc {
				if _, ok := want[f.Year]; ok {
					page.Total += f.Count
				}
			}
		}
	} else {
		if err := s.Pool.QueryRow(ctx, "SELECT count(*) FROM cves WHERE "+clause, args...).Scan(&page.Total); err != nil {
			return nil, err
		}
		facetClause, facetArgs := cveWhere(opts, false)
		rows, err := s.Pool.Query(ctx, `
			SELECT (extract(year FROM published AT TIME ZONE 'UTC'))::integer, count(*)
			FROM cves WHERE `+facetClause+` AND published IS NOT NULL
			GROUP BY 1 ORDER BY 1 DESC`, facetArgs...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var f CVEYearFacet
			if err := rows.Scan(&f.Year, &f.Count); err != nil {
				rows.Close()
				return nil, err
			}
			page.Years = append(page.Years, f)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	orgID := strings.TrimSpace(opts.OrgID)
	svcCountSQL := `(SELECT count(*) FROM service_cves sc WHERE sc.cve_id=cves.id)`
	hostCountSQL := `(SELECT count(DISTINCT s.host_id) FROM service_cves sc JOIN services s ON s.id=sc.service_id WHERE sc.cve_id=cves.id)`
	if orgID != "" {
		args = append(args, orgID)
		orgPH := fmt.Sprintf("$%d::uuid", len(args))
		svcCountSQL = fmt.Sprintf(`(SELECT count(*) FROM service_cves sc JOIN services s ON s.id=sc.service_id JOIN org_assets oa ON oa.host_id=s.host_id WHERE sc.cve_id=cves.id AND oa.org_id=%s)`, orgPH)
		hostCountSQL = fmt.Sprintf(`(SELECT count(DISTINCT s.host_id) FROM service_cves sc JOIN services s ON s.id=sc.service_id JOIN org_assets oa ON oa.host_id=s.host_id WHERE sc.cve_id=cves.id AND oa.org_id=%s)`, orgPH)
	}
	args = append(args, opts.Limit, opts.Offset)
	order := "cves.kev DESC, cves.cvss_score DESC, cves.published DESC NULLS LAST, cves.id"
	if strings.EqualFold(opts.Sort, "recent") {
		order = "cves.modified DESC NULLS LAST, cves.published DESC NULLS LAST, cves.id"
	}
	rows, err := s.Pool.Query(ctx, `
		SELECT id, description, published, modified, cvss_score::float8, cvss_severity, cvss_vector,
		       cwe, refs, kev, kev_added, kev_due, epss::float8, epss_percentile::float8, source,
		       (SELECT count(*) FROM cve_affected a WHERE a.cve_id=cves.id),
		       `+svcCountSQL+`,
		       `+hostCountSQL+`
		FROM cves WHERE `+clause+`
		ORDER BY `+order+`
		LIMIT $`+fmt.Sprint(len(args)-1)+` OFFSET $`+fmt.Sprint(len(args)), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		r, err := scanCVERow(rows)
		if err != nil {
			return nil, err
		}
		page.Data = append(page.Data, r)
	}
	return page, rows.Err()
}

// CVECoverage describes published-year coverage for a date range. Zero
// from/to means the whole catalog. Missing lists calendar years in the range
// with no loaded CVEs.
type CVECoverage struct {
	From         *time.Time     `json:"from,omitempty"`
	To           *time.Time     `json:"to,omitempty"`
	Total        int64          `json:"total"`
	PublishedMin *time.Time     `json:"published_min,omitempty"`
	PublishedMax *time.Time     `json:"published_max,omitempty"`
	Years        []CVEYearFacet `json:"years"`
	Missing      []int          `json:"missing_years"`
}

// CVECoverage counts CVEs published in [from, to] and returns the published
// range. It is used by the backfill verification step and the catalog UI.
func (s *Store) CVECoverage(ctx context.Context, from, to time.Time) (*CVECoverage, error) {
	if from.IsZero() && to.IsZero() {
		snap, err := s.loadCVESummary(ctx)
		if err != nil {
			return nil, err
		}
		var totalWithPub int64
		for _, f := range snap.yearsAsc {
			totalWithPub += f.Count
		}
		return &CVECoverage{
			Total:        totalWithPub,
			PublishedMin: snap.publishedMin,
			PublishedMax: snap.publishedMax,
			Years:        slices.Clone(snap.yearsAsc),
			Missing:      []int{},
		}, nil
	}
	cov := &CVECoverage{Years: []CVEYearFacet{}, Missing: []int{}}
	var where []string
	var args []any
	if !from.IsZero() {
		f := from.UTC()
		cov.From = &f
		args = append(args, f)
		where = append(where, fmt.Sprintf("published >= $%d", len(args)))
	}
	if !to.IsZero() {
		t := to.UTC()
		cov.To = &t
		args = append(args, t)
		where = append(where, fmt.Sprintf("published <= $%d", len(args)))
	}
	clause := "published IS NOT NULL"
	if len(where) > 0 {
		clause += " AND " + strings.Join(where, " AND ")
	}
	var minPub, maxPub pgtype.Timestamptz
	if err := s.Pool.QueryRow(ctx, `SELECT count(*), min(published), max(published) FROM cves WHERE `+clause, args...).
		Scan(&cov.Total, &minPub, &maxPub); err != nil {
		return nil, err
	}
	if minPub.Valid {
		t := minPub.Time.UTC()
		cov.PublishedMin = &t
	}
	if maxPub.Valid {
		t := maxPub.Time.UTC()
		cov.PublishedMax = &t
	}
	rows, err := s.Pool.Query(ctx, `
		SELECT (extract(year FROM published AT TIME ZONE 'UTC'))::integer, count(*)
		FROM cves WHERE `+clause+` GROUP BY 1 ORDER BY 1`, args...)
	if err != nil {
		return nil, err
	}
	have := map[int]int64{}
	for rows.Next() {
		var f CVEYearFacet
		if err := rows.Scan(&f.Year, &f.Count); err != nil {
			rows.Close()
			return nil, err
		}
		cov.Years = append(cov.Years, f)
		have[f.Year] = f.Count
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if cov.From != nil && cov.To != nil && !cov.To.Before(*cov.From) {
		for y := cov.From.Year(); y <= cov.To.Year(); y++ {
			if have[y] == 0 {
				cov.Missing = append(cov.Missing, y)
			}
		}
	}
	return cov, nil
}

type cveScanner interface {
	Scan(dest ...any) error
}

func scanCVERow(row cveScanner) (cve.Record, error) {
	var r cve.Record
	var published, modified pgtype.Timestamptz
	var kevAdded, kevDue pgtype.Date
	var refs []byte
	err := row.Scan(&r.ID, &r.Description, &published, &modified, &r.CVSSScore, &r.Severity,
		&r.CVSSVector, &r.CWE, &refs, &r.KEV, &kevAdded, &kevDue, &r.EPSS, &r.EPSSPercentile, &r.Source,
		&r.AffectedCount, &r.ServiceCount, &r.HostCount)
	if err != nil {
		return r, err
	}
	if published.Valid {
		t := published.Time.UTC()
		r.Published = &t
	}
	if modified.Valid {
		t := modified.Time.UTC()
		r.Modified = &t
	}
	if kevAdded.Valid {
		t := kevAdded.Time.UTC()
		r.KEVAdded = &t
	}
	if kevDue.Valid {
		t := kevDue.Time.UTC()
		r.KEVDue = &t
	}
	if len(refs) > 0 {
		_ = json.Unmarshal(refs, &r.References)
	}
	return r, nil
}

// GetCVE returns one CVE with its affected rules and exposure counters.
func (s *Store) GetCVE(ctx context.Context, id string) (*cve.Record, error) {
	return s.GetCVEForOrg(ctx, "", id)
}

// GetCVEForOrg returns one CVE with affected rules and exposure counters
// scoped to orgID when non-empty.
func (s *Store) GetCVEForOrg(ctx context.Context, orgID, id string) (*cve.Record, error) {
	id = strings.ToUpper(strings.TrimSpace(id))
	orgID = strings.TrimSpace(orgID)
	var row pgx.Row
	if orgID == "" {
		row = s.Pool.QueryRow(ctx, `
			SELECT id, description, published, modified, cvss_score::float8, cvss_severity, cvss_vector,
			       cwe, refs, kev, kev_added, kev_due, epss::float8, epss_percentile::float8, source,
			       (SELECT count(*) FROM cve_affected a WHERE a.cve_id=cves.id),
			       (SELECT count(*) FROM service_cves sc WHERE sc.cve_id=cves.id),
			       (SELECT count(DISTINCT s.host_id) FROM service_cves sc JOIN services s ON s.id=sc.service_id WHERE sc.cve_id=cves.id)
			FROM cves WHERE id=$1`, id)
	} else {
		row = s.Pool.QueryRow(ctx, `
			SELECT id, description, published, modified, cvss_score::float8, cvss_severity, cvss_vector,
			       cwe, refs, kev, kev_added, kev_due, epss::float8, epss_percentile::float8, source,
			       (SELECT count(*) FROM cve_affected a WHERE a.cve_id=cves.id),
			       (SELECT count(*) FROM service_cves sc JOIN services s ON s.id=sc.service_id JOIN org_assets oa ON oa.host_id=s.host_id WHERE sc.cve_id=cves.id AND oa.org_id=$2::uuid),
			       (SELECT count(DISTINCT s.host_id) FROM service_cves sc JOIN services s ON s.id=sc.service_id JOIN org_assets oa ON oa.host_id=s.host_id WHERE sc.cve_id=cves.id AND oa.org_id=$2::uuid)
			FROM cves WHERE id=$1`, id, orgID)
	}
	r, err := scanCVERow(row)
	if err != nil {
		return nil, err
	}
	rows, err := s.Pool.Query(ctx, `
		SELECT vendor, product, version, version_start_including, version_start_excluding,
		       version_end_including, version_end_excluding, criteria, target_sw, vulnerable
		FROM cve_affected WHERE cve_id=$1 ORDER BY product, vendor`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var a cve.Affected
		if err := rows.Scan(&a.Vendor, &a.Product, &a.Version, &a.VersionStartIncluding,
			&a.VersionStartExcluding, &a.VersionEndIncluding, &a.VersionEndExcluding,
			&a.Criteria, &a.TargetSW, &a.Vulnerable); err != nil {
			return nil, err
		}
		r.Affected = append(r.Affected, a)
	}
	return &r, rows.Err()
}

// VulnStats is the CVE-focused inventory summary.
type VulnStats struct {
	CVEs               int64          `json:"cves"`
	KEV                int64          `json:"kev_cves"`
	VulnerableServices int64          `json:"vulnerable_services"`
	KEVServices        int64          `json:"kev_services"`
	CriticalServices   int64          `json:"critical_services"`
	HighServices       int64          `json:"high_services"`
	Severity           []cveCount     `json:"by_severity"`
	Years              []CVEYearFacet `json:"by_year"`
	TopCVEs            []CVEFacet     `json:"top_cves"`
	PublishedMin       *time.Time     `json:"published_min,omitempty"`
	PublishedMax       *time.Time     `json:"published_max,omitempty"`
	LastSync           *time.Time     `json:"last_sync,omitempty"`
}

type cveCount struct {
	Severity string `json:"severity"`
	Count    int64  `json:"count"`
}

type CVEFacet struct {
	ID       string  `json:"id"`
	Severity string  `json:"severity"`
	CVSS     float64 `json:"cvss"`
	KEV      bool    `json:"kev"`
	Count    int64   `json:"count"`
}

func (s *Store) VulnStats(ctx context.Context) (*VulnStats, error) {
	return s.VulnStatsForOrg(ctx, "")
}

// VulnStatsForOrg returns CVE-focused inventory counters scoped to orgID when
// non-empty so tenant callers never observe cross-tenant exposure counts.
func (s *Store) VulnStatsForOrg(ctx context.Context, orgID string) (*VulnStats, error) {
	orgID = strings.TrimSpace(orgID)
	st := &VulnStats{Severity: []cveCount{}, Years: []CVEYearFacet{}, TopCVEs: []CVEFacet{}}
	snap, err := s.loadCVESummary(ctx)
	if err != nil {
		return nil, err
	}
	st.CVEs = snap.total
	st.KEV = snap.kev
	st.Years = slices.Clone(snap.yearsAsc)
	st.PublishedMin = snap.publishedMin
	st.PublishedMax = snap.publishedMax
	if orgID == "" {
		err = s.Pool.QueryRow(ctx, `
			SELECT count(*) FILTER (WHERE cve_count > 0),
			       count(*) FILTER (WHERE cve_has_kev),
			       count(*) FILTER (WHERE cve_max_cvss >= 9),
			       count(*) FILTER (WHERE cve_max_cvss >= 7 AND cve_max_cvss < 9)
			FROM services WHERE state='open'`).Scan(&st.VulnerableServices, &st.KEVServices, &st.CriticalServices, &st.HighServices)
	} else {
		err = s.Pool.QueryRow(ctx, `
			SELECT count(*) FILTER (WHERE s.cve_count > 0),
			       count(*) FILTER (WHERE s.cve_has_kev),
			       count(*) FILTER (WHERE s.cve_max_cvss >= 9),
			       count(*) FILTER (WHERE s.cve_max_cvss >= 7 AND s.cve_max_cvss < 9)
			FROM services s JOIN org_assets oa ON oa.host_id=s.host_id
			WHERE oa.org_id=$1::uuid AND s.state='open'`, orgID).Scan(&st.VulnerableServices, &st.KEVServices, &st.CriticalServices, &st.HighServices)
	}
	if err != nil {
		return nil, err
	}
	var rows pgx.Rows
	if orgID == "" {
		rows, err = s.Pool.Query(ctx, `
			SELECT lower(c.cvss_severity), count(*) FROM service_cves sc
			JOIN cves c ON c.id=sc.cve_id
			WHERE c.cvss_severity <> '' GROUP BY 1 ORDER BY 2 DESC`)
	} else {
		rows, err = s.Pool.Query(ctx, `
			SELECT lower(c.cvss_severity), count(*) FROM service_cves sc
			JOIN services s ON s.id=sc.service_id
			JOIN org_assets oa ON oa.host_id=s.host_id
			JOIN cves c ON c.id=sc.cve_id
			WHERE oa.org_id=$1::uuid AND c.cvss_severity <> '' GROUP BY 1 ORDER BY 2 DESC`, orgID)
	}
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var c cveCount
		if err := rows.Scan(&c.Severity, &c.Count); err != nil {
			rows.Close()
			return nil, err
		}
		st.Severity = append(st.Severity, c)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if orgID == "" {
		rows, err = s.Pool.Query(ctx, `
			SELECT c.id, c.cvss_severity, c.cvss_score::float8, c.kev, count(*)
			FROM service_cves sc JOIN cves c ON c.id=sc.cve_id
			GROUP BY c.id, c.cvss_severity, c.cvss_score, c.kev
			ORDER BY count(*) DESC, c.cvss_score DESC LIMIT 25`)
	} else {
		rows, err = s.Pool.Query(ctx, `
			SELECT c.id, c.cvss_severity, c.cvss_score::float8, c.kev, count(*)
			FROM service_cves sc
			JOIN services s ON s.id=sc.service_id
			JOIN org_assets oa ON oa.host_id=s.host_id
			JOIN cves c ON c.id=sc.cve_id
			WHERE oa.org_id=$1::uuid
			GROUP BY c.id, c.cvss_severity, c.cvss_score, c.kev
			ORDER BY count(*) DESC, c.cvss_score DESC LIMIT 25`, orgID)
	}
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var f CVEFacet
		if err := rows.Scan(&f.ID, &f.Severity, &f.CVSS, &f.KEV, &f.Count); err != nil {
			rows.Close()
			return nil, err
		}
		st.TopCVEs = append(st.TopCVEs, f)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	_ = s.Pool.QueryRow(ctx, `SELECT max(finished_at) FROM cve_sync_runs WHERE status='completed'`).Scan(&st.LastSync)
	return st, nil
}

// RecordCVESync writes an import run audit row and updates the feed state with
// the default exponential backoff.
func (s *Store) RecordCVESync(ctx context.Context, source string, imported int, err error) {
	_ = s.RecordCVESyncResult(ctx, source, imported, err, cve.DefaultSyncBackoff, cve.DefaultSyncMaxBackoff)
}

// RecordCVESyncResult records an append-only run and upserts current feed
// health. Success clears the failure streak and next attempt; failure increments
// the streak and schedules a retry using exponential backoff.
func (s *Store) RecordCVESyncResult(ctx context.Context, source string, imported int, runErr error, base, maxBackoff time.Duration) error {
	status, msg := "completed", ""
	if runErr != nil {
		status, msg = "failed", runErr.Error()
	}
	if _, err := s.Pool.Exec(ctx, `
		INSERT INTO cve_sync_runs(source, finished_at, status, imported, error)
		VALUES ($1,now(),$2,$3,$4)`, source, status, imported, msg); err != nil {
		return err
	}
	now := time.Now().UTC()
	if runErr == nil {
		_, err := s.Pool.Exec(ctx, `
			INSERT INTO cve_sync_state
				(source, last_attempt_at, last_success_at, next_attempt_at, last_error, consecutive_failures, imported_total, updated_at)
			VALUES ($1,$2,$2,NULL,'',0,$3,$2)
			ON CONFLICT (source) DO UPDATE SET
				last_attempt_at=EXCLUDED.last_attempt_at,
				last_success_at=EXCLUDED.last_success_at,
				next_attempt_at=NULL,
				last_error='',
				consecutive_failures=0,
				imported_total=cve_sync_state.imported_total + EXCLUDED.imported_total,
				updated_at=EXCLUDED.updated_at`, source, now, imported)
		return err
	}
	state, err := s.GetCVESyncState(ctx, source)
	if err != nil {
		return err
	}
	failures := 1
	if state != nil {
		failures = state.ConsecutiveFailures + 1
	}
	next := now.Add(cve.BackoffDelay(failures, base, maxBackoff))
	_, err = s.Pool.Exec(ctx, `
		INSERT INTO cve_sync_state
			(source, last_attempt_at, last_success_at, next_attempt_at, last_error, consecutive_failures, imported_total, updated_at)
		VALUES ($1,$2,NULL,$3,$4,$5,$6,$2)
		ON CONFLICT (source) DO UPDATE SET
			last_attempt_at=EXCLUDED.last_attempt_at,
			next_attempt_at=EXCLUDED.next_attempt_at,
			last_error=EXCLUDED.last_error,
			consecutive_failures=EXCLUDED.consecutive_failures,
			imported_total=cve_sync_state.imported_total + EXCLUDED.imported_total,
			updated_at=EXCLUDED.updated_at`,
		source, now, next, msg, failures, imported)
	return err
}

// CVESyncState is the current health of one CVE feed source.
type CVESyncState struct {
	Source              string     `json:"source"`
	LastAttemptAt       *time.Time `json:"last_attempt_at,omitempty"`
	LastSuccessAt       *time.Time `json:"last_success_at,omitempty"`
	NextAttemptAt       *time.Time `json:"next_attempt_at,omitempty"`
	LastError           string     `json:"last_error,omitempty"`
	ConsecutiveFailures int        `json:"consecutive_failures"`
	ImportedTotal       int64      `json:"imported_total"`
	UpdatedAt           time.Time  `json:"updated_at"`
}

// GetCVESyncState returns one feed's health or nil when it has never run.
func (s *Store) GetCVESyncState(ctx context.Context, source string) (*CVESyncState, error) {
	var st CVESyncState
	var lastAttempt, lastSuccess, nextAttempt pgtype.Timestamptz
	err := s.Pool.QueryRow(ctx, `
		SELECT source, last_attempt_at, last_success_at, next_attempt_at, last_error,
		       consecutive_failures, imported_total, updated_at
		FROM cve_sync_state WHERE source=$1`, source).
		Scan(&st.Source, &lastAttempt, &lastSuccess, &nextAttempt, &st.LastError,
			&st.ConsecutiveFailures, &st.ImportedTotal, &st.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if lastAttempt.Valid {
		t := lastAttempt.Time.UTC()
		st.LastAttemptAt = &t
	}
	if lastSuccess.Valid {
		t := lastSuccess.Time.UTC()
		st.LastSuccessAt = &t
	}
	if nextAttempt.Valid {
		t := nextAttempt.Time.UTC()
		st.NextAttemptAt = &t
	}
	return &st, nil
}

// CVESyncStates returns every feed's current health, ordered by source.
func (s *Store) CVESyncStates(ctx context.Context) ([]CVESyncState, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT source, last_attempt_at, last_success_at, next_attempt_at, last_error,
		       consecutive_failures, imported_total, updated_at
		FROM cve_sync_state ORDER BY source`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CVESyncState{}
	for rows.Next() {
		var st CVESyncState
		var lastAttempt, lastSuccess, nextAttempt pgtype.Timestamptz
		if err := rows.Scan(&st.Source, &lastAttempt, &lastSuccess, &nextAttempt, &st.LastError,
			&st.ConsecutiveFailures, &st.ImportedTotal, &st.UpdatedAt); err != nil {
			return nil, err
		}
		if lastAttempt.Valid {
			t := lastAttempt.Time.UTC()
			st.LastAttemptAt = &t
		}
		if lastSuccess.Valid {
			t := lastSuccess.Time.UTC()
			st.LastSuccessAt = &t
		}
		if nextAttempt.Valid {
			t := nextAttempt.Time.UTC()
			st.NextAttemptAt = &t
		}
		out = append(out, st)
	}
	return out, rows.Err()
}

// LoadBackfillCheckpoint implements cve.BackfillStore.
func (s *Store) LoadBackfillCheckpoint(ctx context.Context, name string) (*cve.BackfillCheckpoint, error) {
	var cp cve.BackfillCheckpoint
	var completed pgtype.Timestamptz
	err := s.Pool.QueryRow(ctx, `
		SELECT name, range_start, range_end, cursor, chunk_days, status, imported,
		       chunks_done, chunks_total, last_error, started_at, updated_at, completed_at
		FROM cve_backfill_checkpoints WHERE name=$1`, name).
		Scan(&cp.Name, &cp.RangeStart, &cp.RangeEnd, &cp.Cursor, &cp.ChunkDays, &cp.Status,
			&cp.Imported, &cp.ChunksDone, &cp.ChunksTotal, &cp.LastError, &cp.StartedAt,
			&cp.UpdatedAt, &completed)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, cve.ErrBackfillCheckpointNotFound
	}
	if err != nil {
		return nil, err
	}
	cp.RangeStart = cp.RangeStart.UTC()
	cp.RangeEnd = cp.RangeEnd.UTC()
	cp.Cursor = cp.Cursor.UTC()
	cp.StartedAt = cp.StartedAt.UTC()
	cp.UpdatedAt = cp.UpdatedAt.UTC()
	if completed.Valid {
		t := completed.Time.UTC()
		cp.CompletedAt = &t
	}
	return &cp, nil
}

// SaveBackfillCheckpoint implements cve.BackfillStore.
func (s *Store) SaveBackfillCheckpoint(ctx context.Context, cp *cve.BackfillCheckpoint) error {
	if cp == nil {
		return errors.New("nil backfill checkpoint")
	}
	_, err := s.Pool.Exec(ctx, `
		INSERT INTO cve_backfill_checkpoints
			(name, range_start, range_end, cursor, chunk_days, status, imported,
			 chunks_done, chunks_total, last_error, started_at, updated_at, completed_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
		ON CONFLICT (name) DO UPDATE SET
			range_start=EXCLUDED.range_start,
			range_end=EXCLUDED.range_end,
			cursor=EXCLUDED.cursor,
			chunk_days=EXCLUDED.chunk_days,
			status=EXCLUDED.status,
			imported=EXCLUDED.imported,
			chunks_done=EXCLUDED.chunks_done,
			chunks_total=EXCLUDED.chunks_total,
			last_error=EXCLUDED.last_error,
			started_at=EXCLUDED.started_at,
			updated_at=EXCLUDED.updated_at,
			completed_at=EXCLUDED.completed_at`,
		cp.Name, cp.RangeStart, cp.RangeEnd, cp.Cursor, cp.ChunkDays, cp.Status, cp.Imported,
		cp.ChunksDone, cp.ChunksTotal, cp.LastError, cp.StartedAt, cp.UpdatedAt, cp.CompletedAt)
	return err
}

// ListBackfillCheckpoints returns recent resumable backfills.
func (s *Store) ListBackfillCheckpoints(ctx context.Context, limit int) ([]cve.BackfillCheckpoint, error) {
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	rows, err := s.Pool.Query(ctx, `
		SELECT name, range_start, range_end, cursor, chunk_days, status, imported,
		       chunks_done, chunks_total, last_error, started_at, updated_at, completed_at
		FROM cve_backfill_checkpoints ORDER BY updated_at DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []cve.BackfillCheckpoint{}
	for rows.Next() {
		var cp cve.BackfillCheckpoint
		var completed pgtype.Timestamptz
		if err := rows.Scan(&cp.Name, &cp.RangeStart, &cp.RangeEnd, &cp.Cursor, &cp.ChunkDays,
			&cp.Status, &cp.Imported, &cp.ChunksDone, &cp.ChunksTotal, &cp.LastError,
			&cp.StartedAt, &cp.UpdatedAt, &completed); err != nil {
			return nil, err
		}
		cp.RangeStart = cp.RangeStart.UTC()
		cp.RangeEnd = cp.RangeEnd.UTC()
		cp.Cursor = cp.Cursor.UTC()
		cp.StartedAt = cp.StartedAt.UTC()
		cp.UpdatedAt = cp.UpdatedAt.UTC()
		if completed.Valid {
			t := completed.Time.UTC()
			cp.CompletedAt = &t
		}
		out = append(out, cp)
	}
	return out, rows.Err()
}
