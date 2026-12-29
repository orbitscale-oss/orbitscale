package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/orbitscale-oss/orbitscale/internal/intel"
)

var zeroOrgUUID = "00000000-0000-0000-0000-000000000000"

// EnsureIntelSources inserts built-in source definitions without overwriting
// runtime state or operator edits.
func (s *Store) EnsureIntelSources(ctx context.Context, defs []intel.SourceDef) error {
	for _, def := range defs {
		if strings.TrimSpace(def.ID) == "" {
			continue
		}
		if def.MinIntervalSeconds <= 0 {
			def.MinIntervalSeconds = 900
		}
		category := strings.TrimSpace(def.Category)
		if category == "" {
			category = "general"
		}
		_, err := s.Pool.Exec(ctx, `
			INSERT INTO intel_sources (id, name, kind, category, url, homepage, description, license, enabled, min_interval_seconds)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
			ON CONFLICT (id) DO UPDATE SET
				category = CASE WHEN intel_sources.category = '' OR intel_sources.category = 'general' THEN EXCLUDED.category ELSE intel_sources.category END`,
			def.ID, def.Name, def.Kind, category, def.URL, def.Homepage, def.Description, def.License,
			def.Enabled, def.MinIntervalSeconds)
		if err != nil {
			return fmt.Errorf("ensure intel source %s: %w", def.ID, err)
		}
	}
	return nil
}

// CreateIntelSource registers another public feed. Built-in source ids cannot
// be replaced through this path.
func (s *Store) CreateIntelSource(ctx context.Context, def intel.SourceDef) (intel.SourceState, error) {
	if err := intel.ValidateSource(def); err != nil {
		return intel.SourceState{}, err
	}
	if def.MinIntervalSeconds <= 0 {
		def.MinIntervalSeconds = 900
	}
	category := strings.TrimSpace(def.Category)
	if category == "" {
		category = "custom"
	}
	_, err := s.Pool.Exec(ctx, `
		INSERT INTO intel_sources (id, name, kind, category, url, homepage, description, license, enabled, min_interval_seconds)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
		def.ID, def.Name, def.Kind, category, def.URL, def.Homepage, def.Description, def.License,
		def.Enabled, def.MinIntervalSeconds)
	if err != nil {
		return intel.SourceState{}, err
	}
	return s.GetSource(ctx, def.ID)
}

// SetIntelSourceEnabled flips one registry entry. Used when an operator
// supplies an authorized Packet Storm API secret at startup.
func (s *Store) SetIntelSourceEnabled(ctx context.Context, id string, enabled bool) error {
	_, err := s.Pool.Exec(ctx, `UPDATE intel_sources SET enabled=$2, updated_at=now() WHERE id=$1`, id, enabled)
	return err
}

const intelSourceColumns = `
	s.id, s.name, s.kind, s.category, s.url, s.homepage, s.description, s.license, s.enabled,
	s.min_interval_seconds, s.etag, s.last_modified, s.cursor, s.last_sync_at,
	s.last_success_at, s.last_error, s.consecutive_failures, s.next_sync_at,
	(SELECT count(*) FROM intel_items i WHERE i.source=s.id AND i.merged_into IS NULL)`

// ListIntelSources returns every registered source with health and item count.
func (s *Store) ListSources(ctx context.Context) ([]intel.SourceState, error) {
	rows, err := s.Pool.Query(ctx, `SELECT `+intelSourceColumns+` FROM intel_sources s ORDER BY s.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []intel.SourceState
	for rows.Next() {
		source, err := scanIntelSource(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, source)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return out, nil
	}
	runs, err := s.ListIntelSyncRuns(ctx, "", len(out)*2)
	if err == nil {
		bySource := map[string]intel.SyncRun{}
		for _, run := range runs {
			if _, ok := bySource[run.Source]; !ok {
				r := run
				bySource[run.Source] = r
			}
		}
		for i := range out {
			if run, ok := bySource[out[i].ID]; ok {
				r := run
				out[i].LastRun = &r
			}
		}
	}
	return out, nil
}

// GetIntelSource returns one source definition and its health.
func (s *Store) GetSource(ctx context.Context, id string) (intel.SourceState, error) {
	row := s.Pool.QueryRow(ctx, `SELECT `+intelSourceColumns+` FROM intel_sources s WHERE s.id=$1`, id)
	return scanIntelSource(row)
}

type intelScanner interface {
	Scan(dest ...any) error
}

func scanIntelSource(row intelScanner) (intel.SourceState, error) {
	var source intel.SourceState
	var cursor []byte
	err := row.Scan(&source.ID, &source.Name, &source.Kind, &source.Category, &source.URL, &source.Homepage,
		&source.Description, &source.License, &source.Enabled, &source.MinIntervalSeconds,
		&source.ETag, &source.LastModified, &cursor, &source.LastSyncAt, &source.LastSuccessAt,
		&source.LastError, &source.ConsecutiveFailures, &source.NextSyncAt, &source.ItemCount)
	if err != nil {
		return source, err
	}
	if len(cursor) > 0 {
		_ = json.Unmarshal(cursor, &source.Cursor)
	}
	return source, nil
}

// RecordSourceFetch stores conditional-request state and the next due time.
func (s *Store) RecordSourceFetch(ctx context.Context, id, etag, lastModified string, cursor map[string]string, next time.Time) error {
	if cursor == nil {
		cursor = map[string]string{}
	}
	payload, _ := json.Marshal(cursor)
	_, err := s.Pool.Exec(ctx, `
		UPDATE intel_sources SET etag=$2, last_modified=$3, cursor=$4,
			last_sync_at=now(), next_sync_at=$5, updated_at=now()
		WHERE id=$1`, id, etag, lastModified, payload, next)
	return err
}

// RecordSourceSuccess clears failure state.
func (s *Store) RecordSourceSuccess(ctx context.Context, id string, at time.Time) error {
	_, err := s.Pool.Exec(ctx, `
		UPDATE intel_sources SET last_success_at=$2, last_error='', consecutive_failures=0,
			updated_at=now() WHERE id=$1`, id, at)
	return err
}

// RecordSourceFailure records an isolated source failure and its backoff.
func (s *Store) RecordSourceFailure(ctx context.Context, id, message string, failures int, next time.Time) error {
	_, err := s.Pool.Exec(ctx, `
		UPDATE intel_sources SET last_error=$2, consecutive_failures=$3,
			last_sync_at=now(), next_sync_at=$4, updated_at=now() WHERE id=$1`,
		id, message, failures, next)
	return err
}

// StartIntelSyncRun opens an audit row and returns its id.
func (s *Store) StartSyncRun(ctx context.Context, source, mode string) (int64, error) {
	var id int64
	err := s.Pool.QueryRow(ctx, `
		INSERT INTO intel_sync_runs (source, mode, status) VALUES ($1,$2,'running')
		RETURNING id`, source, mode).Scan(&id)
	return id, err
}

// FinishIntelSyncRun closes an audit row.
func (s *Store) FinishSyncRun(ctx context.Context, runID int64, res intel.SyncResult) error {
	_, err := s.Pool.Exec(ctx, `
		UPDATE intel_sync_runs SET status=$2, finished_at=now(), fetched=$3, imported=$4,
			updated=$5, deduped=$6, not_modified=$7, error=$8 WHERE id=$1`,
		runID, res.Status, res.Fetched, res.Imported, res.Updated, res.Deduped, res.NotModified, res.Error)
	return err
}

// ListIntelSyncRuns returns recent sync runs, newest first.
func (s *Store) ListIntelSyncRuns(ctx context.Context, source string, limit int) ([]intel.SyncRun, error) {
	if limit <= 0 {
		limit = 50
	}
	if limit > 500 {
		limit = 500
	}
	rows, err := s.Pool.Query(ctx, `
		SELECT id, source, mode, status, started_at, finished_at, fetched, imported,
			updated, deduped, not_modified, error
		FROM intel_sync_runs
		WHERE ($1='' OR source=$1)
		ORDER BY started_at DESC, id DESC LIMIT $2`, source, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []intel.SyncRun
	for rows.Next() {
		var run intel.SyncRun
		if err := rows.Scan(&run.ID, &run.Source, &run.Mode, &run.Status, &run.StartedAt,
			&run.FinishedAt, &run.Fetched, &run.Imported, &run.Updated, &run.Deduped,
			&run.NotModified, &run.Error); err != nil {
			return nil, err
		}
		out = append(out, run)
	}
	return out, rows.Err()
}

// UpsertIntelItems deduplicates by source identity and merges cross-source
// items that reference the same CVE. Existing rows are updated in place; the
// original publication is never overwritten by a later source.
func (s *Store) UpsertIntelItems(ctx context.Context, items []intel.Item) (intel.UpsertResult, error) {
	var result intel.UpsertResult
	if len(items) == 0 {
		return result, nil
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return result, err
	}
	defer tx.Rollback(ctx)
	seen := map[string]bool{}
	for _, raw := range items {
		item := intel.Normalize(raw)
		if item.Source == "" || item.URL == "" {
			continue
		}
		key := intelKey(item)
		if seen[key] {
			result.Deduped++
			continue
		}
		seen[key] = true
		org := strings.TrimSpace(item.OrgID)
		var orgValue any
		if org != "" {
			orgValue = org
		}
		var pub, mod any
		if item.Published != nil {
			pub = *item.Published
		}
		if item.Modified != nil {
			mod = *item.Modified
		}
		refs, _ := json.Marshal(item.Refs)
		rawJSON := item.Raw
		if len(rawJSON) == 0 || !json.Valid(rawJSON) {
			rawJSON = json.RawMessage(`{}`)
		}
		cves := item.CVEIDs
		if cves == nil {
			cves = []string{}
		}
		tags := item.Tags
		if tags == nil {
			tags = []string{}
		}

		var existingID string
		err := tx.QueryRow(ctx, `
			SELECT id FROM intel_items
			WHERE coalesce(org_id, $1::uuid)=coalesce($2::uuid, $1::uuid)
			  AND source=$3
			  AND (($4 <> '' AND source_id=$4) OR url=$5)
			ORDER BY first_seen ASC LIMIT 1`,
			zeroOrgUUID, orgValue, item.Source, item.SourceID, item.URL).Scan(&existingID)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return result, err
		}
		if existingID != "" {
			_, err = tx.Exec(ctx, `
				UPDATE intel_items SET
					title=CASE WHEN $2<>'' THEN $2 ELSE title END,
					summary=CASE WHEN $3<>'' THEN $3 ELSE summary END,
					published=CASE
						WHEN $4::timestamptz IS NULL THEN published
						WHEN published IS NULL THEN $4
						WHEN published > now() + interval '1 day' THEN $4
						WHEN extract(hour FROM published AT TIME ZONE 'UTC') = 0
						 AND extract(minute FROM published AT TIME ZONE 'UTC') = 0
						 AND extract(second FROM published AT TIME ZONE 'UTC') = 0
						 AND (extract(hour FROM $4 AT TIME ZONE 'UTC') <> 0
						   OR extract(minute FROM $4 AT TIME ZONE 'UTC') <> 0
						   OR extract(second FROM $4 AT TIME ZONE 'UTC') <> 0)
						THEN $4
						ELSE published
					END,
					modified=COALESCE($5,modified),
					cve_ids=COALESCE((SELECT array_agg(DISTINCT x ORDER BY x) FROM unnest(cve_ids || $6::text[]) x), '{}'::text[]),
					severity=CASE WHEN $7<>'' THEN $7 ELSE severity END,
					cvss=CASE WHEN $8>0 THEN $8 ELSE cvss END,
					exploit_available=exploit_available OR $9,
					tags=COALESCE((SELECT array_agg(DISTINCT x ORDER BY x) FROM unnest(tags || $10::text[]) x), '{}'::text[]),
					author=CASE WHEN $11<>'' THEN $11 ELSE author END,
					refs=$12,
					raw=$13,
					content_hash=$14,
					last_seen=now(), updated_at=now()
				WHERE id=$1`,
				existingID, item.Title, item.Summary, pub, mod, cves, item.Severity,
				item.CVSS, item.ExploitAvailable, tags, item.Author, string(refs),
				string(rawJSON), item.ContentHash)
			if err != nil {
				return result, fmt.Errorf("update intel item: %w", err)
			}
			if err := linkIntelCVEs(ctx, tx, existingID, cves); err != nil {
				return result, err
			}
			result.Updated++
			continue
		}

		var newID string
		err = tx.QueryRow(ctx, `
			INSERT INTO intel_items (org_id, source, source_id, url, title, summary, published,
				modified, cve_ids, severity, cvss, exploit_available, tags, author, refs, raw, content_hash)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)
			ON CONFLICT DO NOTHING
			RETURNING id`,
			orgValue, item.Source, item.SourceID, item.URL, item.Title, item.Summary,
			pub, mod, cves, item.Severity, item.CVSS, item.ExploitAvailable, tags,
			item.Author, string(refs), string(rawJSON), item.ContentHash).Scan(&newID)
		if errors.Is(err, pgx.ErrNoRows) {
			// Another writer won the identity race; treat it as an update next
			// pass rather than failing the whole batch.
			result.Deduped++
			continue
		}
		if err != nil {
			return result, fmt.Errorf("insert intel item: %w", err)
		}
		if err := linkIntelCVEs(ctx, tx, newID, cves); err != nil {
			return result, err
		}
		if len(cves) > 0 {
			var canonical string
			err = tx.QueryRow(ctx, `
				SELECT id FROM intel_items
				WHERE id<>$1
				  AND merged_into IS NULL
				  AND coalesce(org_id, $2::uuid)=coalesce($3::uuid, $2::uuid)
				  AND source<>$4
				  AND cve_ids && $5::text[]
				ORDER BY published ASC NULLS LAST, first_seen ASC
				LIMIT 1`, newID, zeroOrgUUID, orgValue, item.Source, cves).Scan(&canonical)
			if err == nil && canonical != "" {
				if _, err := tx.Exec(ctx, `UPDATE intel_items SET merged_into=$2, updated_at=now() WHERE id=$1`, newID, canonical); err != nil {
					return result, err
				}
				if _, err := tx.Exec(ctx, `UPDATE intel_items SET exploit_available=exploit_available OR $2,
					severity=CASE WHEN severity='' THEN $3 ELSE severity END,
					cvss=GREATEST(cvss,$4), updated_at=now() WHERE id=$1`,
					canonical, item.ExploitAvailable, item.Severity, item.CVSS); err != nil {
					return result, err
				}
				result.Deduped++
			} else if !errors.Is(err, pgx.ErrNoRows) {
				return result, err
			}
		}
		result.Imported++
	}
	if err := tx.Commit(ctx); err != nil {
		return result, err
	}
	return result, nil
}

func intelKey(item intel.Item) string {
	if item.SourceID != "" {
		return item.OrgID + "\x00" + item.Source + "\x00" + item.SourceID
	}
	return item.OrgID + "\x00" + item.Source + "\x00" + item.URL
}

func linkIntelCVEs(ctx context.Context, tx pgx.Tx, itemID string, cves []string) error {
	if len(cves) == 0 {
		return nil
	}
	_, err := tx.Exec(ctx, `
		INSERT INTO intel_item_cves (item_id, cve_id)
		SELECT $1, unnest($2::text[])
		ON CONFLICT DO NOTHING`, itemID, cves)
	return err
}

// ListIntel returns a visibility-filtered feed page. An empty orgID returns
// global items only; an org context returns global plus that org's private
// items.
func (s *Store) ListIntel(ctx context.Context, orgID string, filters intel.Filters) ([]intel.Item, int64, error) {
	limit := filters.Limit
	if limit <= 0 {
		limit = 50
	}
	if limit > 500 {
		limit = 500
	}
	offset := filters.Offset
	if offset < 0 {
		offset = 0
	}
	sources := filters.Sources
	if sources == nil {
		sources = []string{}
	}
	where, args := intelWhere(orgID, filters, sources)
	var total int64
	if err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM intel_items i WHERE `+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	args = append(args, limit, offset)
	query := `SELECT ` + intelItemColumns + ` FROM intel_items i WHERE ` + where +
		` ORDER BY i.published DESC NULLS LAST, i.first_seen DESC, i.id DESC LIMIT $` +
		fmt.Sprint(len(args)-1) + ` OFFSET $` + fmt.Sprint(len(args))
	rows, err := s.Pool.Query(ctx, query, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	items, err := scanIntelItems(rows)
	if err != nil {
		return nil, 0, err
	}
	return items, total, nil
}

func intelWhere(orgID string, filters intel.Filters, sources []string) (string, []any) {
	args := []any{}
	add := func(value any) string {
		args = append(args, value)
		return fmt.Sprintf("$%d", len(args))
	}
	orgArg := add(nullableOrg(orgID))
	where := `(i.org_id IS NULL OR ($` + fmt.Sprint(len(args)) + `::uuid IS NOT NULL AND i.org_id=$` + fmt.Sprint(len(args)) + `::uuid))`
	if !filters.IncludeMerged {
		// The default feed is one row per cross-source cluster. When an
		// operator narrows by source, show that source's own row even if it
		// was merged into an older canonical item.
		if len(sources) == 0 {
			where += ` AND i.merged_into IS NULL`
		}
	}
	srcArg := add(sources)
	where += ` AND (cardinality(` + srcArg + `::text[])=0 OR i.source=ANY(` + srcArg + `::text[]))`
	if filters.CVE != "" {
		cveArg := add(strings.ToUpper(strings.TrimSpace(filters.CVE)))
		where += ` AND (` + cveArg + `::text = ANY(i.cve_ids) OR EXISTS (
			SELECT 1 FROM intel_item_cves c WHERE c.item_id=i.id AND c.cve_id=` + cveArg + `::text))`
	}
	if filters.Exploit != nil {
		where += ` AND i.exploit_available=` + add(*filters.Exploit)
	}
	if filters.Severity != "" {
		where += ` AND i.severity=` + add(strings.ToLower(strings.TrimSpace(filters.Severity)))
	}
	if filters.Since != nil {
		where += ` AND COALESCE(i.published, i.first_seen) >= ` + add(*filters.Since)
	}
	if q := strings.TrimSpace(filters.Query); q != "" {
		arg := add(q)
		where += ` AND (i.search_tsv @@ plainto_tsquery('simple', ` + arg + `) OR i.title ILIKE '%' || ` + arg + ` || '%' OR i.summary ILIKE '%' || ` + arg + ` || '%')`
	}
	_ = orgArg
	return where, args
}

const intelItemColumns = `
	i.id, coalesce(i.org_id::text,''), i.source, i.source_id, i.url, i.title, i.summary,
	i.published, i.modified, i.cve_ids, i.severity, i.cvss, i.exploit_available,
	i.tags, i.author, i.refs, i.content_hash, coalesce(i.merged_into::text,''),
	i.first_seen, i.last_seen`

func scanIntelItems(rows pgx.Rows) ([]intel.Item, error) {
	var out []intel.Item
	for rows.Next() {
		item, err := scanIntelItem(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func scanIntelItem(row intelScanner) (intel.Item, error) {
	var item intel.Item
	var refs []byte
	err := row.Scan(&item.ID, &item.OrgID, &item.Source, &item.SourceID, &item.URL,
		&item.Title, &item.Summary, &item.Published, &item.Modified, &item.CVEIDs,
		&item.Severity, &item.CVSS, &item.ExploitAvailable, &item.Tags, &item.Author,
		&refs, &item.ContentHash, &item.MergedInto, &item.FirstSeen, &item.LastSeen)
	if err != nil {
		return item, err
	}
	if len(refs) > 0 {
		_ = json.Unmarshal(refs, &item.Refs)
	}
	if item.Refs == nil {
		item.Refs = []intel.Reference{}
	}
	if item.CVEIDs == nil {
		item.CVEIDs = []string{}
	}
	if item.Tags == nil {
		item.Tags = []string{}
	}
	return item, nil
}

// GetIntelItem returns one visible item plus its cross-source duplicates and
// any CVEs already present in the catalog.
func (s *Store) GetIntelItem(ctx context.Context, orgID, id string) (intel.Item, error) {
	where := `i.id=$1 AND (i.org_id IS NULL OR ($2::uuid IS NOT NULL AND i.org_id=$2::uuid))`
	row := s.Pool.QueryRow(ctx, `SELECT `+intelItemColumns+` FROM intel_items i WHERE `+where,
		id, nullableOrg(orgID))
	item, err := scanIntelItem(row)
	if err != nil {
		return item, err
	}
	rows, err := s.Pool.Query(ctx, `SELECT `+intelItemColumns+` FROM intel_items i
		WHERE i.merged_into=$1 AND (i.org_id IS NULL OR ($2::uuid IS NOT NULL AND i.org_id=$2::uuid))
		ORDER BY i.published DESC NULLS LAST, i.first_seen DESC`, id, nullableOrg(orgID))
	if err != nil {
		return item, err
	}
	related, err := scanIntelItems(rows)
	rows.Close()
	if err != nil {
		return item, err
	}
	item.Related = related
	if len(item.CVEIDs) > 0 {
		rows, err := s.Pool.Query(ctx, `SELECT id FROM cves WHERE id = ANY($1::text[]) ORDER BY id`, item.CVEIDs)
		if err == nil {
			for rows.Next() {
				var cveID string
				if rows.Scan(&cveID) == nil {
					item.CatalogCVEs = append(item.CatalogCVEs, cveID)
				}
			}
			rows.Close()
		}
	}
	item.Resolved = len(item.CatalogCVEs) > 0
	return item, nil
}

func nullableOrg(orgID string) any {
	if strings.TrimSpace(orgID) == "" {
		return nil
	}
	return orgID
}

// IntelStats computes global + org-visible feed counters.
func (s *Store) IntelStats(ctx context.Context, orgID string) (intel.Stats, error) {
	var stats intel.Stats
	where := `i.merged_into IS NULL AND (i.org_id IS NULL OR ($1::uuid IS NOT NULL AND i.org_id=$1::uuid))`
	err := s.Pool.QueryRow(ctx, `
		SELECT count(*),
			count(*) FILTER (WHERE exploit_available),
			count(*) FILTER (WHERE severity='critical'),
			count(*) FILTER (WHERE severity='high'),
			count(*) FILTER (WHERE severity='medium'),
			count(*) FILTER (WHERE severity='low'),
			count(*) FILTER (WHERE cardinality(cve_ids)>0),
			count(*) FILTER (WHERE COALESCE(published, first_seen) >= now()-interval '24 hours'),
			count(*) FILTER (WHERE COALESCE(published, first_seen) >= now()-interval '7 days')
		FROM intel_items i WHERE `+where, nullableOrg(orgID)).Scan(
		&stats.Total, &stats.Exploit, &stats.Critical, &stats.High, &stats.Medium,
		&stats.Low, &stats.WithCVE, &stats.Last24h, &stats.Last7d)
	if err != nil {
		return stats, err
	}
	if err := s.Pool.QueryRow(ctx, `
		SELECT count(*), count(*) FILTER (WHERE NOT enabled),
			count(*) FILTER (WHERE consecutive_failures>0),
			max(last_sync_at), max(last_success_at)
		FROM intel_sources`).Scan(&stats.Sources, &stats.DisabledSources,
		&stats.FailingSources, &stats.LastSyncAt, &stats.LastSuccessAt); err != nil {
		return stats, err
	}
	_ = s.Pool.QueryRow(ctx, `SELECT count(*) FROM intel_sync_runs`).Scan(&stats.SyncRuns)

	rows, err := s.Pool.Query(ctx, `SELECT source, count(*) FROM intel_items i WHERE `+where+
		` GROUP BY source ORDER BY count(*) DESC, source`, nullableOrg(orgID))
	if err != nil {
		return stats, err
	}
	for rows.Next() {
		var c intel.Count
		if err := rows.Scan(&c.Value, &c.Count); err != nil {
			rows.Close()
			return stats, err
		}
		stats.BySource = append(stats.BySource, c)
	}
	rows.Close()
	rows, err = s.Pool.Query(ctx, `SELECT severity, count(*) FROM intel_items i WHERE `+where+
		` AND severity<>'' GROUP BY severity ORDER BY count(*) DESC`, nullableOrg(orgID))
	if err != nil {
		return stats, err
	}
	for rows.Next() {
		var c intel.Count
		if err := rows.Scan(&c.Value, &c.Count); err != nil {
			rows.Close()
			return stats, err
		}
		stats.BySeverity = append(stats.BySeverity, c)
	}
	rows.Close()
	if stats.BySource == nil {
		stats.BySource = []intel.Count{}
	}
	if stats.BySeverity == nil {
		stats.BySeverity = []intel.Count{}
	}
	return stats, nil
}
