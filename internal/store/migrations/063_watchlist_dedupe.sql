-- Cross-source dedupe: one watchlist match per CVE, or per advisory when no CVE is known.
ALTER TABLE watchlist_matches ADD COLUMN IF NOT EXISTS match_key text;
UPDATE watchlist_matches
SET match_key = COALESCE(NULLIF(cve_id, ''), source || ':' || external_id)
WHERE match_key IS NULL OR match_key = '';
ALTER TABLE watchlist_matches ALTER COLUMN match_key SET NOT NULL;
ALTER TABLE watchlist_matches DROP CONSTRAINT IF EXISTS watchlist_matches_watchlist_id_source_external_id_key;
CREATE UNIQUE INDEX IF NOT EXISTS watchlist_matches_watchlist_key_idx
    ON watchlist_matches (watchlist_id, match_key);
