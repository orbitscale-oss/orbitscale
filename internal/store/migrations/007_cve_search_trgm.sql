CREATE INDEX IF NOT EXISTS cves_search_text_trgm ON cves USING gin (search_text gin_trgm_ops);
