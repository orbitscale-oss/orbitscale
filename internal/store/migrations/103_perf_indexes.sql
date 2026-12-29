-- Covering order indexes for default and recent CVE catalog listings and
-- UTC published-year filtering/faceting.
CREATE INDEX IF NOT EXISTS cves_default_order_idx
    ON cves (kev DESC, cvss_score DESC, published DESC NULLS LAST, id);

CREATE INDEX IF NOT EXISTS cves_recent_order_idx
    ON cves (modified DESC NULLS LAST, published DESC NULLS LAST, id);

CREATE INDEX IF NOT EXISTS cves_published_year_idx
    ON cves (((extract(year FROM published AT TIME ZONE 'UTC'))::integer))
    WHERE published IS NOT NULL;
