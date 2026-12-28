-- Wave 6: discovery cache.
--
-- CT, DNS, HTTP-surface and origin observations are expensive and shared
-- between the scheduler, manual re-runs and the graph rebuild. The cache is
-- tenant-scoped (tenant='' is the global/CLI scope), keyed by a normalized
-- observation identity, and expires on a TTL. Values are opaque JSON so the
-- discovery packages stay independent of the storage layer.
--
-- This table deliberately has no foreign keys: a cache entry may outlive a
-- deleted checkup, and the standalone CLI can write a global entry without an
-- org. Uniqueness is enforced with the text tenant column because Postgres
-- unique indexes treat NULLs as distinct.

CREATE TABLE IF NOT EXISTS discovery_cache (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id      uuid,
    tenant      text NOT NULL DEFAULT '',
    scope_id    uuid,
    checkup_id  uuid,
    domain      text NOT NULL,
    kind        text NOT NULL,
    cache_key   text NOT NULL,
    source      text NOT NULL DEFAULT '',
    value       jsonb NOT NULL DEFAULT '{}',
    hits        bigint NOT NULL DEFAULT 0,
    expires_at  timestamptz NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT discovery_cache_identity UNIQUE (tenant, domain, kind, cache_key)
);

CREATE INDEX IF NOT EXISTS discovery_cache_expiry_idx
    ON discovery_cache (expires_at);
CREATE INDEX IF NOT EXISTS discovery_cache_org_domain_idx
    ON discovery_cache (org_id, domain, kind, expires_at DESC);
CREATE INDEX IF NOT EXISTS discovery_cache_kind_expiry_idx
    ON discovery_cache (kind, expires_at DESC);
CREATE INDEX IF NOT EXISTS discovery_cache_checkup_idx
    ON discovery_cache (checkup_id)
    WHERE checkup_id IS NOT NULL;

COMMENT ON TABLE discovery_cache IS
    'TTL cache for CT, DNS, HTTP-surface and origin discovery observations.';
COMMENT ON COLUMN discovery_cache.tenant IS
    'Org id as text, or empty string for the global/CLI cache scope.';
COMMENT ON COLUMN discovery_cache.kind IS
    'ct, dns, surface, origin, asn or history.';
