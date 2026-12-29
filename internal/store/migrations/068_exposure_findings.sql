-- Canonical exposure findings converge campaign, checkup, and framework
-- observations of the same exposure while source rows retain their native
-- provenance and lifecycle.

CREATE TABLE IF NOT EXISTS exposure_findings (
    id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id            uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    scope_id          uuid REFERENCES scopes(id) ON DELETE SET NULL,
    fingerprint       text NOT NULL,
    title             text NOT NULL DEFAULT '',
    summary           text NOT NULL DEFAULT '',
    severity          text NOT NULL DEFAULT 'info',
    cvss              numeric(4,2) NOT NULL DEFAULT 0,
    cve_id            text NOT NULL DEFAULT '',
    cwe               text NOT NULL DEFAULT '',
    kind              text NOT NULL DEFAULT '',
    asset             text NOT NULL DEFAULT '',
    target            text NOT NULL DEFAULT '',
    url               text NOT NULL DEFAULT '',
    status            text NOT NULL DEFAULT 'open',
    validation_state  text NOT NULL DEFAULT 'candidate',
    confidence        integer NOT NULL DEFAULT 0,
    evidence          jsonb NOT NULL DEFAULT '{}'::jsonb,
    native            jsonb NOT NULL DEFAULT '{}'::jsonb,
    sources           jsonb NOT NULL DEFAULT '[]'::jsonb,
    first_seen        timestamptz NOT NULL DEFAULT now(),
    last_seen         timestamptz NOT NULL DEFAULT now(),
    created_at        timestamptz NOT NULL DEFAULT now(),
    updated_at        timestamptz NOT NULL DEFAULT now()
);

-- Keep the migration safe when an earlier deployment created a partial table.
ALTER TABLE exposure_findings ADD COLUMN IF NOT EXISTS org_id uuid;
ALTER TABLE exposure_findings ADD COLUMN IF NOT EXISTS scope_id uuid;
ALTER TABLE exposure_findings ADD COLUMN IF NOT EXISTS fingerprint text NOT NULL DEFAULT '';
ALTER TABLE exposure_findings ADD COLUMN IF NOT EXISTS title text NOT NULL DEFAULT '';
ALTER TABLE exposure_findings ADD COLUMN IF NOT EXISTS summary text NOT NULL DEFAULT '';
ALTER TABLE exposure_findings ADD COLUMN IF NOT EXISTS severity text NOT NULL DEFAULT 'info';
ALTER TABLE exposure_findings ADD COLUMN IF NOT EXISTS cvss numeric(4,2) NOT NULL DEFAULT 0;
ALTER TABLE exposure_findings ADD COLUMN IF NOT EXISTS cve_id text NOT NULL DEFAULT '';
ALTER TABLE exposure_findings ADD COLUMN IF NOT EXISTS cwe text NOT NULL DEFAULT '';
ALTER TABLE exposure_findings ADD COLUMN IF NOT EXISTS kind text NOT NULL DEFAULT '';
ALTER TABLE exposure_findings ADD COLUMN IF NOT EXISTS asset text NOT NULL DEFAULT '';
ALTER TABLE exposure_findings ADD COLUMN IF NOT EXISTS target text NOT NULL DEFAULT '';
ALTER TABLE exposure_findings ADD COLUMN IF NOT EXISTS url text NOT NULL DEFAULT '';
ALTER TABLE exposure_findings ADD COLUMN IF NOT EXISTS status text NOT NULL DEFAULT 'open';
ALTER TABLE exposure_findings ADD COLUMN IF NOT EXISTS validation_state text NOT NULL DEFAULT 'candidate';
ALTER TABLE exposure_findings ADD COLUMN IF NOT EXISTS confidence integer NOT NULL DEFAULT 0;
ALTER TABLE exposure_findings ADD COLUMN IF NOT EXISTS evidence jsonb NOT NULL DEFAULT '{}'::jsonb;
ALTER TABLE exposure_findings ADD COLUMN IF NOT EXISTS native jsonb NOT NULL DEFAULT '{}'::jsonb;
ALTER TABLE exposure_findings ADD COLUMN IF NOT EXISTS sources jsonb NOT NULL DEFAULT '[]'::jsonb;
ALTER TABLE exposure_findings ADD COLUMN IF NOT EXISTS first_seen timestamptz NOT NULL DEFAULT now();
ALTER TABLE exposure_findings ADD COLUMN IF NOT EXISTS last_seen timestamptz NOT NULL DEFAULT now();
ALTER TABLE exposure_findings ADD COLUMN IF NOT EXISTS created_at timestamptz NOT NULL DEFAULT now();
ALTER TABLE exposure_findings ADD COLUMN IF NOT EXISTS updated_at timestamptz NOT NULL DEFAULT now();

CREATE UNIQUE INDEX IF NOT EXISTS exposure_findings_org_fingerprint_uidx
    ON exposure_findings (org_id, fingerprint);
CREATE INDEX IF NOT EXISTS exposure_findings_org_last_seen_idx
    ON exposure_findings (org_id, last_seen DESC, id DESC);
CREATE INDEX IF NOT EXISTS exposure_findings_org_severity_idx
    ON exposure_findings (org_id, severity);
CREATE INDEX IF NOT EXISTS exposure_findings_org_status_idx
    ON exposure_findings (org_id, status);
CREATE INDEX IF NOT EXISTS exposure_findings_org_scope_idx
    ON exposure_findings (org_id, scope_id);

CREATE TABLE IF NOT EXISTS exposure_finding_events (
    id                   bigserial PRIMARY KEY,
    org_id               uuid NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    exposure_finding_id  uuid NOT NULL REFERENCES exposure_findings(id) ON DELETE CASCADE,
    kind                 text NOT NULL,
    "from"               text NOT NULL DEFAULT '',
    "to"                 text NOT NULL DEFAULT '',
    actor                text NOT NULL DEFAULT '',
    note                 text NOT NULL DEFAULT '',
    data                 jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at           timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS exposure_finding_events_finding_idx
    ON exposure_finding_events (exposure_finding_id, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS exposure_finding_events_org_idx
    ON exposure_finding_events (org_id, created_at DESC);

ALTER TABLE campaign_findings
    ADD COLUMN IF NOT EXISTS exposure_finding_id uuid;
ALTER TABLE checkup_findings
    ADD COLUMN IF NOT EXISTS exposure_finding_id uuid;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'campaign_findings_exposure_finding_id_fkey'
    ) THEN
        ALTER TABLE campaign_findings
            ADD CONSTRAINT campaign_findings_exposure_finding_id_fkey
            FOREIGN KEY (exposure_finding_id) REFERENCES exposure_findings(id)
            ON DELETE SET NULL;
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'checkup_findings_exposure_finding_id_fkey'
    ) THEN
        ALTER TABLE checkup_findings
            ADD CONSTRAINT checkup_findings_exposure_finding_id_fkey
            FOREIGN KEY (exposure_finding_id) REFERENCES exposure_findings(id)
            ON DELETE SET NULL;
    END IF;
END $$;

CREATE INDEX IF NOT EXISTS campaign_findings_exposure_idx
    ON campaign_findings (org_id, exposure_finding_id)
    WHERE exposure_finding_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS checkup_findings_exposure_idx
    ON checkup_findings (org_id, exposure_finding_id)
    WHERE exposure_finding_id IS NOT NULL;

-- The SQL fingerprint intentionally mirrors ExposureFindingFingerprint.
-- Canonical identity is target + kind + normalized title + CVE whenever any of
-- those identity fields exists. Only all-empty rows fall back to source+id.
DROP TABLE IF EXISTS pg_temp._canonical_campaign_map;
CREATE TEMP TABLE _canonical_campaign_map ON COMMIT DROP AS
SELECT
    cf.id,
    left(encode(digest(
        CASE
            WHEN trim(coalesce(nullif(cf.url, ''), nullif(cf.target, ''), '')) <> ''
              OR trim(cf.kind) <> ''
              OR trim(cf.title) <> ''
              OR trim(cf.cve_id) <> ''
            THEN
                convert_to(rtrim(lower(regexp_replace(
                    trim(coalesce(nullif(cf.url, ''), nullif(cf.target, ''), '')),
                    '\s+', ' ', 'g')), '/'), 'UTF8')
                || decode('00', 'hex')
                || convert_to(lower(trim(regexp_replace(cf.kind, '\s+', ' ', 'g'))), 'UTF8')
                || decode('00', 'hex')
                || convert_to(lower(trim(regexp_replace(cf.title, '\s+', ' ', 'g'))), 'UTF8')
                || decode('00', 'hex')
                || convert_to(upper(trim(cf.cve_id)), 'UTF8')
                || decode('00', 'hex')
            ELSE
                convert_to(lower(trim(cf.source)), 'UTF8')
                || decode('00', 'hex')
                || convert_to(trim(cf.source_finding_id), 'UTF8')
        END,
        'sha256'
    ), 'hex'), 32)::text AS fingerprint
FROM campaign_findings cf;

CREATE INDEX ON _canonical_campaign_map (id);

WITH mapped AS (
    SELECT cf.*, m.fingerprint AS canonical_fingerprint
    FROM campaign_findings cf
    JOIN _canonical_campaign_map m ON m.id = cf.id
),
expanded AS (
    SELECT mapped.*, ev.key AS evidence_key, ev.value AS evidence_value
    FROM mapped
    LEFT JOIN LATERAL jsonb_each(
        CASE WHEN jsonb_typeof(mapped.evidence) = 'object' THEN mapped.evidence ELSE '{}'::jsonb END
    ) ev ON true
),
grouped AS (
    SELECT
        org_id,
        canonical_fingerprint AS fingerprint,
        (array_agg(NULLIF(scope_id::text, '') ORDER BY last_seen DESC, id DESC)
            FILTER (WHERE scope_id IS NOT NULL))[1] AS scope_id_text,
        (array_agg(title ORDER BY last_seen DESC, id DESC)
            FILTER (WHERE title <> ''))[1] AS title,
        (array_agg(summary ORDER BY length(summary) DESC, last_seen DESC)
            FILTER (WHERE summary <> ''))[1] AS summary,
        CASE max(CASE severity
            WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2
            WHEN 'low' THEN 1 ELSE 0 END)
            WHEN 4 THEN 'critical' WHEN 3 THEN 'high' WHEN 2 THEN 'medium'
            WHEN 1 THEN 'low' ELSE 'info' END AS severity,
        max(cvss) AS cvss,
        (array_agg(NULLIF(cve_id, '') ORDER BY last_seen DESC)
            FILTER (WHERE NULLIF(cve_id, '') IS NOT NULL))[1] AS cve_id,
        (array_agg(NULLIF(cwe, '') ORDER BY last_seen DESC)
            FILTER (WHERE NULLIF(cwe, '') IS NOT NULL))[1] AS cwe,
        (array_agg(NULLIF(kind, '') ORDER BY last_seen DESC)
            FILTER (WHERE NULLIF(kind, '') IS NOT NULL))[1] AS kind,
        (array_agg(NULLIF(asset, '') ORDER BY last_seen DESC)
            FILTER (WHERE NULLIF(asset, '') IS NOT NULL))[1] AS asset,
        (array_agg(NULLIF(target, '') ORDER BY last_seen DESC)
            FILTER (WHERE NULLIF(target, '') IS NOT NULL))[1] AS target,
        (array_agg(NULLIF(url, '') ORDER BY last_seen DESC)
            FILTER (WHERE NULLIF(url, '') IS NOT NULL))[1] AS url,
        CASE
            WHEN bool_or(status = 'false_positive') THEN 'false_positive'
            WHEN bool_or(status = 'accepted_risk') THEN 'accepted_risk'
            WHEN bool_or(status = 'open') THEN 'open'
            WHEN bool_or(status = 'acknowledged') THEN 'acknowledged'
            ELSE 'resolved'
        END AS status,
        CASE
            WHEN bool_or(validation_state = 'false_positive') THEN 'false_positive'
            WHEN bool_or(validation_state = 'confirmed') THEN 'confirmed'
            WHEN bool_or(validation_state = 'needs_review') THEN 'needs_review'
            WHEN bool_or(validation_state = 'unconfirmed') THEN 'unconfirmed'
            ELSE 'candidate'
        END AS validation_state,
        max(confidence) AS confidence,
        jsonb_agg(DISTINCT source ORDER BY source) AS sources,
        coalesce(jsonb_object_agg(evidence_key, evidence_value)
            FILTER (WHERE evidence_key IS NOT NULL), '{}'::jsonb) AS evidence,
        jsonb_agg(DISTINCT native) AS native_values,
        min(first_seen) AS first_seen,
        max(last_seen) AS last_seen,
        min(created_at) AS created_at,
        max(updated_at) AS updated_at
    FROM expanded
    GROUP BY org_id, canonical_fingerprint
)
INSERT INTO exposure_findings (
    org_id, scope_id, fingerprint, title, summary, severity, cvss, cve_id, cwe,
    kind, asset, target, url, status, validation_state, confidence, evidence,
    native, sources, first_seen, last_seen, created_at, updated_at
)
SELECT
    org_id, NULLIF(scope_id_text, '')::uuid, fingerprint, coalesce(title, ''),
    coalesce(summary, ''), severity, coalesce(cvss, 0), coalesce(cve_id, ''),
    coalesce(cwe, ''), coalesce(kind, ''), coalesce(asset, ''),
    coalesce(target, ''), coalesce(url, ''), status, validation_state,
    coalesce(confidence, 0), evidence,
    CASE WHEN jsonb_array_length(coalesce(native_values, '[]'::jsonb)) = 0
        THEN '{}'::jsonb ELSE native_values->0 END,
    sources, first_seen, last_seen, created_at, updated_at
FROM grouped
ON CONFLICT (org_id, fingerprint) DO UPDATE SET
    scope_id = coalesce(exposure_findings.scope_id, EXCLUDED.scope_id),
    title = CASE WHEN exposure_findings.title = '' THEN EXCLUDED.title ELSE exposure_findings.title END,
    summary = CASE WHEN length(EXCLUDED.summary) > length(exposure_findings.summary)
        THEN EXCLUDED.summary ELSE exposure_findings.summary END,
    severity = CASE
        WHEN CASE EXCLUDED.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3
            WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END
           > CASE exposure_findings.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3
            WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END
        THEN EXCLUDED.severity ELSE exposure_findings.severity END,
    cvss = GREATEST(exposure_findings.cvss, EXCLUDED.cvss),
    cve_id = coalesce(NULLIF(exposure_findings.cve_id, ''), EXCLUDED.cve_id),
    cwe = coalesce(NULLIF(exposure_findings.cwe, ''), EXCLUDED.cwe),
    kind = coalesce(NULLIF(exposure_findings.kind, ''), EXCLUDED.kind),
    asset = coalesce(NULLIF(exposure_findings.asset, ''), EXCLUDED.asset),
    target = coalesce(NULLIF(exposure_findings.target, ''), EXCLUDED.target),
    url = coalesce(NULLIF(exposure_findings.url, ''), EXCLUDED.url),
    status = CASE
        WHEN exposure_findings.status IN ('false_positive', 'accepted_risk')
            THEN exposure_findings.status
        WHEN EXCLUDED.status IN ('false_positive', 'accepted_risk')
            THEN EXCLUDED.status
        WHEN exposure_findings.status = 'resolved'
             AND EXCLUDED.status IN ('open', 'acknowledged')
            THEN EXCLUDED.status
        WHEN exposure_findings.status IN ('open', 'acknowledged')
            THEN exposure_findings.status
        ELSE EXCLUDED.status
    END,
    validation_state = CASE
        WHEN CASE EXCLUDED.validation_state
            WHEN 'false_positive' THEN 4 WHEN 'confirmed' THEN 3
            WHEN 'needs_review' THEN 2 WHEN 'unconfirmed' THEN 1 ELSE 0 END
           > CASE exposure_findings.validation_state
            WHEN 'false_positive' THEN 4 WHEN 'confirmed' THEN 3
            WHEN 'needs_review' THEN 2 WHEN 'unconfirmed' THEN 1 ELSE 0 END
        THEN EXCLUDED.validation_state ELSE exposure_findings.validation_state END,
    evidence = exposure_findings.evidence || EXCLUDED.evidence,
    native = exposure_findings.native || EXCLUDED.native,
    sources = (
        SELECT coalesce(jsonb_agg(DISTINCT value ORDER BY value), '[]'::jsonb)
        FROM jsonb_array_elements_text(exposure_findings.sources || EXCLUDED.sources) value
    ),
    first_seen = LEAST(exposure_findings.first_seen, EXCLUDED.first_seen),
    last_seen = GREATEST(exposure_findings.last_seen, EXCLUDED.last_seen),
    created_at = LEAST(exposure_findings.created_at, EXCLUDED.created_at),
    updated_at = GREATEST(exposure_findings.updated_at, EXCLUDED.updated_at);

UPDATE campaign_findings cf
SET exposure_finding_id = ef.id
FROM _canonical_campaign_map m, exposure_findings ef
WHERE cf.id = m.id
  AND ef.org_id = cf.org_id
  AND ef.fingerprint = m.fingerprint;

DROP TABLE IF EXISTS pg_temp._canonical_checkup_map;
CREATE TEMP TABLE _canonical_checkup_map ON COMMIT DROP AS
SELECT
    f.id,
    left(encode(digest(
        CASE
            WHEN trim(coalesce(
                    nullif(f.details->>'url', ''),
                    nullif(f.target, ''),
                    nullif(f.asset, ''),
                    nullif(f.domain, ''),
                    ''
                 )) <> ''
              OR trim(f.kind) <> ''
              OR trim(f.title) <> ''
              OR trim(coalesce(nullif(f.details->>'cve_id', ''),
                  nullif(f.details->>'cve', ''), '')) <> ''
            THEN
                convert_to(rtrim(lower(regexp_replace(
                    trim(coalesce(
                        nullif(f.details->>'url', ''),
                        nullif(f.target, ''),
                        nullif(f.asset, ''),
                        nullif(f.domain, ''),
                        ''
                    )),
                    '\s+', ' ', 'g')), '/'), 'UTF8')
                || decode('00', 'hex')
                || convert_to(lower(trim(regexp_replace(f.kind, '\s+', ' ', 'g'))), 'UTF8')
                || decode('00', 'hex')
                || convert_to(lower(trim(regexp_replace(f.title, '\s+', ' ', 'g'))), 'UTF8')
                || decode('00', 'hex')
                || convert_to(upper(trim(coalesce(nullif(f.details->>'cve_id', ''),
                    nullif(f.details->>'cve', ''), ''))), 'UTF8')
                || decode('00', 'hex')
            ELSE
                convert_to('checkup', 'UTF8')
                || decode('00', 'hex')
                || convert_to(f.id::text, 'UTF8')
        END,
        'sha256'
    ), 'hex'), 32)::text AS fingerprint
FROM checkup_findings f;

CREATE INDEX ON _canonical_checkup_map (id);

WITH mapped AS (
    SELECT f.*, m.fingerprint AS canonical_fingerprint
    FROM checkup_findings f
    JOIN _canonical_checkup_map m ON m.id = f.id
),
expanded AS (
    SELECT mapped.*, ev.key AS evidence_key, ev.value AS evidence_value
    FROM mapped
    LEFT JOIN LATERAL jsonb_each(
        CASE WHEN jsonb_typeof(mapped.details) = 'object' THEN mapped.details ELSE '{}'::jsonb END
    ) ev ON true
),
grouped AS (
    SELECT
        org_id,
        canonical_fingerprint AS fingerprint,
        (array_agg(scope_id::text ORDER BY last_seen DESC, id DESC))[1] AS scope_id_text,
        (array_agg(title ORDER BY last_seen DESC, id DESC)
            FILTER (WHERE title <> ''))[1] AS title,
        (array_agg(description ORDER BY length(description) DESC, last_seen DESC)
            FILTER (WHERE description <> ''))[1] AS summary,
        CASE max(CASE severity
            WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2
            WHEN 'low' THEN 1 ELSE 0 END)
            WHEN 4 THEN 'critical' WHEN 3 THEN 'high' WHEN 2 THEN 'medium'
            WHEN 1 THEN 'low' ELSE 'info' END AS severity,
        max(CASE
            WHEN details->>'cvss' ~ '^[0-9]+(\.[0-9]+)?$'
              AND (details->>'cvss')::numeric BETWEEN 0 AND 10
            THEN (details->>'cvss')::numeric(4,2) ELSE 0 END) AS cvss,
        (array_agg(NULLIF(coalesce(details->>'cve_id', details->>'cve'), '')
            ORDER BY last_seen DESC)
            FILTER (WHERE NULLIF(coalesce(details->>'cve_id', details->>'cve'), '') IS NOT NULL))[1] AS cve_id,
        (array_agg(NULLIF(coalesce(details->>'cwe_id', details->>'cwe'), '')
            ORDER BY last_seen DESC)
            FILTER (WHERE NULLIF(coalesce(details->>'cwe_id', details->>'cwe'), '') IS NOT NULL))[1] AS cwe,
        (array_agg(NULLIF(kind, '') ORDER BY last_seen DESC)
            FILTER (WHERE NULLIF(kind, '') IS NOT NULL))[1] AS kind,
        (array_agg(NULLIF(asset, '') ORDER BY last_seen DESC)
            FILTER (WHERE NULLIF(asset, '') IS NOT NULL))[1] AS asset,
        (array_agg(NULLIF(target, '') ORDER BY last_seen DESC)
            FILTER (WHERE NULLIF(target, '') IS NOT NULL))[1] AS target,
        (array_agg(NULLIF(details->>'url', '') ORDER BY last_seen DESC)
            FILTER (WHERE NULLIF(details->>'url', '') IS NOT NULL))[1] AS url,
        CASE
            WHEN bool_or(status = 'false_positive') THEN 'false_positive'
            WHEN bool_or(status = 'accepted_risk') THEN 'accepted_risk'
            WHEN bool_or(status = 'open') THEN 'open'
            WHEN bool_or(status = 'acknowledged') THEN 'acknowledged'
            ELSE 'resolved'
        END AS status,
        CASE
            WHEN bool_or(status = 'false_positive') THEN 'false_positive'
            WHEN bool_or(review_state = 'confirmed') THEN 'confirmed'
            ELSE 'candidate'
        END AS validation_state,
        max(confidence) AS confidence,
        jsonb_agg(DISTINCT 'checkup'::text) AS sources,
        coalesce(jsonb_object_agg(evidence_key, evidence_value)
            FILTER (WHERE evidence_key IS NOT NULL), '{}'::jsonb) AS evidence,
        jsonb_agg(DISTINCT jsonb_build_object(
            'source', 'checkup',
            'id', id::text,
            'checkup_id', checkup_id::text,
            'domain', domain,
            'kind', kind,
            'title', title,
            'severity', severity,
            'status', status,
            'description', description,
            'remediation', remediation,
            'evidence_id', coalesce(evidence_id::text, ''),
            'details', details
        )) AS native_values,
        min(first_seen) AS first_seen,
        max(last_seen) AS last_seen,
        min(created_at) AS created_at,
        max(updated_at) AS updated_at
    FROM expanded
    GROUP BY org_id, canonical_fingerprint
)
INSERT INTO exposure_findings (
    org_id, scope_id, fingerprint, title, summary, severity, cvss, cve_id, cwe,
    kind, asset, target, url, status, validation_state, confidence, evidence,
    native, sources, first_seen, last_seen, created_at, updated_at
)
SELECT
    org_id, NULLIF(scope_id_text, '')::uuid, fingerprint, coalesce(title, ''),
    coalesce(summary, ''), severity, coalesce(cvss, 0), coalesce(cve_id, ''),
    coalesce(cwe, ''), coalesce(kind, ''), coalesce(asset, ''),
    coalesce(target, ''), coalesce(url, ''), status, validation_state,
    coalesce(confidence, 0), evidence,
    CASE WHEN jsonb_array_length(coalesce(native_values, '[]'::jsonb)) = 0
        THEN '{}'::jsonb ELSE native_values->0 END,
    sources, first_seen, last_seen, created_at, updated_at
FROM grouped
ON CONFLICT (org_id, fingerprint) DO UPDATE SET
    scope_id = coalesce(exposure_findings.scope_id, EXCLUDED.scope_id),
    title = CASE WHEN exposure_findings.title = '' THEN EXCLUDED.title ELSE exposure_findings.title END,
    summary = CASE WHEN length(EXCLUDED.summary) > length(exposure_findings.summary)
        THEN EXCLUDED.summary ELSE exposure_findings.summary END,
    severity = CASE
        WHEN CASE EXCLUDED.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3
            WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END
           > CASE exposure_findings.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3
            WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END
        THEN EXCLUDED.severity ELSE exposure_findings.severity END,
    cvss = GREATEST(exposure_findings.cvss, EXCLUDED.cvss),
    cve_id = coalesce(NULLIF(exposure_findings.cve_id, ''), EXCLUDED.cve_id),
    cwe = coalesce(NULLIF(exposure_findings.cwe, ''), EXCLUDED.cwe),
    kind = coalesce(NULLIF(exposure_findings.kind, ''), EXCLUDED.kind),
    asset = coalesce(NULLIF(exposure_findings.asset, ''), EXCLUDED.asset),
    target = coalesce(NULLIF(exposure_findings.target, ''), EXCLUDED.target),
    url = coalesce(NULLIF(exposure_findings.url, ''), EXCLUDED.url),
    status = CASE
        WHEN exposure_findings.status IN ('false_positive', 'accepted_risk')
            THEN exposure_findings.status
        WHEN EXCLUDED.status IN ('false_positive', 'accepted_risk')
            THEN EXCLUDED.status
        WHEN exposure_findings.status = 'resolved'
             AND EXCLUDED.status IN ('open', 'acknowledged')
            THEN EXCLUDED.status
        WHEN exposure_findings.status IN ('open', 'acknowledged')
            THEN exposure_findings.status
        ELSE EXCLUDED.status
    END,
    validation_state = CASE
        WHEN CASE EXCLUDED.validation_state
            WHEN 'false_positive' THEN 4 WHEN 'confirmed' THEN 3
            WHEN 'needs_review' THEN 2 WHEN 'unconfirmed' THEN 1 ELSE 0 END
           > CASE exposure_findings.validation_state
            WHEN 'false_positive' THEN 4 WHEN 'confirmed' THEN 3
            WHEN 'needs_review' THEN 2 WHEN 'unconfirmed' THEN 1 ELSE 0 END
        THEN EXCLUDED.validation_state ELSE exposure_findings.validation_state END,
    evidence = exposure_findings.evidence || EXCLUDED.evidence,
    native = exposure_findings.native || EXCLUDED.native,
    sources = (
        SELECT coalesce(jsonb_agg(DISTINCT value ORDER BY value), '[]'::jsonb)
        FROM jsonb_array_elements_text(exposure_findings.sources || EXCLUDED.sources) value
    ),
    first_seen = LEAST(exposure_findings.first_seen, EXCLUDED.first_seen),
    last_seen = GREATEST(exposure_findings.last_seen, EXCLUDED.last_seen),
    created_at = LEAST(exposure_findings.created_at, EXCLUDED.created_at),
    updated_at = GREATEST(exposure_findings.updated_at, EXCLUDED.updated_at);

UPDATE checkup_findings f
SET exposure_finding_id = ef.id
FROM _canonical_checkup_map m, exposure_findings ef
WHERE f.id = m.id
  AND ef.org_id = f.org_id
  AND ef.fingerprint = m.fingerprint;
