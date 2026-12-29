-- Orbitscale Verify overhaul: preserve full web/code identity, record
-- deterministic evidence-gate metadata and structured rubric checks, link
-- findings to canonical exposure_findings, and persist human adjudication.

ALTER TABLE orbverify_findings
    ADD COLUMN IF NOT EXISTS fingerprint text NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS asset text NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS url text NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS target text NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS route text NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS cve text NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS symbol text NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS evidence_tier text NOT NULL DEFAULT 'summary_only',
    ADD COLUMN IF NOT EXISTS citations_verified integer NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS citations_total integer NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS downgraded_reason text NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS rubric jsonb NOT NULL DEFAULT '[]'::jsonb,
    ADD COLUMN IF NOT EXISTS exposure_finding_id uuid REFERENCES exposure_findings(id) ON DELETE SET NULL,
    ADD COLUMN IF NOT EXISTS human_verdict text NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS human_note text NOT NULL DEFAULT '';

CREATE INDEX IF NOT EXISTS orbverify_findings_exposure_idx
    ON orbverify_findings (org_id, exposure_finding_id)
    WHERE exposure_finding_id IS NOT NULL;
