-- Wave 6: internet.nl-style and securityheaders.org-style security posture
-- checks. Every result is org/checkup scoped and immutable for the duration
-- of that checkup. Re-scans create a new checkup and a new posture row.
--
-- Grading is transparent: pass/warn/fail per control, a category grade derived
-- from its worst control, and an overall grade derived from its worst category.
-- There is no hidden numeric score.

CREATE TABLE IF NOT EXISTS posture_checks (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id       uuid NOT NULL,
    checkup_id   uuid NOT NULL REFERENCES checkups(id) ON DELETE CASCADE,
    scope_id     uuid NOT NULL,
    domain       text NOT NULL DEFAULT '',
    status       text NOT NULL DEFAULT 'completed',
    overall      text NOT NULL DEFAULT 'fail',
    passed       integer NOT NULL DEFAULT 0,
    warnings     integer NOT NULL DEFAULT 0,
    failed       integer NOT NULL DEFAULT 0,
    controls     integer NOT NULL DEFAULT 0,
    version      text NOT NULL DEFAULT 'posture/1',
    findings     jsonb NOT NULL DEFAULT '[]',
    raw          jsonb NOT NULL DEFAULT '{}',
    error        text NOT NULL DEFAULT '',
    started_at   timestamptz,
    completed_at timestamptz,
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now(),
    UNIQUE (checkup_id)
);

CREATE INDEX IF NOT EXISTS posture_checks_org_created_idx
    ON posture_checks (org_id, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS posture_checks_scope_created_idx
    ON posture_checks (scope_id, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS posture_checks_org_overall_idx
    ON posture_checks (org_id, overall, created_at DESC);

-- One row per graded category. Controls stay as JSON so the API can return the
-- exact reason, observed value, expected value, and remediation for each one.
CREATE TABLE IF NOT EXISTS posture_results (
    id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    posture_check_id uuid NOT NULL REFERENCES posture_checks(id) ON DELETE CASCADE,
    org_id           uuid NOT NULL,
    checkup_id       uuid NOT NULL,
    scope_id         uuid NOT NULL,
    position         integer NOT NULL DEFAULT 0,
    category         text NOT NULL,
    title            text NOT NULL DEFAULT '',
    grade            text NOT NULL DEFAULT 'fail',
    passed           integer NOT NULL DEFAULT 0,
    warnings         integer NOT NULL DEFAULT 0,
    failed           integer NOT NULL DEFAULT 0,
    controls         jsonb NOT NULL DEFAULT '[]',
    reasons          jsonb NOT NULL DEFAULT '[]',
    created_at       timestamptz NOT NULL DEFAULT now(),
    UNIQUE (posture_check_id, category)
);

CREATE INDEX IF NOT EXISTS posture_results_check_idx
    ON posture_results (posture_check_id, position);
CREATE INDEX IF NOT EXISTS posture_results_org_category_idx
    ON posture_results (org_id, category, grade, created_at DESC);

COMMENT ON TABLE posture_checks IS
    'Per-checkup security posture result: overall pass/warn/fail plus counts. No synthetic score.';
COMMENT ON TABLE posture_results IS
    'Per-category posture grades and the individual controls with reasons and remediation.';
