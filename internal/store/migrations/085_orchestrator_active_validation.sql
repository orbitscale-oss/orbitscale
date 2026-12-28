-- Validation now means live reproduction, not evidence completeness.
-- Drop the old static evidence assessments and projected states so every
-- finding is revalidated against the real source/network target.
TRUNCATE TABLE orchestrator_validations;
UPDATE orchestrator_findings
SET validation_state='candidate',
    status=CASE WHEN status='false_positive' THEN 'open' ELSE status END
WHERE validation_state <> 'candidate';
UPDATE exposure_findings ef
SET validation_state='candidate',
    status=CASE WHEN ef.status='false_positive' THEN 'open' ELSE ef.status END
WHERE EXISTS (
    SELECT 1 FROM jsonb_array_elements_text(
        CASE WHEN jsonb_typeof(ef.sources)='array' THEN ef.sources ELSE '[]'::jsonb END
    ) src
    WHERE lower(src)='orchestrator'
);
