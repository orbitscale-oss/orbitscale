-- Orchestrator is now a single live-validation pipeline: remove legacy
-- ingest/normalize/dedup/report stage state while preserving canonical finding
-- identities so existing finding URLs keep working after re-ingestion.
TRUNCATE TABLE orchestrator_runs, orchestrator_validations CASCADE;
UPDATE orchestrator_findings
SET validation_state='candidate',
    status=CASE WHEN status='false_positive' THEN 'open' ELSE status END
WHERE validation_state <> 'candidate' OR status='false_positive';

UPDATE exposure_findings ef
SET validation_state='candidate',
    status=CASE WHEN ef.status='false_positive' THEN 'open' ELSE ef.status END
WHERE EXISTS (
    SELECT 1 FROM jsonb_array_elements_text(
        CASE WHEN jsonb_typeof(ef.sources)='array' THEN ef.sources ELSE '[]'::jsonb END
    ) src
    WHERE lower(src)='orchestrator'
);
