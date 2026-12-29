-- Validation-only orchestrator: strip trace mining leads, asset graph, chains,
-- and adaptive planner state. Orchestrator now only reconciles framework
-- findings and runs the validation ladder.
DO $$
DECLARE
    sch text := current_schema();
    tbl text;
BEGIN
    FOREACH tbl IN ARRAY ARRAY[
        'orchestrator_chains',
        'orchestrator_edges',
        'orchestrator_assets',
        'orchestrator_leads',
        'orchestrator_trace_cursors'
    ] LOOP
        EXECUTE format('DROP TABLE IF EXISTS %I.%I CASCADE', sch, tbl);
    END LOOP;
END $$;

ALTER TABLE orchestrator_usage DROP COLUMN IF EXISTS leads;
ALTER TABLE orchestrator_usage DROP COLUMN IF EXISTS chains;

-- Existing runs were created with the broader pipeline. Clear orchestrator
-- state so the validation-only harness starts from a clean slate.
TRUNCATE TABLE
    orchestrator_runs,
    orchestrator_findings,
    orchestrator_validations,
    orchestrator_usage
CASCADE;
