-- Cleanup for databases where 097 was already recorded.
DROP TABLE IF EXISTS vulnhunter_framework_usage;
DROP TABLE IF EXISTS vulnhunter_findings;
DROP TABLE IF EXISTS vulnhunter_assets;
DROP TABLE IF EXISTS vulnhunter_jobs;
DROP TABLE IF EXISTS vulnhunter_events;
DROP TABLE IF EXISTS vulnhunter_artifacts;
