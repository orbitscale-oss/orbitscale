-- Remove tables belonging to the removed AI tooling and legacy dependency
-- scanner surfaces. They will be redesigned from scratch.
DROP TABLE IF EXISTS dependency_graph_edges;
DROP TABLE IF EXISTS dependency_findings;
DROP TABLE IF EXISTS dependency_components;
DROP TABLE IF EXISTS dependency_scans;
DROP TABLE IF EXISTS dependency_sboms;
DROP TABLE IF EXISTS dependency_sources;
DROP TABLE IF EXISTS dependency_projects;
DROP TABLE IF EXISTS credentials;

DROP TABLE IF EXISTS ai_artifact_evidence;
DROP TABLE IF EXISTS ai_artifact_findings;
DROP TABLE IF EXISTS ai_artifact_scans;
DROP TABLE IF EXISTS ai_artifacts;

DROP TABLE IF EXISTS ai_findings;
DROP TABLE IF EXISTS ai_observations;
DROP TABLE IF EXISTS ai_surfaces;
