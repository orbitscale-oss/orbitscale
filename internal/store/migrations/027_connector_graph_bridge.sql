-- Bridge the inside-out connector graph (cloud connectors + internal sensors)
-- into the control-plane reachability graph.
--
-- Before this migration the two graphs were deliberately separate:
--   * graph_nodes/graph_edges are materialized from checkup evidence and are
--     tagged by build_run;
--   * connector_graph_nodes/connector_graph_edges are written by the read-only
--     cloud collector and the internal sensor.
--
-- The bridge copies connector observations into the main graph without ever
-- overwriting a materializer row. `source` records ownership:
--   materializer -> only the checkup build owns the row
--   connector    -> only a connector sync/sensor run owns the row
--   both         -> both producers observed the same stable (kind, key)
-- Rows that stop being observed are downgraded or removed by the producer that
-- owned them, never by the unrelated producer.

ALTER TABLE graph_nodes
    ADD COLUMN IF NOT EXISTS source text NOT NULL DEFAULT 'materializer'
        CHECK (source IN ('materializer', 'connector', 'both')),
    ADD COLUMN IF NOT EXISTS bridge_run uuid;

ALTER TABLE graph_edges
    ADD COLUMN IF NOT EXISTS source text NOT NULL DEFAULT 'materializer'
        CHECK (source IN ('materializer', 'connector', 'both')),
    ADD COLUMN IF NOT EXISTS bridge_run uuid;

CREATE INDEX IF NOT EXISTS graph_nodes_org_source_idx ON graph_nodes (org_id, source);
CREATE INDEX IF NOT EXISTS graph_edges_org_source_idx ON graph_edges (org_id, source);
CREATE INDEX IF NOT EXISTS graph_nodes_org_bridge_idx ON graph_nodes (org_id, bridge_run);
CREATE INDEX IF NOT EXISTS graph_edges_org_bridge_idx ON graph_edges (org_id, bridge_run);

-- Connector observations now carry the same evidence and state contract as the
-- control-plane graph. `unknown` is an explicit first-class value, never a
-- silent default: an old row without evidence is migrated as observed because
-- the connector did read it from the provider API.
ALTER TABLE connector_graph_nodes
    ADD COLUMN IF NOT EXISTS evidence_ref text NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS state text NOT NULL DEFAULT 'observed'
        CHECK (state IN ('observed', 'verified', 'unknown'));

ALTER TABLE connector_graph_edges
    ADD COLUMN IF NOT EXISTS evidence_ref text NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS state text NOT NULL DEFAULT 'observed'
        CHECK (state IN ('observed', 'verified', 'unknown'));
