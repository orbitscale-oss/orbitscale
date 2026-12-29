-- Honeypot decoys moved out of Orbitscale into the separate churn service.
DROP TABLE IF EXISTS honeypot_decoy_state;
DROP TABLE IF EXISTS honeypot_decoys;
DROP TABLE IF EXISTS honeypot_events;
DROP TABLE IF EXISTS honeypot_hits;
DROP TABLE IF EXISTS honeypot_sessions;
DROP TABLE IF EXISTS honeypot_rules;
DROP TABLE IF EXISTS honeypot_sensors;
