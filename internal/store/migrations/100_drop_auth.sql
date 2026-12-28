-- Remove users, sessions, SSO, invites, memberships, and magic-link auth.
DROP TABLE IF EXISTS org_invites;
DROP TABLE IF EXISTS sso_states;
DROP TABLE IF EXISTS org_sso_configs;
DROP TABLE IF EXISTS user_identities;
DROP TABLE IF EXISTS sessions;
DROP TABLE IF EXISTS magic_links;
DROP TABLE IF EXISTS memberships;
ALTER TABLE orgs DROP COLUMN IF EXISTS created_by;
ALTER TABLE scopes DROP COLUMN IF EXISTS created_by;
DROP TABLE IF EXISTS users;
