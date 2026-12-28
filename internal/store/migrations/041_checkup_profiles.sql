-- Wave 7: reconFTW-inspired scan profiles.
--
-- A profile is a deterministic bundle of ports, modules, rates, concurrency,
-- discovery caps and permutation budgets. The empty scope value means "no
-- explicit default" so existing scopes keep their stored ports and limits until
-- an operator chooses a profile. New checkups always record the resolved
-- profile for provenance, even when it came from the scope default.

ALTER TABLE scopes ADD COLUMN IF NOT EXISTS profile text NOT NULL DEFAULT '';
ALTER TABLE checkups ADD COLUMN IF NOT EXISTS profile text NOT NULL DEFAULT 'quick';

CREATE INDEX IF NOT EXISTS checkups_org_profile_created_idx
    ON checkups (org_id, profile, created_at DESC);
CREATE INDEX IF NOT EXISTS scopes_org_profile_idx
    ON scopes (org_id, profile) WHERE profile <> '';

COMMENT ON COLUMN scopes.profile IS
    'Default checkup profile for this scope: quick, full, stealth, or empty for legacy scope ports.';
COMMENT ON COLUMN checkups.profile IS
    'Resolved checkup profile used for ports, modules, rate, concurrency and discovery caps.';
