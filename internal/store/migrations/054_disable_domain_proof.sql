-- Domain ownership checks are disabled for now. Existing domains are trusted
-- and new domains are approved by the API on creation. The self_asserted
-- method keeps the trust model explicit and reversible.
UPDATE scopes
SET status = 'verified',
    verification_method = 'self_asserted',
    last_verification_status = 'success',
    last_error = '',
    verified_at = COALESCE(verified_at, now()),
    expires_at = NULL,
    last_checked_at = now(),
    updated_at = now()
WHERE kind = 'domain' AND status <> 'verified';
