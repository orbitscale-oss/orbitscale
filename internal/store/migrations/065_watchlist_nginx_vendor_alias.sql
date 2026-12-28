UPDATE watchlists
SET value = 'f5', updated_at = now()
WHERE kind = 'vendor' AND lower(value) = 'nginx';
