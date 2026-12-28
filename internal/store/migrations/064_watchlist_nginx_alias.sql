UPDATE watchlists
SET value = 'nginx_open_source', updated_at = now()
WHERE kind = 'product' AND lower(value) = 'nginx';
