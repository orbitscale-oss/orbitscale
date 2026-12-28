-- Allow a lease to cover many IPs. The first IP remains in scan_tasks.ip for
-- compatibility; scan_tasks.ips is the authoritative chunk.
ALTER TABLE scan_tasks ADD COLUMN IF NOT EXISTS ips text[] NOT NULL DEFAULT '{}';
UPDATE scan_tasks SET ips = ARRAY[host(ip)] WHERE ips = '{}';
ALTER TABLE scan_tasks DROP CONSTRAINT IF EXISTS scan_tasks_scan_id_ip_key;
CREATE INDEX IF NOT EXISTS scan_tasks_scan_chunk_idx ON scan_tasks (scan_id, id);

ALTER TABLE scans ADD COLUMN IF NOT EXISTS host_count bigint NOT NULL DEFAULT 0;
UPDATE scans s SET host_count = COALESCE((SELECT count(*) FROM scan_tasks t WHERE t.scan_id=s.id), 0)
WHERE s.host_count = 0;
