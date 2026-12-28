-- Keep the public intel feed fresh. The scheduler ticks every few minutes;
-- source-level pacing prevents hammering upstream services.
UPDATE intel_sources SET min_interval_seconds = 600, next_sync_at = now() WHERE id = 'ghsa';
UPDATE intel_sources SET min_interval_seconds = 300, next_sync_at = now() WHERE id = 'oss-security';
UPDATE intel_sources SET min_interval_seconds = 900, next_sync_at = now() WHERE id = 'full-disclosure';
UPDATE intel_sources SET min_interval_seconds = 300, next_sync_at = now() WHERE id = 'exploit-db';
