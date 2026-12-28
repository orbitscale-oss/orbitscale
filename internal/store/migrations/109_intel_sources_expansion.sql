-- Add source categories for expanded vulnerability & advisory feeds and
-- case-insensitive vendor/product indexes on cve_affected.

ALTER TABLE intel_sources ADD COLUMN IF NOT EXISTS category text NOT NULL DEFAULT 'general';

UPDATE intel_sources SET category = 'ecosystem'    WHERE id = 'ghsa';
UPDATE intel_sources SET category = 'mailing_list' WHERE id IN ('oss-security', 'full-disclosure');
UPDATE intel_sources SET category = 'distro'       WHERE id IN ('debian-dsa', 'ubuntu-usn', 'freebsd-sa', 'gentoo-glsa');
UPDATE intel_sources SET category = 'cert'         WHERE id IN ('cert-cc', 'cisa-advisories');
UPDATE intel_sources SET category = 'exploit_lab'  WHERE id IN (
    'exploit-db', 'zdi-published', 'zdi-upcoming', 'wiz-research',
    'watchtowr-labs', 'portswigger-research', 'project-zero',
    'starlabs', 'doyensec', 'greynoise', 'metasploit-releases', 'packetstorm'
);

CREATE INDEX IF NOT EXISTS cve_affected_vendor_lower_idx
    ON cve_affected (lower(vendor));
CREATE INDEX IF NOT EXISTS cve_affected_product_lower_idx
    ON cve_affected (lower(product));
