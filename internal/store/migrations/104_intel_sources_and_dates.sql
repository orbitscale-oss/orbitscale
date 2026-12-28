-- Upgrade oss-security and full-disclosure to exact-timestamp RSS feeds,
-- seed fast high-signal niche security intelligence sources, and repair
-- future-dated / coarse-date rows produced by the legacy HTML archive parser.

UPDATE intel_sources
SET kind = 'rss',
    url = 'https://seclists.org/rss/oss-sec.rss',
    description = 'Real-time oss-security mailing list feed with exact timestamps and CVE disclosures.',
    min_interval_seconds = 300,
    etag = '',
    last_modified = '',
    last_error = '',
    consecutive_failures = 0,
    next_sync_at = now(),
    updated_at = now()
WHERE id = 'oss-security';

UPDATE intel_sources
SET kind = 'rss',
    url = 'https://seclists.org/rss/fulldisclosure.rss',
    description = 'Real-time Full Disclosure mailing list feed with exact timestamps and advisories.',
    min_interval_seconds = 300,
    etag = '',
    last_modified = '',
    last_error = '',
    consecutive_failures = 0,
    next_sync_at = now(),
    updated_at = now()
WHERE id = 'full-disclosure';

UPDATE intel_sources
SET min_interval_seconds = 300,
    next_sync_at = now(),
    updated_at = now()
WHERE id = 'ghsa';

INSERT INTO intel_sources (id, name, kind, url, homepage, description, license, min_interval_seconds, enabled, next_sync_at)
VALUES
    ('zdi-published', 'ZDI Published Advisories', 'rss',
     'https://www.zerodayinitiative.com/rss/published/', 'https://www.zerodayinitiative.com/advisories/published/',
     'Zero Day Initiative disclosed vulnerability advisories with CVSS and CVEs.', 'Public RSS', 600, true, now()),
    ('zdi-upcoming', 'ZDI Upcoming 0-Days', 'rss',
     'https://www.zerodayinitiative.com/rss/upcoming/', 'https://www.zerodayinitiative.com/advisories/upcoming/',
     'Pre-patch Zero Day Initiative advisories currently in vendor disclosure.', 'Public RSS', 600, true, now()),
    ('linux-cve-announce', 'Linux Kernel CVE Announce', 'rss',
     'https://lore.kernel.org/linux-cve-announce/new.atom', 'https://lore.kernel.org/linux-cve-announce/',
     'Official kernel.org CVE assignment and fix announcements.', 'Public Atom', 300, true, now()),
    ('cert-cc', 'CERT/CC Vulnerability Notes', 'rss',
     'https://kb.cert.org/vulfeed/', 'https://kb.cert.org/vuls/',
     'Coordinated multi-vendor vulnerability notes from CERT/CC.', 'Public RSS', 600, true, now()),
    ('cisa-advisories', 'CISA Advisories', 'rss',
     'https://www.cisa.gov/cybersecurity-advisories/all.xml', 'https://www.cisa.gov/news-events/cybersecurity-advisories',
     'CISA cybersecurity alerts, ICS advisories, and active exploitation notices.', 'Public Domain', 600, true, now()),
    ('watchtowr-labs', 'watchTowr Labs', 'rss',
     'https://labs.watchtowr.com/rss/', 'https://labs.watchtowr.com/',
     'Rapid enterprise edge-appliance N-day and 0-day technical teardowns and PoCs.', 'Public RSS', 900, true, now()),
    ('portswigger-research', 'PortSwigger Research', 'rss',
     'https://portswigger.net/research/rss', 'https://portswigger.net/research',
     'Cutting-edge HTTP, parser, and web application vulnerability research.', 'Public RSS', 1800, true, now()),
    ('project-zero', 'Google Project Zero', 'rss',
     'https://googleprojectzero.blogspot.com/feeds/posts/default', 'https://googleprojectzero.blogspot.com/',
     'Deep browser, OS, and kernel 0-day vulnerability research from Project Zero.', 'Public Atom', 1800, true, now()),
    ('starlabs', 'STAR Labs Research', 'rss',
     'https://starlabs.sg/blog/index.xml', 'https://starlabs.sg/blog/',
     'Pwn2Own, kernel, router, and appliance 0-day research and advisories.', 'Public RSS', 1800, true, now()),
    ('doyensec', 'Doyensec Research', 'rss',
     'https://blog.doyensec.com/atom.xml', 'https://blog.doyensec.com/',
     'Niche application security, Electron, API, and cloud vulnerability write-ups.', 'Public Atom', 1800, true, now()),
    ('greynoise', 'GreyNoise Threat Intel', 'rss',
     'https://www.greynoise.io/blog/rss.xml', 'https://www.greynoise.io/blog',
     'Real-time internet-wide mass exploitation and opportunistic attack signals.', 'Public RSS', 900, true, now()),
    ('nuclei-templates', 'Nuclei Templates Releases', 'rss',
     'https://github.com/projectdiscovery/nuclei-templates/releases.atom', 'https://github.com/projectdiscovery/nuclei-templates/releases',
     'New CVE detection and PoC template releases from ProjectDiscovery.', 'MIT', 900, true, now()),
    ('metasploit-releases', 'Metasploit Releases', 'rss',
     'https://github.com/rapid7/metasploit-framework/releases.atom', 'https://github.com/rapid7/metasploit-framework/releases',
     'New weaponized Metasploit exploit module releases.', 'BSD-3-Clause', 900, true, now()),
    ('debian-dsa', 'Debian Security Advisories', 'rss',
     'https://www.debian.org/security/dsa-long', 'https://www.debian.org/security/',
     'Official Debian Security Advisory (DSA) long feed.', 'Public RDF', 600, true, now()),
    ('ubuntu-usn', 'Ubuntu Security Notices', 'rss',
     'https://ubuntu.com/security/notices/rss.xml', 'https://ubuntu.com/security/notices',
     'Official Canonical Ubuntu Security Notices (USN) RSS feed.', 'Public RSS', 600, true, now())
ON CONFLICT (id) DO NOTHING;

-- Remove bogus future-dated rows (e.g. seclists message #78 parsed as Dec 78 -> 2027-02-16)
-- and recent coarse HTML-scraped rows that will be cleanly re-ingested from exact RSS feeds.
DELETE FROM intel_items
WHERE published > now() + interval '1 day';

DELETE FROM intel_items
WHERE (source = 'full-disclosure' AND published >= now() - interval '30 days' AND source_id LIKE 'fulldisclosure/%')
   OR (source = 'oss-security' AND published >= now() - interval '14 days' AND source_id LIKE 'lists/oss-security/%');
