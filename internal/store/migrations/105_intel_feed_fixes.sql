-- Replace blocked lore.kernel.org feed with verified open RSS feeds
-- (Wiz Research, FreeBSD Security Advisories, Gentoo GLSA) and reset
-- zdi-upcoming conditional cache so all ~200 pre-patch advisories import.

DELETE FROM intel_sources WHERE id = 'linux-cve-announce';

INSERT INTO intel_sources (id, name, kind, url, homepage, description, license, min_interval_seconds, enabled, next_sync_at)
VALUES
    ('wiz-research', 'Wiz Security Research', 'rss',
     'https://www.wiz.io/feed/rss.xml', 'https://www.wiz.io/blog',
     'Cloud, Kubernetes, AI, and enterprise 0-day vulnerability research from Wiz.', 'Public RSS', 900, true, now()),
    ('freebsd-sa', 'FreeBSD Security Advisories', 'rss',
     'https://www.freebsd.org/security/feed.xml', 'https://www.freebsd.org/security/',
     'Official FreeBSD kernel and base-system security advisories and errata.', 'BSD-2-Clause', 900, true, now()),
    ('gentoo-glsa', 'Gentoo Security Advisories', 'rss',
     'https://security.gentoo.org/glsa/feed.rss', 'https://security.gentoo.org/glsa',
     'Official Gentoo Linux Security Advisories (GLSA).', 'CC-BY-SA-4.0', 900, true, now())
ON CONFLICT (id) DO NOTHING;

UPDATE intel_sources
SET etag = '', last_modified = '', next_sync_at = now(), updated_at = now()
WHERE id = 'zdi-upcoming';
