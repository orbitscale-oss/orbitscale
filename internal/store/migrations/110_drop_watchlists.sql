-- Watchlists moved out of Orbitscale OSS into the Cloud offering.
DROP TABLE IF EXISTS watchlist_matches;
DROP TABLE IF EXISTS watchlists;
ALTER TABLE orgs DROP COLUMN IF EXISTS watchlist_rss_token;
