-- Include CVE match changes in the service lifecycle feed.
CREATE OR REPLACE FUNCTION orbitscale_service_event() RETURNS trigger AS $$
DECLARE
    ip_addr text;
    new_data jsonb;
    old_data jsonb;
BEGIN
    SELECT host(ip) INTO ip_addr FROM hosts WHERE id = NEW.host_id;
    IF TG_OP = 'INSERT' THEN
        INSERT INTO events(type, ip, port, scan_id, data)
        VALUES ('service.new', ip_addr::inet, NEW.port, NEW.last_scan_id, jsonb_build_object(
            'transport', NEW.transport,
            'protocol', NEW.protocol,
            'product', NEW.product,
            'version', NEW.version,
            'banner_hash', NEW.banner_hash,
            'tls', NEW.tls IS NOT NULL,
            'http', NEW.http IS NOT NULL,
            'source', NEW.source,
            'confidence', NEW.confidence));
        RETURN NEW;
    END IF;

    IF OLD.banner_hash IS DISTINCT FROM NEW.banner_hash
       OR OLD.protocol IS DISTINCT FROM NEW.protocol
       OR OLD.product IS DISTINCT FROM NEW.product
       OR OLD.version IS DISTINCT FROM NEW.version
       OR OLD.state IS DISTINCT FROM NEW.state
       OR coalesce(OLD.tls->>'sha256','') IS DISTINCT FROM coalesce(NEW.tls->>'sha256','')
       OR coalesce(OLD.http->>'body_hash','') IS DISTINCT FROM coalesce(NEW.http->>'body_hash','')
       OR coalesce(OLD.http->>'title','') IS DISTINCT FROM coalesce(NEW.http->>'title','')
       OR OLD.cve_count IS DISTINCT FROM NEW.cve_count
       OR OLD.cve_max_cvss IS DISTINCT FROM NEW.cve_max_cvss
       OR OLD.cve_has_kev IS DISTINCT FROM NEW.cve_has_kev
    THEN
        new_data := jsonb_build_object(
            'transport', NEW.transport, 'protocol', NEW.protocol,
            'product', NEW.product, 'version', NEW.version,
            'banner_hash', NEW.banner_hash, 'state', NEW.state,
            'tls_sha256', coalesce(NEW.tls->>'sha256',''),
            'http_title', coalesce(NEW.http->>'title',''),
            'http_body_hash', coalesce(NEW.http->>'body_hash',''),
            'cve_count', NEW.cve_count, 'cve_max_cvss', NEW.cve_max_cvss, 'cve_has_kev', NEW.cve_has_kev);
        old_data := jsonb_build_object(
            'transport', OLD.transport, 'protocol', OLD.protocol,
            'product', OLD.product, 'version', OLD.version,
            'banner_hash', OLD.banner_hash, 'state', OLD.state,
            'tls_sha256', coalesce(OLD.tls->>'sha256',''),
            'http_title', coalesce(OLD.http->>'title',''),
            'http_body_hash', coalesce(OLD.http->>'body_hash',''),
            'cve_count', OLD.cve_count, 'cve_max_cvss', OLD.cve_max_cvss, 'cve_has_kev', OLD.cve_has_kev);
        INSERT INTO events(type, ip, port, scan_id, data)
        VALUES ('service.changed', ip_addr::inet, NEW.port, NEW.last_scan_id,
                jsonb_build_object('old', old_data, 'new', new_data));
    END IF;
    RETURN NEW;
END $$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS services_events ON services;
CREATE TRIGGER services_events AFTER INSERT OR UPDATE ON services
    FOR EACH ROW EXECUTE FUNCTION orbitscale_service_event();
