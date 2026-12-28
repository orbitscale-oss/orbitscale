-- Include the country code in host free-text search. The generated tsvector
-- column is maintained by the trigger, so touch existing rows once.
CREATE OR REPLACE FUNCTION orbitscale_set_host_search() RETURNS trigger AS $$
BEGIN
    NEW.hostnames_text := lower(coalesce(array_to_string(NEW.hostnames, ' '), ''));
    NEW.domains_text := lower(coalesce(array_to_string(NEW.domains, ' '), ''));
    NEW.tags_text := lower(coalesce(array_to_string(NEW.tags, ' '), ''));
    NEW.search_text := concat_ws(' ',
        NEW.hostnames_text, NEW.domains_text, NEW.tags_text,
        NEW.country, NEW.country_name, NEW.region, NEW.city,
        NEW.org, NEW.as_name, NEW.os);
    RETURN NEW;
END $$ LANGUAGE plpgsql;

UPDATE hosts SET country = country;
