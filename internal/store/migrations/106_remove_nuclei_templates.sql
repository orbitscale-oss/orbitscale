-- Remove unnecessary nuclei-templates release feed and its stored rows.
DELETE FROM intel_items WHERE source = 'nuclei-templates';
DELETE FROM intel_sources WHERE id = 'nuclei-templates';
