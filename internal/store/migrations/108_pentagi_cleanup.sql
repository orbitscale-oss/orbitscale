-- Remove schema-template placeholder findings previously imported from PentAGI planner prompts.
DELETE FROM pentagi_findings
WHERE trim(name) IN ('', '...', '…', 'string', 'optional', 'placeholder')
   OR coalesce(data->>'severity', '') LIKE '%|%'
   OR lower(coalesce(data->>'verdict', '')) IN (
        'negative', 'false_positive', 'false positive', 'refuted',
        'not_vulnerable', 'not vulnerable', 'clean', 'pass', 'passed',
        'not_applicable', 'not applicable', 'n/a'
   );
