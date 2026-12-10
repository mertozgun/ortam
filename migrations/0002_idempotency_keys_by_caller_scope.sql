-- An Idempotency-Key belongs to the organization and to the kind of API key that sent it:
-- operator keys and organization keys of the bootstrap organization, where both kinds live,
-- each have keys of their own. An organization key can then neither replay nor claim first a
-- key an operator key uses.
ALTER TABLE idempotency_keys ADD COLUMN operator BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE idempotency_keys DROP CONSTRAINT idempotency_keys_pkey;
ALTER TABLE idempotency_keys ADD PRIMARY KEY (organization_id, operator, idem_key);

-- A key stored before this migration does not say which kind of API key sent it. In an
-- organization that has operator keys it is kept for both kinds until it expires (24 hours), so
-- the retry of a request sent before the upgrade still finds it, whichever key sends it.
INSERT INTO idempotency_keys
    (organization_id, operator, idem_key, request_hash, object_id, attempt, status_code, response_body, created_at)
SELECT k.organization_id, true, k.idem_key, k.request_hash, k.object_id, k.attempt, k.status_code, k.response_body,
       k.created_at
FROM idempotency_keys k
WHERE EXISTS (SELECT 1 FROM api_keys a WHERE a.organization_id = k.organization_id AND a.scope = 'operator');

ALTER TABLE idempotency_keys ALTER COLUMN operator DROP DEFAULT;
