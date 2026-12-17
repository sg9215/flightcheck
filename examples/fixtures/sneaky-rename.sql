BEGIN;
ALTER TABLE accounts RENAME COLUMN balance TO amount_local;
ALTER TABLE accounts ALTER COLUMN amount_local TYPE numeric(18,4);
ALTER TABLE accounts ALTER COLUMN amount_local SET NOT NULL;
COMMIT;
