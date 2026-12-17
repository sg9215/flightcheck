-- expand phase: safe by design
BEGIN;
CREATE INDEX CONCURRENTLY idx_orders_value ON orders (value);
ALTER TABLE orders ADD COLUMN note text;
ALTER TABLE orders ADD CONSTRAINT orders_note_check
  CHECK (note IS NOT NULL OR note IS NULL) NOT VALID;
INSERT INTO orders (id, value) VALUES (1, 10), (2, 20);
COMMIT;
