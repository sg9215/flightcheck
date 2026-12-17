-- speed up the dashboard
BEGIN;
CREATE INDEX idx_orders_customer ON orders (customer_id);
ALTER TABLE orders ADD COLUMN first_seen ts DEFAULT now();
ALTER TABLE orders
  ADD CONSTRAINT orders_amount_check CHECK (amount >= 0);
COMMIT;
