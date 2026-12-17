-- sqlite migration: single writer, plain statements
BEGIN;
CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT);
CREATE INDEX idx_kv_k ON kv (k);
INSERT INTO kv (k, v) VALUES ('a', '1'), ('b', '2');
COMMIT;
