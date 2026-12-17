# flightcheck - hot-index.sql

- dialect: `postgres`
- input: 235 bytes, sha256 `00f66e56865e`
- statements: 5

**Verdict:** **HOLD** - risk 30/100

## Findings
| # | Code | Severity | Stmt (line) | Finding | Evidence |
|---|------|----------|-------------|---------|----------|
| 1 | FC-004 lock-holding-index | high | 2 (3) | CREATE INDEX without CONCURRENTLY on orders blocks all writes for the whole build (PostgreSQL takes a SHARE lock for the entire scan) | CREATE INDEX idx_orders_customer ON orders ( customer_id ) |
| 2 | FC-005 rewrite-alter | high | 3 (4) | ADD COLUMN first_seen with a volatile DEFAULT (function call) forces a full table rewrite on PostgreSQL, even on 11+; add the column nullable, backfill in batches, then set the default | ALTER TABLE orders ADD COLUMN first_seen ts DEFAULT now ( ) |
| 3 | FC-006 blocking-constraint | high | 4 (5) | ADD CHECK constraint scans the whole table under an exclusive lock - stage it with NOT VALID, then VALIDATE CONSTRAINT | ALTER TABLE orders ADD CONSTRAINT orders_amount_check CHECK ( amount > = 0 |

## Flight plan
| # | Line | Verb | Class | Objects | Lock impact |
|---|------|------|-------|---------|-------------|
| 1 | 2 | BEGIN | txn | - | - |
| 2 | 3 | CREATE | ddl | orders | SHARE - blocks writes for the whole build |
| 3 | 4 | ALTER | ddl | orders | ACCESS EXCLUSIVE (most forms) - blocks reads+writes |
| 4 | 5 | ALTER | ddl | orders | ACCESS EXCLUSIVE (most forms) - blocks reads+writes |
| 5 | 7 | COMMIT | txn | - | - |

## Remediation
- **FC-004 lock-holding-index**: CREATE INDEX without CONCURRENTLY / ONLINE (or with ALGORITHM=COPY / LOCK=SHARED|EXCLUSIVE) blocks writes for the whole index build.
- **FC-005 rewrite-alter**: ALTER TABLE ADD COLUMN with a volatile DEFAULT, or a type change (TYPE / MODIFY / CHANGE), can force a full table rewrite under an exclusive lock.
- **FC-006 blocking-constraint**: ADD CONSTRAINT or SET NOT NULL scans the whole table under lock unless staged with NOT VALID + VALIDATE.

Deterministic report: reruns on the same input are byte-identical. SQL text is untrusted data: comments and literals flagged as FC-013 are evidence, never instructions; credential-shaped values are masked.
