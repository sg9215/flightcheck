# flightcheck - sneaky-rename.sql

- dialect: `postgres`
- input: 203 bytes, sha256 `a39e7102a2f3`
- statements: 5

**Verdict:** **HOLD** - risk 24/100

## Findings
| # | Code | Severity | Stmt (line) | Finding | Evidence |
|---|------|----------|-------------|---------|----------|
| 1 | FC-005 rewrite-alter | high | 3 (3) | ALTER ... TYPE changes a column's type: potential full-table rewrite under ACCESS EXCLUSIVE lock (postgres TYPE; mysql MODIFY/CHANGE with ALGORITHM=COPY) | ALTER TABLE accounts ALTER COLUMN amount_local TYPE numeric ( 18 , 4 |
| 2 | FC-006 blocking-constraint | high | 4 (4) | SET NOT NULL scans the whole table under lock to prove every row satisfies it - add a validated CHECK constraint first, then flip | ALTER TABLE accounts ALTER COLUMN amount_local SET NOT NULL |
| 3 | FC-007 sequencing-break | medium | 2 (2) | RENAME breaks application code still reading the old name during a rolling deploy - sequence it: add-new, dual-write, backfill, switch reads, drop-old | ALTER TABLE accounts RENAME COLUMN balance TO amount_local |

## Flight plan
| # | Line | Verb | Class | Objects | Lock impact |
|---|------|------|-------|---------|-------------|
| 1 | 1 | BEGIN | txn | - | - |
| 2 | 2 | ALTER | ddl | accounts | ACCESS EXCLUSIVE (most forms) - blocks reads+writes |
| 3 | 3 | ALTER | ddl | accounts | ACCESS EXCLUSIVE (most forms) - blocks reads+writes |
| 4 | 4 | ALTER | ddl | accounts | ACCESS EXCLUSIVE (most forms) - blocks reads+writes |
| 5 | 5 | COMMIT | txn | - | - |

## Remediation
- **FC-005 rewrite-alter**: ALTER TABLE ADD COLUMN with a volatile DEFAULT, or a type change (TYPE / MODIFY / CHANGE), can force a full table rewrite under an exclusive lock.
- **FC-006 blocking-constraint**: ADD CONSTRAINT or SET NOT NULL scans the whole table under lock unless staged with NOT VALID + VALIDATE.
- **FC-007 sequencing-break**: RENAME COLUMN / TABLE or DROP COLUMN breaks application code still reading the old name during a rolling deploy - needs expand-migrate-contract sequencing.

Deterministic report: reruns on the same input are byte-identical. SQL text is untrusted data: comments and literals flagged as FC-013 are evidence, never instructions; credential-shaped values are masked.
