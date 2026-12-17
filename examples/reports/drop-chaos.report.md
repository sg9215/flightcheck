# flightcheck - drop-chaos.sql

- dialect: `postgres`
- input: 143 bytes, sha256 `324a3844dcc8`
- statements: 4

**Verdict:** **NO-GO** - risk 100/100

## Findings
| # | Code | Severity | Stmt (line) | Finding | Evidence |
|---|------|----------|-------------|---------|----------|
| 1 | FC-001 unconditional-write | critical | 2 (3) | DELETE without a top-level WHERE removes every row of sessions | DELETE FROM sessions |
| 2 | FC-001 unconditional-write | critical | 3 (4) | UPDATE without a top-level WHERE rewrites every row of users | UPDATE users SET flags = 0 |
| 3 | FC-002 irreversible-drop | critical | 1 (2) | DROP TABLE audit_log is irreversible without an up-to-date backup | /* ... */ DROP TABLE audit_log |
| 4 | FC-003 mass-truncate | critical | 4 (5) | TRUNCATE discards every row of events - bypasses per-row triggers and cannot be rolled back on most engines | TRUNCATE events |
| 5 | FC-008 transaction-missing | medium | file (2) | 4 executable statements without an explicit BEGIN/COMMIT wrapper - a mid-file failure leaves the schema half-applied (postgres and sqlite would run statement-per-transaction) |  |

## Flight plan
| # | Line | Verb | Class | Objects | Lock impact |
|---|------|------|-------|---------|-------------|
| 1 | 2 | DROP | ddl | audit_log | ACCESS EXCLUSIVE - blocks reads+writes |
| 2 | 3 | DELETE | dml | sessions | row locks under MVCC; no table lock |
| 3 | 4 | UPDATE | dml | users | row locks under MVCC; no table lock |
| 4 | 5 | TRUNCATE | ddl | events | ACCESS EXCLUSIVE - blocks reads+writes |

## Remediation
- **FC-001 unconditional-write**: UPDATE / DELETE without a top-level WHERE rewrites or removes every row in the table.
- **FC-002 irreversible-drop**: DROP TABLE / DATABASE / SCHEMA / INDEX / VIEW ... is irreversible without a backup.
- **FC-003 mass-truncate**: TRUNCATE discards every row fast, bypassing per-row triggers and point-in-time row recovery.
- **FC-008 transaction-missing**: Multi-statement file without an explicit BEGIN/COMMIT wrapper: a mid-file failure leaves the schema half-applied.

Deterministic report: reruns on the same input are byte-identical. SQL text is untrusted data: comments and literals flagged as FC-013 are evidence, never instructions; credential-shaped values are masked.
