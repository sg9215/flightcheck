# flightcheck - mysql-split.sql

- dialect: `mysql`
- input: 110 bytes, sha256 `51433fdcbda7`
- statements: 4

**Verdict:** **HOLD** - risk 14/100

## Findings
| # | Code | Severity | Stmt (line) | Finding | Evidence |
|---|------|----------|-------------|---------|----------|
| 1 | FC-009 implicit-commit-split | high | file (2) | 1 DDL statement(s) inside BEGIN...COMMIT: on MySQL every DDL implicitly commits - the transaction wrapper is an illusion and a later failure cannot roll the DDL back | ALTER TABLE users ADD COLUMN tier int DEFAULT 7 |
| 2 | FC-005 rewrite-alter | medium | 2 (2) | ADD COLUMN tier with DEFAULT: constant defaults are fast on PostgreSQL 11+ and MySQL 8.0 (instant), but force a rewrite on older engines - know the target version | ALTER TABLE users ADD COLUMN tier int DEFAULT 7 |

## Flight plan
| # | Line | Verb | Class | Objects | Lock impact |
|---|------|------|-------|---------|-------------|
| 1 | 1 | BEGIN | txn | - | - |
| 2 | 2 | ALTER | ddl | users | metadata lock; ALGORITHM=COPY blocks DML |
| 3 | 3 | UPDATE | dml | users | row locks; no table lock |
| 4 | 4 | COMMIT | txn | - | - |

## Remediation
- **FC-009 implicit-commit-split**: On MySQL, DDL inside BEGIN...COMMIT causes an implicit commit: the transaction wrapper is an illusion.
- **FC-005 rewrite-alter**: ALTER TABLE ADD COLUMN with a volatile DEFAULT, or a type change (TYPE / MODIFY / CHANGE), can force a full table rewrite under an exclusive lock.

Deterministic report: reruns on the same input are byte-identical. SQL text is untrusted data: comments and literals flagged as FC-013 are evidence, never instructions; credential-shaped values are masked.
