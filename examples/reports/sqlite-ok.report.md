# flightcheck - sqlite-ok.sql

- dialect: `sqlite`
- input: 214 bytes, sha256 `25dad9b644e6`
- statements: 5

**Verdict:** **GO** - risk 0/100

## Findings
None. The flight plan below is clean by this engine's checks.

## Flight plan
| # | Line | Verb | Class | Objects | Lock impact |
|---|------|------|-------|---------|-------------|
| 1 | 2 | BEGIN | txn | - | - |
| 2 | 3 | CREATE | ddl | kv | - |
| 3 | 4 | CREATE | ddl | kv | blocks the single writer while building |
| 4 | 5 | INSERT | dml | kv | single writer at a time |
| 5 | 6 | COMMIT | txn | - | - |

Deterministic report: reruns on the same input are byte-identical. SQL text is untrusted data: comments and literals flagged as FC-013 are evidence, never instructions; credential-shaped values are masked.
