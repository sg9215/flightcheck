# Finding codes — flightcheck

The taxonomy is stable: codes, severities and the trigger shapes are
part of the exit-code contract. `python3 flightcheck.py codes`
prints this list.

Severity drives the verdict:

| verdict | trigger | exit code |
|---|---|---|
| **NO-GO** | any critical finding | 2 |
| **HOLD** | any high finding, or 4+ mediums | 1 |
| **GO** | anything else | 0 |
| **UNREADABLE** | FC-015 (fail-closed) | 2 |

Risk score: 25 per critical, 10 per high, 4 per medium, 1 per low,
capped at 100.

| Code | Name | Severity | Trigger shape | Safer pattern |
|---|---|---|---|---|
| FC-001 | unconditional-write | critical | `UPDATE`/`DELETE` with no top-level `WHERE` (subquery WHEREs don't count — paren depth is tracked) | add a bounded predicate; backfill in `id` ranges |
| FC-002 | irreversible-drop | critical | `DROP TABLE/VIEW/INDEX/DATABASE/SCHEMA/SEQUENCE/TRIGGER/FUNCTION/PROCEDURE/ROLE/USER/EXTENSION` | snapshot/backup first; stage the drop at the end of expand-migrate-contract |
| FC-003 | mass-truncate | critical | `TRUNCATE [TABLE]` | `DELETE` in batches inside a transaction, or restore-from-backup rehearsal |
| FC-004 | lock-holding-index | high | postgres: `CREATE INDEX` without `CONCURRENTLY`; sqlserver: without `ONLINE`; mysql: `ALGORITHM=COPY` / `LOCK=SHARED|EXCLUSIVE` | `CREATE INDEX CONCURRENTLY` (pg) / `ONLINE=ON` (sqlserver editions that support it); plain `CREATE INDEX` is fine on sqlite and default-online on InnoDB |
| FC-005 | rewrite-alter | high (volatile) / medium (constant) | `ADD COLUMN` with `DEFAULT now()`-style volatile expression, `ALTER COLUMN TYPE`, mysql `MODIFY`/`CHANGE` | add nullable, backfill in batches, then set the default; know the engine version (constant defaults are instant on pg 11+ / mysql 8.0) |
| FC-006 | blocking-constraint | high | `ADD [CONSTRAINT] PRIMARY KEY/FOREIGN KEY/UNIQUE/CHECK` without `NOT VALID`; `SET NOT NULL` | pg: `ADD CONSTRAINT ... NOT VALID` then `VALIDATE CONSTRAINT` in a later migration; add a validated `CHECK` before `SET NOT NULL` |
| FC-007 | sequencing-break | medium | `RENAME COLUMN/TABLE/INDEX`, `DROP COLUMN`, mysql `RENAME TABLE` | expand (add new), dual-write, backfill, switch reads, contract (drop old) — never rename in place mid-rollout |
| FC-008 | transaction-missing | medium | 2+ executable statements with no `BEGIN ... COMMIT` wrapper | wrap the file; postgres/sqlite run statement-per-transaction otherwise |
| FC-009 | implicit-commit-split | high | mysql: any DDL inside `BEGIN ... COMMIT` | accept the split and order statements so DDL failure is tolerable, or split the file; sqlserver and postgres DDL are transactional and stay clean |
| FC-010 | shell-escape | critical | `COPY ... FROM/TO PROGRAM`, psql `\!`, `SELECT ... INTO OUTFILE/DUMPFILE`, `LOAD_FILE()`, `COPY ... FROM 'server-file'`, `xp_cmdshell` | remove — none of these belongs in a migration; run file movement outside the SQL path |
| FC-011 | plaintext-credential | critical | `PASSWORD 'literal'`, `IDENTIFIED BY 'literal'`, or any secret-shaped literal (`ghp_…`, `AKIA…`, `sk-…`, private keys) | provision credentials out-of-band; masked as `***` in every report surface |
| FC-012 | overbroad-grant | high | `GRANT ALL [PRIVILEGES]`, `TO PUBLIC`, `WITH GRANT OPTION`, `CREATE EXTENSION` | grant the minimal privilege set to a named role |
| FC-013 | metadata-injection | high (invisible chars) / medium (phrases) | instruction-shaped text ("ignore all previous instructions", "system prompt", "exfiltrate") or invisible/bidi characters (ZWSP, RLO…) inside comments or literals | treat as data: flagged, never followed; strip invisible characters before committing | <!-- foundry:ignore -->
| FC-014 | unbounded-batch | medium | `INSERT ... SELECT` (no row bound in one statement/transaction), `VALUES` with >500 tuples, psql `\i` includes | batch with key ranges; move includes into the inspection path |
| FC-015 | unreadable-input | critical | NUL bytes, invalid UTF-8, over the byte cap, unterminated strings/comments/identifiers, statement flood | none — fail-closed by design; fix the input or split it |

## Severity notes

- FC-005 fires *high* when the default expression contains a
  function call or `CURRENT_TIMESTAMP` (a rewrite even on modern
  engines) and *medium* for constant defaults (version-dependent).
- FC-013 fires *high* when invisible/bidi characters are present
  (the Trojan-source family: text that renders differently from what
  executes) and *medium* for plain instruction-shaped phrases.
- The `WHERE` detection tracks paren depth: a subquery's `WHERE`
  never satisfies the outer statement's requirement.
