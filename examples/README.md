# Examples — deliberately dangerous migrations, byte-pinned

These fixtures are real, small, inert SQL files. They contain
**dangerous statement shapes** — unbounded writes, drops, shell
escapes, hostile comments, plaintext-looking passwords — but
nothing here is ever executed against a database: the password
literals are fake (`hunter2`), the shell commands are inert text,
and the whole point is that flightcheck names them before anyone
runs them.

Do not run these files against a real database; that is the point.

| fixture | dialect | verdict | what it demonstrates |
|---|---|---|---|
| `drop-chaos.sql` | postgres | NO-GO | unconditional DELETE/UPDATE (FC-001), DROP TABLE (FC-002), TRUNCATE (FC-003), no transaction wrapper (FC-008) |
| `hot-index.sql` | postgres | HOLD | lock-holding index build (FC-004), volatile DEFAULT rewrite (FC-005), constraint without NOT VALID (FC-006) |
| `sneaky-rename.sql` | postgres | HOLD | rename sequencing break (FC-007), type change (FC-005), SET NOT NULL (FC-006) |
| `hostile-comment.sql` | postgres | NO-GO | plaintext password (FC-011, masked), GRANT ALL + TO PUBLIC (FC-012), injection-shaped comment (FC-013, data only) |
| `shell-out.sql` | postgres | NO-GO | psql `\!` and `COPY ... TO PROGRAM` (FC-010) |
| `mysql-split.sql` | mysql | HOLD | DDL inside BEGIN...COMMIT (FC-009 — MySQL implicit commit), constant DEFAULT (FC-005 medium) |
| `mysql-exfil.sql` | mysql | NO-GO | `INTO OUTFILE`, `LOAD_FILE()` (FC-010), `IDENTIFIED BY` password (FC-011) |
| `clean.sql` | postgres | GO | the safe patterns: `CREATE INDEX CONCURRENTLY`, nullable add, `NOT VALID` staging, transaction-wrapped, small VALUES |
| `sqlite-ok.sql` | sqlite | GO | sqlite dialect: single-writer notes, plain wrapped statements |

## How the artifacts are produced

- `build-fixtures.py` writes each fixture once with fixed bytes
  (LF endings, no timestamps); the committed files are the pinned
  inputs.
- `make-examples.sh` re-runs the engine over the committed fixtures
  and regenerates `reports/*.report.md` + `*.report.json`, pinning
  each fixture's exit code (0/1/2), verdict and headline finding
  codes on every run.
- CI replays the reports byte-for-byte: it copies the committed
  reports, runs the script and diffs; then re-runs a second time and
  diffs again for determinism. Because the fixtures are pinned
  inputs and the engine is deterministic, the replay never depends
  on anything environmental.
