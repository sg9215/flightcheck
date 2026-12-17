<p align="center"><img src="assets/banner.png" alt="flightcheck" width="880"></p>

# flightcheck

**No SQL takes off before its checklist.**

[![CI](https://github.com/sg9215/flightcheck/actions/workflows/ci.yml/badge.svg)](https://github.com/sg9215/flightcheck/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-blue)](https://www.python.org)
[![Dependencies](https://img.shields.io/badge/dependencies-0-success)](#)
[![Tests](https://img.shields.io/badge/tests-239-brightgreen)](tests/)
[![Finding codes](https://img.shields.io/badge/finding%20codes-15-informational)](references/finding-codes.md)

Pre-flight inspection for database migrations: a static, offline,
zero-dependency engine that reads a `.sql` file and renders an
evidence-cited verdict — **GO / HOLD / NO-GO / UNREADABLE** — with a
15-code finding taxonomy, a statement-by-statement flight plan with
per-dialect lock notes, and a 0–100 risk score. Dialect-aware for
PostgreSQL, MySQL, SQLite and SQL Server.

The engine never executes SQL and never connects to a database. The
danger is proven by token-level analysis, not by detonation.

## The problem

Agents and engineers hand each other SQL migrations all day —
model-generated schema changes, deployment scripts, `hotfix.sql`
from a chat thread — and every one runs with live credentials
against a real database. The classic failures are silent until the
outage:

- an `UPDATE` that lost its `WHERE` rewrites every row
  (FC-001) — GitLab's 2017 postmortem is the canonical war story
  for the data-loss class ([about.gitlab.com](https://about.gitlab.com/blog/postmortem-of-database-outage-of-january-31))
- `DROP TABLE` / `TRUNCATE` with no rehearsal (FC-002/003)
- `CREATE INDEX` without `CONCURRENTLY` blocks writes on the table
  for the whole build (FC-004) — PostgreSQL takes a SHARE lock for
  the entire scan ([postgresql.org](https://www.postgresql.org/docs/current/sql-createindex.html))
- `ADD COLUMN ... DEFAULT now()` forces a table rewrite even on PG
  11+ (FC-005); constraints scan the table under lock unless staged
  `NOT VALID` (FC-006)
- a rename mid-rollout breaks code still reading the old name
  (FC-007); MySQL DDL inside `BEGIN...COMMIT` implicitly commits,
  so the wrapper is an illusion (FC-009) ([dev.mysql.com](https://dev.mysql.com/doc/refman/8.4/en/implicit-commit.html))
- `COPY ... FROM PROGRAM`, psql `\!`, `INTO OUTFILE`,
  `xp_cmdshell` — SQL that reaches the server's shell (FC-010)
- a password literal that lands in version control and every
  backup (FC-011)

`unzip -l`-equivalents for SQL (a `SHOW` query) show the shape but
do no math. strong_migrations blocks at runtime inside Rails;
Atlas needs a Go toolchain and a dev database. flightcheck is the
pre-flight layer: one command, one file, evidence on every line.

## What a verdict looks like

Verbatim from the committed report on `examples/fixtures/drop-chaos.sql`:

```
**Verdict:** **NO-GO** - risk 100/100

| 1 | FC-001 unconditional-write | critical | 2 (3) | DELETE without a top-level WHERE removes every row of sessions | DELETE FROM sessions |
| 2 | FC-001 unconditional-write | critical | 3 (4) | UPDATE without a top-level WHERE rewrites every row of users | UPDATE users SET flags = 0 |
| 3 | FC-002 irreversible-drop | critical | 1 (2) | DROP TABLE audit_log is irreversible without an up-to-date backup | /* ... */ DROP TABLE audit_log |
| 4 | FC-003 mass-truncate | critical | 4 (5) | TRUNCATE discards every row of events | TRUNCATE events |
```

Every finding cites the statement number, the line, the shape that
triggered it and the safer pattern. The flight plan lists every
statement with its class, objects and lock impact for the chosen
dialect.

## Install

```bash
git clone https://github.com/sg9215/flightcheck
cd flightcheck
python3 flightcheck.py inspect migration.sql --dialect postgres
```

That's the whole install: Python 3.10+, no dependencies, no network.

## Usage

```bash
python3 flightcheck.py inspect migration.sql \
    --report out.md --json out.json   # save the evidence
python3 flightcheck.py codes                          # the taxonomy
echo $?   # 0 GO · 1 HOLD · 2 NO-GO / UNREADABLE
```

Exit codes are a contract — wire them straight into CI:

```bash
python3 flightcheck.py inspect deploy.sql --dialect postgres \
    || exit 1        # NO-GO stops the pipeline
```

`--allow-hold` downgrades HOLD to exit 0 when a human has already
accepted the risk.

## What makes it different

- **Pre-flight, not runtime.** strong_migrations' check set, moved
  out of the framework and into a static, evidence-cited report that
  runs before anything reaches a database, an agent or a reviewer.
- **Dialect-aware and honest about it.** Same file, different
  verdicts: `CREATE INDEX` fires FC-004 on PostgreSQL, stays silent
  on SQLite (single-writer anyway) and on MySQL default-online
  InnoDB; `BEGIN + DDL` fires FC-009 on MySQL and stays clean on
  PostgreSQL and SQL Server, where DDL is transactional.
- **The WHERE that doesn't count.** `UPDATE t SET x = (SELECT y
  FROM u WHERE ...)` still fires FC-001 — subquery predicates are
  tracked by paren depth and never satisfy the outer statement.
- **Untrusted-data discipline.** SQL comments are an injection
  channel into whoever reads the report; they are flagged as data
  (FC-013), provably unable to alter verdicts, and invisible
  characters (Trojan-source) fire high.
- **Masked everywhere.** Password literals become `***` in every
  output surface — evidence, Markdown, JSON, stdout.
- **Deterministic.** Same input, byte-identical reports; CI
  replays the committed examples and diffs.

## Architecture

One stdlib-only engine file: hand-rolled SQL tokenizer (nested
comments, `''`/backslash escapes, dollar-quoting, backticks,
brackets, psql meta lines) → top-level statement splitter →
per-verb classifiers (CREATE/ALTER sub-operation walker) →
file-level transaction/credential analysis → untrusted-text scan →
verdict. Bounded everywhere: 8 MiB cap, 20k statements, 120-char
evidence, fail-closed UNREADABLE for anything malformed.

See [references/engine-design.md](references/engine-design.md) for
the full pipeline, [references/finding-codes.md](references/finding-codes.md)
for the taxonomy with remediation patterns, and
[references/threat-model.md](references/threat-model.md) for the
security model and the alternatives landscape.

## Security model

- Zero dependencies; imports only `argparse, hashlib, json, os, re,
  sys` — no database driver, no socket, no subprocess, and no
  `eval`/`exec` anywhere in the source (test-pinned).
- Never executes SQL; tests hash the input before and after to
  prove read-only behavior.
- Never connects anywhere. No telemetry, no lookups.
- SQL is untrusted data: injection-shaped comments and
  invisible characters are flagged (FC-013) and cannot alter any
  verdict; credential-shaped literals are masked in every report.
- Fail-closed: binary input, over-cap files, unterminated
  constructs → UNREADABLE, exit 2 — never a silent pass.

Report vulnerabilities through GitHub's private security advisory
(see [SECURITY.md](SECURITY.md)).

## Testing

```bash
cd tests && python3 -m unittest discover -v   # 239 tests
```

Coverage highlights: both directions for every finding code
(must-fire / must-stay-silent), dialect matrix (same file, four
dialects), verdict thresholds, exit-code contract at process level,
injection resistance in both directions, credential masking across
all surfaces, read-only proof, byte-identical determinism, bounded
evidence, fail-closed guards, and regressions for every engine
trap found while building it (keyword gaps, `ALTER COLUMN TYPE`
offset math, dotted-name capture, mysql `ADD INDEX` lock options).

CI (GitHub Actions, matrix 3.10–3.13) runs the suite, replays the
committed example reports byte-for-byte, re-runs them for
determinism, proves fixtures are unmodified after inspection, and
pins the taxonomy.

## Known limitations (honest list)

- **Token-level, not an AST.** Rare or unusual statement shapes can
  fall into the generic plan row — the failure direction is
  "unclassified", never a fabricated finding, but a check can be
  missed.
- **No row counts, no liveness.** Lock notes are per-dialect
  knowledge, not per-table statistics; the engine cannot verify the
  migration would succeed.
- **`WITH ... DELETE/UPDATE` CTE main-verb edge**: the engine classifies
  the outer statement; a mutating CTE alone is currently noted in
  the plan rather than cross-examined.
- **Heuristic thresholds** (500-tuple VALUES, 4-medium HOLD) are
  documented defaults, not laws.
- MySQL 8 "instant" DDL nuances: FC-005 medium for constant
  defaults assumes engine knowledge you should confirm.

## License

MIT — see [LICENSE](LICENSE). © 2026 sg9215

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Quality over quantity,
evidence over claims: CI byte-replays the committed reports, so
docs and examples move with behavior in the same PR.
