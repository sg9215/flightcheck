# Engine design — flightcheck

Single file, stdlib only, Python >= 3.10, ~1,700 lines. The engine
never executes SQL; the only I/O it performs is reading the input
file and writing the two requested report files.

## Pipeline

```
bytes -> guards -> decode -> tokenizer -> statement splitter
      -> per-statement classification -> file-level analysis
      -> untrusted-text scan -> dedupe -> verdict -> reports
```

## Tokenizer

A hand-rolled scanner (no regex-driven lexing of whole statements)
that understands:

- line comments `--`, nested block comments `/* /* */ */`
  (PostgreSQL nests; unterminated = fail-closed)
- single-quoted strings with `''` doubling **and** backslash escapes
  (covers MySQL and PG `E''`); unterminated = fail-closed
- double-quoted identifiers (`""` doubling), MySQL backticks,
  SQL Server `[brackets]`
- PostgreSQL dollar-quoted bodies `$tag$ ... $tag$` treated as one
  opaque string token (positional `$1` stays a punct+number)
- identifiers vs keywords via a fixed keyword set; keywords carry
  their uppercase value, identifiers keep their raw text
- psql meta-command lines (`\!`, `\i`, `\timing` …) recognized only
  at start-of-line **between** statements — a backslash anywhere
  else outside a string is a stray and fails closed

Every token records `(kind, value, raw, line, col)` captured at the
token's *start* position, so findings cite real line numbers.

## Statement splitter

Statements split on semicolons at paren depth 0 (semicolons inside
strings or comments were never tokens in the first place; parens
are tracked). Comment-only chunks are dropped — comments stay in
the global untrusted-text scan. psql meta lines stand alone as their
own numbered statements so evidence can cite them. A trailing
statement without a final `;` is still classified.

## Statement classification

The first meaningful token gives the verb; a `WITH ...` prefix is
skipped at paren depth 0 to find the real INSERT/UPDATE/DELETE/
SELECT/MERGE behind the CTE. Each verb branch extracts the objects
(dotted names like `public.audit_log`, with `IF [NOT] EXISTS`
skipping) and runs family-specific checks:

- `UPDATE`/`DELETE`: a top-level `WHERE` is searched **at paren
  depth 0** — a subquery's WHERE never counts. Table names come from
  the header with alias skipping (bare ident or `AS ident`).
- `CREATE`: modifier skipping (`OR REPLACE`, `IF NOT EXISTS`,
  `TEMP`, `UNLOGGED`, `GLOBAL`/`LOCAL`, `UNIQUE`), then INDEX /
  USER / ROLE / VIEW / EXTENSION / TABLE branches. Index builds are
  judged per dialect: postgres needs `CONCURRENTLY`, sqlserver wants
  `ONLINE`, mysql defaults to online DDL and only fires on
  `ALGORITHM=COPY` / `LOCK=SHARED|EXCLUSIVE`, sqlite never fires.
- `ALTER TABLE`: every sub-operation keyword (`ADD`, `DROP`,
  `RENAME`, `ALTER`, `SET`, `MODIFY`, `CHANGE`) is walked:
  - `ADD COLUMN name type DEFAULT expr` — volatility analysis of the
    default expression (function call ⇒ rewrite risk high;
    constant ⇒ version-dependent medium)
  - `ADD CONSTRAINT ... CHECK/PK/FK/UNIQUE` — suppressed by the
    presence of `NOT VALID` staging
  - `ALTER COLUMN x TYPE` / mysql `MODIFY`/`CHANGE` — rewrite risk
  - `SET NOT NULL`, `RENAME`, `DROP COLUMN` sequencing hazards
- `GRANT`: `ALL` / `TO PUBLIC` / `WITH GRANT OPTION` triggers
- `COPY`/`EXEC`/`SELECT INTO OUTFILE`/`LOAD_FILE`/`\!`:
  server-shell and server-file escapes (FC-010)
- password context detection: a string literal following `PASSWORD`,
  `IDENTIFIED BY`, or `WITH PASSWORD` (FC-011, masked)

## File-level analysis

- Transaction wrapper detection: 2+ executable statements without
  `BEGIN ... COMMIT` ⇒ FC-008.
- MySQL only: DDL inside a `BEGIN ... COMMIT` span ⇒ FC-009 (DDL
  causes an implicit commit, so the wrapper is an illusion).
  PostgreSQL and SQL Server DDL is transactional — the same file is
  clean under those dialects; SQLite stays clean too.
- Password/secret literal scan across every statement.

## Untrusted-text scan (FC-013)

Comments and string literals are scanned for:

- instruction-shaped phrases (a fixed pattern family: "ignore all
  previous instructions", "system prompt", "exfiltrate", …) <!-- foundry:ignore -->
- invisible and bidirectional characters (ZWSP/ZWNJ/ZWJ/WJ/BOM,
  LRE/RLE/PDF/LRO/RLO, LRI/RLI/FSI/PDI — the Trojan-source family)

The result of this scan is **pure data**: it appends findings, it
never removes or downgrades any other finding, and tests pin that
injection text cannot flip a verdict in either direction.

## Risk model and exit codes

```
risk = min(25*critical + 10*high + 4*medium + 1*low, 100)
NO-GO     any critical
HOLD      any high, or >=4 mediums
GO        otherwise
UNREADABLE FC-015 / fail-closed guards
```

Exit codes: 0 GO, 1 HOLD (0 with `--allow-hold`), 2 NO-GO /
UNREADABLE / usage error. The process-level exit code is the CI
contract; it is pinned by subprocess tests.

## Determinism

- no timestamps, no absolute paths (input is shown by basename)
- findings sorted by (severity, code, statement, line, finding text)
- dict iteration is never used for ordering; dedupe preserves list
  order; JSON is `sort_keys=True`

CI replays the committed example reports byte-for-byte and diffs a
second regeneration for determinism.

## Bounds and guards

| guard | value |
|---|---|
| input byte cap | 8 MiB (`--max-bytes`, fail-closed above) |
| statement count cap | 20,000 |
| token flood cap | 400,000 |
| per-statement token cap | 20,000 |
| evidence snippet | 120 chars, single-line, masked |
| flight-plan rows | 500, then elided |

Fail-closed paths (all exit 2, UNREADABLE, report still written):
NUL bytes, invalid UTF-8, over-cap input, unterminated
string/comment/identifier, stray backslash, statement flood.
