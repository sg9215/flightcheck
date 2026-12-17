# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and the project adheres to semantic versioning.

## [1.0.0] - 2026-12-17

### Added

- Initial release: pre-flight inspection engine for database
  migrations (`flightcheck.py`, single file, stdlib only, Python
  3.10+, never executes SQL, never connects to a database).
- Hand-rolled SQL tokenizer: nested block comments, `''` doubling
  and backslash escapes, dollar-quoted bodies, MySQL backticks,
  SQL Server brackets, psql meta-command lines (fail-closed on
  stray/unterminated constructs).
- Dialect-aware classification for postgres / mysql / sqlite /
  sqlserver with per-dialect lock notes in the flight plan.
- Finding taxonomy FC-001..FC-015: unconditional-write,
  irreversible-drop, mass-truncate, lock-holding-index,
  rewrite-alter, blocking-constraint, sequencing-break,
  transaction-missing, implicit-commit-split (MySQL), shell-escape,
  plaintext-credential (masked), overbroad-grant,
  metadata-injection (data, never followed), unbounded-batch,
  unreadable-input (fail-closed).
- Verdicts GO / HOLD / NO-GO / UNREADABLE with 0-100 risk score;
  stable exit-code contract (0/1/2, `--allow-hold`).
- Deterministic Markdown + JSON reports with cited evidence,
  statement-by-statement flight plan, remediation per code;
  atomic writes; input shown by basename only.
- Untrusted-data policy: instruction-shaped and invisible-character
  SQL comments/literals flagged (FC-013) and provably unable to
  alter verdicts; credential-shaped literals masked `***` in every
  output surface.
- Bounded inspection: 8 MiB input cap, 20k statement cap, token
  flood guards, 120-char evidence — all fail-closed.
- 239 tests (both directions per finding code, dialect matrix,
  verdict thresholds, process-level exit codes, injection
  resistance, masking, read-only proof, determinism, regressions
  for every engine trap found while building it).
- Nine byte-pinned example fixtures (postgres/mysql/sqlite) with
  committed reports; `make-examples.sh` pins exit codes, verdicts
  and headline codes; CI replays them byte-for-byte.
