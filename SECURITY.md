# Security Policy

## Supported versions

Only the latest release line receives security fixes.

## Reporting a vulnerability

Open a private security advisory via the GitHub
"Report a vulnerability" option, or contact the maintainer through a
GitHub issue asking for a private channel. Please include a minimal
SQL file that reproduces the issue and the finding code you believe
is affected. Reports are triaged within 7 days.

## What this project considers a security issue

- Any path by which SQL text from an inspected migration could be
  executed, evaluated, or used to change engine behavior beyond
  the reported findings.
- Any leak of a credential-shaped literal into an unmasked report
  location (evidence, Markdown, JSON, stdout).
- Any write outside the report files explicitly requested on the
  command line.
- Any unbounded read (a crafted migration that makes the engine
  consume more than the documented caps, or loop without guard).
- A verdict of GO on input that should be NO-GO or UNREADABLE
  (fail-open behavior).
- Injection-shaped SQL text changing any verdict (it must only
  produce FC-013 findings).

## Design guarantees (and their tests)

- The engine imports only stdlib modules (`argparse`, `hashlib`,
  `json`, `os`, `re`, `sys`) - no subprocess, no socket, no urllib,
  and no `eval`/`exec`/bare `compile` anywhere in the source
  (test-pinned). <!-- foundry:ignore -->
- The engine never executes SQL and never connects to a database;
  tests hash the input file before and after inspection and assert
  no filesystem changes beyond the requested reports.
- SQL is untrusted data: injection phrases and invisible characters
  are flagged (FC-013) and cannot change any verdict (pinned in
  both directions); credential-shaped literals are masked in every
  output surface (pinned, including inside evidence snippets).
- Bounded reads are pinned by tests (input byte cap, statement cap,
  token guards, evidence length).
- Corrupt/binary input fails closed as UNREADABLE (FC-015) -
  pinned by tests including the process-level exit code.

## Out of scope by design

- Executing, repairing or rewriting migrations (the engine is an
  inspection layer, deliberately without any execution path).
- Verifying that a migration would succeed against a live database
  (plan validity, object existence, permissions, row counts).
- Judging semantic content beyond token-level classification.

## Disclosure

The GitHub advisory gets a CVE request if confirmed; fixes land in
a patch release with a regression test before publication.
