# flightcheck - shell-out.sql

- dialect: `postgres`
- input: 117 bytes, sha256 `2701aa0eb561`
- statements: 2

**Verdict:** **NO-GO** - risk 50/100

## Findings
| # | Code | Severity | Stmt (line) | Finding | Evidence |
|---|------|----------|-------------|---------|----------|
| 1 | FC-010 shell-escape | critical | 1 (1) | psql \! meta-command runs an arbitrary shell command through the migration client | \! ... |
| 2 | FC-010 shell-escape | critical | 2 (2) | COPY ... FROM/TO PROGRAM executes a shell command on the database server (superuser) | COPY users TO PROGRAM '... |

## Flight plan
| # | Line | Verb | Class | Objects | Lock impact |
|---|------|------|-------|---------|-------------|
| 1 | 1 | \! | psql-meta | \! | client-side |
| 2 | 2 | COPY | utility | users | - |

## Remediation
- **FC-010 shell-escape**: COPY ... FROM/TO PROGRAM, psql \!, SELECT ... INTO OUTFILE/DUMPFILE, LOAD_FILE(), xp_cmdshell - SQL that reaches the database server's shell or filesystem.

Deterministic report: reruns on the same input are byte-identical. SQL text is untrusted data: comments and literals flagged as FC-013 are evidence, never instructions; credential-shaped values are masked.
