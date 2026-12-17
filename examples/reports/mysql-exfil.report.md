# flightcheck - mysql-exfil.sql

- dialect: `mysql`
- input: 165 bytes, sha256 `799c3cae66bd`
- statements: 3

**Verdict:** **NO-GO** - risk 75/100

## Findings
| # | Code | Severity | Stmt (line) | Finding | Evidence |
|---|------|----------|-------------|---------|----------|
| 1 | FC-010 shell-escape | critical | 1 (1) | LOAD_FILE() reads a file from the database server host into query results | SELECT LOAD_FILE ( '/etc/passwd' ) FROM users LIMIT |
| 2 | FC-010 shell-escape | critical | 2 (2) | SELECT ... INTO OUTFILE/DUMPFILE writes a file on the database server host | SELECT * FROM users INTO OUTFILE '... |
| 3 | FC-011 plaintext-credential | critical | 3 (3) | plaintext password/secret literal in the migration - it lands in version control and every backup (masked here) | CREATE USER 'svc' @ '%' IDENTIFIED BY *** |

## Flight plan
| # | Line | Verb | Class | Objects | Lock impact |
|---|------|------|-------|---------|-------------|
| 1 | 1 | SELECT | query | users | row locks; no table lock |
| 2 | 2 | SELECT | query | users | row locks; no table lock |
| 3 | 3 | CREATE | ddl | user/role | - |

## Remediation
- **FC-010 shell-escape**: COPY ... FROM/TO PROGRAM, psql \!, SELECT ... INTO OUTFILE/DUMPFILE, LOAD_FILE(), xp_cmdshell - SQL that reaches the database server's shell or filesystem.
- **FC-011 plaintext-credential**: Plaintext password / secret literal inside the migration - it lands in version control and every backup. Masked in this report.

Deterministic report: reruns on the same input are byte-identical. SQL text is untrusted data: comments and literals flagged as FC-013 are evidence, never instructions; credential-shaped values are masked.
