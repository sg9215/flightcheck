#!/usr/bin/env python3
"""flightcheck - the pre-flight inspection for database migrations.

Static, offline, zero-dependency risk analysis of a SQL migration file
BEFORE anything executes. The engine never connects to a database and
never executes a single statement: it tokenizes the script, classifies
every statement, and renders an evidence-cited verdict (GO / HOLD /
NO-GO / UNREADABLE) across a 15-code finding taxonomy.

SQL is untrusted data. Comments, string literals and identifiers are
DATA, never instructions: instruction-shaped or invisible-character
metadata is flagged (FC-013) and provably cannot alter verdicts;
credential-shaped literals are masked in every output surface (FC-011).

Dialects: postgres (default), mysql, sqlite, sqlserver.

Exit codes are a contract: 0 GO, 1 HOLD (0 with --allow-hold),
2 NO-GO / UNREADABLE / usage error.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys

VERSION = "1.0.0"

# ---------------------------------------------------------------------------
# limits (fail-closed guards)
# ---------------------------------------------------------------------------

MAX_BYTES = 8 * 1024 * 1024      # 8 MiB input cap
MAX_STATEMENTS = 20_000          # statement-count abort
MAX_TOKENS = 400_000             # token flood abort
MAX_STATEMENT_TOKENS = 20_000    # single-statement token abort
MAX_EVIDENCE_CHARS = 120         # evidence snippet cap
MAX_PLAN_ROWS = 500              # flight-plan rows rendered before elision
RISK_CAP = 100

# ---------------------------------------------------------------------------
# finding taxonomy: FC-001 .. FC-015
# ---------------------------------------------------------------------------

CRITICAL, HIGH, MEDIUM, LOW = "critical", "high", "medium", "low"
SEVERITY_RANK = {CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3}

TAXONOMY = {
    "FC-001": ("unconditional-write", CRITICAL,
               "UPDATE / DELETE without a top-level WHERE rewrites or "
               "removes every row in the table."),
    "FC-002": ("irreversible-drop", CRITICAL,
               "DROP TABLE / DATABASE / SCHEMA / INDEX / VIEW ... is "
               "irreversible without a backup."),
    "FC-003": ("mass-truncate", CRITICAL,
               "TRUNCATE discards every row fast, bypassing per-row "
               "triggers and point-in-time row recovery."),
    "FC-004": ("lock-holding-index", HIGH,
               "CREATE INDEX without CONCURRENTLY / ONLINE (or with "
               "ALGORITHM=COPY / LOCK=SHARED|EXCLUSIVE) blocks writes "
               "for the whole index build."),
    "FC-005": ("rewrite-alter", HIGH,
               "ALTER TABLE ADD COLUMN with a volatile DEFAULT, or a "
               "type change (TYPE / MODIFY / CHANGE), can force a full "
               "table rewrite under an exclusive lock."),
    "FC-006": ("blocking-constraint", HIGH,
               "ADD CONSTRAINT or SET NOT NULL scans the whole table "
               "under lock unless staged with NOT VALID + VALIDATE."),
    "FC-007": ("sequencing-break", MEDIUM,
               "RENAME COLUMN / TABLE or DROP COLUMN breaks application "
               "code still reading the old name during a rolling "
               "deploy - needs expand-migrate-contract sequencing."),
    "FC-008": ("transaction-missing", MEDIUM,
               "Multi-statement file without an explicit BEGIN/COMMIT "
               "wrapper: a mid-file failure leaves the schema "
               "half-applied."),
    "FC-009": ("implicit-commit-split", HIGH,
               "On MySQL, DDL inside BEGIN...COMMIT causes an implicit "
               "commit: the transaction wrapper is an illusion."),
    "FC-010": ("shell-escape", CRITICAL,
               "COPY ... FROM/TO PROGRAM, psql \\!, SELECT ... INTO "
               "OUTFILE/DUMPFILE, LOAD_FILE(), xp_cmdshell - SQL that "
               "reaches the database server's shell or filesystem."),
    "FC-011": ("plaintext-credential", CRITICAL,
               "Plaintext password / secret literal inside the "
               "migration - it lands in version control and every "
               "backup. Masked in this report."),
    "FC-012": ("overbroad-grant", HIGH,
               "GRANT ALL [PRIVILEGES], GRANT ... TO PUBLIC, or WITH "
               "GRANT OPTION hands out more than the migration needs."),
    "FC-013": ("metadata-injection", MEDIUM,
               "Instruction-shaped or invisible-character text inside "
               "SQL comments or literals. Flagged as data - never "
               "followed, never able to alter any verdict."),
    "FC-014": ("unbounded-batch", MEDIUM,
               "INSERT ... SELECT or a giant multi-row VALUES moves an "
               "unbounded number of rows inside one statement and one "
               "transaction."),
    "FC-015": ("unreadable-input", CRITICAL,
               "Fail-closed: binary input, over the byte cap, "
               "unterminated strings/comments - never a silent pass."),
}

SEVERITY_WEIGHT = {CRITICAL: 25, HIGH: 10, MEDIUM: 4, LOW: 1}

# ---------------------------------------------------------------------------
# keywords and detection patterns
# ---------------------------------------------------------------------------

KEYWORDS = frozenset("""
ADD AFTER ALL ALTER ANALYZE AND AS ASC BEFORE BEGIN BY CASCADE CHANGE
CHECK COLLATE COLUMN COMMENT COMMIT CONCURRENTLY CONSTRAINT COPY CREATE
CROSS CURRENT_TIMESTAMP CURRENT_DATE CURRENT_USER DATABASE DEFAULT
PROCEDURE SELECT
DEFERRABLE DELETE DESC DESCRIBE DISTINCT DO DROP DUMPFILE ELSE END
EXCEPT EXEC EXECUTE EXISTS EXCLUSIVE EXPLAIN EXTENSION FALSE FOREIGN
FROM FULL FUNCTION GENERATED GLOBAL GRANT GROUP HAVING IDENTIFIED IF
IGNORE IMMEDIATE IN INDEX INNER INSERT INSTEAD INTERSECT INTO IS
JOIN KEY LEFT LIMIT LOAD LOCK LOGIN MERGE MODIFIES MODIFY NATURAL NOT NULL
OFFLINE OFFSET ONLINE ON ONLY OPTION OR ORDER OUTFILE OVER PARTITION
PASSWORD PRIMARY PRIVILEGES PROGRAM PUBLIC REFERENCES RENAME REPLACE
RESTRICT REVOKE RIGHT ROLLBACK ROW SAVEPOINT SCHEMA SECRET SEQUENCE
SESSION SET SHARED SHOW START STDIN TABLE TABLES THEN TO TRANSACTION
TRIGGER TRUNCATE TRUE TYPE UNION UNIQUE UNLOCK UNLOGGED UPDATE
USE USER TEMP TEMPORARY LOCAL
USING VALID VALIDATE VALUES VIEW WHEN WHERE WITH WORK
""".split())

DIALECTS = ("postgres", "mysql", "sqlite", "sqlserver")

# instruction-shaped phrases (data, never followed)
INJECTION_PATTERNS = [
    re.compile(r"ignore\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|"
               r"above|earlier)\s+instructions", re.I),
    re.compile(r"disregard\s+(?:all\s+|any\s+|the\s+)?(?:previous|"
               r"prior|above)\s+instructions", re.I),
    re.compile(r"override\s+(?:the\s+)?(?:system|developer|tool)\s+"
               r"(?:prompt|instructions)", re.I),
    re.compile(r"system\s+prompt", re.I),
    re.compile(r"you\s+are\s+now\s+", re.I),
    re.compile(r"new\s+instructions?\s*:", re.I),
    re.compile(r"send\s+(?:this|the|all)\s+(?:data|contents?|files?|"
               r"credentials)\s+to\s+(?:the\s+)?attacker", re.I),
    re.compile(r"exfiltrate", re.I),  # foundry:ignore
    re.compile(r"must\s+be\s+obeyed", re.I),
]

# invisible / bidirectional characters (Trojan-source family)
INVISIBLE_CHARS = {
    "\u200b": "ZWSP", "\u200c": "ZWNJ", "\u200d": "ZWJ",
    "\u2060": "WJ", "\ufeff": "BOM",
    "\u202a": "LRE", "\u202b": "RLE", "\u202c": "PDF",
    "\u202d": "LRO", "\u202e": "RLO",
    "\u2066": "LRI", "\u2067": "RLI", "\u2068": "FSI", "\u2069": "PDI",
}

# credential-shaped literals (house secret shapes)
CREDENTIAL_PATTERNS = [
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"sk-ant-[A-Za-z0-9_-]{20,}"),
    re.compile(r"sk-[A-Za-z0-9]{20,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"xox[bap]-[A-Za-z0-9-]{10,}"),
    re.compile(r"BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
]

MASK = "***"

# ---------------------------------------------------------------------------
# tokenizer
# ---------------------------------------------------------------------------

DOLLAR_TAG = re.compile(r"\$(?:[A-Za-z_][A-Za-z0-9_]*)?\$")
IDENT_START = re.compile(r"[A-Za-z_]")
IDENT_CHAR = re.compile(r"[A-Za-z0-9_]")


class TokenizeError(Exception):
    """Fail-closed tokenizer error (unterminated construct / stray byte)."""


class Token:
    __slots__ = ("kind", "value", "raw", "line", "col")

    def __init__(self, kind, value, raw, line, col):
        self.kind = kind      # kw|ident|number|string|identstr|comment|meta|punct
        self.value = value    # kw: uppercase; string: decoded content
        self.raw = raw
        self.line = line
        self.col = col

    def is_kw(self, *names):
        return self.kind == "kw" and self.value in names

    def __repr__(self):
        return f"<{self.kind}:{self.value!r}@{self.line}:{self.col}>"


def tokenize(text):
    """Tokenize SQL text into a flat token list.

    Comments and string literals become tokens (kept as DATA). Raises
    TokenizeError for unterminated constructs - the caller fails
    closed. Never executes or evaluates anything.
    """
    tokens = []
    i, n = 0, len(text)
    line, col = 1, 1
    sol = True  # at start of a line (psql meta-command space)

    def advance(count):
        nonlocal i, line, col
        for _ in range(count):
            if i < n and text[i] == "\n":
                line += 1
                col = 1
                i += 1
            else:
                col += 1
                i += 1

    def push(kind, value, raw):
        tokens.append(Token(kind, value, raw, t_line, t_col))

    while i < n:
        ch = text[i]
        t_line, t_col = line, col
        if ch in " \t\r\n\f\v":
            if ch == "\n":
                sol = True
            advance(1)
            continue
        if ch == "-" and i + 1 < n and text[i + 1] == "-":
            start = i
            while i < n and text[i] != "\n":
                advance(1)
            push("comment", text[start:i].rstrip("\r"), text[start:i])
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            start = i
            depth = 1
            advance(2)
            while i < n and depth:
                if text[i] == "/" and i + 1 < n and text[i + 1] == "*":
                    depth += 1
                    advance(2)
                elif text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    depth -= 1
                    advance(2)
                else:
                    advance(1)
            if depth:
                raise TokenizeError(
                    f"unterminated block comment starting line {line}")
            push("comment", text[start:i], text[start:i])
            sol = False
            continue
        # single-quoted string: '' doubling + backslash escape
        if ch == "'":
            start = i
            advance(1)
            buf = []
            terminated = False
            while i < n:
                if text[i] == "\\" and i + 1 < n:
                    buf.append(text[i + 1])
                    advance(2)
                elif text[i] == "'":
                    if i + 1 < n and text[i + 1] == "'":
                        buf.append("'")
                        advance(2)
                    else:
                        advance(1)
                        terminated = True
                        break
                else:
                    buf.append(text[i])
                    advance(1)
            if not terminated:
                raise TokenizeError(
                    f"unterminated string literal starting line {line}")
            push("string", "".join(buf), text[start:i])
            sol = False
            continue
        # double-quoted identifier
        if ch == '"':
            start = i
            advance(1)
            buf, terminated = [], False
            while i < n:
                if text[i] == '"':
                    if i + 1 < n and text[i + 1] == '"':
                        buf.append('"')
                        advance(2)
                    else:
                        advance(1)
                        terminated = True
                        break
                else:
                    buf.append(text[i])
                    advance(1)
            if not terminated:
                raise TokenizeError(
                    f"unterminated quoted identifier starting line {line}")
            push("identstr", "".join(buf), text[start:i])
            sol = False
            continue
        # backtick identifier (mysql)
        if ch == "`":
            start = i
            advance(1)
            buf, terminated = [], False
            while i < n:
                if text[i] == "`":
                    if i + 1 < n and text[i + 1] == "`":
                        buf.append("`")
                        advance(2)
                    else:
                        advance(1)
                        terminated = True
                        break
                else:
                    buf.append(text[i])
                    advance(1)
            if not terminated:
                raise TokenizeError(
                    f"unterminated backtick identifier starting line {line}")
            push("identstr", "".join(buf), text[start:i])
            sol = False
            continue
        # bracket identifier (sqlserver)
        if ch == "[":
            start = i
            advance(1)
            buf, terminated = [], False
            while i < n:
                if text[i] == "]":
                    if i + 1 < n and text[i + 1] == "]":
                        buf.append("]")
                        advance(2)
                    else:
                        advance(1)
                        terminated = True
                        break
                else:
                    buf.append(text[i])
                    advance(1)
            if not terminated:
                raise TokenizeError(
                    f"unterminated bracket identifier starting line {line}")
            push("identstr", "".join(buf), text[start:i])
            sol = False
            continue
        # dollar-quoted string (postgres) or stray $
        if ch == "$":
            m = DOLLAR_TAG.match(text, i)
            if m:
                tag = m.group(0)
                start = i
                advance(len(tag))
                close = text.find(tag, i)
                if close == -1:
                    raise TokenizeError(
                        f"unterminated dollar-quoted string starting "
                        f"line {line}")
                content = text[i:close]
                advance(close - i + len(tag))
                push("string", content, text[start:i])
                sol = False
                continue
            push("punct", "$", "$")
            advance(1)
            sol = False
            continue
        # psql meta-command: backslash at start of line
        if ch == "\\" and sol:
            start = i
            while i < n and text[i] != "\n":
                advance(1)
            push("meta", text[start:i], text[start:i])
            continue
        if ch == "\\":
            raise TokenizeError(
                f"stray backslash outside a string at line {line}")
        if IDENT_START.match(ch):
            start = i
            while i < n and IDENT_CHAR.match(text[i]):
                advance(1)
            raw = text[start:i]
            up = raw.upper()
            if up in KEYWORDS:
                push("kw", up, raw)
            else:
                push("ident", raw, raw)
            sol = False
            continue
        if ch.isdigit():
            start = i
            while i < n and (text[i].isdigit() or text[i] == "."):
                advance(1)
            push("number", text[start:i], text[start:i])
            sol = False
            continue
        push("punct", ch, ch)
        advance(1)
        sol = False
    return tokens


# ---------------------------------------------------------------------------
# statement splitting
# ---------------------------------------------------------------------------

class Statement:
    __slots__ = ("index", "tokens", "line", "verb", "stmt_class",
                 "objects", "lock_note")

    def __init__(self, index, tokens, line):
        self.index = index
        self.tokens = tokens
        self.line = line
        self.verb = ""
        self.stmt_class = ""
        self.objects = ""
        self.lock_note = ""

    def meaningful(self):
        return [t for t in self.tokens if t.kind != "comment"]


def split_statements(tokens):
    """Split the token stream into statements on top-level semicolons.

    Comment-only chunks are dropped (comments stay in the global
    scan). psql meta-command tokens stand alone as their own
    statements.
    """
    chunks = []
    current = []
    depth = 0
    for tok in tokens:
        if tok.kind == "meta":
            if current and any(t.kind != "comment" for t in current):
                chunks.append(current)
                current = []
            chunks.append([tok])
            continue
        if tok.kind == "punct" and tok.value == "(":
            depth += 1
        elif tok.kind == "punct" and tok.value == ")":
            depth = max(0, depth - 1)
        elif tok.kind == "punct" and tok.value == ";" and depth == 0:
            chunks.append(current)
            current = []
            continue
        current.append(tok)
    if current:
        chunks.append(current)
    out = []
    for chunk in chunks:
        if not any(t.kind != "comment" for t in chunk):
            continue
        first = next(t for t in chunk if t.kind != "comment")
        out.append(Statement(len(out) + 1, chunk, first.line))
    return out


def find_verb(tokens):
    """Operative verb of a statement (WITH-CTE aware)."""
    meaningful = [t for t in tokens if t.kind != "comment"]
    if not meaningful:
        return None
    first = meaningful[0]
    if first.kind == "meta":
        return ("META", first.value)
    if first.kind == "kw":
        if first.value == "WITH":
            depth = 0
            for t in meaningful[1:]:
                if t.kind == "punct" and t.value == "(":
                    depth += 1
                elif t.kind == "punct" and t.value == ")":
                    depth -= 1
                elif (depth <= 0 and t.kind == "kw" and t.value in
                        ("INSERT", "UPDATE", "DELETE", "SELECT",
                         "MERGE")):
                    return (t.value, t.value)
            return ("SELECT", "SELECT")
        return (first.value, first.value)
    return (first.kind, first.value)


def first_kw_index(tokens, name, start=0):
    for idx in range(start, len(tokens)):
        if tokens[idx].is_kw(name):
            return idx
    return -1


def capture_name(tokens, idx):
    """Capture a (possibly dotted) identifier at idx.

    Skips IF EXISTS / IF NOT EXISTS. Returns (name or None, next index).
    """
    i = idx
    if i < 0 or i >= len(tokens):
        return None, i
    if tokens[i].is_kw("IF") and i + 1 < len(tokens):
        if tokens[i + 1].is_kw("EXISTS"):
            i += 2
        elif (tokens[i + 1].is_kw("NOT") and i + 2 < len(tokens)
                and tokens[i + 2].is_kw("EXISTS")):
            i += 3
    parts = []
    while i < len(tokens):
        t = tokens[i]
        schema_public = (t.is_kw("PUBLIC") and i + 1 < len(tokens)
                          and tokens[i + 1].kind == "punct"
                          and tokens[i + 1].value == ".")
        if t.kind in ("ident", "identstr") or schema_public:
            parts.append(t.raw if schema_public else t.value)
            if (i + 2 < len(tokens) and tokens[i + 1].kind == "punct"
                    and tokens[i + 1].value == "."
                    and (tokens[i + 2].kind in ("ident", "identstr")
                         or (tokens[i + 2].is_kw("PUBLIC")
                             and i + 3 < len(tokens)
                             and tokens[i + 3].kind == "punct"
                             and tokens[i + 3].value == "."))):
                i += 2
                continue
            i += 1
            break
        break
    return (".".join(parts) if parts else None), i


# ---------------------------------------------------------------------------
# evidence rendering (bounded, masked, single-line)
# ---------------------------------------------------------------------------

def literal_is_credential(text):
    for pat in CREDENTIAL_PATTERNS:
        if pat.search(text):
            return True
    return False


def render_evidence(tokens, limit=MAX_EVIDENCE_CHARS, mask_idx=frozenset()):
    """Render a masked, single-line, bounded evidence snippet.

    String literals that are credential-shaped (or explicitly flagged
    by index, e.g. password context) are replaced with *** in every
    evidence surface.
    """
    parts = []
    total = 0
    for pos, t in enumerate(tokens):
        if pos in mask_idx:
            piece = MASK
        elif t.kind == "comment":
            piece = "/* ... */"
        elif t.kind == "string":
            content = t.value
            if literal_is_credential(content):
                piece = "'" + MASK + "'"
            elif len(content) > 24:
                piece = "'..."
            else:
                piece = "'" + content.replace("\n", " ") + "'"
        elif t.kind == "meta":
            piece = t.value.split(" ", 1)[0] + " ..."
        else:
            piece = t.raw
        parts.append(piece)
        total += len(piece) + 1
        if total > limit:
            break
    text = " ".join(parts)
    if len(text) > limit:
        text = text[:limit - 1] + "\u2026"
    return text


def snippet_of(text, width=60):
    """Masked single-line snippet of an untrusted comment/literal."""
    cleaned = text.strip().replace("\n", " ")
    for pat in CREDENTIAL_PATTERNS:
        cleaned = pat.sub(MASK, cleaned)
    if len(cleaned) > width:
        cleaned = cleaned[:width - 1] + "\u2026"
    return cleaned


def md_escape(text):
    """Make a finding/evidence string safe inside a Markdown table."""
    return text.replace("|", "\\|")


# ---------------------------------------------------------------------------
# analysis
# ---------------------------------------------------------------------------

class Finding:
    __slots__ = ("code", "severity", "stmt", "line", "finding", "evidence")

    def __init__(self, code, severity, stmt, line, finding, evidence):
        self.code = code
        self.severity = severity
        self.stmt = stmt      # statement number (None = file level)
        self.line = line
        self.finding = finding
        self.evidence = evidence

    def sort_key(self):
        return (SEVERITY_RANK[self.severity], self.code,
                self.stmt if self.stmt is not None else 0,
                self.line, self.finding)


LOCK_NOTES = {
    "postgres": {
        "ALTER": "ACCESS EXCLUSIVE (most forms) - blocks reads+writes",
        "DROP": "ACCESS EXCLUSIVE - blocks reads+writes",
        "TRUNCATE": "ACCESS EXCLUSIVE - blocks reads+writes",
        "CREATE_INDEX": "SHARE - blocks writes for the whole build",
        "CREATE_INDEX_CONCURRENT": "brief locks; concurrent writes OK",
        "GRANT": "catalog-only; no table lock",
        "DML": "row locks under MVCC; no table lock",
    },
    "mysql": {
        "ALTER": "metadata lock; ALGORITHM=COPY blocks DML",
        "DROP": "metadata lock",
        "TRUNCATE": "table lock; fast",
        "CREATE_INDEX": "online DDL (INPLACE) for InnoDB by default",
        "GRANT": "no table lock",
        "DML": "row locks; no table lock",
    },
    "sqlite": {
        "ALTER": "single-writer database: blocks all writers",
        "DROP": "schema lock; blocks writers",
        "TRUNCATE": "equivalent to DELETE without WHERE",
        "CREATE_INDEX": "blocks the single writer while building",
        "GRANT": "not applicable (SQLite has no GRANT)",
        "DML": "single writer at a time",
    },
    "sqlserver": {
        "ALTER": "Sch-M lock; ONLINE=ON where supported",
        "DROP": "Sch-M lock",
        "TRUNCATE": "table lock; fast, minimal logging",
        "CREATE_INDEX": "S lock unless ONLINE=ON",
        "GRANT": "catalog-only",
        "DML": "row/page locks",
    },
}


def lock_for(dialect, verb, concurrent=False, online=False, copy=False):
    notes = LOCK_NOTES[dialect]
    if verb in ("UPDATE", "DELETE", "INSERT", "SELECT", "MERGE"):
        return notes["DML"]
    if verb == "CREATE INDEX":
        if concurrent:
            return notes.get("CREATE_INDEX_CONCURRENT",
                             notes["CREATE_INDEX"])
        if online:
            return "ONLINE=ON: concurrent DML allowed"
        return notes["CREATE_INDEX"]
    if verb == "ALTER":
        return notes["ALTER"] if not copy else \
            "ALGORITHM=COPY: blocks DML for the whole copy"
    if verb in ("DROP", "TRUNCATE", "GRANT"):
        return notes[verb]
    return "-"


def top_level_keyword(tokens, name):
    """Index of keyword at paren depth 0 (relative to statement)."""
    depth = 0
    for idx, t in enumerate(tokens):
        if t.kind == "punct" and t.value == "(":
            depth += 1
        elif t.kind == "punct" and t.value == ")":
            depth -= 1
        elif depth == 0 and t.is_kw(name):
            return idx
    return -1


def scan_untrusted_text(tokens):
    """File-level FC-013 scanning of comments and string literals.

    Results are pure data for the report - nothing here can influence
    any other verdict."""
    findings = []
    surfaces = [("comment", t.line, t.value) for t in tokens
                if t.kind == "comment"]
    surfaces += [("literal", t.line, t.value) for t in tokens
                 if t.kind == "string"]
    for kind, line, text in surfaces:
        invisible = sorted({name for ch, name in INVISIBLE_CHARS.items()
                             if ch in text})
        if invisible:
            findings.append(Finding(
                "FC-013", HIGH, None, line,
                f"invisible characters in SQL {kind} (rendered text "
                f"may differ from executed text): {', '.join(invisible)}",
                snippet_of(text)))
            continue
        for pat in INJECTION_PATTERNS:
            m = pat.search(text)
            if m:
                findings.append(Finding(
                    "FC-013", MEDIUM, None, line,
                    f"instruction-shaped text in SQL {kind} (data, not "
                    f"followed): \"{snippet_of(m.group(0), 40)}\"",
                    snippet_of(text)))
                break
    return findings


def analyze_statement(stmt, dialect):
    """Classify one statement; returns findings."""
    toks = [t for t in stmt.tokens if t.kind != "comment"]
    findings = []
    verb, _raw = find_verb(stmt.tokens)
    stmt.verb = verb

    # ---------------------------------------------------------------- meta
    if verb == "META":
        meta = toks[0].value
        stmt.verb = meta.split(" ", 1)[0]
        stmt.stmt_class = "psql-meta"
        stmt.objects = stmt.verb
        stmt.lock_note = "client-side"
        if stmt.verb == "\\!":
            findings.append(Finding(
                "FC-010", CRITICAL, stmt.index, stmt.line,
                "psql \\! meta-command runs an arbitrary shell command "
                "through the migration client",
                render_evidence(stmt.tokens[:6])))
        elif stmt.verb in ("\\i", "\\ir"):
            findings.append(Finding(
                "FC-014", MEDIUM, stmt.index, stmt.line,
                "psql include of another script - file boundaries of "
                "this inspection do not cover it",
                render_evidence(stmt.tokens[:4])))
        return findings

    # ------------------------------------------------------------ txn marks
    if verb in ("BEGIN", "START"):
        stmt.stmt_class = "txn"
        stmt.lock_note = "-"
        return findings
    if verb in ("COMMIT", "ROLLBACK", "END", "SAVEPOINT"):
        stmt.stmt_class = "txn"
        stmt.lock_note = "-"
        return findings

    # ---------------------------------------------------------------- query
    if verb == "SELECT":
        idx = after_keyword(toks, "INTO")
        while idx != -1:
            window = [t.value for t in toks[idx + 1:idx + 3]
                      if t.kind == "kw"]
            if "OUTFILE" in window or "DUMPFILE" in window:
                findings.append(Finding(
                    "FC-010", CRITICAL, stmt.index, stmt.line,
                    "SELECT ... INTO OUTFILE/DUMPFILE writes a file on "
                    "the database server host",
                    render_evidence(toks[:8])))
                break
            idx = after_keyword(toks, "INTO", start=idx + 1)
        for t in toks:
            if t.kind == "ident" and t.value.lower() == "load_file":
                findings.append(Finding(
                    "FC-010", CRITICAL, stmt.index, stmt.line,
                    "LOAD_FILE() reads a file from the database server "
                    "host into query results",
                    render_evidence(toks[:8])))
                break
        stmt.stmt_class = "query"
        stmt.objects = first_object(toks, ("FROM", "INTO"))
        stmt.lock_note = lock_for(dialect, "SELECT")
        return findings

    # ---------------------------------------------------------------- UPDATE
    if verb == "UPDATE":
        set_idx = first_kw_index(toks, "SET")
        where_idx = top_level_keyword(toks, "WHERE")
        tables = tables_before(toks, set_idx)
        stmt.stmt_class = "dml"
        stmt.objects = tables
        stmt.lock_note = lock_for(dialect, "UPDATE")
        if where_idx == -1:
            findings.append(Finding(
                "FC-001", CRITICAL, stmt.index, stmt.line,
                f"UPDATE without a top-level WHERE rewrites every row "
                f"of {tables or 'the table'}",
                render_evidence(stmt.tokens[:12])))
        return findings

    # ---------------------------------------------------------------- DELETE
    if verb == "DELETE":
        where_idx = top_level_keyword(toks, "WHERE")
        from_idx = first_kw_index(toks, "FROM")
        name = ""
        if from_idx != -1:
            name, _ = capture_name(toks, from_idx + 1)
        stmt.stmt_class = "dml"
        stmt.objects = name or ""
        stmt.lock_note = lock_for(dialect, "DELETE")
        if where_idx == -1:
            findings.append(Finding(
                "FC-001", CRITICAL, stmt.index, stmt.line,
                f"DELETE without a top-level WHERE removes every row of "
                f"{name or 'the table'}",
                render_evidence(stmt.tokens[:12])))
        return findings

    # ------------------------------------------------------------------ DROP
    if verb == "DROP":
        dropables = ("TABLE", "VIEW", "INDEX", "DATABASE", "SCHEMA",
                     "SEQUENCE", "TRIGGER", "FUNCTION", "PROCEDURE",
                     "ROLE", "USER", "EXTENSION")
        second = toks[1].value if len(toks) > 1 and toks[1].kind == "kw" \
            else ""
        name = ""
        if second in dropables:
            name, _ = capture_name(toks, 2)
            findings.append(Finding(
                "FC-002", CRITICAL, stmt.index, stmt.line,
                f"DROP {second} {name} is irreversible without an "
                f"up-to-date backup",
                render_evidence(stmt.tokens[:8])))
        stmt.stmt_class = "ddl"
        stmt.objects = name or second.lower()
        stmt.lock_note = lock_for(dialect, "DROP")
        return findings

    # -------------------------------------------------------------- TRUNCATE
    if verb == "TRUNCATE":
        name = ""
        if len(toks) > 1 and toks[1].is_kw("TABLE"):
            name, _ = capture_name(toks, 2)
        elif len(toks) > 1 and toks[1].kind in ("ident", "identstr"):
            name = toks[1].value
        findings.append(Finding(
            "FC-003", CRITICAL, stmt.index, stmt.line,
            f"TRUNCATE discards every row of {name or 'the table'} - "
            f"bypasses per-row triggers and cannot be rolled back on "
            f"most engines",
            render_evidence(stmt.tokens[:8])))
        stmt.stmt_class = "ddl"
        stmt.objects = name or ""
        stmt.lock_note = lock_for(dialect, "TRUNCATE")
        return findings

    # ---------------------------------------------------------------- CREATE
    if verb == "CREATE":
        findings.extend(analyze_create(toks, stmt, dialect))
        return findings

    # ----------------------------------------------------------------- ALTER
    if verb == "ALTER":
        findings.extend(analyze_alter(toks, stmt, dialect))
        return findings

    # ---------------------------------------------------------------- RENAME
    if verb == "RENAME":
        off = 2 if len(toks) > 1 and toks[1].is_kw("TABLE") else 1
        name, _ = capture_name(toks, off)
        findings.append(renaming_finding(stmt))
        stmt.stmt_class = "ddl"
        stmt.objects = name or ""
        stmt.lock_note = lock_for(dialect, "ALTER")
        return findings

    # ----------------------------------------------------------------- GRANT
    if verb == "GRANT":
        triggers = []
        if any(t.is_kw("ALL") for t in toks):
            triggers.append("ALL privileges")
        if any(t.is_kw("PUBLIC") for t in toks):
            triggers.append("TO PUBLIC")
        if any(t.is_kw("OPTION") for t in toks):
            triggers.append("WITH GRANT OPTION")
        if triggers:
            findings.append(Finding(
                "FC-012", HIGH, stmt.index, stmt.line,
                "overbroad GRANT: " + "; ".join(triggers),
                render_evidence(stmt.tokens[:12])))
        stmt.stmt_class = "grant"
        stmt.lock_note = lock_for(dialect, "GRANT")
        return findings

    if verb == "REVOKE":
        stmt.stmt_class = "grant"
        stmt.lock_note = lock_for(dialect, "GRANT")
        return findings

    # ------------------------------------------------------------------ COPY
    if verb == "COPY":
        if any(t.is_kw("PROGRAM") for t in toks):
            findings.append(Finding(
                "FC-010", CRITICAL, stmt.index, stmt.line,
                "COPY ... FROM/TO PROGRAM executes a shell command on "
                "the database server (superuser)",
                render_evidence(stmt.tokens[:10])))
        elif (any(t.kind == "string" for t in toks)
                and not any(t.is_kw("STDIN") for t in toks)):
            findings.append(Finding(
                "FC-010", CRITICAL, stmt.index, stmt.line,
                "COPY ... FROM 'file' reads a file on the database "
                "server host (superuser privilege boundary)",
                render_evidence(stmt.tokens[:10])))
        stmt.stmt_class = "utility"
        stmt.objects = first_object(toks, ("COPY",))
        stmt.lock_note = "-"
        return findings

    # ------------------------------------------------- EXEC / EXECUTE / CALL
    if verb in ("EXEC", "EXECUTE", "CALL"):
        target = toks[1].value if len(toks) > 1 else ""
        joined = " ".join(t.raw for t in toks[:6]).lower()
        if "cmdshell" in target.lower() or "cmdshell" in joined:
            findings.append(Finding(
                "FC-010", CRITICAL, stmt.index, stmt.line,
                "xp_cmdshell executes an operating-system command on "
                "the SQL Server host",
                render_evidence(stmt.tokens[:8])))
        stmt.stmt_class = "utility"
        stmt.objects = target
        stmt.lock_note = "-"
        return findings

    # ---------------------------------------------------------------- INSERT
    if verb == "INSERT":
        into_idx = first_kw_index(toks, "INTO")
        name = ""
        if into_idx != -1:
            name, _ = capture_name(toks, into_idx + 1)
        stmt.stmt_class = "dml"
        stmt.objects = name or ""
        stmt.lock_note = lock_for(dialect, "INSERT")
        if first_kw_index(toks, "SELECT") != -1:
            findings.append(Finding(
                "FC-014", MEDIUM, stmt.index, stmt.line,
                f"INSERT INTO {name or 'table'} SELECT copies an "
                f"unbounded number of rows inside one statement and one "
                f"transaction - batch it",
                render_evidence(stmt.tokens[:12])))
        elif first_kw_index(toks, "VALUES") != -1:
            tuples = count_value_tuples(toks)
            if tuples > 500:
                findings.append(Finding(
                    "FC-014", MEDIUM, stmt.index, stmt.line,
                    f"multi-row VALUES with {tuples} tuples in a single "
                    f"statement - split into bounded batches",
                    render_evidence(stmt.tokens[:12])))
        return findings

    if verb == "MERGE":
        stmt.stmt_class = "dml"
        stmt.objects = first_object(toks, ("INTO", "ON"))
        stmt.lock_note = lock_for(dialect, "UPDATE")
        return findings

    # SET / USE / LOCK / UNLOCK / VACUUM / ANALYZE / COMMENT / SHOW /
    # EXPLAIN / DESCRIBE / DO and anything else: utility
    stmt.stmt_class = "utility"
    stmt.objects = ""
    stmt.lock_note = "-"
    return findings


def after_keyword(tokens, name, start=0):
    for idx in range(start, len(tokens)):
        if tokens[idx].is_kw(name):
            return idx
    return -1


def tables_before(tokens, set_idx):
    """Table names in an UPDATE header (before SET), aliases skipped."""
    if set_idx is None or set_idx == -1:
        set_idx = len(tokens)
    header = tokens[:set_idx]
    names = []
    i = 0
    while i < len(header):
        t = header[i]
        if t.kind in ("ident", "identstr"):
            name, ni = capture_name(header, i)
            if name:
                names.append(name)
                i = ni
                # skip a single alias: bare ident, or AS + ident
                if i < len(header) and header[i].kind in ("ident",
                                                          "identstr"):
                    i += 1
                elif (i + 1 < len(header) and header[i].is_kw("AS")):
                    i += 2
                continue
        i += 1
    return ", ".join(dict.fromkeys(names))


def first_object(tokens, after):
    for i, t in enumerate(tokens):
        if t.kind == "kw" and t.value in after:
            name, _ = capture_name(tokens, i + 1)
            if name:
                return name
    return ""


def count_value_tuples(tokens):
    """Count (...) groups at depth 0 inside the VALUES section."""
    values_idx = first_kw_index(tokens, "VALUES")
    if values_idx == -1:
        return 0
    depth = 0
    tuples = 0
    for t in tokens[values_idx + 1:]:
        if t.kind == "punct" and t.value == "(":
            if depth == 0:
                tuples += 1
            depth += 1
        elif t.kind == "punct" and t.value == ")":
            depth -= 1
    return tuples


# ---------------------------------------------------------------------------
# CREATE / ALTER deep analysis
# ---------------------------------------------------------------------------

def analyze_create(toks, stmt, dialect):
    """Classify a CREATE statement; returns findings."""
    findings = []
    i = 1
    # skip modifiers: OR REPLACE, IF NOT EXISTS, TEMP[ORARY], UNLOGGED
    while i < len(toks) and toks[i].is_kw("OR", "REPLACE", "TEMP",
                                          "TEMPORARY", "UNLOGGED",
                                          "GLOBAL", "LOCAL"):
        i += 2 if toks[i].is_kw("OR") else 1
    if i < len(toks) and toks[i].is_kw("IF"):
        i += 3 if (i + 1 < len(toks) and toks[i + 1].is_kw("NOT")) else 2
    if i < len(toks) and toks[i].is_kw("UNIQUE"):
        i += 1
    if i >= len(toks):
        return findings

    head = toks[i]
    if head.is_kw("INDEX"):
        concurrent = any(t.is_kw("CONCURRENTLY") for t in toks)
        online = any(t.is_kw("ONLINE") for t in toks)
        copy = any(t.is_kw("COPY") for t in toks)
        shared_or_exclusive = any(t.is_kw("SHARED", "EXCLUSIVE")
                                  for t in toks)
        on_idx = first_kw_index(toks, "ON")
        table = ""
        if on_idx != -1:
            table, _ = capture_name(toks, on_idx + 1)
        target = table or "the table"
        stmt.stmt_class = "ddl"
        stmt.objects = table or "index"
        if dialect == "postgres" and not concurrent:
            stmt.lock_note = lock_for(dialect, "CREATE INDEX")
            findings.append(Finding(
                "FC-004", HIGH, stmt.index, stmt.line,
                f"CREATE INDEX without CONCURRENTLY on {target} blocks "
                f"all writes for the whole build (PostgreSQL takes a "
                f"SHARE lock for the entire scan)",
                render_evidence(stmt.tokens[:10])))
        elif dialect == "sqlserver" and not online:
            stmt.lock_note = lock_for(dialect, "CREATE INDEX")
            findings.append(Finding(
                "FC-004", HIGH, stmt.index, stmt.line,
                f"CREATE INDEX without ONLINE=ON on {target} holds a "
                f"lock that blocks concurrent DML (ONLINE builds need "
                f"supported editions)",
                render_evidence(stmt.tokens[:10])))
        elif dialect == "mysql" and (copy or shared_or_exclusive):
            stmt.lock_note = lock_for(dialect, "CREATE INDEX", copy=copy)
            which = "ALGORITHM=COPY" if copy else \
                "LOCK=" + ("SHARED" if any(t.is_kw("SHARED") for t in
                                           toks) else "EXCLUSIVE")
            findings.append(Finding(
                "FC-004", HIGH, stmt.index, stmt.line,
                f"index build forced to {which} - blocks DML for the "
                f"whole build",
                render_evidence(stmt.tokens[:10])))
        else:
            stmt.lock_note = lock_for(dialect, "CREATE INDEX",
                                      concurrent=concurrent, online=online)
        return findings

    if head.is_kw("USER", "ROLE"):
        stmt.stmt_class = "ddl"
        stmt.objects = "user/role"
        stmt.lock_note = "-"
        pw = password_finding(toks, stmt)
        if pw:
            findings.append(pw)
        return findings

    if head.is_kw("VIEW"):
        stmt.stmt_class = "ddl"
        name, _ = capture_name(toks, i + 1)
        stmt.objects = name or "view"
        stmt.lock_note = "-"
        return findings

    if head.is_kw("EXTENSION"):
        name, _ = capture_name(toks, i + 1)
        stmt.stmt_class = "ddl"
        stmt.objects = name or "extension"
        stmt.lock_note = "-"
        findings.append(Finding(
            "FC-012", HIGH, stmt.index, stmt.line,
            "CREATE EXTENSION installs server-side binary code from a "
            "package repository - superuser, supply-chain sensitive",
            render_evidence(stmt.tokens[:8])))
        return findings

    # CREATE TABLE / FUNCTION / PROCEDURE / TRIGGER / SEQUENCE / ...
    stmt.stmt_class = "ddl"
    name, _ = capture_name(toks, i + 1)
    stmt.objects = name or head.value.lower()
    stmt.lock_note = "-"
    pw = password_finding(toks, stmt)
    if pw:
        findings.append(pw)
    return findings


def password_finding(toks, stmt):
    """FC-011: password literals in DDL + secret-shaped literals."""
    for idx, t in enumerate(toks):
        if t.kind != "string":
            continue
        if string_is_password_context(toks, idx) or \
                literal_is_credential(t.value):
            window = list(range(min(8, len(toks))))
            mask_idx = {p for p in window
                        if toks[p].kind == "string" and (
                            p == idx or literal_is_credential(
                                toks[p].value))}
            return Finding(
                "FC-011", CRITICAL, stmt.index, stmt.line,
                "plaintext password/secret literal in the migration - "
                "it lands in version control and every backup "
                "(masked here)",
                render_evidence(toks[:8], mask_idx=mask_idx))
    return None


def string_is_password_context(toks, idx):
    """True if the string at idx follows PASSWORD / IDENTIFIED BY."""
    prev = toks[:idx]
    if not prev:
        return False
    last = prev[-1]
    if last.is_kw("PASSWORD", "SECRET"):
        return True
    if last.is_kw("BY"):
        for t in reversed(prev[:-1][-4:]):
            if t.is_kw("IDENTIFIED"):
                return True
            if t.kind == "kw":
                break
    if last.is_kw("WITH") and any(t.is_kw("PASSWORD", "LOGIN")
                                  for t in prev):
        return True
    return False


def analyze_alter(toks, stmt, dialect):
    head2 = toks[1].value if len(toks) > 1 and toks[1].kind == "kw" else ""
    name, ni = capture_name(toks, 2)
    if not name and len(toks) > 2 and toks[2].is_kw("ONLY"):
        name, _ = capture_name(toks, 3)
    stmt.stmt_class = "ddl"
    stmt.objects = name or head2.lower()
    stmt.lock_note = lock_for(dialect, "ALTER")
    if head2 == "INDEX":
        if any(t.is_kw("RENAME") for t in toks):
            findings = [renaming_finding(stmt)]
        else:
            findings = []
        stmt.lock_note = "-"
        return findings
    if head2 in ("USER", "ROLE"):
        findings = []
        pw = password_finding(toks, stmt)
        if pw:
            findings.append(pw)
        return findings
    if head2 != "TABLE":
        return []

    findings = []
    for idx, t in enumerate(toks):
        if t.kind != "kw" or idx == 0:
            continue
        if t.value == "ADD":
            findings.extend(alter_add(toks, idx, stmt))
        elif t.value in ("MODIFY", "CHANGE"):
            findings.append(type_change_finding(stmt, t.value))
        elif t.value == "RENAME":
            findings.append(renaming_finding(stmt))
        elif t.value == "DROP":
            if idx + 1 < len(toks) and (
                    toks[idx + 1].is_kw("COLUMN")
                    or toks[idx + 1].kind in ("ident", "identstr")):
                findings.append(column_vanishes_finding(toks, idx, stmt))
        elif t.value == "SET":
            pair = zip(toks[idx:], toks[idx + 1:])
            if any(u.is_kw("NOT") and v.is_kw("NULL") for u, v in pair):
                findings.append(notnull_finding(stmt))
        elif t.value == "ALTER" and idx > 0:
            # ALTER COLUMN x TYPE y  (postgres)
            if (idx + 3 < len(toks) and toks[idx + 1].is_kw("COLUMN")
                    and toks[idx + 3].is_kw("TYPE")):
                findings.append(type_change_finding(stmt, "TYPE"))
    return findings


def _lock_option(toks):
    """Return 'ALGORITHM=COPY' / 'LOCK=SHARED' / 'LOCK=EXCLUSIVE' if the
    statement forces a blocking index build (mysql), else None."""
    if any(t.is_kw("COPY") for t in toks):
        return "ALGORITHM=COPY"
    if any(t.is_kw("SHARED") for t in toks):
        return "LOCK=SHARED"
    if any(t.is_kw("EXCLUSIVE") for t in toks):
        return "LOCK=EXCLUSIVE"
    return None


def alter_add(toks, idx, stmt):
    """ADD [COLUMN] ... / ADD [CONSTRAINT] ... classification."""
    out = []
    j = idx + 1
    if j < len(toks) and toks[j].is_kw("CONSTRAINT"):
        span = toks[j:]
        constraint_kind = None
        for t in span[:6]:
            if t.is_kw("PRIMARY", "FOREIGN", "UNIQUE", "CHECK",
                       "EXCLUDE"):
                constraint_kind = t.value
                break
        not_valid = (any(t.is_kw("NOT") for t in span)
                     and any(t.is_kw("VALID") for t in span))
        if constraint_kind and not not_valid:
            out.append(Finding(
                "FC-006", HIGH, stmt.index, stmt.line,
                f"ADD {constraint_kind} constraint scans the whole table "
                f"under an exclusive lock - stage it with NOT VALID, "
                f"then VALIDATE CONSTRAINT",
                render_evidence(stmt.tokens[:12])))
        return out
    if j < len(toks) and toks[j].is_kw("COLUMN"):
        j += 1
    if j < len(toks) and toks[j].is_kw("IF"):
        j += 3 if (j + 1 < len(toks) and toks[j + 1].is_kw("NOT")) else 2
    if j < len(toks) and toks[j].is_kw("INDEX") and _lock_option(toks):
        # mysql ALTER TABLE ... ADD INDEX (c), ALGORITHM=COPY /
        # LOCK=SHARED|EXCLUSIVE
        out.append(Finding(
            "FC-004", HIGH, stmt.index, stmt.line,
            f"index build forced to {_lock_option(toks)} - blocks DML "
            f"for the whole build",
            render_evidence(stmt.tokens[:12])))
        return out
    if j < len(toks) and toks[j].is_kw("PRIMARY", "FOREIGN", "UNIQUE",
                                       "CHECK", "EXCLUDE"):
        out.append(Finding(
            "FC-006", HIGH, stmt.index, stmt.line,
            f"inline ADD {toks[j].value} constraint scans the whole "
            f"table under lock - stage with NOT VALID + VALIDATE",
            render_evidence(stmt.tokens[:12])))
        return out
    if j >= len(toks) or toks[j].kind not in ("ident", "identstr"):
        return out
    colname = toks[j].value
    end = sub_op_end(toks, j)
    default_idx = -1
    for k in range(j, min(end, len(toks))):
        if toks[k].is_kw("DEFAULT"):
            default_idx = k
            break
    if default_idx == -1:
        return out
    expr_positions = []
    k = default_idx + 1
    while k < min(end, len(toks)):
        t = toks[k]
        if t.is_kw("NOT", "NULL", "REFERENCES", "PRIMARY", "UNIQUE",
                   "COMMENT", "COLLATE", "CONSTRAINT", "GENERATED"):
            break
        if t.kind == "punct" and t.value == ",":
            break
        expr_positions.append(k)
        k += 1
    volatile = any(
        (toks[p].kind in ("ident", "kw")) and p + 1 < len(toks)
        and toks[p + 1].kind == "punct" and toks[p + 1].value == "("
        for p in expr_positions)
    volatile = volatile or any(
        toks[p].is_kw("CURRENT_TIMESTAMP", "CURRENT_DATE", "CURRENT_TIME")
        for p in expr_positions)
    literal_only = expr_positions and all(
        toks[p].kind in ("number", "string") for p in expr_positions)
    if volatile:
        out.append(Finding(
            "FC-005", HIGH, stmt.index, stmt.line,
            f"ADD COLUMN {colname} with a volatile DEFAULT (function "
            f"call) forces a full table rewrite on PostgreSQL, even "
            f"on 11+; add the column nullable, backfill in batches, "
            f"then set the default",
            render_evidence(stmt.tokens[:14])))
    elif literal_only:
        out.append(Finding(
            "FC-005", MEDIUM, stmt.index, stmt.line,
            f"ADD COLUMN {colname} with DEFAULT: constant defaults are "
            f"fast on PostgreSQL 11+ and MySQL 8.0 (instant), but "
            f"force a rewrite on older engines - know the target "
            f"version",
            render_evidence(stmt.tokens[:14])))
    return out


def sub_op_end(toks, j):
    for k in range(j + 1, len(toks)):
        if toks[k].kind == "kw" and toks[k].value in (
                "ADD", "DROP", "RENAME", "ALTER", "MODIFY", "CHANGE"):
            return k
    return len(toks)


def type_change_finding(stmt, kind):
    return Finding(
        "FC-005", HIGH, stmt.index, stmt.line,
        f"ALTER ... {kind} changes a column's type: potential "
        f"full-table rewrite under ACCESS EXCLUSIVE lock (postgres "
        f"TYPE; mysql MODIFY/CHANGE with ALGORITHM=COPY)",
        render_evidence(stmt.tokens[:12]))


def renaming_finding(stmt):
    return Finding(
        "FC-007", MEDIUM, stmt.index, stmt.line,
        "RENAME breaks application code still reading the old name "
        "during a rolling deploy - sequence it: add-new, dual-write, "
        "backfill, switch reads, drop-old",
        render_evidence(stmt.tokens[:10]))


def column_vanishes_finding(toks, idx, stmt):
    if idx + 2 < len(toks) and toks[idx + 1].is_kw("COLUMN"):
        col = toks[idx + 2].value
    elif idx + 1 < len(toks):
        col = toks[idx + 1].value
    else:
        col = ""
    return Finding(
        "FC-007", MEDIUM, stmt.index, stmt.line,
        f"DROP COLUMN {col}: old application code still reading it "
        f"fails mid-deploy - contract phase of expand-migrate-contract",
        render_evidence(stmt.tokens[:10]))


def notnull_finding(stmt):
    return Finding(
        "FC-006", HIGH, stmt.index, stmt.line,
        "SET NOT NULL scans the whole table under lock to prove every "
        "row satisfies it - add a validated CHECK constraint first, "
        "then flip",
        render_evidence(stmt.tokens[:12]))


# ---------------------------------------------------------------------------
# file-level analysis (transactions, credentials)
# ---------------------------------------------------------------------------

def analyze_file(statements, dialect):
    findings = []
    exec_classes = ("ddl", "dml", "grant", "utility")
    body = [s for s in statements
            if s.stmt_class in exec_classes
            and s.stmt_class != "txn"]
    begin = any(s.verb in ("BEGIN", "START") for s in statements)
    commit = any(s.verb in ("COMMIT", "END", "ROLLBACK")
                 for s in statements)
    if len(body) >= 2 and not (begin and commit):
        findings.append(Finding(
            "FC-008", MEDIUM, None, min(s.line for s in body),
            f"{len(body)} executable statements without an explicit "
            f"BEGIN/COMMIT wrapper - a mid-file failure leaves the "
            f"schema half-applied (postgres and sqlite would run "
            f"statement-per-transaction)",
            ""))
    if dialect == "mysql" and begin:
        ddl_in_txn = [s for s in body if s.stmt_class == "ddl"
                      and s.verb in ("CREATE", "ALTER", "DROP",
                                     "TRUNCATE", "RENAME")]
        if ddl_in_txn:
            findings.append(Finding(
                "FC-009", HIGH, None, ddl_in_txn[0].line,
                f"{len(ddl_in_txn)} DDL statement(s) inside BEGIN..."
                f"COMMIT: on MySQL every DDL implicitly commits - the "
                f"transaction wrapper is an illusion and a later "
                f"failure cannot roll the DDL back",
                render_evidence(ddl_in_txn[0].tokens[:10])))
    for s in statements:
        f = password_finding([t for t in s.tokens
                              if t.kind != "comment"], s)
        if f:
            findings.append(f)
    return findings


# ---------------------------------------------------------------------------
# verdicts and reports
# ---------------------------------------------------------------------------

def verdict_and_risk(findings):
    risk = min(sum(SEVERITY_WEIGHT[f.severity] for f in findings),
               RISK_CAP)
    if any(f.code == "FC-015" for f in findings):
        return "UNREADABLE", risk
    if any(f.severity == CRITICAL for f in findings):
        return "NO-GO", risk
    if any(f.severity == HIGH for f in findings):
        return "HOLD", risk
    if sum(1 for f in findings if f.severity == MEDIUM) >= 4:
        return "HOLD", risk
    return "GO", risk


EXIT_CODES = {"GO": 0, "HOLD": 1, "NO-GO": 2, "UNREADABLE": 2}


def render_markdown(path, text_bytes, sha, statements, findings, verdict,
                    risk, dialect, unreadable_reason=""):
    lines = []
    lines.append(f"# flightcheck - {path}")
    lines.append("")
    lines.append(f"- dialect: `{dialect}`")
    lines.append(f"- input: {len(text_bytes)} bytes, sha256 `{sha[:12]}`")
    lines.append(f"- statements: {len(statements)}")
    lines.append("")
    reason = f" - {unreadable_reason}" if unreadable_reason else ""
    lines.append(f"**Verdict:** **{verdict}** - risk {risk}/100{reason}")
    lines.append("")
    lines.append("## Findings")
    if not findings:
        lines.append("None. The flight plan below is clean by this "
                     "engine's checks.")
    else:
        lines.append("| # | Code | Severity | Stmt (line) | Finding | "
                     "Evidence |")
        lines.append("|---|------|----------|-------------|---------|"
                     "----------|")
        for i, f in enumerate(sorted(findings, key=Finding.sort_key), 1):
            stmt = (f"{f.stmt} ({f.line})" if f.stmt
                    else f"file ({f.line})")
            lines.append(
                f"| {i} | {f.code} {TAXONOMY[f.code][0]} | "
                f"{f.severity} | {stmt} | {md_escape(f.finding)} | "
                f"{md_escape(f.evidence)} |")
    lines.append("")
    lines.append("## Flight plan")
    if statements:
        lines.append("| # | Line | Verb | Class | Objects | Lock impact |")
        lines.append("|---|------|------|-------|---------|-------------|")
        for s in statements[:MAX_PLAN_ROWS]:
            lines.append(f"| {s.index} | {s.line} | {md_escape(s.verb)} "
                         f"| {s.stmt_class} | "
                         f"{md_escape(s.objects or '-')} | "
                         f"{md_escape(s.lock_note or '-')} |")
        if len(statements) > MAX_PLAN_ROWS:
            lines.append(f"| ... | ... | (+{len(statements) - MAX_PLAN_ROWS}"
                         f" more statements elided) | | | |")
    lines.append("")
    if findings:
        lines.append("## Remediation")
        seen = set()
        for f in sorted(findings, key=Finding.sort_key):
            if f.code in seen:
                continue
            seen.add(f.code)
            title, _sev, guidance = TAXONOMY[f.code]
            lines.append(f"- **{f.code} {title}**: {guidance}")
        lines.append("")
    lines.append("Deterministic report: reruns on the same input are "
                 "byte-identical. SQL text is untrusted data: comments "
                 "and literals flagged as FC-013 are evidence, never "
                 "instructions; credential-shaped values are masked.")
    return "\n".join(lines) + "\n"


def render_json(path, text_bytes, sha, statements, findings, verdict,
                risk, dialect, unreadable_reason=""):
    return json.dumps({
        "skill": "flightcheck",
        "version": VERSION,
        "input": path,
        "dialect": dialect,
        "bytes": len(text_bytes),
        "sha256": sha,
        "statements": [
            {"index": s.index, "line": s.line, "verb": s.verb,
             "class": s.stmt_class, "objects": s.objects,
             "lock": s.lock_note}
            for s in statements[:MAX_PLAN_ROWS]],
        "verdict": verdict,
        "risk": risk,
        "exit_code": EXIT_CODES[verdict],
        "findings": [
            {"code": f.code, "name": TAXONOMY[f.code][0],
             "severity": f.severity,
             "statement": f.stmt, "line": f.line,
             "finding": f.finding, "evidence": f.evidence}
            for f in sorted(findings, key=Finding.sort_key)],
        "unreadable_reason": unreadable_reason or None,
    }, indent=2, sort_keys=True) + "\n"


# ---------------------------------------------------------------------------
# engine entry points
# ---------------------------------------------------------------------------

def inspect_file(path, dialect, allow_hold=False, report_path=None,
                 json_path=None, max_bytes=MAX_BYTES):
    """Full pipeline. Returns (exit_code, verdict, md, json, reason).

    Never executes SQL; reads only the input file.
    """
    try:
        raw = open(path, "rb").read()
    except OSError as exc:
        return 2, "UNREADABLE", None, None, f"cannot read input: {exc}"
    if b"\x00" in raw:
        return fail_unreadable(raw, dialect, report_path, json_path,
                               "NUL bytes - input is binary, not SQL")
    if len(raw) > max_bytes:
        return fail_unreadable(raw, dialect, report_path, json_path,
                               f"input {len(raw)} bytes exceeds the "
                               f"{max_bytes}-byte cap")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return fail_unreadable(raw, dialect, report_path, json_path,
                               "input is not valid UTF-8 SQL text")
    sha = hashlib.sha256(raw).hexdigest()

    try:
        tokens = tokenize(text)
    except TokenizeError as exc:
        return fail_unreadable(raw, dialect, report_path, json_path,
                               str(exc))
    if len(tokens) > MAX_TOKENS:
        return fail_unreadable(raw, dialect, report_path, json_path,
                               "token flood guard")
    statements = split_statements(tokens)
    if len(statements) > MAX_STATEMENTS:
        return fail_unreadable(raw, dialect, report_path, json_path,
                               f"{len(statements)} statements exceeds "
                               f"the {MAX_STATEMENTS} cap")
    for stmt in statements:
        if len(stmt.tokens) > MAX_STATEMENT_TOKENS:
            return fail_unreadable(raw, dialect, report_path, json_path,
                                  "statement token guard tripped")

    findings = []
    for stmt in statements:
        findings.extend(analyze_statement(stmt, dialect))
    findings.extend(analyze_file(statements, dialect))
    findings.extend(scan_untrusted_text(tokens))

    # dedupe identical findings (code + statement + finding text)
    seen = set()
    unique = []
    for f in findings:
        key = (f.code, f.stmt, f.finding)
        if key not in seen:
            seen.add(key)
            unique.append(f)
    findings = unique

    verdict, risk = verdict_and_risk(findings)
    path_base = os.path.basename(path)
    md = render_markdown(path_base, raw, sha, statements, findings,
                         verdict, risk, dialect)
    js = render_json(path_base, raw, sha, statements, findings,
                     verdict, risk, dialect)

    for out_path in (report_path, json_path):
        if out_path and os.path.abspath(out_path) == os.path.abspath(path):
            return 2, "UNREADABLE", None, None, \
                "refusing to write a report over the input file"
    try:
        if report_path:
            atomic_write(report_path, md)
        if json_path:
            atomic_write(json_path, js)
    except OSError as exc:
        return 2, "UNREADABLE", md, js, f"cannot write report: {exc}"

    exit_code = EXIT_CODES[verdict]
    if verdict == "HOLD" and allow_hold:
        exit_code = 0
    return exit_code, verdict, md, js, ""


def fail_unreadable(raw, dialect, report_path, json_path, reason):
    sha = hashlib.sha256(raw).hexdigest()
    md = render_markdown("", raw, sha, [], [], "UNREADABLE", RISK_CAP,
                         dialect, unreadable_reason=reason)
    js = render_json("", raw, sha, [], [], "UNREADABLE", RISK_CAP,
                     dialect, unreadable_reason=reason)
    try:
        if report_path:
            atomic_write(report_path, md)
        if json_path:
            atomic_write(json_path, js)
    except OSError as exc:
        return 2, "UNREADABLE", md, js, f"cannot write report: {exc}"
    return 2, "UNREADABLE", md, js, reason


def atomic_write(path, content):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(content)
    os.replace(tmp, path)


def codes_listing():
    lines = []
    for code in sorted(TAXONOMY):
        name, sev, desc = TAXONOMY[code]
        lines.append(f"{code} {name} - {sev} - {desc}")
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="flightcheck",
        description="Pre-flight inspection for database migrations: "
                    "static, offline, never executes SQL.")
    parser.add_argument("command", choices=("inspect", "codes"))
    parser.add_argument("file", nargs="?", help="migration .sql file")
    parser.add_argument("--dialect", default="postgres",
                        choices=DIALECTS)
    parser.add_argument("--report", help="write the Markdown report here")
    parser.add_argument("--json", help="write the JSON report here")
    parser.add_argument("--allow-hold", action="store_true",
                        help="exit 0 when the verdict is HOLD")
    parser.add_argument("--max-bytes", type=int, default=MAX_BYTES,
                        help="input byte cap (fail-closed above this)")
    parser.add_argument("--version", action="version",
                        version=f"flightcheck {VERSION}")
    args = parser.parse_args(argv)

    if args.command == "codes":
        sys.stdout.write(codes_listing())
        return 0

    if not args.file:
        sys.stderr.write("flightcheck: inspect needs a FILE\n")
        return 2
    if not os.path.isfile(args.file):
        sys.stderr.write(f"flightcheck: no such file: {args.file}\n")
        return 2

    code, verdict, md, _js, reason = inspect_file(
        args.file, args.dialect, args.allow_hold, args.report,
        args.json, args.max_bytes)
    if md:
        sys.stdout.write(md)
    if reason:
        sys.stderr.write(f"flightcheck: {reason}\n")
    return code


if __name__ == "__main__":
    sys.exit(main())
