"""Dialect matrix, verdict thresholds, risk score, and report-content
tests."""

import json

from util import SQLCase, engine


class DialectMatrix(SQLCase):

    def test_dialect_changes_verdict(self):
        body = ("BEGIN;\nCREATE INDEX idx ON orders (c);\n"
                "UPDATE orders SET c = 1 WHERE id = 1;\nCOMMIT;\n")
        pg = self.verdict_for(body, "postgres")
        sqlite = self.verdict_for(body, "sqlite")
        mysql = self.verdict_for(body, "mysql")
        self.assertEqual(pg, "HOLD")     # FC-004 fires
        self.assertEqual(sqlite, "GO")   # single-writer engine
        # mysql: DDL inside BEGIN -> FC-009 implicit-commit-split
        self.assertEqual(mysql, "HOLD")

    def test_unknown_dialect_rejected_by_cli(self):
        import subprocess
        import sys
        path = self.sql("SELECT 1;")
        proc = subprocess.run(
            [sys.executable, engine.__file__ if hasattr(engine, "__file__")
             else "flightcheck.py", "inspect", path,
             "--dialect", "oracle"],
            capture_output=True, text=True)
        self.assertNotEqual(proc.returncode, 0)

    def test_dialect_recorded_in_report(self):
        code, verdict, md, js, _ = self.inspect_case(
            "SELECT 1;", "sqlite")
        self.assertIn("`sqlite`", md)
        data = json.loads(js)
        self.assertEqual(data["dialect"], "sqlite")


class VerdictThresholds(SQLCase):

    def test_critical_means_no_go(self):
        self.assertEqual(self.verdict_for("DROP TABLE t;"), "NO-GO")

    def test_high_means_hold(self):
        self.assertEqual(
            self.verdict_for("CREATE INDEX idx ON t (c);"), "HOLD")

    def test_single_medium_is_go(self):
        self.assertEqual(
            self.verdict_for("ALTER TABLE t RENAME COLUMN a TO b;"),
            "GO")

    def test_four_mediums_mean_hold(self):
        body = ("BEGIN;\n"
                "ALTER TABLE t RENAME COLUMN a TO b;\n"
                "ALTER TABLE t DROP COLUMN c;\n"
                "INSERT INTO a SELECT * FROM b;\n"
                "COMMIT;\n")
        verdict, codes, _ = self.findings(body)
        mediums = [c for c in codes if c in ("FC-007", "FC-014")]
        self.assertEqual(len(mediums), 3)
        self.assertEqual(verdict, "GO")

        body += "ALTER TABLE t2 RENAME COLUMN x TO y;\n"
        verdict, codes, _ = self.findings(body)
        self.assertEqual(verdict, "HOLD")

    def test_clean_file_is_go(self):
        self.assertEqual(self.verdict_for("SELECT 1;"), "GO")

    def test_empty_file_is_go(self):
        self.assertEqual(self.verdict_for(""), "GO")


class RiskScore(SQLCase):

    def test_risk_reflects_severity(self):
        _, _, data_light = self.findings(
            "ALTER TABLE t RENAME COLUMN a TO b;")
        _, _, data_heavy = self.findings(
            "DROP TABLE t; DELETE FROM u; TRUNCATE v;")
        self.assertGreater(data_heavy["risk"], data_light["risk"])

    def test_risk_capped_at_100(self):
        body = ("DROP TABLE a; DROP TABLE b; DROP TABLE c; "
                "DROP TABLE d; DELETE FROM e; TRUNCATE f;")
        _, _, data = self.findings(body)
        self.assertEqual(data["risk"], 100)


class ReportContent(SQLCase):

    def test_markdown_sections(self):
        path = self.sql("DROP TABLE t;\n")
        code, verdict, md, js, _ = engine.inspect_file(path, "postgres")
        for section in ("# flightcheck - case.sql",
                        "**Verdict:** **NO-GO**",
                        "## Findings",
                        "## Flight plan",
                        "## Remediation",
                        "Deterministic report"):
            self.assertIn(section, md)

    def test_flight_plan_lists_every_statement(self):
        body = ("BEGIN;\nCREATE INDEX idx ON t (c);\n"
                "UPDATE t SET c = 1 WHERE id = 1;\nCOMMIT;\n")
        code, verdict, md, _js, _ = self.inspect_case(body)
        self.assertIn("| 1 | 1 | BEGIN |", md)
        self.assertIn("| 2 | 2 | CREATE |", md)
        self.assertIn("| 3 | 3 | UPDATE |", md)
        self.assertIn("| 4 | 4 | COMMIT |", md)

    def test_flight_plan_lock_notes_dialect_aware(self):
        code, verdict, md, _js, _ = self.inspect_case(
            "CREATE INDEX idx ON t (c);", "postgres")
        self.assertIn("SHARE", md)

    def test_json_schema_fields(self):
        _, _, data = self.findings("DROP TABLE t;")
        for key in ("skill", "version", "input", "dialect", "bytes",
                    "sha256", "statements", "verdict", "risk",
                    "exit_code", "findings"):
            self.assertIn(key, data)
        self.assertEqual(data["skill"], "flightcheck")
        self.assertEqual(data["verdict"], "NO-GO")
        self.assertEqual(data["exit_code"], 2)
        finding = data["findings"][0]
        for key in ("code", "name", "severity", "statement", "line",
                    "finding", "evidence"):
            self.assertIn(key, finding)

    def test_sha256_is_of_the_input_bytes(self):
        body = "DROP TABLE t;\n"
        path = self.sql(body)
        import hashlib
        want = hashlib.sha256(body.encode()).hexdigest()
        _, _, data = self.findings(body)
        self.assertEqual(data["sha256"], want)

    def test_findings_sorted_by_severity_then_code(self):
        body = ("ALTER TABLE t RENAME COLUMN a TO b;\n"
                "CREATE INDEX idx ON t (c);\n"
                "DROP TABLE t;\n")
        _, _, data = self.findings(body)
        severities = [f["severity"] for f in data["findings"]]
        # FC-002 critical, FC-004 high, FC-007+FC-008 mediums
        self.assertEqual(severities, ["critical", "high", "medium",
                                       "medium"])
        codes = [f["code"] for f in data["findings"]]
        self.assertEqual(codes, ["FC-002", "FC-004", "FC-007",
                                 "FC-008"])

    def test_evidence_is_bounded(self):
        body = ("UPDATE " + "a" * 300 + " SET b = 1;")
        _, _, data = self.findings(body)
        for f in data["findings"]:
            self.assertLessEqual(len(f["evidence"]),
                                 engine.MAX_EVIDENCE_CHARS + 1)

    def test_long_input_elides_plan_rows(self):
        body = "".join(f"SELECT {i};\n"
                       for i in range(engine.MAX_PLAN_ROWS + 20))
        code, verdict, md, _js, _ = self.inspect_case(body)
        self.assertIn("more statements elided", md)

    def test_pipe_characters_do_not_break_table(self):
        body = "UPDATE t SET note = 'a|b' WHERE id = 1;\n"
        code, verdict, md, _js, _ = self.inspect_case(body)
        self.assertNotIn("a|b |", md)

    def test_objects_extracted_into_plan(self):
        _, _, data = self.findings("DROP TABLE public.audit_log;")
        self.assertEqual(data["statements"][0]["objects"],
                         "public.audit_log")


class CompoundStatements(SQLCase):

    def test_cte_update_with_where_detected(self):
        self.assert_code(
            "WITH done AS (SELECT 1)\n"
            "UPDATE target SET x = 1 WHERE id = 1;", "FC-001",
            present=False)

    def test_cte_update_without_where_fires(self):
        self.assert_code(
            "WITH done AS (SELECT 1)\n"
            "UPDATE target SET x = 1;", "FC-001")

    def test_cte_delete_without_where_detected(self):
        self.assert_code(
            "WITH x AS (SELECT 1) DELETE FROM t;", "FC-001")

    def test_create_or_replace_view(self):
        code, verdict, md, _js, _ = self.inspect_case(
            "CREATE OR REPLACE VIEW v AS SELECT 1;")
        self.assertIn("v", md)

    def test_create_table_if_not_exists(self):
        code, verdict, md, _js, _ = self.inspect_case(
            "CREATE TABLE IF NOT EXISTS kv (k text);")
        self.assertIn("kv", md)

    def test_create_temp_table(self):
        code, verdict, md, _js, _ = self.inspect_case(
            "CREATE TEMP TABLE scratch (x int);")
        self.assertIn("scratch", md)

    def test_alter_only_prefix(self):
        code, verdict, md, _js, _ = self.inspect_case(
            "ALTER TABLE ONLY t ADD COLUMN c text;")
        self.assertIn("t", md)

    def test_insert_on_conflict_tuple_count(self):
        body = ("INSERT INTO t (id) VALUES (1) ON CONFLICT (id) "
                "DO UPDATE SET x = 1;")
        self.assert_code(body, "FC-014", present=False)
