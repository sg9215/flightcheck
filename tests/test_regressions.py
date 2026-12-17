"""Regression tests: every engine trap discovered while building it."""

from util import SQLCase, engine


class KeywordRegressions(SQLCase):

    def test_valid_is_a_keyword(self):
        # VALID was missing from the keyword set: NOT VALID staging
        # silently failed to suppress FC-006
        self.assert_code(
            "ALTER TABLE t ADD CONSTRAINT c CHECK (x > 0) NOT VALID;",
            "FC-006", present=False)

    def test_program_is_a_keyword(self):
        self.assert_code(
            "COPY t TO PROGRAM 'gzip > /tmp/t.gz';", "FC-010")

    def test_online_is_a_keyword(self):
        self.assert_code(
            "CREATE INDEX i ON t (c) WITH (ONLINE = ON);", "FC-004",
            present=False, dialect="sqlserver")

    def test_extension_is_a_keyword(self):
        self.assert_code("CREATE EXTENSION pgcrypto;", "FC-012")

    def test_dumpfile_is_a_keyword(self):
        self.assert_code(
            "SELECT * FROM t INTO DUMPFILE '/tmp/x';", "FC-010",
            dialect="mysql")

    def test_shared_exclusive_are_keywords(self):
        self.assert_code(
            "ALTER TABLE t ADD INDEX i (c), LOCK=EXCLUSIVE;", "FC-004",
            dialect="mysql")

    def test_only_is_a_keyword(self):
        code, verdict, md, _js, _ = self.inspect_case(
            "ALTER TABLE ONLY t ADD COLUMN c text;")
        self.assertIn("t", md)


class AlterColumnMath(SQLCase):

    def test_alter_column_type_three_token_offset(self):
        # the TYPE keyword sits 3 tokens after the sub-op ALTER
        verdict, codes, data = self.findings(
            "ALTER TABLE orders ALTER COLUMN amount TYPE numeric;")
        self.assertIn("FC-005", codes)
        finding = [f for f in data["findings"]
                   if f["code"] == "FC-005"][0]
        self.assertIn("TYPE", finding["finding"])

    def test_alter_column_set_not_null(self):
        self.assert_code(
            "ALTER TABLE t ALTER COLUMN c SET NOT NULL;", "FC-006")

    def test_alter_column_set_default_clean(self):
        self.assert_code(
            "ALTER TABLE t ALTER COLUMN c SET DEFAULT 5;", "FC-006",
            present=False)

    def test_add_constraint_not_valid_with_not_in_expr(self):
        # NOT appears inside the CHECK expr, VALID at the end: must
        # still count as staged (NOT VALID present)
        self.assert_code(
            "ALTER TABLE orders ADD CONSTRAINT c1 "
            "CHECK (note IS NOT NULL OR note IS NULL) NOT VALID;",
            "FC-006", present=False)

    def test_add_constraint_without_not_valid(self):
        self.assert_code(
            "ALTER TABLE orders ADD CONSTRAINT c1 "
            "CHECK (note IS NOT NULL OR note IS NULL);",
            "FC-006")


class EvidenceRendering(SQLCase):

    def test_password_literal_masked_in_evidence(self):
        verdict, codes, data = self.findings(
            "CREATE ROLE deploy LOGIN PASSWORD 'hunter2';")
        finding = [f for f in data["findings"]
                   if f["code"] == "FC-011"][0]
        self.assertNotIn("hunter2", finding["evidence"])
        self.assertIn("***", finding["evidence"])

    def test_backtick_identifier_in_evidence(self):
        verdict, codes, data = self.findings(
            "UPDATE `users` SET flags = 0;", "mysql")
        self.assertIn("FC-001", codes)

    def test_comment_rendered_as_ellipsis(self):
        code, verdict, md, _js, _ = self.inspect_case(
            "UPDATE t SET x = 1 -- a very long comment that would "
            "otherwise leak into the evidence column\n;")
        self.assertIn("/* ... */", md)

    def test_multiline_string_in_evidence_single_line(self):
        code, verdict, md, _js, _ = self.inspect_case(
            "INSERT INTO t VALUES ('first\\nsecond');")
        self.assertNotIn("first\nsecond", md)

    def test_meta_evidence_truncated_to_command(self):
        verdict, codes, data = self.findings("\\! rm -rf /")  # foundry:ignore
        finding = [f for f in data["findings"]
                   if f["code"] == "FC-010"][0]
        self.assertNotIn("rm", finding["evidence"])
        self.assertIn("\\!", finding["evidence"])


class TransactionAnalysis(SQLCase):

    def test_txn_marks_not_counted_as_body(self):
        verdict, codes, _ = self.findings(
            "BEGIN;\nUPDATE t SET x = 1 WHERE id = 1;\nCOMMIT;")
        self.assertNotIn("FC-008", codes)

    def test_two_dml_outside_txn_fires(self):
        self.assert_code(
            "UPDATE t SET x = 1 WHERE id = 1;\n"
            "DELETE FROM t WHERE id = 2;", "FC-008")

    def test_mysql_ddl_list_covers_truncate(self):
        self.assert_code(
            "BEGIN;\nTRUNCATE t;\nCOMMIT;", "FC-009", dialect="mysql")

    def test_postgres_truncate_in_txn_no_split_warning(self):
        self.assert_code(
            "BEGIN;\nTRUNCATE t;\nCOMMIT;", "FC-009", present=False)


class StatementPlanRegressions(SQLCase):

    def test_with_cte_verb_extraction(self):
        body = ("WITH done AS (SELECT 1) UPDATE t SET x = 1 "
                "WHERE id = 1;")
        verdict, codes, _ = self.findings(body)
        self.assertNotIn("FC-001", codes)

    def test_with_cte_missing_where_fires(self):
        body = "WITH done AS (SELECT 1) UPDATE t SET x = 1;"
        verdict, codes, _ = self.findings(body)
        self.assertIn("FC-001", codes)

    def test_insert_values_tuple_counting_on_conflict(self):
        body = ("INSERT INTO t (id, v) VALUES (1, 'a'), (2, 'b') "
                "ON CONFLICT (id) DO NOTHING;")
        self.assert_code(body, "FC-014", present=False)

    def test_alter_user_password_detection(self):
        self.assert_code(
            "ALTER USER svc IDENTIFIED BY 'pw';", "FC-011",
            dialect="mysql")

    def test_grant_to_named_role_clean(self):
        self.assert_code(
            "GRANT SELECT, INSERT ON users TO app;", "FC-012",
            present=False)

    def test_drop_sequence_fires(self):
        self.assert_code("DROP SEQUENCE s;", "FC-002")

    def test_drop_function_fires(self):
        self.assert_code("DROP FUNCTION f;", "FC-002")

    def test_select_into_table_is_plan_noted(self):
        code, verdict, md, _js, _ = self.inspect_case(
            "SELECT * INTO new_table FROM old_table;")
        self.assertIn("new_table", md)

    def test_mysql_lock_tables_is_utility(self):
        code, verdict, md, _js, _ = self.inspect_case(
            "LOCK TABLES t WRITE;", "mysql")
        self.assertEqual(code, 0)


class FailClosedChains(SQLCase):

    def test_unbalanced_parens_do_not_crash(self):
        code, verdict, md, js, reason = self.inspect_case(
            "INSERT INTO t VALUES ((1);")
        # malformed SQL must never produce a GO-by-crash; either it
        # parses tolerantly or fails closed
        self.assertIn(verdict, ("GO", "HOLD", "NO-GO", "UNREADABLE"))
        self.assertIsNotNone(md)

    def test_only_comments_file(self):
        code, verdict, md, js, reason = self.inspect_case(
            "-- nothing here\n-- at all\n")
        self.assertEqual((code, verdict), (0, "GO"))

    def test_semicolon_only_file(self):
        code, verdict, md, js, reason = self.inspect_case(
            ";\n;\n;\n")
        self.assertEqual((code, verdict), (0, "GO"))

    def test_whitespace_file(self):
        code, verdict, md, js, reason = self.inspect_case("   \n\t\n")
        self.assertEqual((code, verdict), (0, "GO"))

    def test_null_byte_in_middle_fails_closed(self):
        import os
        path = os.path.join(self.tmp, "nul.sql")
        with open(path, "wb") as fh:
            fh.write(b"SELECT 1;\n\x00SELECT 2;")
        code, verdict, md, js, reason = engine.inspect_file(
            path, "postgres")
        self.assertEqual(verdict, "UNREADABLE")

    def test_crlf_input(self):
        code, verdict, md, js, reason = self.inspect_case(
            "DROP TABLE t;\r\nDELETE FROM u;\r\n")
        self.assertIn("NO-GO", (verdict,))

    def test_bom_only_in_comment(self):
        code, verdict, md, js, reason = self.inspect_case(
            "\ufeff-- bom leading comment\nSELECT 1;\n")
        self.assertEqual(verdict, "GO")

