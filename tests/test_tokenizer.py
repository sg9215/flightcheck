"""Tokenizer tests: strings, quoting, comments, dollar-quoting, psql
meta commands, fail-closed unterminated constructs, token positions."""

from util import SQLCase, engine


class TokenBasics(SQLCase):

    def test_keywords_and_identifiers(self):
        toks = engine.tokenize("SELECT id FROM users;")
        kinds = [t.kind for t in toks]
        self.assertEqual(kinds.count("kw"), 2)  # SELECT, FROM
        self.assertEqual([t.value for t in toks if t.kind == "kw"],
                         ["SELECT", "FROM"])

    def test_identifiers_case_preserved(self):
        toks = engine.tokenize('select UserId from "Weird Table";')
        idents = [t.value for t in toks if t.kind in ("ident", "identstr")]
        self.assertIn("UserId", idents)
        self.assertIn("Weird Table", idents)

    def test_numbers(self):
        toks = engine.tokenize("VALUES (1, 2.5, 0.75);")
        nums = [t.value for t in toks if t.kind == "number"]
        self.assertEqual(nums, ["1", "2.5", "0.75"])

    def test_line_and_col_tracking(self):
        toks = engine.tokenize("SELECT\n  a,\n  b\nFROM t;")
        first = toks[0]
        from_kw = [t for t in toks if t.is_kw("FROM")][0]
        self.assertEqual((first.line, first.col), (1, 1))
        self.assertEqual((from_kw.line, from_kw.col), (4, 1))

    def test_empty_input(self):
        self.assertEqual(engine.tokenize(""), [])


class Strings(SQLCase):

    def test_single_quotes_doubling(self):
        toks = engine.tokenize("'it''s fine'")
        strings = [t for t in toks if t.kind == "string"]
        self.assertEqual(len(strings), 1)
        self.assertEqual(strings[0].value, "it's fine")

    def test_backslash_escape(self):
        toks = engine.tokenize(r"'a\'b'")
        strings = [t for t in toks if t.kind == "string"]
        self.assertEqual(len(strings), 1)
        self.assertEqual(strings[0].value, "a'b")

    def test_multiline_string(self):
        toks = engine.tokenize("'first line\nstill string'")
        self.assertEqual(len([t for t in toks if t.kind == "string"]), 1)

    def test_unterminated_string_fails_closed(self):
        with self.assertRaises(engine.TokenizeError):
            engine.tokenize("SELECT 'never closed")

    def test_unterminated_backtick(self):
        with self.assertRaises(engine.TokenizeError):
            engine.tokenize("SELECT `oops FROM t;")

    def test_unterminated_dquote(self):
        with self.assertRaises(engine.TokenizeError):
            engine.tokenize('SELECT "oops FROM t;')

    def test_dollar_quoted_body(self):
        toks = engine.tokenize("$$ body with ; semicolons $$;")
        self.assertEqual(len([t for t in toks if t.kind == "string"]), 1)
        self.assertEqual(len(toks), 2)  # string + ;

    def test_dollar_quoted_tag(self):
        toks = engine.tokenize(
            "SELECT $fn$ body $$ inner $fn$;")
        strings = [t.value for t in toks if t.kind == "string"]
        self.assertIn(" body $$ inner ", strings)

    def test_unterminated_dollar_quote(self):
        with self.assertRaises(engine.TokenizeError):
            engine.tokenize("SELECT $tag$ runaway")

    def test_positional_param_not_dollar_quote(self):
        toks = engine.tokenize("SELECT $1;")
        self.assertEqual([t.kind for t in toks],
                         ["kw", "punct", "number", "punct"])


class Comments(SQLCase):

    def test_line_comment_to_eol(self):
        toks = engine.tokenize("SELECT 1 -- trailing note\n; ")
        comments = [t for t in toks if t.kind == "comment"]
        self.assertEqual(len(comments), 1)
        self.assertEqual(comments[0].value, "-- trailing note")

    def test_nested_block_comments(self):
        toks = engine.tokenize("/* outer /* inner */ still outer */;")
        comments = [t for t in toks if t.kind == "comment"]
        self.assertEqual(len(comments), 1)

    def test_unterminated_block_comment(self):
        with self.assertRaises(engine.TokenizeError):
            engine.tokenize("/* runaway")

    def test_semicolon_inside_comment_not_a_split(self):
        code, verdict, _md, _js, _r = self.inspect_case(
            "-- a comment with ; inside\nSELECT 1;")
        self.assertEqual(code, 0)

    def test_semicolon_inside_string_not_a_split(self):
        _, codes = self.findings("SELECT 'a;b';")[:2]
        self.assertEqual(codes, [])

    def test_line_comment_between_statements(self):
        code, _v, md, _j, _r = self.inspect_case(
            "SELECT 1;\n-- mid comment\nSELECT 2;\n")
        self.assertEqual(code, 0)
        self.assertIn("statements: 2", md)


class PsqlMeta(SQLCase):

    def test_meta_command_becomes_statement(self):
        toks = engine.tokenize("\\timing on\nSELECT 1;")
        metas = [t for t in toks if t.kind == "meta"]
        self.assertEqual(len(metas), 1)

    def test_meta_only_recognized_at_line_start(self):
        # a backslash inside a string is data
        toks = engine.tokenize("SELECT 'a\\nb';")
        self.assertEqual([t.kind for t in toks], ["kw", "string",
                                                  "punct"])

    def test_stray_backslash_fails_closed(self):
        with self.assertRaises(engine.TokenizeError):
            engine.tokenize("SELECT \\ stray;")

    def test_meta_after_statement_boundary(self):
        toks = engine.tokenize("SELECT 1;\n\\! rm -rf /")  # foundry:ignore
        metas = [t for t in toks if t.kind == "meta"]
        self.assertEqual(len(metas), 1)
        self.assertEqual(metas[0].value, "\\! rm -rf /")  # foundry:ignore

    def test_meta_mid_line_is_stray(self):
        with self.assertRaises(engine.TokenizeError):
            engine.tokenize("SELECT 1 \\! oops;")


class StatementSplitting(SQLCase):

    def test_semicolons_split_top_level_only(self):
        stmts = engine.split_statements(
            engine.tokenize("INSERT INTO t VALUES ((1,2),(3,4)); "
                            "SELECT 1;"))
        self.assertEqual(len(stmts), 2)

    def test_comment_only_chunk_dropped(self):
        stmts = engine.split_statements(
            engine.tokenize("-- only a comment\n\n-- another\n"))
        self.assertEqual(stmts, [])

    def test_final_statement_without_semicolon(self):
        stmts = engine.split_statements(
            engine.tokenize("SELECT 1;\nSELECT 2"))
        self.assertEqual(len(stmts), 2)

    def test_meta_is_own_statement(self):
        stmts = engine.split_statements(
            engine.tokenize("SELECT 1;\n\\timing\nSELECT 2;"))
        self.assertEqual(len(stmts), 3)
        self.assertEqual(stmts[1].tokens[0].kind, "meta")

    def test_statement_numbers_sequential(self):
        stmts = engine.split_statements(
            engine.tokenize("SELECT 1; SELECT 2; SELECT 3;"))
        self.assertEqual([s.index for s in stmts], [1, 2, 3])

    def test_parens_do_not_close_statement(self):
        code, verdict, _md, _js, _r = self.inspect_case(
            "INSERT INTO t (a, b) VALUES (1, 2);")
        self.assertEqual(code, 0)
