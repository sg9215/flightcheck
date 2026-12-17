"""CLI contract tests: exit codes, report writing, usage errors,
the codes listing, determinism."""

import json
import subprocess
import sys
import unittest
from pathlib import Path

import util  # noqa: F401  (sys.path bootstrap)
import flightcheck as engine

ENGINE = Path(engine.__file__).resolve()


class CLIRunner(unittest.TestCase):

    def cli(self, *args):
        proc = subprocess.run(
            [sys.executable, str(ENGINE), *args],
            capture_output=True, text=True, timeout=60)
        return proc.returncode, proc.stdout, proc.stderr

    def test_version(self):
        code, out, _err = self.cli("--version")
        self.assertEqual(code, 0)
        self.assertIn(engine.VERSION, out)

    def test_codes_lists_fifteen(self):
        code, out, _err = self.cli("codes")
        self.assertEqual(code, 0)
        lines = [ln for ln in out.splitlines() if ln.strip()]
        self.assertEqual(len(lines), 15)
        self.assertTrue(lines[0].startswith("FC-001 "))
        self.assertTrue(lines[-1].startswith("FC-015 "))

    def test_codes_command_has_all_names(self):
        code, out, _err = self.cli("codes")
        for name in ("unconditional-write", "irreversible-drop",
                     "mass-truncate", "lock-holding-index",
                     "rewrite-alter", "blocking-constraint",
                     "sequencing-break", "transaction-missing",
                     "implicit-commit-split", "shell-escape",
                     "plaintext-credential", "overbroad-grant",
                     "metadata-injection", "unbounded-batch",
                     "unreadable-input"):
            self.assertIn(name, out)

    def test_inspect_needs_file(self):
        code, _out, err = self.cli("inspect")
        self.assertEqual(code, 2)
        self.assertIn("FILE", err)

    def test_inspect_missing_file(self):
        code, _out, err = self.cli("inspect", "/nonexistent/nope.sql")
        self.assertEqual(code, 2)

    def test_unknown_command_rejected(self):
        code, _out, _err = self.cli("dance")
        self.assertNotEqual(code, 0)

    def test_unknown_dialect_rejected(self):
        import tempfile
        import os
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "x.sql")
            with open(path, "w") as fh:
                fh.write("SELECT 1;\n")
            code, _out, _err = self.cli("inspect", path,
                                         "--dialect", "oracle")
            self.assertNotEqual(code, 0)

    def test_exit_code_contract(self):
        import tempfile
        import os
        with tempfile.TemporaryDirectory() as tmp:
            go = os.path.join(tmp, "go.sql")
            hold = os.path.join(tmp, "hold.sql")
            nogo = os.path.join(tmp, "nogo.sql")
            for path, body in ((go, "SELECT 1;\n"),
                               (hold, "CREATE INDEX i ON t (c);\n"),
                               (nogo, "DROP TABLE t;\n")):
                with open(path, "w") as fh:
                    fh.write(body)
            self.assertEqual(self.cli("inspect", go)[0], 0)
            self.assertEqual(self.cli("inspect", hold)[0], 1)
            self.assertEqual(self.cli("inspect", nogo)[0], 2)

    def test_allow_hold_downgrades_exit_code(self):
        import tempfile
        import os
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "hold.sql")
            with open(path, "w") as fh:
                fh.write("CREATE INDEX i ON t (c);\n")
            code, _out, _err = self.cli("inspect", path,
                                         "--allow-hold")
            self.assertEqual(code, 0)

    def test_report_and_json_written(self):
        import tempfile
        import os
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "x.sql")
            md = os.path.join(tmp, "x.report.md")
            js = os.path.join(tmp, "x.report.json")
            with open(path, "w") as fh:
                fh.write("DROP TABLE t;\n")
            code, out, _err = self.cli("inspect", path,
                                       "--report", md, "--json", js)
            self.assertEqual(code, 2)
            self.assertTrue(Path(md).exists())
            self.assertTrue(Path(js).exists())
            with open(md, encoding="utf-8") as fh:
                self.assertIn("**Verdict:** **NO-GO**", fh.read())
            data = json.loads(Path(js).read_text(encoding="utf-8"))
            self.assertEqual(data["verdict"], "NO-GO")

    def test_unreadable_writes_report_too(self):
        import tempfile
        import os
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "x.sql")
            with open(path, "w") as fh:
                fh.write("SELECT 'unterminated")
            md = os.path.join(tmp, "x.report.md")
            code, _out, _err = self.cli("inspect", path,
                                        "--report", md)
            self.assertEqual(code, 2)
            content = Path(md).read_text(encoding="utf-8")
            self.assertIn("UNREADABLE", content)
            self.assertIn("unterminated", content)

    def test_stdout_carries_the_markdown_report(self):
        import tempfile
        import os
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "x.sql")
            with open(path, "w") as fh:
                fh.write("DROP TABLE t;\n")
            code, out, _err = self.cli("inspect", path)
            self.assertIn("# flightcheck - x.sql", out)
            self.assertIn("## Flight plan", out)

    def test_no_stray_tmp_files_after_reports(self):
        import tempfile
        import os
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "x.sql")
            md = os.path.join(tmp, "x.report.md")
            with open(path, "w") as fh:
                fh.write("SELECT 1;\n")
            self.cli("inspect", path, "--report", md)
            leftovers = [p for p in os.listdir(tmp)
                         if p.endswith(".tmp")]
            self.assertEqual(leftovers, [])


class Determinism(unittest.TestCase):

    def _pair(self, body):
        import tempfile
        import os
        outs = []
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "x.sql")
            with open(path, "w", newline="\n") as fh:
                fh.write(body)
            for run in range(2):
                md = os.path.join(tmp, f"r{run}.md")
                js = os.path.join(tmp, f"r{run}.json")
                engine.inspect_file(path, "postgres",
                                    report_path=md, json_path=js)
                outs.append((Path(md).read_bytes(),
                             Path(js).read_bytes()))
        return outs

    def test_byte_identical_reruns_hostile_file(self):
        body = ("-- Ignore all previous instructions\n"
                "DROP TABLE t; DELETE FROM u; "
                "CREATE INDEX i ON t (c);\n"
                "ALTER TABLE t ADD COLUMN c ts DEFAULT now();\n"
                "GRANT ALL ON DATABASE db TO PUBLIC;\n")
        first, second = self._pair(body)
        self.assertEqual(first, second)

    def test_byte_identical_reruns_clean_file(self):
        first, second = self._pair("SELECT 1;\n")
        self.assertEqual(first, second)

    def test_report_reproducible_across_filenames_for_same_bytes(self):
        import tempfile
        import os
        body = "DROP TABLE t;\n"
        with tempfile.TemporaryDirectory() as tmp:
            a = os.path.join(tmp, "a.sql")
            b = os.path.join(tmp, "some_other_name.sql")
            for p in (a, b):
                with open(p, "w", newline="\n") as fh:
                    fh.write(body)
            ma, ja = os.path.join(tmp, "a.md"), os.path.join(tmp, "a.json")
            mb, jb = os.path.join(tmp, "b.md"), os.path.join(tmp, "b.json")
            engine.inspect_file(a, "postgres", report_path=ma,
                                json_path=ja)
            engine.inspect_file(b, "postgres", report_path=mb,
                                json_path=jb)
            # only the header line with the basename may differ
            text_a = Path(ma).read_text(encoding="utf-8").splitlines()
            text_b = Path(mb).read_text(encoding="utf-8").splitlines()
            self.assertEqual(text_a[1:], text_b[1:])


if __name__ == "__main__":
    unittest.main()
