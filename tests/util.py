"""Shared helpers for the flightcheck test suite. Builds throwaway
SQL files; nothing here touches the network or anything outside
self.tmp."""

import os as _os
import sys as _sys

_sys.path.insert(0, _os.path.dirname(_os.path.dirname(
    _os.path.abspath(__file__))))

import json
import os
import shutil
import tempfile
import unittest

import flightcheck as engine


class SQLCase(unittest.TestCase):
    """Test case with a temp directory and .sql builders."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="fc-test-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    # -- builders ---------------------------------------------------------
    def sql(self, body, name="case.sql"):
        path = os.path.join(self.tmp, name)
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(body)
        return path

    def binary(self, blob, name="case.bin"):
        path = os.path.join(self.tmp, name)
        with open(path, "wb") as fh:
            fh.write(blob)
        return path

    # -- engine shorthands ------------------------------------------------
    def inspect_case(self, body, dialect="postgres", **kw):
        path = self.sql(body)
        return engine.inspect_file(path, dialect, **kw)

    def findings(self, body, dialect="postgres", **kw):
        code, verdict, md, js, _ = self.inspect_case(body, dialect, **kw)
        data = json.loads(js)
        return verdict, [f["code"] for f in data["findings"]], data

    def codes_in(self, body, dialect="postgres"):
        return self.inspect_case(body, dialect)[2]

    def assert_code(self, body, code, present=True, dialect="postgres"):
        _, codes, _ = self.findings(body, dialect)
        if present:
            self.assertIn(code, codes,
                          f"{code} expected in {codes} for:\n{body}")
        else:
            self.assertNotIn(code, codes,
                             f"{code} must NOT fire for:\n{body}")

    def verdict_for(self, body, dialect="postgres"):
        return self.inspect_case(body, dialect)[1]
