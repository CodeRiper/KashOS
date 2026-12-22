#!/usr/bin/env python3
"""
tests/test_verify_claims.py — Positive Control Tests for tools/verify_claims.py (F-2)
Verifies that planted mismatches, missing files, missing positive controls,
and stale evidence older than covered code ALL exit non-zero (caught).
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
VERIFY_PY = os.path.join(ROOT_DIR, "tools", "verify_claims.py")


class TestVerifyClaims(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="kash_claims_pc_")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _run(self, claims_list):
        cpath = os.path.join(self.tmp, "claims.json")
        out_md = os.path.join(self.tmp, "CLAIMS.md")
        with open(cpath, "w", encoding="utf-8") as f:
            json.dump(claims_list, f)
        return subprocess.run(
            [sys.executable, VERIFY_PY, "--root", self.tmp, "--claims", cpath, "--out", out_md],
            capture_output=True,
            text=True,
        ), out_md

    def test_valid_claim_succeeds_and_renders_file_line(self):
        ev = os.path.join(self.tmp, "ev.txt")
        with open(ev, "w", encoding="utf-8") as f:
            f.write("Header line\nTotal Fuzz Test Cases: 11\n")
        pc = os.path.join(self.tmp, "pc.json")
        with open(pc, "w", encoding="utf-8") as f:
            json.dump({"pc_fail": True}, f)
        res, out_md = self._run([{
            "id": "C-OK",
            "title": "Valid claim",
            "status": "REAL-UNPROVEN",
            "file": "ev.txt",
            "regex": r"Total Fuzz Test Cases: (\d+)",
            "capture_min": 11,
            "positive_control": "pc.json#pc_fail",
            "pc_expect": {"eq": True},
        }])
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        with open(out_md, "r", encoding="utf-8") as fh:
            md = fh.read()
        self.assertIn("ev.txt:2", md)
        self.assertIn("Total Fuzz Test Cases: 11", md)

    def test_planted_mismatch_exits_1(self):
        ev = os.path.join(self.tmp, "ev.txt")
        with open(ev, "w", encoding="utf-8") as f:
            f.write("Total Fuzz Test Cases: 11\n")
        pc = os.path.join(self.tmp, "pc.json")
        with open(pc, "w", encoding="utf-8") as f:
            json.dump({"pc_fail": True}, f)
        res, _ = self._run([{
            "id": "C-BAD",
            "title": "Planted overclaim 1000 vs 11",
            "status": "REAL-UNPROVEN",
            "file": "ev.txt",
            "regex": r"Total Fuzz Test Cases: (\d+)",
            "capture_min": 1000,
            "positive_control": "pc.json#pc_fail",
            "pc_expect": {"eq": True},
        }])
        self.assertNotEqual(res.returncode, 0)

    def test_missing_positive_control_exits_1(self):
        ev = os.path.join(self.tmp, "ev.txt")
        with open(ev, "w", encoding="utf-8") as f:
            f.write("STATUS: PASS\n")
        res, _ = self._run([{
            "id": "C-NOPC",
            "title": "Missing positive control",
            "status": "REAL-UNPROVEN",
            "file": "ev.txt",
            "regex": r"STATUS: PASS",
        }])
        self.assertNotEqual(res.returncode, 0)

    def test_stale_evidence_older_than_code_exits_1(self):
        ev = os.path.join(self.tmp, "ev.txt")
        code = os.path.join(self.tmp, "src.rs")
        with open(ev, "w", encoding="utf-8") as f:
            f.write("STATUS: PASS\n")
        old_t = time.time() - 3600.0
        os.utime(ev, (old_t, old_t))
        with open(code, "w", encoding="utf-8") as f:
            f.write("pub fn modified_now() {}\n")
        pc = os.path.join(self.tmp, "pc.json")
        with open(pc, "w", encoding="utf-8") as f:
            json.dump({"pc_fail": True}, f)
        res, _ = self._run([{
            "id": "C-STALE",
            "title": "Stale evidence",
            "status": "REAL-UNPROVEN",
            "file": "ev.txt",
            "regex": r"STATUS: PASS",
            "code": ["src.rs"],
            "positive_control": "pc.json#pc_fail",
            "pc_expect": {"eq": True},
        }])
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("stale evidence", res.stdout)


if __name__ == "__main__":
    unittest.main()
