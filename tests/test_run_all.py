#!/usr/bin/env python3
"""
tests/test_run_all.py — Positive Control Tests for tests/run_all.py --fresh (F-1)
Verifies that:
1. Pre-existing / touched stale evidence with a matching string CANNOT cause PASS
   when the script under test breaks / exits non-zero.
2. A script exiting 0 without regenerating fresh evidence newer than start_time FAILS.
3. A healthy script writing fresh matching evidence PASSES and records PROVENANCE.json.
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
RUN_ALL = os.path.join(ROOT_DIR, "tests", "run_all.py")


class TestRunAllFresh(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="kash_run_all_pc_")
        os.makedirs(os.path.join(self.tmp, "evidence"), exist_ok=True)
        os.makedirs(os.path.join(self.tmp, "tests"), exist_ok=True)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _run(self, suites):
        spath = os.path.join(self.tmp, "suites.json")
        with open(spath, "w", encoding="utf-8") as f:
            json.dump(suites, f)
        return subprocess.run(
            [sys.executable, RUN_ALL, "--fresh", "--root", self.tmp, "--suites", spath],
            capture_output=True,
            text=True,
        )

    def test_stale_evidence_plus_broken_script_fails_fresh(self):
        ev = os.path.join(self.tmp, "evidence", "gate.txt")
        with open(ev, "w", encoding="utf-8") as f:
            f.write("STATUS: PASS\n")
        old_t = time.time() - 120.0
        os.utime(ev, (old_t, old_t))
        script = os.path.join(self.tmp, "tests", "broken.py")
        with open(script, "w", encoding="utf-8") as f:
            f.write("import sys\nprint('broken code under test')\nsys.exit(1)\n")
        res = self._run([["Broken Under Test", "tests/broken.py", "evidence/gate.txt", r"STATUS: PASS"]])
        self.assertNotEqual(res.returncode, 0, res.stdout)
        self.assertIn("CI Gate Result: FAIL", res.stdout)

    def test_exit_zero_without_fresh_evidence_fails(self):
        ev = os.path.join(self.tmp, "evidence", "stale_only.txt")
        with open(ev, "w", encoding="utf-8") as f:
            f.write("STATUS: PASS\n")
        old_t = time.time() - 120.0
        os.utime(ev, (old_t, old_t))
        script = os.path.join(self.tmp, "tests", "noop.py")
        with open(script, "w", encoding="utf-8") as f:
            f.write("print('exited 0 without touching evidence')\n")
        res = self._run([["No-op Test", "tests/noop.py", "evidence/stale_only.txt", r"STATUS: PASS"]])
        self.assertNotEqual(res.returncode, 0, res.stdout)
        self.assertIn("CI Gate Result: FAIL", res.stdout)

    def test_fresh_script_writing_evidence_passes_and_records_provenance(self):
        script = os.path.join(self.tmp, "tests", "ok.py")
        with open(script, "w", encoding="utf-8") as f:
            f.write("with open('evidence/ok.txt', 'w') as f:\n    f.write('STATUS: PASS\\n')\n")
        res = self._run([["Healthy Suite", "tests/ok.py", "evidence/ok.txt", r"STATUS: PASS"]])
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("CI Gate Result: PASS", res.stdout)
        final_rep = os.path.join(self.tmp, "evidence", "final", "run_all_final.txt")
        self.assertTrue(os.path.exists(final_rep))
        with open(os.path.join(self.tmp, "evidence", "PROVENANCE.json"), "r", encoding="utf-8") as pf:
            prov = json.load(pf)
        self.assertTrue(prov["_run_meta"]["fresh_mode"])
        self.assertIn("start_time", prov["_run_meta"])
        self.assertIn("end_time", prov["_run_meta"])


if __name__ == "__main__":
    unittest.main()
