#!/usr/bin/env python3
"""
tests/test_no_fake_check.py — Unit Tests for KashOS Zero-Simulation Linter
Tests every Part 7 rule with an explicitly planted violation that MUST fail the linter:
1. UI-ONE-RENDERER: drawing functions in pd/ui_pd/src
2. UI-CANNED-OUTPUT: canned test string in apps/terminal.rs
3. UI-NO-LITERAL-TIME: nonzero literal assigned to unix_secs
4. UI-NO-DEFAULT-SECRET: default hardcoded secret or pin (2580, kash)
5. UI-DEMO-IN-RELEASE: default features include 'ui-demo' or 'selftest'
6. TEST-STATUS-VS-CHECK: result file reports REAL-PROVEN while check is False
7. TEST-HAS-MOUSE-STEP: vbox_ui_* script lacking mouse step
"""

import os
import shutil
import sys
import unittest

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT_DIR, "tools"))

from no_fake_check import check_round10_ui_and_test_rules


class TestNoFakeCheckRules(unittest.TestCase):

    def test_planted_ui_one_renderer(self):
        """Rule UI-ONE-RENDERER: drawing function in ui_pd must be caught."""
        target_dir = os.path.join(ROOT_DIR, "kash-os-v0.3", "kash-os", "pd", "ui_pd", "src")
        if not os.path.exists(target_dir):
            target_dir = os.path.join(ROOT_DIR, "pd", "ui_pd", "src")
        os.makedirs(target_dir, exist_ok=True)
        planted_file = os.path.join(target_dir, "_planted_renderer.rs")
        try:
            with open(planted_file, "w", encoding="utf-8") as f:
                f.write("pub fn fake_draw() { fill_rect(0, 0, 10, 10); }\n")
            violations = check_round10_ui_and_test_rules(ROOT_DIR)
            reasons = [v["reason"] for v in violations]
            self.assertTrue(
                any("UI-ONE-RENDERER" in r for r in reasons),
                f"Planted fill_rect in ui_pd was not detected: {reasons}",
            )
        finally:
            if os.path.exists(planted_file):
                os.remove(planted_file)

    def test_planted_ui_canned_output(self):
        """Rule UI-CANNED-OUTPUT: canned string literal in terminal.rs must be caught."""
        term_rs = os.path.join(ROOT_DIR, "kash-ui", "kash-ui", "crates", "kash-ui-core", "src", "apps", "terminal.rs")
        self.assertTrue(os.path.exists(term_rs), f"terminal.rs not found at {term_rs}")
        with open(term_rs, "r", encoding="utf-8") as f:
            original = f.read()

        planted_line = '\npub fn _planted_canned() -> &\'static str { "1. CNode mint: PASSED" }\n'
        test_idx = original.find("#[cfg(test)]")
        if test_idx != -1:
            modified = original[:test_idx] + planted_line + original[test_idx:]
        else:
            modified = original + planted_line

        try:
            with open(term_rs, "w", encoding="utf-8") as f:
                f.write(modified)
            violations = check_round10_ui_and_test_rules(ROOT_DIR)
            reasons = [v["reason"] for v in violations]
            self.assertTrue(
                any("UI-CANNED-OUTPUT" in r for r in reasons),
                f"Planted 'PASSED' literal in terminal.rs was not detected: {reasons}",
            )
            with open(term_rs, "w", encoding="utf-8") as f:
                mw = '\npub fn _planted_mw(out: &mut Vec<(String, TermStyle)>) { out.push((String::from("All hardware encryption checks verified healthy today"), TermStyle::Ok)); }\n'
                f.write(original[:test_idx] + mw + original[test_idx:])
            violations2 = check_round10_ui_and_test_rules(ROOT_DIR)
            self.assertTrue(
                any("UI-CANNED-OUTPUT" in v["reason"] for v in violations2),
                f"Planted multi-word literal output was not detected: {violations2}",
            )
        finally:
            with open(term_rs, "w", encoding="utf-8") as f:
                f.write(original)

    def test_planted_ui_no_literal_time(self):
        """Rule UI-NO-LITERAL-TIME: nonzero literal unix_secs must be caught."""
        target_dir = os.path.join(ROOT_DIR, "kash-ui", "kash-ui", "crates", "kash-ui-core", "src")
        planted_file = os.path.join(target_dir, "_planted_time.rs")
        try:
            with open(planted_file, "w", encoding="utf-8") as f:
                f.write("pub fn fake_clock() { let unix_secs = 1700000000; }\n")
            violations = check_round10_ui_and_test_rules(ROOT_DIR)
            reasons = [v["reason"] for v in violations]
            self.assertTrue(
                any("UI-NO-LITERAL-TIME" in r for r in reasons),
                f"Planted unix_secs literal was not detected: {reasons}",
            )
        finally:
            if os.path.exists(planted_file):
                os.remove(planted_file)

    def test_planted_ui_no_default_secret(self):
        """Rule UI-NO-DEFAULT-SECRET: hardcoded secret/pin must be caught."""
        target_dir = os.path.join(ROOT_DIR, "kash-ui", "kash-ui", "crates", "kash-ui-core", "src")
        planted_file = os.path.join(target_dir, "_planted_secret.rs")
        try:
            with open(planted_file, "w", encoding="utf-8") as f:
                f.write('pub const DEFAULT_PIN: &str = "2580";\n')
            violations = check_round10_ui_and_test_rules(ROOT_DIR)
            reasons = [v["reason"] for v in violations]
            self.assertTrue(
                any("UI-NO-DEFAULT-SECRET" in r for r in reasons),
                f"Planted default pin 2580 was not detected: {reasons}",
            )
        finally:
            if os.path.exists(planted_file):
                os.remove(planted_file)

    def test_planted_ui_demo_in_release(self):
        """Rule UI-DEMO-IN-RELEASE: default feature ui-demo or selftest must be caught."""
        cargo_path = os.path.join(ROOT_DIR, "pd", "rootserver", "Cargo.toml")
        if not os.path.exists(cargo_path):
            cargo_path = os.path.join(ROOT_DIR, "kash-os-v0.3", "kash-os", "pd", "rootserver", "Cargo.toml")
        self.assertTrue(os.path.exists(cargo_path), f"rootserver Cargo.toml not found at {cargo_path}")
        with open(cargo_path, "r", encoding="utf-8") as f:
            original = f.read()

        # Temporarily enable selftest in default
        modified = original.replace('default = []', 'default = ["selftest"]')
        try:
            with open(cargo_path, "w", encoding="utf-8") as f:
                f.write(modified)
            violations = check_round10_ui_and_test_rules(ROOT_DIR)
            reasons = [v["reason"] for v in violations]
            self.assertTrue(
                any("UI-DEMO-IN-RELEASE" in r for r in reasons),
                f"Planted default selftest feature was not detected: {reasons}",
            )
        finally:
            with open(cargo_path, "w", encoding="utf-8") as f:
                f.write(original)

    def test_planted_test_status_vs_check(self):
        """Rule TEST-STATUS-VS-CHECK: result with REAL-PROVEN and False check must be caught."""
        ev_dir = os.path.join(ROOT_DIR, "evidence")
        planted_file = os.path.join(ev_dir, "_planted_result.txt")
        try:
            with open(planted_file, "w", encoding="utf-8") as f:
                f.write("Test: Planted Inconsistency\nStatus: REAL-PROVEN\nVisual Change: False\n")
            violations = check_round10_ui_and_test_rules(ROOT_DIR)
            reasons = [v["reason"] for v in violations]
            self.assertTrue(
                any("TEST-STATUS-VS-CHECK" in r for r in reasons),
                f"Planted REAL-PROVEN + False check was not detected: {reasons}",
            )
        finally:
            if os.path.exists(planted_file):
                os.remove(planted_file)

    def test_planted_test_has_mouse_step(self):
        """Rule TEST-HAS-MOUSE-STEP: vbox_ui_* script without mouse step must be caught."""
        test_dir = os.path.join(ROOT_DIR, "tests")
        planted_file = os.path.join(test_dir, "vbox_ui_planted_nomouse.py")
        try:
            with open(planted_file, "w", encoding="utf-8") as f:
                f.write("#!/usr/bin/env python3\n# Pure keys script\nscancodes = ['0x1c', '0x9c']\nprint('scancodes only')\n")
            violations = check_round10_ui_and_test_rules(ROOT_DIR)
            reasons = [v["reason"] for v in violations]
            self.assertTrue(
                any("TEST-HAS-MOUSE-STEP" in r for r in reasons),
                f"Planted vbox_ui script lacking mouse step was not detected: {reasons}",
            )
        finally:
            if os.path.exists(planted_file):
                os.remove(planted_file)

    def test_planted_no_hardcoded_identity(self):
        """Rule NO-HARDCODED-IDENTITY: uid=1000(user) or hardcoded login in pd/** must be caught."""
        pd_dir = os.path.join(ROOT_DIR, "kash-os-v0.3", "kash-os", "pd", "apps_pd", "src")
        self.assertTrue(os.path.exists(pd_dir), f"apps_pd dir not found at {pd_dir}")
        planted_file = os.path.join(pd_dir, "_planted_identity.rs")
        try:
            with open(planted_file, "w", encoding="utf-8") as f:
                f.write('pub fn fake_id() -> &\'static str { "uid=1000(akash) gid=1000(akash)" }\n')
            violations = check_round10_ui_and_test_rules(ROOT_DIR)
            reasons = [v["reason"] for v in violations]
            self.assertTrue(
                any("NO-HARDCODED-IDENTITY" in r for r in reasons),
                f"Planted hardcoded uid/login in pd/apps_pd was not detected: {reasons}",
            )
        finally:
            if os.path.exists(planted_file):
                os.remove(planted_file)

    def test_planted_no_wrong_crypto_label(self):
        """Rule NO-WRONG-CRYPTO-LABEL: wrong cipher label like AES-CTR must be caught."""
        pd_dir = os.path.join(ROOT_DIR, "kash-os-v0.3", "kash-os", "pd", "apps_pd", "src")
        self.assertTrue(os.path.exists(pd_dir), f"apps_pd dir not found at {pd_dir}")
        planted_file = os.path.join(pd_dir, "_planted_crypto.rs")
        try:
            with open(planted_file, "w", encoding="utf-8") as f:
                f.write('pub fn fake_cipher() -> &\'static str { "encrypted AES-CTR + XChaCha20" }\n')
            violations = check_round10_ui_and_test_rules(ROOT_DIR)
            reasons = [v["reason"] for v in violations]
            self.assertTrue(
                any("NO-WRONG-CRYPTO-LABEL" in r for r in reasons),
                f"Planted wrong crypto label AES-CTR was not detected: {reasons}",
            )
        finally:
            if os.path.exists(planted_file):
                os.remove(planted_file)

    def test_planted_no_constant_device_state(self):
        """Rule NO-CONSTANT-DEVICE-STATE: hardcoded hardware UI row without backend query must be caught."""
        pd_dir = os.path.join(ROOT_DIR, "kash-os-v0.3", "kash-os", "pd", "apps_pd", "src")
        self.assertTrue(os.path.exists(pd_dir), f"apps_pd dir not found at {pd_dir}")
        planted_file = os.path.join(pd_dir, "_planted_devstate.rs")
        try:
            with open(planted_file, "w", encoding="utf-8") as f:
                f.write('pub fn fake_row() -> (&\'static str, &\'static str) { ("Cam / Mic / BT", "Off (no hw / cap revoked)") }\n')
            violations = check_round10_ui_and_test_rules(ROOT_DIR)
            reasons = [v["reason"] for v in violations]
            self.assertTrue(
                any("NO-CONSTANT-DEVICE-STATE" in r for r in reasons),
                f"Planted constant device state row was not detected: {reasons}",
            )
        finally:
            if os.path.exists(planted_file):
                os.remove(planted_file)


if __name__ == "__main__":
    unittest.main()
