#!/usr/bin/env python3
"""
test_no_fake_check.py - Self-test for KashOS Zero-Simulation & Integrity Linter
Plants each banned pattern into a temporary file, executes no_fake_check.py,
and asserts that the linter strictly fails (non-zero exit code and violation caught).
"""

import os
import sys
import subprocess
import tempfile

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LINTER_PATH = os.path.join(REPO_ROOT, "tools", "no_fake_check.py")
TARGET_DIR = os.path.join(REPO_ROOT, "kash-os-v0.3", "kash-os", "pd")

BANNED_TEST_CASES = [
    ("mock_case", 'pub fn test_mock() { let _x = "mocked data"; }', "Banned 'mock' or 'placeholder'"),
    ("placeholder_case", 'pub fn test_placeholder() { let _p = "placeholder item"; }', "Banned 'mock' or 'placeholder'"),
    ("draw_ok_case", 'fn render(fb: &mut Fb) { fb.draw_str("Everything OK"); }', "Banned hardcoded status string literal"),
    ("draw_ready_case", 'fn render() { draw_text("Disk READY"); }', "Banned hardcoded status string literal"),
    ("draw_success_case", 'fn render() { draw_str("Boot SUCCESS"); }', "Banned hardcoded status string literal"),
    ("draw_verified_case", 'fn render() { draw_str("Kernel verified"); }', "Banned hardcoded status string literal"),
    ("lorem_case", 'const S: &str = "lorem ipsum dolor";', "Mock / canned placeholder text"),
    ("demonet_case", 'use crate::DemoNet;', "Banned mock/demo networking"),
    ("demoapp_case", 'fn run_demo() { DemoApp::start(); }', "Banned mock/demo networking"),
    ("unwrap_device_case", 'let dev = opt.unwrap_or(BlockDevice::Ata);', "Hardcoded hardware fallback literal"),
    ("percent_100_println", 'println!("Passed 100% tests");', "Banned '100%' claim"),
    ("percent_100_draw", 'draw_str("Battery 100%");', "Banned '100%' claim"),
    ("todo_case", 'fn run() { todo!(); }', "Unimplemented logic (todo!)"),
    ("unimplemented_case", 'fn run() { unimplemented!(); }', "Unimplemented logic (unimplemented!)"),
    ("fake_drive_case", 'let name = "Apple SSD";', "Fake hardcoded drive model"),
    ("peers_unaffected_case", 'let peers_unaffected = true;', "Hardcoded fake isolation flag"),
    ("constant_seed_case", 'let tsc: u64 = 0x12345678;', "Constant seed used for MAC/keys"),
]

def run_linter():
    res = subprocess.run(
        [sys.executable, LINTER_PATH],
        cwd=REPO_ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True
    )
    return res.returncode, res.stdout + res.stderr

def main():
    print("=================================================================")
    print("  KashOS Linter Self-Test (test_no_fake_check.py)")
    print("=================================================================")

    # 1. Baseline check: tree must be completely clean
    code, out = run_linter()
    if code != 0:
        print(f"FAILED: Baseline tree is not clean! Exit code {code}")
        print(out)
        sys.exit(1)
    print("PASS: Baseline codebase cleanly passes no_fake_check.py")

    # 2. Iterate each planted pattern
    passed = 0
    total = len(BANNED_TEST_CASES)

    for name, content, expected_msg in BANNED_TEST_CASES:
        trap_file = os.path.join(TARGET_DIR, f"_trap_{name}.rs")
        try:
            with open(trap_file, "w", encoding="utf-8") as f:
                f.write(content + "\n")

            code, out = run_linter()
            if code == 0:
                print(f"FAIL: Planted violation '{name}' was NOT caught! (Linter exited with 0)")
                sys.exit(1)
            elif expected_msg.lower() not in out.lower():
                print(f"FAIL: Planted violation '{name}' triggered wrong message. Expected substring '{expected_msg}', got:\n{out}")
                sys.exit(1)
            else:
                passed += 1
                print(f"  [OK] Caught planted violation '{name}': exit code {code}")
        finally:
            if os.path.exists(trap_file):
                os.remove(trap_file)

    # 3. Post-cleanup check: tree must be clean again
    code, out = run_linter()
    if code != 0:
        print("FAILED: Post-cleanup check failed; files might have leaked!")
        sys.exit(1)

    print(f"\nALL {passed}/{total} planted violations successfully caught and rejected by no_fake_check.py.")
    print("CI Self-Test Gate: PASS")

if __name__ == "__main__":
    main()
