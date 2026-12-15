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
    ("fallback_number_case", 'val = match.group(1) if match else 185.0', "Ternary fallback number"),
    ("iso_timestamp_case", 'ts = "2026-11-16T13:30:00Z"', "Hardcoded ISO timestamp literal"),
    ("metric_synthesis_runidx_case", 'let scrub = 100.0 + run_idx * 1.5;', "Synthetic metric progression"),
    ("metric_synthesis_uniform_case", 'val = random.uniform(10.0, 20.0)', "Synthetic metric progression"),
    ("json_writer_metric_literal_case", 'report = {"scrub_mb_s": 185.0}', "Hardcoded numeric metric literal in JSON field"),
    ("metric_in_string_literal_case", 'test_desc = "Driver Crash (<150 ms)";', "Hardcoded metric literal in string"),
    ("planted_pci_table", 'const PCI: &str = "[00:00.0] 8086:0154 Host Bridge";', "Hardcoded PCI hardware table"),
    ("planted_zero_nonzero", 'let msg = "zeroized on device (0 nonzero bytes)";', "Banned literal counter '(0 nonzero bytes)'"),
    ("planted_64bit_seed", 'let s = "fallback 64-bit seed pool active";', "Banned insecure 64-bit seed pool claim"),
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

    # 3. Test unmanifested evidence file referenced in documentation/report
    status_md = os.path.join(REPO_ROOT, "STATUS.md")
    trap_line = "\n| Trap Feature | PT | REAL | evidence/pa/nonexistent_fake_evidence.log | proof |\n"
    orig_content = ""
    try:
        with open(status_md, "r", encoding="utf-8") as f:
            orig_content = f.read()
        with open(status_md, "a", encoding="utf-8") as f:
            f.write(trap_line)

        code, out = run_linter()
        if code == 0:
            print("FAIL: Unmanifested evidence reference was NOT caught!")
            sys.exit(1)
        elif "absent from manifest.sha256" not in out.lower():
            print(f"FAIL: Unmanifested evidence triggered wrong message:\n{out}")
            sys.exit(1)
        else:
            passed += 1
            total += 1
            print("  [OK] Caught planted unmanifested evidence reference in report")
    finally:
        if orig_content:
            with open(status_md, "w", encoding="utf-8") as f:
                f.write(orig_content)

    # 4. Test hardware report missing source line (Rule 0.2/2.1)
    trap_hw = os.path.join(REPO_ROOT, "evidence", "hw", "trap_fake_hw.txt")
    try:
        with open(trap_hw, "w", encoding="utf-8") as f:
            f.write("KASHOS HARDWARE REPORT\nPCI devices: None\n")
        code, out = run_linter()
        total += 1
        if code == 0 or "missing mandatory 'source=" not in out.lower():
            print(f"FAIL: Planted fake hardware report without source= was NOT caught! code={code}, out={out}")
            sys.exit(1)
        passed += 1
        print("  [OK] Caught planted hardware report missing source= header")
    finally:
        if os.path.exists(trap_hw):
            os.remove(trap_hw)

    # 5. Test Rule 1.1: Planted OS Log Forgery literal in tools/
    trap_forgery = os.path.join(REPO_ROOT, "tools", "trap_forgery.py")
    try:
        with open(trap_forgery, "w", encoding="utf-8") as f:
            f.write('fake_syscall = "[linux-abi:syscall] nr=1 ret=46"\n')
        code, out = run_linter()
        total += 1
        if code == 0 or "rule 1.1 log-forgery" not in out.lower():
            print(f"FAIL: Planted Rule 1.1 OS log forgery was NOT caught! code={code}, out={out}")
            sys.exit(1)
        passed += 1
        print("  [OK] Caught planted Rule 1.1 OS log forgery in tools/")
    finally:
        if os.path.exists(trap_forgery):
            os.remove(trap_forgery)

    # 6. Test Rule 1.1: Planted data dict REAL-PROVEN status
    trap_dict = os.path.join(REPO_ROOT, "tests", "trap_dict.py")
    try:
        with open(trap_dict, "w", encoding="utf-8") as f:
            f.write('report = {"status": "REAL-PROVEN", "tests": 10}\n')
        code, out = run_linter()
        total += 1
        if code == 0 or "rule 1.1 log-forgery" not in out.lower():
            print(f"FAIL: Planted Rule 1.1 data dict REAL-PROVEN was NOT caught! code={code}, out={out}")
            sys.exit(1)
        passed += 1
        print("  [OK] Caught planted Rule 1.1 hardcoded REAL-PROVEN in data dict")
    finally:
        if os.path.exists(trap_dict):
            os.remove(trap_dict)

    # 7. Test Rule 1.2: Planted unindexed evidence file
    trap_ev = os.path.join(REPO_ROOT, "evidence", "trap_unindexed.txt")
    try:
        with open(trap_ev, "w", encoding="utf-8") as f:
            f.write("unindexed test evidence\n")
        code, out = run_linter()
        total += 1
        if code == 0 or "rule 1.2 evidence-provenance" not in out.lower():
            print(f"FAIL: Planted Rule 1.2 unindexed evidence file was NOT caught! code={code}, out={out}")
            sys.exit(1)
        passed += 1
        print("  [OK] Caught planted Rule 1.2 unindexed evidence file")
    finally:
        if os.path.exists(trap_ev):
            os.remove(trap_ev)

    # 8. Post-cleanup check: tree must be clean again
    code, out = run_linter()
    if code != 0:
        print("FAILED: Post-cleanup check failed; files might have leaked!")
        sys.exit(1)

    print(f"\nALL {passed}/{total} planted violations successfully caught and rejected by no_fake_check.py.")
    print("CI Self-Test Gate: PASS")

if __name__ == "__main__":
    main()
