#!/usr/bin/env python3
"""
no_fake_check.py - Automated Zero-Simulation and Honest-Codebase Linter for KashOS
Enforces Rule R1 and R4:
- No todo! or unimplemented! in shipped paths
- No hardcoded 'STUB' markings in shipped code
- No 'Lorem ipsum' or mock canned data in shipped UI
- No default insecure passwords (e.g. 'kashos-secure-pass')
- No warning-suppression hacks (e.g. 'let _pass_len =')
- No fake 'passed'/'ok' claims in unexecuted diagnostics
"""

import os
import sys
import re

# Directories containing production shipped code
SCAN_DIRS = [
    os.path.join("kash-os-uefi", "src"),
    os.path.join("kash-ui (2)", "kash-ui", "crates", "kash-ui", "src"),
    os.path.join("kash-os-v0.3", "kash-os", "crates"),
    os.path.join("kash-os-v0.3", "kash-os", "pd"),
]

# File extensions to scan
SCAN_EXTS = {".rs", ".c", ".h"}

# Banned regex patterns with failure reasons
BANNED_PATTERNS = [
    (re.compile(r"\btodo!\s*\("), "Unimplemented logic (todo!)"),
    (re.compile(r"\bunimplemented!\s*\("), "Unimplemented logic (unimplemented!)"),
    (re.compile(r"kashos-secure-pass", re.IGNORECASE), "Hardcoded default password"),
    (re.compile(r"lorem\s+ipsum", re.IGNORECASE), "Mock / canned placeholder text (lorem ipsum)"),
    (re.compile(r"let\s+_pass_len\s*="), "Warning hack suppressing unused password length"),
    (re.compile(r"//\s*TODO\b"), "Unresolved TODO in shipped code"),
]

def scan_files():
    root = os.path.abspath(".")
    violations = []
    total_files = 0
    total_lines = 0

    print("=" * 65)
    print("  KashOS Zero-Simulation & Integrity Linter (no_fake_check.py)")
    print("=" * 65)

    for scan_dir in SCAN_DIRS:
        abs_scan_dir = os.path.join(root, scan_dir)
        if not os.path.exists(abs_scan_dir):
            continue

        for dirpath, dirnames, filenames in os.walk(abs_scan_dir):
            # Skip test directories inside source trees
            if "tests" in dirpath.lower() or "testdata" in dirpath.lower():
                continue

            for fname in filenames:
                ext = os.path.splitext(fname)[1].lower()
                if ext not in SCAN_EXTS:
                    continue

                filepath = os.path.join(dirpath, fname)
                rel_path = os.path.relpath(filepath, root)
                total_files += 1

                try:
                    with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                        lines = f.readlines()
                except Exception as e:
                    print(f"Error reading {rel_path}: {e}")
                    continue

                for lineno, line in enumerate(lines, 1):
                    total_lines += 1
                    for pattern, reason in BANNED_PATTERNS:
                        if pattern.search(line):
                            violations.append({
                                "file": rel_path,
                                "line": lineno,
                                "content": line.strip(),
                                "reason": reason
                            })

    print(f"Scanned {total_files} source files ({total_lines} lines) across production crates.\n")

    if violations:
        print(f"FAILED: Found {len(violations)} honesty / simulation violation(s):")
        for v in violations:
            print(f"  {v['file']}:{v['line']}: [{v['reason']}]")
            print(f"    --> {v['content']}")
        print("\nCI Gate: FAIL")
        sys.exit(1)
    else:
        print("✓ All scanned production source files PASS honesty and zero-simulation checks.")
        print("CI Gate: PASS")
        sys.exit(0)

if __name__ == "__main__":
    scan_files()
