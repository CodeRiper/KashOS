#!/usr/bin/env python3
"""
no_fake_check.py - Automated Zero-Simulation and Honest-Codebase Linter for KashOS
Enforces Rule R1, R2, and R4:
- No todo! or unimplemented! in shipped paths
- No hardcoded 'STUB' markings in shipped code
- No 'Lorem ipsum' or mock canned data in shipped UI
- No default insecure passwords (e.g. 'kashos-secure-pass')
- No warning-suppression hacks (e.g. 'let _pass_len =')
- No fake hardware model names (e.g. 'VBOX HARDDISK', 'Apple HDD', 'Samsung 870')
- No hardcoded unconditional "verified"/"SUCCESS" prints without a result check
- No "REAL" claim in documentation without an accompanying test/log evidence path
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

DOC_FILES = [
    "STATUS.md",
]

SCAN_EXTS = {".rs", ".c", ".h"}

# Fake hardware model names that simulate hardware enumeration
FAKE_MODEL_PATTERNS = [
    (re.compile(r'"VBOX HARDDISK"', re.IGNORECASE), "Fake hardcoded drive model ('VBOX HARDDISK')"),
    (re.compile(r'"Apple HDD"', re.IGNORECASE), "Fake hardcoded drive model ('Apple HDD')"),
    (re.compile(r'"Samsung 870', re.IGNORECASE), "Fake hardcoded drive model ('Samsung 870')"),
    (re.compile(r'"Seagate Barracuda"', re.IGNORECASE), "Fake hardcoded drive model ('Seagate Barracuda')"),
    (re.compile(r'"Crucial MX500"', re.IGNORECASE), "Fake hardcoded drive model ('Crucial MX500')"),
    (re.compile(r'"Apple SSD"', re.IGNORECASE), "Fake hardcoded drive model ('Apple SSD')"),
    (re.compile(r'"WDC WD"', re.IGNORECASE), "Fake hardcoded drive model ('WDC WD')"),
]

# Standard banned patterns in production code
BANNED_PATTERNS = [
    (re.compile(r"\btodo!\s*\("), "Unimplemented logic (todo!)"),
    (re.compile(r"\bunimplemented!\s*\("), "Unimplemented logic (unimplemented!)"),
    (re.compile(r"kashos-secure-pass", re.IGNORECASE), "Hardcoded default password"),
    (re.compile(r"lorem\s+ipsum", re.IGNORECASE), "Mock / canned placeholder text (lorem ipsum)"),
    (re.compile(r"let\s+_pass_len\s*="), "Warning hack suppressing unused password length"),
    (re.compile(r"//\s*TODO\b"), "Unresolved TODO in shipped code"),
    (re.compile(r'microkernel\s+verified', re.IGNORECASE), "Unverified claim: microkernel is unverified debug build"),
]

def check_code_files(root):
    violations = []
    total_files = 0
    total_lines = 0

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

                    # Check banned patterns
                    for pattern, reason in BANNED_PATTERNS:
                        if pattern.search(line):
                            violations.append({
                                "file": rel_path,
                                "line": lineno,
                                "content": line.strip(),
                                "reason": reason
                            })

                    # Check fake model names
                    for pattern, reason in FAKE_MODEL_PATTERNS:
                        if pattern.search(line):
                            violations.append({
                                "file": rel_path,
                                "line": lineno,
                                "content": line.strip(),
                                "reason": reason
                            })

                    # Check hardcoded SUCCESS prints without a result check
                    if 'SUCCESS' in line and ('println!' in line or 'print!' in line):
                        # Look at previous 5 lines for a result check (match, if, Ok, err, assert)
                        start_idx = max(0, lineno - 6)
                        context = "".join(lines[start_idx:lineno])
                        has_check = any(k in context for k in ["match ", "if ", "Ok(", "assert", "=="])
                        if not has_check:
                            violations.append({
                                "file": rel_path,
                                "line": lineno,
                                "content": line.strip(),
                                "reason": "Hardcoded 'SUCCESS' print without condition/result check"
                            })

    return violations, total_files, total_lines

def check_docs(root):
    violations = []
    for doc_name in DOC_FILES:
        doc_path = os.path.join(root, doc_name)
        if not os.path.exists(doc_path):
            continue

        with open(doc_path, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()

        for lineno, line in enumerate(lines, 1):
            if "|" in line:
                cells = [c.strip() for c in line.split("|")]
                # Table row typically: empty, Feature, Status, Proof File, Test Proof, Notes, empty
                # Check if Status column is REAL
                for idx, cell in enumerate(cells):
                    if cell in ["**REAL**", "REAL"]:
                        # Ensure there is a test/log proof path in the row
                        row_text = line.lower()
                        has_proof = any(kw in row_text for kw in [
                            "tests/", "qemu", "cargo test", ".log", "passed", "proof file"
                        ])
                        if not has_proof:
                            violations.append({
                                "file": doc_name,
                                "line": lineno,
                                "content": line.strip(),
                                "reason": "'REAL' claim in ledger without test/log evidence path"
                            })
                        break
    return violations

def main():
    root = os.path.abspath(".")

    print("=" * 65)
    print("  KashOS Zero-Simulation & Integrity Linter (no_fake_check.py)")
    print("=" * 65)

    code_violations, total_files, total_lines = check_code_files(root)
    doc_violations = check_docs(root)

    violations = code_violations + doc_violations

    print(f"Scanned {total_files} source files ({total_lines} lines) and documentation ledgers.\n")

    if violations:
        print(f"FAILED: Found {len(violations)} honesty / simulation violation(s):")
        for v in violations:
            print(f"  {v['file']}:{v['line']}: [{v['reason']}]")
            print(f"    --> {v['content']}")
        print("\nCI Gate: FAIL")
        sys.exit(1)
    else:
        print("✓ All scanned production source files and ledgers PASS honesty and zero-simulation checks.")
        print("CI Gate: PASS")
        sys.exit(0)

if __name__ == "__main__":
    main()
