#!/usr/bin/env python3
"""
no_fake_check.py - Automated Zero-Simulation and Honest-Codebase Linter for KashOS
Enforces Rules R1, R2, R4 and strict zero-simulation build gating:
- Ban Simulat / simulate in shipped code, bootloaders, PDs, and QEMU tests
- Ban `peers_unaffected = true`
- Ban trivial `fn test_... -> bool { println!(...); true }` stubs
- Ban constant seeds for MAC / keys (`let [mut] tsc/seed = 0x...`)
- Ban `unwrap_or(<hardware device literal>)` fallbacks
- Ban hashing the same buffer twice in separate hashers (`h1.update(X)` + `h2.update(X)`)
- Ban todo!, unimplemented!, hardcoded passwords, fake model strings, unconditional SUCCESS
- Ban `"COMPLETED & VERIFIED"` and unproven REAL claims in STATUS.md
"""

import os
import re
import sys

SCAN_DIRS = [
    os.path.join("kash-os-uefi", "src"),
    os.path.join("kash-ui", "kash-ui", "crates", "kash-ui-core", "src"),
    os.path.join("kash-ui", "kash-ui", "crates", "kash-ui-host", "src"),
    os.path.join("kash-os-v0.3", "kash-os", "crates"),
    os.path.join("kash-os-v0.3", "kash-os", "pd"),
    "tests",
    "tools",
    "scripts",
]

DOC_FILES = [
    "STATUS.md",
]

SCAN_EXTS = {".rs", ".c", ".h", ".py"}

FAKE_MODEL_PATTERNS = [
    (re.compile(r'"VBOX HARDDISK"', re.IGNORECASE), "Fake hardcoded drive model ('VBOX HARDDISK')"),
    (re.compile(r'"Apple HDD"', re.IGNORECASE), "Fake hardcoded drive model ('Apple HDD')"),
    (re.compile(r'"Samsung 870', re.IGNORECASE), "Fake hardcoded drive model ('Samsung 870')"),
    (re.compile(r'"Seagate Barracuda"', re.IGNORECASE), "Fake hardcoded drive model ('Seagate Barracuda')"),
    (re.compile(r'"Crucial MX500"', re.IGNORECASE), "Fake hardcoded drive model ('Crucial MX500')"),
    (re.compile(r'"Apple SSD"', re.IGNORECASE), "Fake hardcoded drive model ('Apple SSD')"),
    (re.compile(r'"WDC WD"', re.IGNORECASE), "Fake hardcoded drive model ('WDC WD')"),
]

BANNED_PATTERNS = [
    (re.compile(r"\btodo!\s*\("), "Unimplemented logic (todo!)"),
    (re.compile(r"\bunimplemented!\s*\("), "Unimplemented logic (unimplemented!)"),
    (re.compile(r"kashos-secure-pass", re.IGNORECASE), "Hardcoded default password"),
    (re.compile(r"lorem\s+ipsum", re.IGNORECASE), "Mock / canned placeholder text (lorem ipsum)"),
    (re.compile(r"let\s+_pass_len\s*="), "Warning hack suppressing unused password length"),
    (re.compile(r"//\s*TODO\b"), "Unresolved TODO in shipped code"),
    (re.compile(r"microkernel\s+verified", re.IGNORECASE), "Unverified claim: microkernel is unverified debug build"),
    (re.compile(r"Simulat|simulate"), "Banned simulation identifier/comment ('Simulat'/'simulate')"),
    (re.compile(r"\bpeers_unaffected\s*=\s*true\b"), "Hardcoded fake isolation flag ('peers_unaffected = true')"),
    (
        re.compile(r"\blet\s+(?:mut\s+)?(?:tsc|seed|entropy)\s*(?::\s*u\d+)?\s*=\s*0x[0-9a-fA-F_]+"),
        "Constant seed used for MAC/keys",
    ),
    (
        re.compile(r"\.unwrap_or(?:_else)?\s*\(\s*(?:\|\|[^)]*)?(?:BlockDevice|NicDevice|DeviceKind|NicType|HardwareEnv)\b"),
        "Hardcoded hardware fallback literal via unwrap_or",
    ),
    (
        re.compile(r"\b(lorem|DemoNet|DemoApp)\b"),
        "Banned mock/demo networking or placeholder identifier (lorem/DemoNet/DemoApp)",
    ),
    (
        re.compile(r"(?:println!|print!|draw_str|draw_text|fb\.[A-Za-z0-9_]*)\s*\([^;\n]*?100%"),
        "Banned '100%' claim in println! or UI draw function",
    ),
    (
        re.compile(r'(?:draw_str|draw_text|fb\.[A-Za-z0-9_]*)\s*\([^;\n]*?"[^"\n]*?\b(OK|READY|SUCCESS|verified|secure|enforced)\b[^"\n]*?"', re.IGNORECASE),
        "Banned hardcoded status string literal (OK/READY/SUCCESS/verified/secure/enforced) in UI draw call",
    ),
    (
        re.compile(r"\bif\s+[^:\n]+\s+else\s+[0-9]+(?:\.[0-9]+)?\b"),
        "Ternary fallback number (<expr> if <match> else <numeric literal>)",
    ),
    (
        re.compile(r'"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?"'),
        "Hardcoded ISO timestamp literal (must use datetime.now(timezone.utc).isoformat())",
    ),
    (
        re.compile(r"(\+\s*run_idx\s*\*|random\.(?:uniform|gauss)\s*\()"),
        "Synthetic metric progression or random distribution (+ run_idx *, random.uniform/gauss)",
    ),
    (
        re.compile(r'"(?:scrub_mb_s|panic_wipe_ms|argon2_ms|unlock_total_ms|frame_ms)"\s*:\s*[0-9]+(?:\.[0-9]+)?\b'),
        "Hardcoded numeric metric literal in JSON field (must derive from parsed log groups)",
    ),
    (
        re.compile(r'"[^"\n]*\((?:[0-9.]+|<?[0-9.]+)\s*(?:ms|MB/s|s|us)\)[^"\n]*"'),
        "Hardcoded metric literal in string (must use dynamic f-string from parsed data)",
    ),
    (
        re.compile(r'zeroized on device \(0 nonzero bytes\)'),
        "Banned literal counter '(0 nonzero bytes)' in log format/string",
    ),
    (
        re.compile(r'\[00:00\.0\]\s*8086:0154'),
        "Hardcoded PCI hardware table (MacBook fake inventory)",
    ),
    (
        re.compile(r'64-bit seed pool'),
        "Banned insecure 64-bit seed pool claim for entropy fallback",
    ),
]

MOCK_PLACEHOLDER_RE = re.compile(r"\b(mocked|mock|placeholder)\b", re.IGNORECASE)

MULTILINE_FN_PRINT_TRUE = re.compile(
    r"fn\s+test_[A-Za-z0-9_]*\s*\([^)]*\)\s*->\s*bool\s*\{[^{}]*?println!\s*\([^)]*\)\s*;[^{}]*?true\s*\}",
    re.DOTALL,
)

HASHER_UPDATE_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\.update\s*\(\s*([^)]+)\s*\)")


def strip_cfg_test_tail(text):
    """For unit-tested library crates under crates/, strip trailing `#[cfg(test)] mod tests` blocks."""
    m = re.search(r"#\[cfg\(test\)\]\s*mod\s+", text)
    if m:
        return text[: m.start()]
    return text


def check_double_hash_same_buffer(text, rel_path):
    """Detect separate cryptographic hashers updating over the exact same buffer expression nearby."""
    violations = []
    lines = text.splitlines()
    recent_updates = []  # (line_no, hasher_var, arg_norm)

    for idx, line in enumerate(lines, 1):
        m = HASHER_UPDATE_RE.search(line)
        if not m:
            continue
        hasher_var = m.group(1)
        arg_norm = re.sub(r"\s+", "", m.group(2))
        if arg_norm in ("dt", "delta"):
            continue
        ctx = "\n".join(lines[max(0, idx - 15) : idx]).lower()
        is_hash_ctx = any(k in hasher_var.lower() for k in ("hash", "sha", "hmac", "digest", "h1", "h2")) or any(
            k in ctx for k in ("sha256", "blake3", "hmac", "digest", "hasher")
        )
        if not is_hash_ctx:
            continue
        for prev_line, prev_hasher, prev_arg in recent_updates:
            if (
                idx - prev_line <= 25
                and hasher_var != prev_hasher
                and arg_norm == prev_arg
                and len(arg_norm) > 1
            ):
                violations.append(
                    {
                        "file": rel_path,
                        "line": idx,
                        "content": line.strip(),
                        "reason": f"Hashing the same buffer twice ({prev_hasher}.update and {hasher_var}.update on {arg_norm})",
                    }
                )
        recent_updates.append((idx, hasher_var, arg_norm))
    return violations


def check_code_files(root):
    violations = []
    total_files = 0
    total_lines = 0

    for scan_dir in SCAN_DIRS:
        abs_scan_dir = os.path.join(root, scan_dir)
        if not os.path.exists(abs_scan_dir):
            continue

        is_host_crates = scan_dir.endswith(os.path.join("kash-os", "crates")) or scan_dir.endswith(
            os.path.join("kash-ui-core", "src")
        ) or scan_dir.endswith(os.path.join("kash-ui-host", "src"))

        for dirpath, _dirnames, filenames in os.walk(abs_scan_dir):
            if "testdata" in dirpath.lower() or "__pycache__" in dirpath.lower():
                continue
            if scan_dir != "tests" and (os.sep + "tests") in dirpath.lower():
                continue

            for fname in sorted(filenames):
                ext = os.path.splitext(fname)[1].lower()
                if ext not in SCAN_EXTS:
                    continue
                if fname in ("no_fake_check.py", "test_no_fake_check.py"):
                    continue
                if fname == "sim.rs" and "kashfs" in dirpath.lower():
                    # Host-only kashfs crash-recovery simulator test module
                    continue

                filepath = os.path.join(dirpath, fname)
                rel_path = os.path.relpath(filepath, root)
                total_files += 1

                try:
                    with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                        full_text = f.read()
                except Exception as e:
                    print(f"Error reading {rel_path}: {e}")
                    continue

                scan_text = strip_cfg_test_tail(full_text) if is_host_crates else full_text
                lines = scan_text.splitlines(keepends=True)

                for lineno, line in enumerate(lines, 1):
                    total_lines += 1

                    # Allow kashfs::sim::tests import line if referencing host kashfs module
                    if "sim::tests::" in line:
                        continue

                    is_test_file = "test" in rel_path.lower() or scan_dir == "tests"
                    is_doc_tool = "audit_pdf" in fname.lower() or "generate_tcb" in fname.lower()
                    is_comment = line.strip().startswith(("//", "/*", "*", "///", "//!"))
                    if not is_test_file and not is_comment and not is_doc_tool:
                        if MOCK_PLACEHOLDER_RE.search(line):
                            violations.append(
                                {
                                    "file": rel_path,
                                    "line": lineno,
                                    "content": line.strip(),
                                    "reason": "Banned 'mock' or 'placeholder' in non-doc, non-test code",
                                }
                            )

                    for pattern, reason in BANNED_PATTERNS:
                        if is_doc_tool and any(k in reason.lower() for k in ["todo", "unimplemented", "simulate"]):
                            continue
                        if pattern.search(line):
                            violations.append(
                                {
                                    "file": rel_path,
                                    "line": lineno,
                                    "content": line.strip(),
                                    "reason": reason,
                                }
                            )

                    for pattern, reason in FAKE_MODEL_PATTERNS:
                        if pattern.search(line):
                            violations.append(
                                {
                                    "file": rel_path,
                                    "line": lineno,
                                    "content": line.strip(),
                                    "reason": reason,
                                }
                            )

                    if "SUCCESS" in line and ("println!" in line or "print!" in line):
                        start_idx = max(0, lineno - 6)
                        context = "".join(lines[start_idx:lineno])
                        has_check = any(k in context for k in ["match ", "if ", "Ok(", "assert", "=="])
                        if not has_check:
                            violations.append(
                                {
                                    "file": rel_path,
                                    "line": lineno,
                                    "content": line.strip(),
                                    "reason": "Hardcoded 'SUCCESS' print without condition/result check",
                                }
                            )

                for m in MULTILINE_FN_PRINT_TRUE.finditer(scan_text):
                    lineno = scan_text[: m.start()].count("\n") + 1
                    first_line = m.group(0).splitlines()[0].strip()
                    violations.append(
                        {
                            "file": rel_path,
                            "line": lineno,
                            "content": first_line,
                            "reason": "Fake test function unconditionally returns true after println!",
                        }
                    )

                if ext == ".rs":
                    violations.extend(check_double_hash_same_buffer(scan_text, rel_path))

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
            if "COMPLETED & VERIFIED" in line:
                violations.append(
                    {
                        "file": doc_name,
                        "line": lineno,
                        "content": line.strip(),
                        "reason": "Blanket 'COMPLETED & VERIFIED' claim is banned in truth ledger",
                    }
                )
            if "|" in line:
                cells = [c.strip() for c in line.split("|")]
                for cell in cells:
                    if cell in ["**REAL**", "REAL"]:
                        row_text = line.lower()
                        has_proof = any(
                            kw in row_text
                            for kw in ["tests/", "qemu", "cargo test", ".log", "passed", "proof file"]
                        )
                        if not has_proof:
                            violations.append(
                                {
                                    "file": doc_name,
                                    "line": lineno,
                                    "content": line.strip(),
                                    "reason": "'REAL' claim in ledger without test/log evidence path",
                                }
                            )
                        break
    return violations


def check_manifest_coverage(root):
    violations = []
    manifest_path = os.path.join(root, "evidence", "MANIFEST.sha256")
    manifest_files = set()
    if os.path.exists(manifest_path):
        with open(manifest_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                parts = line.strip().split()
                if len(parts) >= 2:
                    p = parts[1].replace("\\", "/").lstrip("*")
                    manifest_files.add(p)
                    if p.startswith("./"):
                        manifest_files.add(p[2:])
                    if not p.startswith("evidence/"):
                        manifest_files.add(f"evidence/{p}")

    report_files = ["REPORT.md", "AUDIT_REPORT.md", "STATUS.md"]
    doc_dir = os.path.join(root, "docs")
    if os.path.exists(doc_dir):
        for fname in os.listdir(doc_dir):
            if fname.endswith(".md"):
                report_files.append(os.path.join("docs", fname))

    for rfile in report_files:
        full_path = os.path.join(root, rfile)
        if not os.path.exists(full_path):
            continue
        with open(full_path, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()
        for idx, line in enumerate(lines, 1):
            matches = re.findall(r'evidence/([A-Za-z0-9_\-\./\\]+\.[a-zA-Z0-9]+)', line)
            for m in matches:
                target = f"evidence/{m.replace('\\', '/')}"
                if target in ("evidence/MANIFEST.sha256", "evidence/MANIFEST"):
                    continue
                if target not in manifest_files and not any(mf.endswith(m.replace('\\', '/')) for mf in manifest_files):
                    violations.append({
                        "file": rfile,
                        "line": idx,
                        "content": line.strip()[:80],
                        "reason": f"Evidence file '{target}' referenced in report is absent from MANIFEST.sha256",
                    })
    return violations


def check_hardware_reports(root):
    violations = []
    hw_dir = os.path.join(root, "evidence", "hw")
    if not os.path.exists(hw_dir):
        return violations

    for fname in os.listdir(hw_dir):
        if not fname.endswith(".txt"):
            continue
        fpath = os.path.join(hw_dir, fname)
        with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()

        source_match = re.search(r"^\s*source=(qemu|baremetal|virtualbox)\b", content, re.MULTILINE)
        if not source_match:
            violations.append({
                "file": os.path.join("evidence", "hw", fname),
                "line": 1,
                "content": content.splitlines()[0] if content else "",
                "reason": "Hardware report missing mandatory 'source=<qemu|baremetal|virtualbox>' header line (Rule 0.2/2.1)",
            })

        if "pci_discovery_path=" not in content:
            violations.append({
                "file": os.path.join("evidence", "hw", fname),
                "line": 1,
                "content": content.splitlines()[0] if content else "",
                "reason": "Hardware report missing mandatory 'pci_discovery_path=' citation",
            })

        if "macbook" in fname.lower():
            if not source_match or source_match.group(1) != "baremetal":
                violations.append({
                    "file": os.path.join("evidence", "hw", fname),
                    "line": 1,
                    "content": fname,
                    "reason": "MacBook hardware report present without baremetal source verification (Rule 0.2/2.1)",
                })
    return violations


def main():
    root = os.path.abspath(".")

    print("=" * 65)
    print("  KashOS Zero-Simulation & Integrity Linter (no_fake_check.py)")
    print("=" * 65)

    code_violations, total_files, total_lines = check_code_files(root)
    doc_violations = check_docs(root)
    manifest_violations = check_manifest_coverage(root)
    hw_violations = check_hardware_reports(root)

    violations = code_violations + doc_violations + manifest_violations + hw_violations

    print(f"Scanned {total_files} source/test files ({total_lines} lines) and documentation ledgers.\n")

    if violations:
        print(f"FAILED: Found {len(violations)} honesty / simulation violation(s):")
        for v in violations:
            print(f"  {v['file']}:{v['line']}: [{v['reason']}]")
            print(f"    --> {v['content']}")
        print("\nCI Gate: FAIL")
        sys.exit(1)
    else:
        print("OK: All scanned source files and ledgers pass zero-simulation checks.")
        print("CI Gate: PASS")
        sys.exit(0)


if __name__ == "__main__":
    main()
