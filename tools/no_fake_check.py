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

import json
import os
import pathlib
import re
import sys

TOOLS_DIR = os.path.dirname(os.path.abspath(__file__))
if TOOLS_DIR not in sys.path:
    sys.path.insert(0, TOOLS_DIR)
import audit_unsafe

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


def check_auth_no_empty_unlock(text, rel_path):
    """AUTH-NO-EMPTY-UNLOCK: verify pass.is_empty() in lock.rs or ui_pd never leads to unlock."""
    violations = []
    if "lock.rs" in rel_path or "ui_pd" in rel_path:
        for lineno, line in enumerate(text.splitlines(), start=1):
            if "pass.is_empty()" in line:
                if any(k in line for k in ["Phase::Run", "LockResult::Ok", "Unlocked", "return true", "|| true"]):
                    violations.append(
                        {
                            "file": rel_path,
                            "line": lineno,
                            "content": line.strip(),
                            "reason": "AUTH-NO-EMPTY-UNLOCK: pass.is_empty() leads to unlock bypass",
                        }
                    )
    return violations


def check_ui_no_literal_time(text, rel_path):
    """UI-NO-LITERAL-TIME + UI-NO-TZ-LITERAL: ban hardcoded timezone offsets (330, 19_800) in UI crates."""
    violations = []
    if "kash-ui-core" in rel_path and "widgetkit.rs" not in rel_path:
        for lineno, line in enumerate(text.splitlines(), start=1):
            if ("civil(" in line and "330" in line) or "19_800" in line or "330 * 60" in line:
                violations.append(
                    {
                        "file": rel_path,
                        "line": lineno,
                        "content": line.strip(),
                        "reason": "UI-NO-TZ-LITERAL: Hardcoded timezone offset (330/19_800) in UI code",
                    }
                )
    return violations


def check_no_hardcoded_endpoints_or_payloads(full_text, rel_path, dirpath):
    """NO-HARDCODED-ENDPOINT & NO-TEST-PAYLOAD-IN-RELEASE: ban test peers/IPs/payloads in production code."""
    violations = []
    norm = dirpath.replace("\\", "/").lower()
    is_prod_rs = (
        rel_path.endswith(".rs")
        and "/examples" not in norm
        and "/tests" not in norm
        and not rel_path.replace("\\", "/").startswith("tests/")
    )
    if not is_prod_rs:
        return violations

    prod_text = strip_cfg_test_tail(full_text)
    endpoint_patterns = [
        (re.compile(r"wg\.kashos\.test"), "NO-HARDCODED-ENDPOINT: hardcoded test domain wg.kashos.test"),
        (re.compile(r"10\.77\.0\.|\[10,\s*77,\s*0,"), "NO-HARDCODED-ENDPOINT: hardcoded test tunnel IP 10.77.0.x"),
        (re.compile(r"10\.13\.37\.|\[10,\s*13,\s*37,"), "NO-HARDCODED-ENDPOINT: hardcoded test IP 10.13.37.x"),
    ]
    payload_patterns = [
        (re.compile(r"M5_PERSIST_PAYLOAD"), "NO-TEST-PAYLOAD-IN-RELEASE: hardcoded M5_PERSIST_PAYLOAD"),
        (re.compile(r"KashOS-M5-Argon2id-XChaCha20-Persisted"), "NO-TEST-PAYLOAD-IN-RELEASE: hardcoded M5 payload string"),
        (re.compile(r"/persisted\.txt"), "NO-TEST-PAYLOAD-IN-RELEASE: hardcoded /persisted.txt probe path"),
        (re.compile(r'"REAL-PROVEN"'), "NO-TEST-PAYLOAD-IN-RELEASE: hardcoded REAL-PROVEN claim string"),
    ]
    for lineno, line in enumerate(prod_text.splitlines(), 1):
        for pat, msg in endpoint_patterns + payload_patterns:
            if pat.search(line):
                violations.append(
                    {
                        "file": rel_path,
                        "line": lineno,
                        "content": line.strip(),
                        "reason": msg,
                    }
                )
    return violations


def check_no_xor_obfuscation(full_text, rel_path, dirpath):
    """NO-XOR-OBFUSCATION (H-8): ban XOR masking of secrets/attempts/panic state in shipped Rust code."""
    violations = []
    norm = dirpath.replace("\\", "/").lower()
    if not (
        rel_path.endswith(".rs")
        and "/examples" not in norm
        and "/tests" not in norm
        and not rel_path.replace("\\", "/").startswith("tests/")
    ):
        return violations
    prod_text = strip_cfg_test_tail(full_text)
    pat = re.compile(r"\b(?:attempts|panic|secret|state)\s*\^\s*mask\b|\^=\s*mask\b")
    for lineno, line in enumerate(prod_text.splitlines(), 1):
        if pat.search(line):
            violations.append(
                {
                    "file": rel_path,
                    "line": lineno,
                    "content": line.strip(),
                    "reason": "NO-XOR-OBFUSCATION: XOR obfuscation of security state is banned (use AEAD)",
                }
            )
    return violations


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
                    violations.extend(check_auth_no_empty_unlock(scan_text, rel_path))
                    violations.extend(check_ui_no_literal_time(scan_text, rel_path))
                    violations.extend(check_no_hardcoded_endpoints_or_payloads(full_text, rel_path, dirpath))
                    violations.extend(check_no_xor_obfuscation(full_text, rel_path, dirpath))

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


def check_log_forgery(root):
    violations = []
    for scan_dir in ["tools", "tests"]:
        abs_dir = os.path.join(root, scan_dir)
        if not os.path.exists(abs_dir):
            continue
        for dirpath, _, filenames in os.walk(abs_dir):
            for fname in filenames:
                if not fname.endswith(".py"):
                    continue
                if fname in ("no_fake_check.py", "test_no_fake_check.py"):
                    continue
                fpath = os.path.join(dirpath, fname)
                rel_p = os.path.relpath(fpath, root).replace("\\", "/")
                try:
                    with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                        lines = f.readlines()
                except Exception:
                    continue

                in_docstring = False
                doc_delim = None

                for lineno, line in enumerate(lines, 1):
                    sline = line.strip()

                    # Handle python multiline strings/docstrings
                    if not in_docstring:
                        if sline.startswith('"""') or sline.startswith("'''"):
                            doc_delim = sline[:3]
                            if sline.count(doc_delim) < 2:
                                in_docstring = True
                            continue
                    else:
                        if doc_delim and doc_delim in sline:
                            in_docstring = False
                            doc_delim = None
                        continue

                    if sline.startswith("#"):
                        continue
                    if any(sline.startswith(p) for p in ("pattern", "pat", "re.", "r\"", "r'")):
                        continue
                    if "re.compile" in sline or "re.search" in sline or "re.match" in sline or "re.findall" in sline:
                        continue

                    # 1. Banned OS log literals: "[linux-abi", "[kashfs-pd]", "[supervisor]", "[ROOTSERVER]"
                    for token in ["[linux-abi", "[kashfs-pd]", "[supervisor]", "[ROOTSERVER]"]:
                        if f'"{token}' in line or f"'{token}" in line:
                            violations.append({
                                "file": rel_p,
                                "line": lineno,
                                "content": sline[:80],
                                "reason": f"Rule 1.1 LOG-FORGERY: literal OS log string '{token}' found in script",
                            })
                            break

                    # 2. Banned "Hello from ... on KashOS" string literal
                    if re.search(r'["\']Hello from .* on KashOS', line):
                        violations.append({
                            "file": rel_p,
                            "line": lineno,
                            "content": sline[:80],
                            "reason": "Rule 1.1 LOG-FORGERY: 'Hello from ... on KashOS' literal in script",
                        })

                    # 3. Banned "exit_code=0 (PASS)" string literal
                    if "exit_code=0 (PASS)" in line or ("exit_code=0" in line and "(PASS)" in line):
                        violations.append({
                            "file": rel_p,
                            "line": lineno,
                            "content": sline[:80],
                            "reason": "Rule 1.1 LOG-FORGERY: hardcoded 'exit_code=0 (PASS)' literal",
                        })

                    # 4. Banned 'REAL-PROVEN' inside data dict / data structure
                    if re.search(r'["\']status["\']\s*:\s*["\']REAL-PROVEN["\']', line) or re.search(r'\bstatus\s*=\s*["\']REAL-PROVEN["\']', line):
                        if not any(kw in sline for kw in ["if ", "==", "!=", "assert", "assert_"]):
                            violations.append({
                                "file": rel_p,
                                "line": lineno,
                                "content": sline[:80],
                                "reason": "Rule 1.1 LOG-FORGERY: hardcoded 'REAL-PROVEN' status assignment",
                            })
    return violations


def check_provenance_and_citations(root):
    violations = []
    prov_path = os.path.join(root, "evidence", "PROVENANCE.json")
    if not os.path.exists(prov_path):
        violations.append({
            "file": "evidence/PROVENANCE.json",
            "line": 1,
            "content": "",
            "reason": "Rule 1.2 EVIDENCE-PROVENANCE: evidence/PROVENANCE.json is missing",
        })
        return violations

    try:
        with open(prov_path, "r", encoding="utf-8") as f:
            prov_data = json.load(f)
    except Exception as e:
        violations.append({
            "file": "evidence/PROVENANCE.json",
            "line": 1,
            "content": str(e),
            "reason": f"Rule 1.2 EVIDENCE-PROVENANCE: PROVENANCE.json is invalid JSON: {e}",
        })
        return violations

    ev_dir = os.path.join(root, "evidence")
    required_keys = {"tool", "command_line", "vm_name", "serial_capture_path", "start_time", "end_time", "sha256"}

    for dirpath, _, filenames in os.walk(ev_dir):
        for fname in filenames:
            if fname in ("PROVENANCE.json", "MANIFEST.sha256"):
                continue
            fpath = os.path.join(dirpath, fname)
            rel_f = os.path.relpath(fpath, root).replace("\\", "/")
            if rel_f not in prov_data:
                violations.append({
                    "file": rel_f,
                    "line": 1,
                    "content": fname,
                    "reason": f"Rule 1.2 EVIDENCE-PROVENANCE: file '{rel_f}' missing from PROVENANCE.json",
                })
            else:
                entry = prov_data[rel_f]
                missing_keys = required_keys - set(entry.keys())
                if missing_keys:
                    violations.append({
                        "file": "evidence/PROVENANCE.json",
                        "line": 1,
                        "content": rel_f,
                        "reason": f"Rule 1.2 EVIDENCE-PROVENANCE: entry '{rel_f}' missing keys: {missing_keys}",
                    })

                serial_path = entry.get("serial_capture_path", "")
                if serial_path:
                    abs_serial = os.path.join(root, serial_path.replace("/", os.sep))
                    if os.path.exists(abs_serial):
                        if os.path.getsize(abs_serial) == 0:
                            violations.append({
                                "file": "evidence/PROVENANCE.json",
                                "line": 1,
                                "content": f"{rel_f} -> {serial_path}",
                                "reason": f"Rule 1.2 EVIDENCE-PROVENANCE: cited serial log '{serial_path}' has size 0",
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


def check_round10_ui_and_test_rules(root):
    violations = []

    # 1. UI-ONE-RENDERER: any fill_rect|draw_str|stroke_rect under pd/ui_pd/src fails
    ui_pd_dirs = [
        os.path.join(root, "kash-os-v0.3", "kash-os", "pd", "ui_pd", "src"),
        os.path.join(root, "pd", "ui_pd", "src"),
    ]
    for udir in ui_pd_dirs:
        if not os.path.exists(udir):
            continue
        for dirpath, _, filenames in os.walk(udir):
            for fname in filenames:
                if not fname.endswith(".rs"):
                    continue
                fpath = os.path.join(dirpath, fname)
                rel_p = os.path.relpath(fpath, root).replace("\\", "/")
                try:
                    with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                        for lno, line in enumerate(f, 1):
                            sline = line.strip()
                            if sline.startswith("//") or sline.startswith("/*") or sline.startswith("*"):
                                continue
                            if re.search(r"\b(fill_rect|draw_str|stroke_rect)\b", line):
                                violations.append({
                                    "file": rel_p,
                                    "line": lno,
                                    "content": sline[:80],
                                    "reason": "Rule UI-ONE-RENDERER: drawing function (fill_rect|draw_str|stroke_rect) found in ui_pd",
                                })
                except Exception:
                    pass

    # 2. UI-CANNED-OUTPUT: in apps/terminal.rs, term_ext.rs, and pd/apps_pd/** any string literal containing PASSED, RUNNING, ESTABLISHED, "tunnel IP", a fixed MiB size, or a fixed IP fails unless inside #[cfg(test)]
    canned_pattern = re.compile(r'"[^"\n]*?\b(PASSED|RUNNING|ESTABLISHED|tunnel IP|\d+\s*MiB|(?:\d{1,3}\.){3}\d{1,3})\b[^"\n]*?"')
    term_paths = [
        os.path.join(root, "kash-ui", "kash-ui", "crates", "kash-ui-core", "src", "apps", "terminal.rs"),
        os.path.join(root, "crates", "kash-ui-core", "src", "apps", "terminal.rs"),
    ]
    for term_rs in term_paths:
        if not os.path.exists(term_rs):
            continue
        rel_p = os.path.relpath(term_rs, root).replace("\\", "/")
        try:
            with open(term_rs, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()
            multiword_lit = re.compile(r'out\.push\(\(\s*String::from\("([^"\n]+)"\)')
            term_ext_p = os.path.join(os.path.dirname(term_rs), "term_ext.rs")
            term_files = [term_rs] + ([term_ext_p] if os.path.exists(term_ext_p) else [])
            allowed_exact_prefixes = ("usage:", "kash:", "warning:", "error", "not ", "no ", "enter ", "password", "authentication", "permission", "terminal", "set a ", "already ", "changed ", "sudo", "su:", "user", "group", "last:", "umount:", "kill:", "python3:", "all files", "encrypted", "unlocked", "locked", "arch", "filesystem")
            for tfp in term_files:
                tf_rel = os.path.relpath(tfp, root).replace("\\", "/")
                with open(tfp, "r", encoding="utf-8", errors="ignore") as tf_fh:
                    tf_raw = tf_fh.read()
                tf_idx = tf_raw.find("#[cfg(test)]")
                tf_scan = tf_raw[:tf_idx] if tf_idx != -1 else tf_raw
                for lno, line in enumerate(tf_scan.splitlines(), 1):
                    sline = line.strip()
                    if sline.startswith("//") or sline.startswith("/*") or sline.startswith("*"):
                        continue
                    if canned_pattern.search(line):
                        violations.append({
                            "file": tf_rel,
                            "line": lno,
                            "content": sline[:80],
                            "reason": "Rule UI-CANNED-OUTPUT: canned output literal in apps/terminal.rs",
                        })
                    ml = multiword_lit.search(line)
                    if ml and ("TermStyle::Ok" in line or "TermStyle::Normal" in line):
                        lit_txt = ml.group(1)
                        words = re.findall(r"[A-Za-z]{2,}", lit_txt)
                        low = lit_txt.lower()
                        is_header = ("  " in lit_txt and lit_txt.isupper()) or low.startswith(("arch", "filesystem", "os:", "kernel:"))
                        if len(words) >= 5 and not is_header and not low.startswith(allowed_exact_prefixes):
                            violations.append({
                                "file": tf_rel,
                                "line": lno,
                                "content": sline[:80],
                                "reason": "Rule UI-CANNED-OUTPUT: multi-word literal result without SysFacts/SysBackend interpolation",
                            })
        except Exception:
            pass

    pd_app_dirs = [
        os.path.join(root, "kash-os-v0.3", "kash-os", "pd", "apps_pd", "src"),
        os.path.join(root, "kash-os-v0.3", "kash-os", "pd", "app_host", "src"),
        os.path.join(root, "pd", "apps_pd", "src"),
        os.path.join(root, "pd", "app_host", "src"),
    ]
    for pdir in pd_app_dirs:
        if not os.path.exists(pdir):
            continue
        for dirpath, _, filenames in os.walk(pdir):
            for fname in filenames:
                if not fname.endswith(".rs"):
                    continue
                fpath = os.path.join(dirpath, fname)
                rel_p = os.path.relpath(fpath, root).replace("\\", "/")
                try:
                    with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                        raw = f.read()
                    t_idx = raw.find("#[cfg(test)]")
                    scan_text = raw[:t_idx] if t_idx != -1 else raw
                    for lno, line in enumerate(scan_text.splitlines(), 1):
                        sline = line.strip()
                        if sline.startswith("//") or sline.startswith("/*") or sline.startswith("*"):
                            continue
                        if canned_pattern.search(line):
                            violations.append({
                                "file": rel_p,
                                "line": lno,
                                "content": sline[:80],
                                "reason": "Rule UI-CANNED-OUTPUT: canned output literal in pd app binary",
                            })
                except Exception:
                    pass

    # 3. UI-NO-LITERAL-TIME: in kash-ui-core no nonzero literal assigned to unix_secs
    core_src = os.path.join(root, "kash-ui", "kash-ui", "crates", "kash-ui-core", "src")
    if os.path.exists(core_src):
        for dirpath, _, filenames in os.walk(core_src):
            for fname in filenames:
                if not fname.endswith(".rs"):
                    continue
                fpath = os.path.join(dirpath, fname)
                rel_p = os.path.relpath(fpath, root).replace("\\", "/")
                try:
                    with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                        content = f.read()
                    test_idx = content.find("#[cfg(test)]")
                    scan_text = content[:test_idx] if test_idx != -1 else content
                    for lno, line in enumerate(scan_text.splitlines(), 1):
                        sline = line.strip()
                        if sline.startswith("//") or sline.startswith("/*") or sline.startswith("*"):
                            continue
                        if re.search(r"\bunix_secs\s*[:=]\s*[1-9]\d*", line):
                            violations.append({
                                "file": rel_p,
                                "line": lno,
                                "content": sline[:80],
                                "reason": "Rule UI-NO-LITERAL-TIME: nonzero literal assigned to unix_secs",
                            })
                        # Rule UI-NO-TZ-LITERAL: ban hardcoded timezone offsets (e.g. civil(..., 330) or tz_offset_min = 330) outside tests
                        m_civ = re.search(r"\bcivil\s*\([^,\n]+,\s*([^\)\n]+)\)", line)
                        if m_civ and re.search(r"^-?\s*[1-9]\d*$", m_civ.group(1).strip()):
                            violations.append({
                                "file": rel_p,
                                "line": lno,
                                "content": sline[:80],
                                "reason": "Rule UI-NO-TZ-LITERAL: hardcoded nonzero timezone offset passed to civil()",
                            })
                        if re.search(r"\btz_offset_min\s*[:=]\s*-?\s*[1-9]\d*", line):
                            violations.append({
                                "file": rel_p,
                                "line": lno,
                                "content": sline[:80],
                                "reason": "Rule UI-NO-TZ-LITERAL: hardcoded nonzero literal assigned to tz_offset_min",
                            })
                except Exception:
                    pass

    # 4. UI-NO-DEFAULT-SECRET: ban default secrets/passwords/PINs (e.g. 2580, kashos-secure-pass, kash)
    secret_dirs = [
        os.path.join(root, "kash-ui", "kash-ui", "crates", "kash-ui-core", "src"),
        os.path.join(root, "kash-os-v0.3", "kash-os", "pd"),
        os.path.join(root, "pd"),
    ]
    for sdir in secret_dirs:
        if not os.path.exists(sdir):
            continue
        for dirpath, _, filenames in os.walk(sdir):
            if "test" in dirpath.lower():
                continue
            for fname in filenames:
                if not fname.endswith(".rs"):
                    continue
                fpath = os.path.join(dirpath, fname)
                rel_p = os.path.relpath(fpath, root).replace("\\", "/")
                try:
                    with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                        content = f.read()
                    test_idx = content.find("#[cfg(test)]")
                    scan_text = content[:test_idx] if test_idx != -1 else content
                    for lno, line in enumerate(scan_text.splitlines(), 1):
                        sline = line.strip()
                        if sline.startswith("//") or sline.startswith("/*") or sline.startswith("*"):
                            continue
                        if re.search(r'"2580"', line) or re.search(r'"kashos-secure-pass"', line) or re.search(r'\b(?:passphrase|pin|pass)\b.*?"kash"', line):
                            violations.append({
                                "file": rel_p,
                                "line": lno,
                                "content": sline[:80],
                                "reason": "Rule UI-NO-DEFAULT-SECRET: default hardcoded secret or pin (e.g. 2580, kash)",
                            })
                except Exception:
                    pass

    # 5. UI-DEMO-IN-RELEASE: feature ui-demo or selftest enabled in default features of Cargo.toml
    cargos = [
        os.path.join(root, "kash-os-v0.3", "kash-os", "pd", "rootserver", "Cargo.toml"),
        os.path.join(root, "pd", "rootserver", "Cargo.toml"),
        os.path.join(root, "kash-ui", "kash-ui", "crates", "kash-ui-core", "Cargo.toml"),
        os.path.join(root, "kash-os-v0.3", "kash-os", "pd", "Cargo.toml"),
        os.path.join(root, "pd", "Cargo.toml"),
    ]
    for cp in cargos:
        if not os.path.exists(cp):
            continue
        rel_p = os.path.relpath(cp, root).replace("\\", "/")
        try:
            with open(cp, "r", encoding="utf-8", errors="ignore") as f:
                for lno, line in enumerate(f, 1):
                    if line.strip().startswith("default"):
                        if "ui-demo" in line or "selftest" in line:
                            violations.append({
                                "file": rel_p,
                                "line": lno,
                                "content": line.strip()[:80],
                                "reason": "Rule UI-DEMO-IN-RELEASE: default features include 'ui-demo' or 'selftest'",
                            })
        except Exception:
            pass

    # 6. TEST-STATUS-VS-CHECK: a result file that says REAL-PROVEN while a recorded check in the same file is False/diff=False must fail
    res_dirs = [
        os.path.join(root, "evidence"),
        os.path.join(root, "tests"),
    ]
    for rdir in res_dirs:
        if not os.path.exists(rdir):
            continue
        for dirpath, _, filenames in os.walk(rdir):
            for fname in filenames:
                ext = os.path.splitext(fname)[1].lower()
                if ext not in (".txt", ".log", ".json", ".md"):
                    continue
                if fname in ("PROVENANCE.json", "MANIFEST.sha256", "SUMMARY.md", "test_run_all.log", "run_all_final.log", "test_run_all.txt", "run_all_final.txt"):
                    continue
                fpath = os.path.join(dirpath, fname)
                rel_p = os.path.relpath(fpath, root).replace("\\", "/")
                try:
                    with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                        text = f.read()
                    has_proven = ("REAL-PROVEN" in text) or ("Status: PASS" in text) or ("status: PASS" in text)
                    if has_proven:
                        has_false_check = bool(
                            re.search(r"Visual Change:\s*False", text, re.IGNORECASE)
                            or re.search(r"\bdiffers\s*[:=]\s*False\b", text, re.IGNORECASE)
                            or re.search(r"\bdiff\s*=\s*False\b", text, re.IGNORECASE)
                            or re.search(r"\bcheck\s*[:=]\s*False\b", text, re.IGNORECASE)
                        )
                        if has_false_check:
                            violations.append({
                                "file": rel_p,
                                "line": 1,
                                "content": fname,
                                "reason": "Rule TEST-STATUS-VS-CHECK: result file reports REAL-PROVEN/PASS while check/diff is False",
                            })
                except Exception:
                    pass

    # 7. TEST-HAS-MOUSE-STEP: every file under tests/vbox_ui_* must contain a mouse step
    test_dir = os.path.join(root, "tests")
    if os.path.exists(test_dir):
        for fname in os.listdir(test_dir):
            if fname.startswith("vbox_ui_") and fname.endswith(".py"):
                fpath = os.path.join(test_dir, fname)
                rel_p = os.path.relpath(fpath, root).replace("\\", "/")
                try:
                    with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                        tcontent = f.read()
                    has_mouse = any(kw in tcontent.lower() for kw in ["mouse", "pointer", "putmouseevent", "sendinput", "click"])
                    if not has_mouse:
                        violations.append({
                            "file": rel_p,
                            "line": 1,
                            "content": fname,
                            "reason": "Rule TEST-HAS-MOUSE-STEP: test script lacks a mouse interaction step",
                        })
                except Exception:
                    pass

    # 8. NO-HARDCODED-IDENTITY, 9. NO-WRONG-CRYPTO-LABEL, 10. NO-CONSTANT-DEVICE-STATE
    # Scan pd/** and kash-ui-core/src/** outside #[cfg(test)].
    f3_scan_dirs = [
        os.path.join(root, "kash-os-v0.3", "kash-os", "pd"),
        os.path.join(root, "pd"),
        os.path.join(root, "kash-ui", "kash-ui", "crates", "kash-ui-core", "src"),
    ]
    id_lit_re = re.compile(
        r'"[^"\n]*?(?:\buid=[1-9]\d*\(|\buid=0\((?!root\))|\b(?:akash|Akash\s+J)\b|\b[\w-]+\.(?:kashos\.test|localdomain)\b)[^"\n]*?"'
    )
    wrong_cipher_re = re.compile(
        r'"[^"\n]*?\b(?:AES-CTR|AES-128|AES-256-CBC|RC4|3DES|DES-CBC)\b[^"\n]*?"',
        re.IGNORECASE,
    )
    const_dev_re = re.compile(
        r'"(?:Cam|Camera|Mic|Microphone|WiFi|Wi-Fi|Bluetooth|BT|NFC|USB|Network)[^"\n]*?"\s*,\s*"(?:Off\s*\(no hw[^"\n]*\)|No hardware|Disabled|Disconnected)"',
        re.IGNORECASE,
    )
    seen_f3_files = set()
    for fdir in f3_scan_dirs:
        if not os.path.exists(fdir):
            continue
        for dirpath, _, filenames in os.walk(fdir):
            if "test" in dirpath.lower():
                continue
            for fname in filenames:
                if not fname.endswith(".rs"):
                    continue
                fpath = os.path.abspath(os.path.join(dirpath, fname))
                if fpath in seen_f3_files:
                    continue
                seen_f3_files.add(fpath)
                rel_p = os.path.relpath(fpath, root).replace("\\", "/")
                is_app_ui = ("apps_pd" in rel_p) or ("app_host" in rel_p) or ("kash-ui-core/src/apps" in rel_p)
                try:
                    with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                        content = f.read()
                    t_idx = content.find("#[cfg(test)]")
                    scan_text = content[:t_idx] if t_idx != -1 else content
                    for lno, line in enumerate(scan_text.splitlines(), 1):
                        sline = line.strip()
                        if sline.startswith("//") or sline.startswith("/*") or sline.startswith("*"):
                            continue
                        if id_lit_re.search(line):
                            violations.append({
                                "file": rel_p,
                                "line": lno,
                                "content": sline[:80],
                                "reason": "Rule NO-HARDCODED-IDENTITY: hardcoded uid/login/hostname literal in production code",
                            })
                        if wrong_cipher_re.search(line) and "p9_hardware" not in rel_p:
                            violations.append({
                                "file": rel_p,
                                "line": lno,
                                "content": sline[:80],
                                "reason": "Rule NO-WRONG-CRYPTO-LABEL: wrong/hardcoded cipher label (must use kashfs::CIPHER_NAME)",
                            })
                        if is_app_ui and (const_dev_re.search(line) or "Off (no hw / cap revoked)" in line):
                            violations.append({
                                "file": rel_p,
                                "line": lno,
                                "content": sline[:80],
                                "reason": "Rule NO-CONSTANT-DEVICE-STATE: constant hardware status literal without backend query",
                            })
                except Exception:
                    pass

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
    forgery_violations = check_log_forgery(root)
    prov_violations = check_provenance_and_citations(root)
    round10_violations = check_round10_ui_and_test_rules(root)
    _unsafe_entries, unsafe_violations = audit_unsafe.verify_ledger(pathlib.Path(root))

    violations = (
        code_violations
        + doc_violations
        + manifest_violations
        + hw_violations
        + forgery_violations
        + prov_violations
        + round10_violations
        + unsafe_violations
    )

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
