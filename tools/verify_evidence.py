#!/usr/bin/env python3
"""
tools/verify_evidence.py — KashOS Evidence & Manifest Integrity Verifier (R8 / W7).

Checks:
1. evidence/MANIFEST.sha256 exists and is non-empty.
2. Every file listed in evidence/MANIFEST.sha256 exists and its SHA-256 digest matches.
3. Every `evidence/...` path referenced in STATUS.md and any evidence/**/REPORT.md exists on disk
   and is covered by evidence/MANIFEST.sha256.
4. Supports `--generate` / `--update` mode (run by automation only, never hand-edited) to
   regenerate evidence/MANIFEST.sha256 over all files inside evidence/.
"""

import argparse
import hashlib
import os
import re
import sys

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
EVIDENCE_DIR = os.path.join(ROOT_DIR, "evidence")
MANIFEST_PATH = os.path.join(EVIDENCE_DIR, "MANIFEST.sha256")
EVIDENCE_REF_RE = re.compile(r"evidence/[A-Za-z0-9_.\-/]+")


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def generate_manifest() -> int:
    if not os.path.isdir(EVIDENCE_DIR):
        print("FAIL: evidence/ directory missing")
        return 1
    entries = []
    for dirpath, _dirnames, filenames in os.walk(EVIDENCE_DIR):
        for fn in sorted(filenames):
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, ROOT_DIR).replace("\\", "/")
            if rel == "evidence/MANIFEST.sha256":
                continue
            if fn.endswith((".img", ".iso", ".vdi", ".bin", ".ppm")):
                continue
            entries.append((sha256_file(full), rel))
    entries.sort(key=lambda x: x[1])
    with open(MANIFEST_PATH, "w", encoding="utf-8", newline="\n") as f:
        for digest, rel in entries:
            f.write(f"{digest}  {rel}\n")
    print(f"WROTE {MANIFEST_PATH} ({len(entries)} files hashed)")
    return 0


def verify_manifest() -> int:
    if not os.path.exists(MANIFEST_PATH):
        print(f"FAIL: Missing {MANIFEST_PATH} (run `python tools/verify_evidence.py --update`)")
        return 1

    manifest_entries = {}
    with open(MANIFEST_PATH, "r", encoding="utf-8") as f:
        for lineno, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            parts = line.split(None, 1)
            if len(parts) != 2 or len(parts[0]) != 64:
                print(f"FAIL: Malformed line {lineno} in MANIFEST.sha256: {line!r}")
                return 1
            digest, rel = parts[0], parts[1].replace("\\", "/")
            manifest_entries[rel] = digest

    if not manifest_entries:
        print("FAIL: evidence/MANIFEST.sha256 is empty")
        return 1

    errors = []
    for rel, expected_digest in sorted(manifest_entries.items()):
        full = os.path.join(ROOT_DIR, rel)
        if not os.path.isfile(full):
            errors.append(f"MISSING manifest file: {rel}")
            continue
        actual = sha256_file(full)
        if actual != expected_digest:
            errors.append(f"HASH MISMATCH {rel}: expected={expected_digest} actual={actual}")

    doc_files = []
    status_md = os.path.join(ROOT_DIR, "STATUS.md")
    if os.path.isfile(status_md):
        doc_files.append(status_md)
    for dirpath, _dirnames, filenames in os.walk(EVIDENCE_DIR):
        for fn in filenames:
            if fn.endswith(".md"):
                doc_files.append(os.path.join(dirpath, fn))

    checked_refs = 0
    for doc in sorted(doc_files):
        with open(doc, "r", encoding="utf-8", errors="replace") as f:
            txt = f.read()
        for m in EVIDENCE_REF_RE.finditer(txt):
            ref = m.group(0).rstrip(".,;:)`'\"")
            if ref == "evidence/MANIFEST.sha256" or ref.endswith("/"):
                continue
            checked_refs += 1
            full = os.path.join(ROOT_DIR, ref)
            if not os.path.exists(full):
                errors.append(f"BROKEN REF in {os.path.relpath(doc, ROOT_DIR)}: {ref} (does not exist)")
            elif os.path.isfile(full) and ref not in manifest_entries:
                errors.append(f"UNMANIFESTED REF in {os.path.relpath(doc, ROOT_DIR)}: {ref}")

    if errors:
        print("=================================================================")
        print("  KashOS Evidence Integrity Check: FAIL")
        print("=================================================================")
        for e in errors:
            print("  ERROR:", e)
        return 1

    print("=================================================================")
    print("  KashOS Evidence Integrity Check: PASS")
    print("=================================================================")
    print(f"Verified {len(manifest_entries)} manifest SHA-256 entries and {checked_refs} doc references.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--update", action="store_true", help="Regenerate evidence/MANIFEST.sha256")
    args = parser.parse_args()
    if args.update:
        rc = generate_manifest()
        if rc != 0:
            return rc
    return verify_manifest()


if __name__ == "__main__":
    sys.exit(main())
