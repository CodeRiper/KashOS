#!/usr/bin/env python3
"""
tools/regenerate_manifest.py - Regenerates evidence/MANIFEST.sha256 from all evidence files.
"""

import glob
import hashlib
import os

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
EVIDENCE_DIR = os.path.join(ROOT_DIR, "evidence")
MANIFEST_FILE = os.path.join(EVIDENCE_DIR, "MANIFEST.sha256")


def main():
    entries = []
    for root, _, files in os.walk(EVIDENCE_DIR):
        for fname in sorted(files):
            if fname == "MANIFEST.sha256":
                continue
            full_path = os.path.join(root, fname)
            rel_path = os.path.relpath(full_path, ROOT_DIR).replace("\\", "/")
            with open(full_path, "rb") as f:
                digest = hashlib.sha256(f.read()).hexdigest()
            entries.append(f"{digest}  {rel_path}\n")

    entries.sort(key=lambda line: line.split("  ")[1])
    with open(MANIFEST_FILE, "w", encoding="utf-8") as f:
        f.writelines(entries)
    print(f"Successfully generated {MANIFEST_FILE} with {len(entries)} entries.")


if __name__ == "__main__":
    main()
