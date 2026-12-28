#!/usr/bin/env python3
"""Build and self-verify FINAL_R15_R18_PACKAGE/ (single source_full.zip, single evidence.zip, final report, hashes)."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile
from datetime import datetime, timezone

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
PKG = os.path.join(ROOT, "FINAL_R15_R18_PACKAGE")


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for ch in iter(lambda: f.read(65536), b""):
            h.update(ch)
    return h.hexdigest()


def main() -> int:
    if os.path.exists(PKG):
        shutil.rmtree(PKG)
    os.makedirs(PKG, exist_ok=True)

    # 1. Run final provenance + linter + manifest checks BEFORE zipping
    subprocess.check_call([sys.executable, os.path.join(ROOT, "tools", "generate_provenance.py")], cwd=ROOT)
    subprocess.check_call([sys.executable, os.path.join(ROOT, "tools", "no_fake_check.py")], cwd=ROOT)
    subprocess.check_call([sys.executable, os.path.join(ROOT, "tools", "regenerate_manifest.py")], cwd=ROOT)

    # 2. Build ONE source_full.zip (0 partial seL4-17.0.0/, 4 UTF-8 LF patches)
    subprocess.check_call([sys.executable, os.path.join(ROOT, "tools", "create_source_zip.py"), "--full"], cwd=ROOT)
    src_zip = os.path.join(PKG, "source_full.zip")
    shutil.move(os.path.join(ROOT, "source.zip"), src_zip)
    with zipfile.ZipFile(src_zip, "r") as zf:
        names = zf.namelist()
        sel4_partial = [n for n in names if n.replace("\\", "/").startswith("seL4-17.0.0/")]
        patches = sorted(n for n in names if n.replace("\\", "/").startswith("seL4-patches/"))
    assert len(sel4_partial) == 0, f"Unexpected partial seL4-17.0.0/: {sel4_partial[:5]}"
    assert len(patches) == 5, f"Expected 5 patches (0001..0005), got {patches}"

    # 3. Build ONE evidence.zip containing EVERY file listed in evidence/MANIFEST.sha256
    ev_zip = os.path.join(PKG, "evidence.zip")
    manifest_path = os.path.join(ROOT, "evidence", "MANIFEST.sha256")
    manifest_rels = []
    with open(manifest_path, "r", encoding="utf-8") as f:
        for ln in f:
            ln = ln.strip()
            if not ln or ln.startswith("#"):
                continue
            parts = ln.split(None, 1)
            if len(parts) == 2:
                manifest_rels.append(parts[1].strip().lstrip("*").replace("\\", "/"))
    with zipfile.ZipFile(ev_zip, "w", zipfile.ZIP_DEFLATED, compresslevel=6, strict_timestamps=False) as zf:
        zf.write(manifest_path, "evidence/MANIFEST.sha256")
        for rel in manifest_rels:
            zf.write(os.path.join(ROOT, rel), rel)

    # 4. Extract evidence.zip into an EMPTY temp dir and verify with tools/verify_evidence.py --root <tmp>
    tmp_ev = tempfile.mkdtemp(prefix="verify_final_ev_")
    try:
        with zipfile.ZipFile(ev_zip, "r") as zf:
            zf.extractall(tmp_ev)
        rv = subprocess.run(
            [sys.executable, os.path.join(ROOT, "tools", "verify_evidence.py"), "--root", tmp_ev],
            capture_output=True,
            text=True,
        )
        verify_line = rv.stdout.strip()
        assert rv.returncode == 0, f"Extracted verify_evidence failed: {rv.stdout} {rv.stderr}"
    finally:
        shutil.rmtree(tmp_ev, ignore_errors=True)

    # 5. Generate fresh FINAL_REPORT.md and CODE_CHANGES.md strictly from evidence JSONs + git log
    subprocess.check_call([sys.executable, os.path.join(ROOT, "tools", "gen_final_reports.py")], cwd=ROOT)
    src_sha = sha256_file(src_zip)
    ev_sha = sha256_file(ev_zip)
    rep_root = os.path.join(ROOT, "FINAL_REPORT.md")
    cc_root = os.path.join(ROOT, "CODE_CHANGES.md")
    rep_pkg = os.path.join(PKG, "FINAL_REPORT.md")
    cc_pkg = os.path.join(PKG, "CODE_CHANGES.md")
    shutil.copyfile(rep_root, rep_pkg)
    shutil.copyfile(cc_root, cc_pkg)
    rep_sha = sha256_file(rep_pkg)
    cc_sha = sha256_file(cc_pkg)

    hashes_path = os.path.join(PKG, "hashes.txt")
    with open(hashes_path, "w", encoding="utf-8") as f:
        f.write(f"{src_sha}  source_full.zip\n")
        f.write(f"{ev_sha}  evidence.zip\n")
        f.write(f"{rep_sha}  FINAL_REPORT.md\n")
        f.write(f"{cc_sha}  CODE_CHANGES.md\n")

    print("FINAL_PACKAGE_OK")
    print(f"EXTRACTED_VERIFY: {verify_line}")
    print(open(hashes_path, encoding="utf-8").read().strip())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
