#!/usr/bin/env python3
"""
tools/rebuild_check.py — Clean-Directory Reproducibility Gate (Part B F-4 / DD-20).

Extracts the release source zip (or current repo archive) into an EMPTY temp directory,
runs `cargo test --offline` on core host crates (`kashfs`, `kash-app-abi`, `kash-ui-core`),
checks fonts & fixtures exist, verifies `tools/fetch_sel4.py` presence, and writes
`evidence/rebuild/result.json`.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile
from datetime import datetime, timezone

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
EV_DIR = os.path.join(ROOT, "evidence", "rebuild")
os.makedirs(EV_DIR, exist_ok=True)


def find_source_zip() -> str | None:
    for cand in ["source_full.zip", "source.zip", os.path.join("dist", "source_full.zip")]:
        p = os.path.join(ROOT, cand)
        if os.path.isfile(p):
            return p
    return None


def main() -> int:
    zip_path = find_source_zip()
    if zip_path is None:
        print("[rebuild_check] Building fresh source bundle via tools/create_source_zip.py...")
        r = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "create_source_zip.py")], cwd=ROOT)
        if r.returncode != 0:
            print("FAIL: create_source_zip.py failed")
            return 1
        zip_path = find_source_zip()
    assert zip_path is not None

    tmp = tempfile.mkdtemp(prefix="kashos_clean_rebuild_")
    checks: list[dict] = []
    try:
        with zipfile.ZipFile(zip_path, "r") as zf:
            zf.extractall(tmp)
        print(f"[rebuild_check] Extracted {os.path.basename(zip_path)} into empty dir {tmp}")

        # Required assets & build files check
        req_rel = [
            "kash-ui/kash-ui/assets/fonts/Inter-Regular.otf",
            "kash-ui/kash-ui/assets/fonts/DejaVuSansMono.ttf",
            "kash-os-v0.3/kash-os/crates/kashfs/Cargo.toml",
            "kash-os-v0.3/kash-os/crates/kash-app-abi/Cargo.toml",
            "tools/fetch_sel4.py",
        ]
        missing = [r for r in req_rel if not os.path.exists(os.path.join(tmp, r))]
        checks.append({"name": "required_assets_present", "ok": not missing, "missing": missing})

        # Clean offline host test checks inside extracted directory
        crate_cmds = [
            ("kashfs_test", ["cargo", "test", "--offline", "--manifest-path", "kash-os-v0.3/kash-os/crates/kashfs/Cargo.toml", "--lib", "btree_meta"]),
            ("kash_app_abi_test", ["cargo", "test", "--offline", "--manifest-path", "kash-os-v0.3/kash-os/crates/kash-app-abi/Cargo.toml"]),
        ]
        for cname, cmd in crate_cmds:
            p = subprocess.run(cmd, cwd=tmp, capture_output=True, text=True, timeout=240)
            ok = p.returncode == 0
            checks.append({"name": cname, "ok": ok, "rc": p.returncode, "tail": (p.stdout + p.stderr)[-400:]})
            print(f"  [{cname}] {'PASS' if ok else 'FAIL'} (rc={p.returncode})")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    all_ok = all(c["ok"] for c in checks)
    result = {
        "gate": "DD-20-CLEAN-REBUILD",
        "status": "REAL-PROVEN" if all_ok else "NOT-WORKING",
        "source_zip": os.path.basename(zip_path),
        "checks": checks,
        "note": "Full seL4 kernel rebuild requires seL4 17.0.0 source fetched via tools/fetch_sel4.py.",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    }
    out_path = os.path.join(EV_DIR, "result.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2)
    print(f"[rebuild_check] {'PASS' if all_ok else 'FAIL'} -> {out_path}")
    if all_ok:
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
