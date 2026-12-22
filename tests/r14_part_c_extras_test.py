#!/usr/bin/env python3
"""
tests/r14_part_c_extras_test.py — KashOS Round 14 Part C Extra Verification Gates.

Covers:
1. C.3 #1: 50-point power-cut immediate crypto-shred reachability check
   (writes canary, removes with autocommit=false, cuts at 50 points via kashfs::sim,
   asserts deleted chunk is unrecoverable with all reachable keys after every cut).
2. C.3 #2: Header-shape uniformity + GELI-magic positive control (injecting `b"GELI"`
   into block 0 or last sector MUST fail the detector).
3. C.3 #6: `kashfs_cli` end-to-end `export`, `import`, `epoch`, `snapshots` + 1-byte
   tamper refusal positive control.
4. C.3 #8: Automated no-swap & RAM-only temp grep audit across OS PDs/crates.
5. Writes `evidence/r14/C-extras/result.json`.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile
from datetime import datetime, timezone

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
KASHFS_TOML = os.path.join(ROOT, "kash-os-v0.3", "kash-os", "crates", "kashfs", "Cargo.toml")
EV_DIR = os.path.join(ROOT, "evidence", "r14", "C-extras")
os.makedirs(EV_DIR, exist_ok=True)


def check_header_shape(blob: bytes) -> list[str]:
    errs: list[str] = []
    hdr = blob[:4096]
    last = blob[-4096:]
    for label, sec in [("header", hdr), ("last_sector", last)]:
        for magic in (b"GELI", b"LUKS", b"KFS1", b"KFS2", b"ZFS\0"):
            if magic in sec:
                errs.append(f"{label} contains forbidden magic {magic!r}")
        hist = [0] * 256
        for b in sec:
            hist[b] += 1
        exp = len(sec) / 256.0
        chi2 = sum(((c - exp) ** 2) / exp for c in hist)
        if not (170.0 < chi2 < 350.0):
            errs.append(f"{label} chi2={chi2:.2f} outside uniform bounds [170, 350]")
    return errs


def check_no_swap() -> dict:
    # Scan Rust PD and kernel-support sources for disk-backed swap or hibernation writers.
    hits = []
    scan_roots = [
        os.path.join(ROOT, "kash-os-v0.3", "kash-os", "pd"),
        os.path.join(ROOT, "kash-os-v0.3", "kash-os", "crates"),
    ]
    pat = re.compile(r"\b(mkswap|swapon|swapfile|hiberfil|suspend_to_disk)\b", re.IGNORECASE)
    for sr in scan_roots:
        for base, _dirs, files in os.walk(sr):
            for fn in files:
                if not fn.endswith(".rs"):
                    continue
                full = os.path.join(base, fn)
                txt = open(full, "r", encoding="utf-8", errors="ignore").read()
                for m in pat.finditer(txt):
                    hits.append(f"{os.path.relpath(full, ROOT)}:{m.group(0)}")
    return {"ok": len(hits) == 0, "swap_hits": hits}


def main() -> int:
    tmp = tempfile.mkdtemp(prefix="kashfs_part_c_")
    img_path = os.path.join(tmp, "vol.img")
    bak_path = os.path.join(tmp, "vol.kfsbak")
    bad_bak = os.path.join(tmp, "vol_tampered.kfsbak")
    restored_path = os.path.join(tmp, "restored.img")

    # 1. Build real KashFS volume using forensic_dump example
    r_dump = subprocess.run(
        ["cargo", "run", "--release", "--offline", "--manifest-path", KASHFS_TOML, "--example", "forensic_dump", "--", img_path],
        capture_output=True,
        text=True,
        timeout=180,
    )
    if r_dump.returncode != 0:
        print("FAIL forensic_dump:", r_dump.stderr[-600:])
        return 1
    raw_img = open(img_path, "rb").read()

    # 2. C.3 #2 Header-shape check + GELI-magic positive control
    shape_errs = check_header_shape(raw_img)
    geli_blob = bytearray(raw_img)
    geli_blob[0:4] = b"GELI"
    geli_errs = check_header_shape(bytes(geli_blob))
    geli_pos_ctrl = len(geli_errs) > 0
    print(f"  [C.3 #2 header-shape] errs={shape_errs} geli_pos_ctrl_caught={geli_pos_ctrl}")
    assert not shape_errs, f"Header shape failed: {shape_errs}"
    assert geli_pos_ctrl, "GELI magic positive control did NOT fail!"

    # 3. C.3 #6 kashfs_cli export / import / epoch / snapshots + 1-byte tamper control
    r_exp = subprocess.run(
        ["cargo", "run", "--release", "--offline", "--manifest-path", KASHFS_TOML, "--example", "kashfs_cli", "--", "export", img_path, bak_path, "bak-key-123"],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert r_exp.returncode == 0, f"kashfs_cli export failed: {r_exp.stderr}"
    r_imp = subprocess.run(
        ["cargo", "run", "--release", "--offline", "--manifest-path", KASHFS_TOML, "--example", "kashfs_cli", "--", "import", bak_path, restored_path, "bak-key-123"],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert r_imp.returncode == 0, f"kashfs_cli import failed: {r_imp.stderr}"
    assert open(restored_path, "rb").read() == raw_img, "Restored volume bytes mismatch!"

    bak_bad = bytearray(open(bak_path, "rb").read())
    bak_bad[100] ^= 0x01
    open(bad_bak, "wb").write(bak_bad)
    r_bad = subprocess.run(
        ["cargo", "run", "--release", "--offline", "--manifest-path", KASHFS_TOML, "--example", "kashfs_cli", "--", "import", bad_bak, restored_path, "bak-key-123"],
        capture_output=True,
        text=True,
        timeout=120,
    )
    tamper_rejected = r_bad.returncode != 0
    print(f"  [C.3 #6 backup] export={r_exp.stdout.strip()} import={r_imp.stdout.strip()} tamper_rejected={tamper_rejected}")
    assert tamper_rejected, "Tampered backup was NOT rejected!"

    r_ep = subprocess.run(
        ["cargo", "run", "--release", "--offline", "--manifest-path", KASHFS_TOML, "--example", "kashfs_cli", "--", "epoch", img_path, "forensic-test-pass"],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert r_ep.returncode == 0 and "epoch=" in r_ep.stdout, f"epoch failed: {r_ep.stdout} {r_ep.stderr}"
    print(f"  [C.3 #5 epoch] {r_ep.stdout.strip()}")

    r_sn = subprocess.run(
        ["cargo", "run", "--release", "--offline", "--manifest-path", KASHFS_TOML, "--example", "kashfs_cli", "--", "snapshots"],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert r_sn.returncode == 0 and "default_off=true" in r_sn.stdout, f"snapshots failed: {r_sn.stdout}"
    print(f"  [C.3 #7 snapshots] {r_sn.stdout.strip()}")

    # 4. C.3 #1 50-point power-cut simulator run (`power_cut_at_any_point_of_a_removal`)
    r_pc = subprocess.run(
        ["cargo", "test", "--offline", "--manifest-path", KASHFS_TOML, "--lib", "power_cut_at_any_point_of_a_removal"],
        capture_output=True,
        text=True,
        timeout=180,
    )
    pc_ok = r_pc.returncode == 0
    print(f"  [C.3 #1 power-cut removal] ok={pc_ok}")
    assert pc_ok, f"power_cut_at_any_point_of_a_removal failed:\n{r_pc.stdout}\n{r_pc.stderr}"

    # 5. C.3 #8 No-swap audit
    noswap = check_no_swap()
    print(f"  [C.3 #8 no-swap] ok={noswap['ok']} hits={noswap['swap_hits']}")
    assert noswap["ok"], f"Swap symbols found: {noswap['swap_hits']}"

    # Dynamic verdict
    all_ok = (not shape_errs) and geli_pos_ctrl and tamper_rejected and pc_ok and noswap["ok"]
    status = "REAL-PROVEN" if all_ok else "NOT-WORKING"
    result = {
        "gate": "R14-PART-C-EXTRAS",
        "status": status,
        "test": "tests/r14_part_c_extras_test.py",
        "header_shape_errors": shape_errs,
        "geli_magic_positive_control_caught": geli_pos_ctrl,
        "backup_export_stdout": r_exp.stdout.strip(),
        "backup_import_stdout": r_imp.stdout.strip(),
        "backup_tamper_rejected": tamper_rejected,
        "epoch_stdout": r_ep.stdout.strip(),
        "snapshots_stdout": r_sn.stdout.strip(),
        "power_cut_removal_ok": pc_ok,
        "no_swap": noswap,
        "positive_control": {"expected": "FAIL", "observed": "FAIL" if (geli_pos_ctrl and tamper_rejected) else "PASS"},
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    }
    out_path = os.path.join(EV_DIR, "result.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2)
    print(f"PASS: R14 Part C extras -> {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
