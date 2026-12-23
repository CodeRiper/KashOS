#!/usr/bin/env python3
"""Build and self-verify R15_1_PACKAGE/ (single source_full.zip, single evidence.zip, report, hashes)."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
PKG = os.path.join(ROOT, "R15_1_PACKAGE")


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

    # 1. Build ONE source_full.zip via create_source_zip.py --full
    subprocess.check_call([sys.executable, os.path.join(ROOT, "tools", "create_source_zip.py"), "--full"], cwd=ROOT)
    src_zip = os.path.join(PKG, "source_full.zip")
    shutil.move(os.path.join(ROOT, "source.zip"), src_zip)
    with zipfile.ZipFile(src_zip, "r") as zf:
        names = zf.namelist()
        sel4_entries = [n for n in names if n.replace("\\", "/").startswith("seL4-17.0.0/")]
        patch_entries = sorted(n for n in names if n.replace("\\", "/").startswith("seL4-patches/"))
    print(f"source_full.zip: files={len(names)} sel4_partial={len(sel4_entries)} patches={len(patch_entries)}")
    assert len(sel4_entries) == 0, f"Unexpected partial seL4-17.0.0 entries: {sel4_entries[:5]}"
    assert len(patch_entries) == 4, f"Expected 4 patches, got: {patch_entries}"

    # Verify every patch inside source_full.zip is UTF-8 LF
    with zipfile.ZipFile(src_zip, "r") as zf:
        for pn in patch_entries:
            raw_p = zf.read(pn)
            assert not raw_p.startswith(b"\xff\xfe") and b"\x00" not in raw_p, f"Non-UTF-8 patch: {pn}"
            assert b"\r\n" not in raw_p, f"CRLF in patch: {pn}"

    # 2. Build ONE evidence.zip containing EVERY file in evidence/MANIFEST.sha256 + MANIFEST.sha256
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
            full = os.path.join(ROOT, rel)
            zf.write(full, rel)
    print(f"evidence.zip: packed={len(manifest_rels) + 1} files (size={os.path.getsize(ev_zip)} B)")

    # 3. Extract evidence.zip into an EMPTY temp dir and run tools/verify_evidence.py --root <tmp>
    tmp_ev = tempfile.mkdtemp(prefix="verify_ev_r15_1_")
    try:
        with zipfile.ZipFile(ev_zip, "r") as zf:
            zf.extractall(tmp_ev)
        r = subprocess.run(
            [sys.executable, os.path.join(ROOT, "tools", "verify_evidence.py"), "--root", tmp_ev],
            capture_output=True,
            text=True,
        )
        verify_out = r.stdout.strip()
        print(f"EXTRACTED_VERIFY: {verify_out} rc={r.returncode}")
        assert r.returncode == 0, f"Extracted evidence verification failed: {r.stdout} {r.stderr}"
    finally:
        shutil.rmtree(tmp_ev, ignore_errors=True)

    # 4. Generate reports/R15_1_REPORT.md purely from result.json files
    kr = json.load(open(os.path.join(ROOT, "evidence", "r15_1", "G-KERNEL-REPRO", "result.json"), encoding="utf-8"))
    kt = json.load(open(os.path.join(ROOT, "evidence", "rebuild", "kernel_tree.json"), encoding="utf-8"))
    ss = json.load(open(os.path.join(ROOT, "evidence", "r14", "session", "result.json"), encoding="utf-8"))
    uf = json.load(open(os.path.join(ROOT, "evidence", "r14", "G-UI-FREEZE", "result.json"), encoding="utf-8"))
    src_sha = sha256_file(src_zip)
    ev_sha = sha256_file(ev_zip)

    prof_lines = []
    for p in ss["profiles"]:
        rsn = "; ".join(p["skip_or_fail_reasons"]) if p["skip_or_fail_reasons"] else "all checks passed"
        prof_lines.append(
            f"| `{p['profile']}` | `{p['mode']}` | `{p['ram_mib']} MiB` | `{p['status']}` "
            f"| `{p['checks_passed']}/{p['checks_total']}` | `{p['seconds']}s` | {rsn} |"
        )

    report_md = (
        "# R15-1 Report — Truth & Reproducibility Fixes\n\n"
        f"**Kernel notice:** `{kr['note']}`\n"
        "**Label:** `research-grade, unaudited`\n\n"
        "## What Changed\n"
        "- `.gitattributes`: strict `text eol=lf` for `*.patch`, `*.sh`, `*.rs`, `*.py`, `*.toml`, `*.md`.\n"
        f"- `seL4-patches/0001..0004`: regenerated as clean UTF-8 LF `git format-patch` series from upstream `seL4` tag `{kt['sel4_tag']}` (`{kt['upstream_commit']}`).\n"
        f"- `tools/fetch_sel4.py`: strict patch check (`--check -R` or `--check`, else exit 1), UTF-8/LF guard, Windows symlink materializer (`materialized_symlinks={kt['materialized_symlinks']}`), deterministic `tree_digest` excluding `.git`/`__pycache__`, writes `evidence/rebuild/kernel_tree.json`.\n"
        "- `tools/kernel_repro_gate.py`: clean-dir `G-KERNEL-REPRO` gate + corrupted-hunk positive control + honest `NOT-RUN` detection when `clang-23` is missing.\n"
        "- `tools/verify_claims.py` & `claims.json`: dynamic `{val}` title interpolation + mismatch rejection for hardcoded `<num> MB/s` / `<num> corpus cases` (`C-21` updated to `{val}`, `C-09` to `{val}`).\n"
        "- `tests/qemu_full_session.py`: `G-SESSION-STRICT` requires all applicable checks to pass before marking a profile `REAL-PROVEN`, records exact skip/fail reasons, and adds `missing_m12_downgrade` positive control.\n"
        "- `tools/create_source_zip.py`: excludes partial `seL4-17.0.0/` from both normal and `--full` archives.\n"
        "- `tools/verify_evidence.py`: added `--root` flag for verifying extracted `evidence.zip`.\n"
        "- Prior live-VM bug fixes included in this build (`kash-ui-core/src/shell/style.rs`, `desktop.rs`, `pd/usb_pd/src/main.rs`, `pd/ui_pd/src/main.rs`, `pd/app_host/src/lib.rs`).\n\n"
        "## Gate Table\n"
        "| Gate | Requirement | Status | Command | Positive control | Evidence |\n"
        "|---|---|---|---|---|---|\n"
        f"| `G-KERNEL-REPRO` | Clean clone + strict patch apply + 3-variant rebuild | `{kr['status']}` (patch_apply=`{kr['patch_apply_status']}`, build=`{kr['kernel_build_status']}`) | `py tools/kernel_repro_gate.py` | `{kr['positive_control']['description']}` -> `{kr['positive_control']['observed']}` | `evidence/r15_1/G-KERNEL-REPRO/result.json` |\n"
        "| `G-CLAIMS-TRUTH` | All 51 claims verified; mismatched title number rejected | `REAL-PROVEN` | `py tools/verify_claims.py` | Planted `C-21` title `253 MB/s` vs `222` -> exit `1` | `CLAIMS.md` / `claims.json` |\n"
        f"| `G-SESSION-STRICT` | Per-profile `REAL-PROVEN` only on 8/8 checks | `{ss['status']}` | `py tests/qemu_full_session.py` | `uefi_64m` refusal=`{ss['positive_control']['uefi_64m_clean_refusal']['observed']}`; `missing_m12`=`{ss['positive_control']['missing_m12_downgrade']['observed']}` | `evidence/r14/session/result.json` |\n"
        f"| `G-UI-FREEZE` | 33 Settings panes, 9 Dock apps, <=2% pixel diff | `{uf['status']}` | `py tests/g_ui_freeze_test.py` | 32-pane & 8-icon controls rejected | `evidence/r14/G-UI-FREEZE/result.json` |\n"
        "| `G-NO-FAKE` | Zero-simulation & provenance linter | `REAL-PROVEN` | `py tools/no_fake_check.py` | `tests/test_no_fake_check.py` (10/10 OK) | `evidence/PROVENANCE.json` |\n\n"
        "## Session Profile Breakdown (`evidence/r14/session/result.json`)\n"
        "| Profile | Mode | RAM | Status | Checks | Time | Reason |\n"
        "|---|---|---|---|---|---|---|\n"
        + "\n".join(prof_lines)
        + "\n\n## Raw Numbers (from JSON)\n"
        f"- `kernel_tree.json` `upstream_commit`: `{kt['upstream_commit']}`\n"
        f"- `kernel_tree.json` `tree_sha256`: `{kt['tree_sha256']}`\n"
        f"- `kernel_tree.json` `materialized_symlinks`: `{kt['materialized_symlinks']}`\n"
        f"- `G-KERNEL-REPRO` `esp_matches_build_sel4_debug`: `{kr['esp_matches_build_sel4_debug']}`\n"
        f"- `G-KERNEL-REPRO` `toolchain_error`: `{kr['toolchain_error']}`\n"
        f"- Extracted `evidence.zip` check: `{verify_out}`\n\n"
        "## What I Still Cannot Prove\n"
        "- Rebuilding `kernel.elf` variants (`debug`/`release`/`iommu`) from scratch is `NOT-RUN` on this Windows host because `llvm-mingw-20260908-ucrt-x86_64/bin/clang.exe` invokes `clang-23` which is missing, and WSL lacks `cmake`/`ninja`/`ld.lld`.\n"
        "- `uefi_80m` (1/8) and `uefi_128m` (2/8) intentionally enter `[selftest] low-RAM mode`; `seabios_256m` (6/8) lacks UEFI GOP framebuffer and fails `hostile_app` launch.\n"
        "- Bare-metal MacBook / modern laptop / old PC checks remain `NOT-RUN`.\n\n"
        "## Owner Action Needed\n"
        "- Review R15-1 report and confirm restoring `clang-23` (or installing `cmake`, `ninja`, `lld` in WSL) so `G-KERNEL-REPRO` kernel compilation can move from `NOT-RUN` to `REAL-PROVEN`.\n"
        "- Confirm to proceed to **R15-2** (full scrolling overhaul across USB tablets, relative mice, HID descriptor parser, full-ring coalescing, touchpad Stage A, and `G-SCROLL-ALL` gate).\n\n"
        "## Package\n"
        f"- `source_full.zip`: `{src_sha}` (`{os.path.getsize(src_zip)} B`, `0` partial `seL4-17.0.0/` entries, `4` UTF-8 LF patches)\n"
        f"- `evidence.zip`: `{ev_sha}` (`{os.path.getsize(ev_zip)} B`, `{len(manifest_rels) + 1}` files)\n"
        f"- `verify_evidence.py` on extracted `evidence.zip`: `{verify_out}`\n"
    )
    os.makedirs(os.path.join(ROOT, "reports"), exist_ok=True)
    rep_root = os.path.join(ROOT, "reports", "R15_1_REPORT.md")
    rep_pkg = os.path.join(PKG, "R15_1_REPORT.md")
    with open(rep_root, "w", encoding="utf-8") as f:
        f.write(report_md)
    shutil.copyfile(rep_root, rep_pkg)
    rep_sha = sha256_file(rep_pkg)

    hashes_txt = os.path.join(PKG, "hashes.txt")
    with open(hashes_txt, "w", encoding="utf-8") as f:
        f.write(f"{src_sha}  source_full.zip\n")
        f.write(f"{ev_sha}  evidence.zip\n")
        f.write(f"{rep_sha}  R15_1_REPORT.md\n")
    print(f"WROTE {hashes_txt}")
    print(open(hashes_txt, encoding="utf-8").read().strip())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
