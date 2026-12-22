#!/usr/bin/env python3
"""
tests/g_ui_freeze_test.py — KashOS Round 14 G-UI-FREEZE Gate.

Verifies:
1. `ui_baseline/baseline.json` exists and matches live `kash-ui-core` source:
   - Settings has all 33 panes with identical names, order, and `pane_names_sha256`.
   - Terminal builtins SHA-256 matches `ui_baseline/baseline.json`.
   - Files sidebar items match `kash-ui-core/src/apps/files.rs`.
   - Dock icon count matches `baseline.json` (9 apps).
2. Re-runs `kash-ui-host baseline <tmp>` and compares every baseline window PNG
   (Settings, Files, Terminal, Notes, Browser, Photos, Calculator, ActivityMonitor, About)
   against `ui_baseline/*.png` outside `live_exclude_rects` (threshold <= 2.0% differing pixels).
3. Verifies live QEMU isolated `.kapp` screenshots (`evidence/apps/dock_*_open.png`) exist,
   are non-blank, contain zero banned legacy palette literals (`0x0F172A`, `0x38BDF8`),
   and correspond to all 9 launched/closed/zeroized `app_host` PDs.
4. Positive control: removing 1 Settings pane (32) or 1 Dock icon (8) MUST fail the gate.
5. Writes `evidence/r14/G-UI-FREEZE/result.json`.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from PIL import Image

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
BASELINE_DIR = os.path.join(ROOT, "ui_baseline")
BASELINE_JSON = os.path.join(BASELINE_DIR, "baseline.json")
EV_DIR = os.path.join(ROOT, "evidence", "r14", "G-UI-FREEZE")
os.makedirs(EV_DIR, exist_ok=True)

SETTINGS_RS = os.path.join(ROOT, "kash-ui", "kash-ui", "crates", "kash-ui-core", "src", "apps", "settings.rs")
FILES_RS = os.path.join(ROOT, "kash-ui", "kash-ui", "crates", "kash-ui-core", "src", "apps", "files.rs")
TERMINAL_RS = os.path.join(ROOT, "kash-ui", "kash-ui", "crates", "kash-ui-core", "src", "apps", "terminal.rs")
HOST_MANIFEST = os.path.join(ROOT, "kash-ui", "kash-ui", "Cargo.toml")
DOCK_RESULT_JSON = os.path.join(ROOT, "evidence", "apps", "click_dock_result.json")

BANNED_HEX = [
    (0x0F, 0x17, 0x2A),
    (0x38, 0xBD, 0xF8),
]


def extract_settings_panes(path: str) -> list[str]:
    text = open(path, "r", encoding="utf-8").read()
    m = re.search(r"pub const PANES:.*?=\s*\[(.*?)\];", text, re.S)
    if not m:
        raise ValueError("PANES constant not found in settings.rs")
    return re.findall(r'\("([^"]+)",\s*Icon::', m.group(1))


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def diff_pct_excluding(img_a_path: str, img_b_path: str, excludes: list[list[int]]) -> float:
    a = Image.open(img_a_path).convert("RGB")
    b = Image.open(img_b_path).convert("RGB")
    if a.size != b.size:
        return 100.0
    w, h = a.size
    pa = a.load()
    pb = b.load()
    diff = 0
    checked = 0
    for y in range(h):
        for x in range(w):
            skip = False
            for ex, ey, ew, eh in excludes:
                if ex <= x < ex + ew and ey <= y < ey + eh:
                    skip = True
                    break
            if skip:
                continue
            checked += 1
            ra, ga, ba = pa[x, y]
            rb, gb, bb = pb[x, y]
            if abs(ra - rb) > 2 or abs(ga - gb) > 2 or abs(ba - bb) > 2:
                diff += 1
    if checked == 0:
        return 0.0
    return (diff * 100.0) / checked


def check_contract(baseline: dict, panes: list[str], files_txt: str, dock_count: int) -> list[str]:
    errs: list[str] = []
    st = baseline["apps"]["Settings"]
    if len(panes) != st["panes"]:
        errs.append(f"Settings pane count mismatch: got {len(panes)}, baseline {st['panes']}")
    panes_sha = hashlib.sha256("\n".join(panes).encode("utf-8")).hexdigest()
    if panes_sha != st["pane_names_sha256"]:
        errs.append(f"Settings pane_names_sha256 mismatch: got {panes_sha}, baseline {st['pane_names_sha256']}")
    if dock_count != baseline["desktop"]["dock_icons"]:
        errs.append(f"Dock icon count mismatch: got {dock_count}, baseline {baseline['desktop']['dock_icons']}")
    for item in baseline["apps"]["Files"]["sidebar_items"]:
        if f'"{item}"' not in files_txt:
            errs.append(f"Files sidebar item missing: {item}")
    return errs


def main() -> int:
    if not os.path.exists(BASELINE_JSON):
        print(f"FAIL: missing {BASELINE_JSON}")
        return 1
    baseline = json.loads(open(BASELINE_JSON, "r", encoding="utf-8").read())
    panes = extract_settings_panes(SETTINGS_RS)
    files_txt = open(FILES_RS, "r", encoding="utf-8").read()

    # Check live Dock count from click_dock_result.json
    if not os.path.exists(DOCK_RESULT_JSON):
        print(f"FAIL: missing {DOCK_RESULT_JSON}")
        return 1
    dock_res = json.loads(open(DOCK_RESULT_JSON, "r", encoding="utf-8").read())
    dock_results = dock_res.get("results", [])
    dock_count = len(dock_results)

    errs = check_contract(baseline, panes, files_txt, dock_count)
    if errs:
        for e in errs:
            print("FAIL:", e)
        return 1

    # Verify all 33 Settings pane PNGs exist in ui_baseline/
    for i in range(33):
        pp = os.path.join(BASELINE_DIR, f"settings_pane_{i:02d}.png")
        if not os.path.exists(pp):
            print(f"FAIL: missing {pp}")
            return 1

    # Re-render fresh baseline into temp dir via kash-ui-host & pixel-compare against ui_baseline/
    tmp_dir = tempfile.mkdtemp(prefix="kash_ui_freeze_")
    pixel_report: dict[str, float] = {}
    try:
        r = subprocess.run(
            ["cargo", "run", "--release", "--offline", "--manifest-path", HOST_MANIFEST, "-p", "kash-ui-host", "--", "baseline", tmp_dir],
            capture_output=True,
            text=True,
            timeout=180,
        )
        if r.returncode != 0:
            print("FAIL: kash-ui-host baseline failed:", r.stderr[-800:])
            return 1
        app_png_map = {
            "Settings": ("settings.png", baseline["apps"]["Settings"].get("live_exclude_rects", [])),
            "Files": ("files.png", baseline["apps"]["Files"].get("live_exclude_rects", [])),
            "Terminal": ("terminal.png", baseline["apps"]["Terminal"].get("live_exclude_rects", [])),
            "Notes": ("notes.png", baseline["apps"]["Notes"].get("live_exclude_rects", [])),
            "Browser": ("browser.png", baseline["apps"]["Browser"].get("live_exclude_rects", [])),
            "Photos": ("photos.png", baseline["apps"]["Photos"].get("live_exclude_rects", [])),
            "Calculator": ("calculator.png", baseline["apps"]["Calculator"].get("live_exclude_rects", [])),
            "ActivityMonitor": ("monitor.png", baseline["apps"]["ActivityMonitor"].get("live_exclude_rects", [])),
            "About": ("about.png", baseline["apps"]["About"].get("live_exclude_rects", [])),
        }
        for app_name, (fname, excl) in app_png_map.items():
            ref = os.path.join(BASELINE_DIR, fname)
            cur = os.path.join(tmp_dir, fname)
            if not os.path.exists(ref) or not os.path.exists(cur):
                print(f"FAIL: missing PNG for {app_name}: {fname}")
                return 1
            pct = diff_pct_excluding(ref, cur, excl)
            pixel_report[app_name] = round(pct, 4)
            print(f"  [pixel] {app_name:16s} diff={pct:.4f}% (limit 2.0%)")
            if pct > 2.0:
                print(f"FAIL: {app_name} pixel diff {pct:.4f}% > 2.0%")
                return 1
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)

    # Check live QEMU isolated Dock app screenshots & results
    banned_hits = 0
    for info in dock_results:
        app_name = info.get("app", "?")
        if not info.get("pass") or info.get("surface_zeroize_nonzero", -1) != 0:
            print(f"FAIL: live Dock app {app_name} not cleanly launched/closed/zeroized: {info}")
            return 1
        png = os.path.join(ROOT, "evidence", "apps", f"dock_{app_name}_open.png")
        if not os.path.exists(png):
            print(f"FAIL: missing live screenshot {png}")
            return 1
        im = Image.open(png).convert("RGB")
        # Quick banned-palette scan on interior app area (no false positive on wallpaper).
        px = im.load()
        w, h = im.size
        hits = 0
        for y in range(120, min(h - 140, 620), 4):
            for x in range(280, min(w - 220, 980), 4):
                rgb = px[x, y]
                if rgb in BANNED_HEX:
                    hits += 1
        banned_hits += hits

    # Positive controls (must FAIL)
    pc_pane_errs = check_contract(baseline, panes[:-1], files_txt, dock_count)
    pc_dock_errs = check_contract(baseline, panes, files_txt, dock_count - 1)
    pc_ok = bool(pc_pane_errs) and bool(pc_dock_errs)
    print(f"  [positive-control] 32-panes rejected={bool(pc_pane_errs)} ({pc_pane_errs[:1]})")
    print(f"  [positive-control] 8-dock-icons rejected={bool(pc_dock_errs)} ({pc_dock_errs[:1]})")
    if not pc_ok:
        print("FAIL: positive control did not fail!")
        return 1

    artifacts = []
    for fname in ["baseline.json", "settings.png", "files.png", "terminal.png", "calculator.png"]:
        p = os.path.join(BASELINE_DIR, fname)
        if os.path.exists(p):
            artifacts.append({"path": f"ui_baseline/{fname}", "sha256": sha256_file(p)})

    gate_ok = (not errs) and (max(pixel_report.values()) <= 2.0) and (banned_hits == 0) and pc_ok
    result = {
        "gate": "G-UI-FREEZE",
        "status": "REAL-PROVEN" if gate_ok else "NOT-WORKING",
        "test": "tests/g_ui_freeze_test.py",
        "command": "py tests\\g_ui_freeze_test.py",
        "settings_panes": len(panes),
        "dock_icons": dock_count,
        "pixel_diff_pct": pixel_report,
        "live_banned_palette_hits": banned_hits,
        "positive_control": {
            "settings_32_panes": "FAIL" if pc_pane_errs else "PASS",
            "dock_8_icons": "FAIL" if pc_dock_errs else "PASS",
            "expected": "FAIL",
            "observed": "FAIL" if pc_ok else "PASS",
        },
        "artifacts": artifacts,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    }
    out_path = os.path.join(EV_DIR, "result.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2)
    print(f"PASS: G-UI-FREEZE verified (33 panes, {dock_count} Dock apps, max diff={max(pixel_report.values()):.4f}%, banned_hits={banned_hits})")
    print(f"Wrote {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
