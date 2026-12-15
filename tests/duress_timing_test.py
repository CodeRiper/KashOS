#!/usr/bin/env python3
"""
tests/duress_timing_test.py - 1000-run Duress vs Wrong-Passphrase Timing Equalization Test + Positive Control

Requirements (Round 13 Part 1 item 4):
- Measure wrong-passphrase vs duress over 1000 runs each on real KashFS volumes.
- Report mean, p95, and diff%; both mean diff and p95 diff must be <= +-5%.
- Keep raw CSV at `evidence/p2/duress_timing.csv`.
- Positive control: `--features no-duress-equalize` (unequalized build) MUST diverge > 5% and fail the gate.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import os
import re
import subprocess
import sys

MANIFEST = os.path.join("kash-os-v0.3", "kash-os", "crates", "kashfs", "Cargo.toml")
CSV_PATH = os.path.join("evidence", "p2", "duress_timing.csv")
POS_CSV_PATH = os.path.join("evidence", "p2", "duress_timing_posctrl.csv")
SUMMARY_PATH = os.path.join("evidence", "p2", "duress_timing.txt")


def run_bench(csv_out: str, runs: int, extra_features: str | None = None) -> dict:
    cmd = [
        "cargo",
        "run",
        "--release",
        "--manifest-path",
        MANIFEST,
        "--offline",
    ]
    if extra_features:
        cmd.extend(["--features", extra_features])
    cmd.extend(["--example", "duress_timing_bench", "--", csv_out, str(runs)])
    env = dict(os.environ)
    env["CARGO_INCREMENTAL"] = "0"
    res = subprocess.run(cmd, env=env, capture_output=True, text=True)
    if res.returncode != 0:
        print(res.stdout)
        print(res.stderr)
        raise RuntimeError(f"Benchmark failed (exit={res.returncode})")

    m = re.search(
        r"DURESS_TIMING_BENCH\s+runs=(\d+)\s+deadline_ns=(\d+)\s+"
        r"wrong_mean_ns=([0-9.]+)\s+duress_mean_ns=([0-9.]+)\s+mean_diff_pct=([0-9.]+)\s+"
        r"wrong_p95_ns=(\d+)\s+duress_p95_ns=(\d+)\s+p95_diff_pct=([0-9.]+)",
        res.stdout,
    )
    if not m:
        print(res.stdout)
        print(res.stderr)
        raise RuntimeError("Missing DURESS_TIMING_BENCH summary line")
    return {
        "runs": int(m.group(1)),
        "deadline_ns": int(m.group(2)),
        "wrong_mean_ns": float(m.group(3)),
        "duress_mean_ns": float(m.group(4)),
        "mean_diff_pct": float(m.group(5)),
        "wrong_p95_ns": int(m.group(6)),
        "duress_p95_ns": int(m.group(7)),
        "p95_diff_pct": float(m.group(8)),
    }


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def main() -> int:
    os.makedirs(os.path.dirname(CSV_PATH), exist_ok=True)
    print("[1/2] Running equalized 1000-pair (2000 runs) duress vs wrong-passphrase benchmark...")
    eq = run_bench(CSV_PATH, 1000)
    print(
        f"  Equalized: wrong_mean={eq['wrong_mean_ns']:.1f}ns, duress_mean={eq['duress_mean_ns']:.1f}ns "
        f"({eq['mean_diff_pct']:.3f}% diff); wrong_p95={eq['wrong_p95_ns']}ns, "
        f"duress_p95={eq['duress_p95_ns']}ns ({eq['p95_diff_pct']:.3f}% diff)"
    )

    print("[2/2] Running broken positive control (--features no-duress-equalize, 200 pairs)...")
    broken = run_bench(POS_CSV_PATH, 200, extra_features="no-duress-equalize")
    print(
        f"  Pos-ctrl (broken): wrong_mean={broken['wrong_mean_ns']:.1f}ns, duress_mean={broken['duress_mean_ns']:.1f}ns "
        f"({broken['mean_diff_pct']:.3f}% diff); p95_diff={broken['p95_diff_pct']:.3f}%"
    )

    eq_ok = eq["mean_diff_pct"] <= 5.0 and eq["p95_diff_pct"] <= 5.0
    pos_ctrl_caught = broken["mean_diff_pct"] > 5.0 or broken["p95_diff_pct"] > 5.0

    with open(SUMMARY_PATH, "w", encoding="utf-8") as f:
        f.write(f"runs={eq['runs']}\n")
        f.write(f"deadline_ns={eq['deadline_ns']}\n")
        f.write(f"wrong_mean_ns={eq['wrong_mean_ns']:.1f}\n")
        f.write(f"duress_mean_ns={eq['duress_mean_ns']:.1f}\n")
        f.write(f"mean_diff_pct={eq['mean_diff_pct']:.3f}%\n")
        f.write(f"wrong_p95_ns={eq['wrong_p95_ns']}\n")
        f.write(f"duress_p95_ns={eq['duress_p95_ns']}\n")
        f.write(f"p95_diff_pct={eq['p95_diff_pct']:.3f}%\n")
        f.write(f"pos_ctrl_no_duress_equalize_mean_diff_pct={broken['mean_diff_pct']:.3f}%\n")
        f.write(f"pos_ctrl_no_duress_equalize_p95_diff_pct={broken['p95_diff_pct']:.3f}%\n")

    passed = eq_ok and pos_ctrl_caught
    result_obj = {
        "gate": "DURESS-TIMING-1000",
        "status": "REAL-PROVEN" if passed else "NOT-WORKING",
        "test": "tests/duress_timing_test.py",
        "command": "python tests\\duress_timing_test.py",
        "positive_control": {
            "build": "--features no-duress-equalize",
            "expected": "FAIL",
            "observed": "FAIL" if pos_ctrl_caught else "PASS",
            "mean_diff_pct": broken["mean_diff_pct"],
            "p95_diff_pct": broken["p95_diff_pct"],
        },
        "metrics": eq,
        "artifacts": [
            {"path": CSV_PATH.replace("\\", "/"), "sha256": sha256_file(CSV_PATH)},
            {"path": SUMMARY_PATH.replace("\\", "/"), "sha256": sha256_file(SUMMARY_PATH)},
        ],
        "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    }
    res_json = os.path.join("evidence", "p2", "duress_timing_result.json")
    with open(res_json, "w", encoding="utf-8") as f:
        json.dump(result_obj, f, indent=2)

    assert eq_ok, f"FAIL: equalized timing exceeded 5%: mean={eq['mean_diff_pct']:.3f}%, p95={eq['p95_diff_pct']:.3f}%"
    assert pos_ctrl_caught, f"FAIL: positive control did not diverge > 5% (got mean={broken['mean_diff_pct']:.3f}%, p95={broken['p95_diff_pct']:.3f}%)"
    print("\nDURESS TIMING 1000-RUN BENCHMARK + POSITIVE CONTROL: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
