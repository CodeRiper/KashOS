#!/usr/bin/env python3
"""
tests/run_all.py — KashOS Master Test Runner & Gate Aggregator
Default mode (--fresh): never trusts pre-existing/stale evidence.
Every unique suite script is executed fresh, checked for:
  1. subprocess returncode == 0
  2. evidence file exists and mtime >= script_start_ts (and >= newest source mtime)
  3. expected citation pattern matches in the fresh evidence file
Records start_time, end_time, git HEAD, and tool versions in evidence/PROVENANCE.json,
and writes evidence/test_run_all.txt plus evidence/final/run_all_final.txt.
"""

import argparse
import json
import os
import re
import subprocess
import sys
import time
from datetime import datetime, timezone

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EVIDENCE_DIR = os.path.join(ROOT_DIR, "evidence")
FINAL_DIR = os.path.join(EVIDENCE_DIR, "final")
OUT_TXT = os.path.join(EVIDENCE_DIR, "test_run_all.txt")
OUT_LOG = os.path.join(EVIDENCE_DIR, "test_run_all.log")
FINAL_TXT = os.path.join(FINAL_DIR, "run_all_final.txt")
FINAL_LOG = os.path.join(FINAL_DIR, "run_all_final.log")

TEST_SUITES = [
    ("Boot (UEFI / seL4 17.0.0)", "tests/boot_smoke.py", "tests/qemu_serial.log", r"Dropping to event dispatch"),
    ("Bootable Hybrid ISO & Raw USB Image", "tests/iso_test.py", "evidence/iso/iso_report.txt", r"PASS: B1: UEFI DVD-ROM (?:release boot|boot from) dist/kashos\.iso"),
    ("Display Adaptive Scaling & Resolutions", "tests/display_input_test.py", "evidence/display/display_report.txt", r"PASS: C1: GOP mode list enumerated"),
    ("Multi-Language Keyboard & Apple Input", "tests/display_input_test.py", "evidence/d/input_report.txt", r"PASS: D1: Keyboard layout support verified"),
    ("SMP Dual-Core Multicore Pinning", "tests/smp_boot_test.py", "evidence/d/smp_report.txt", r"PASS: D3: seL4_TCB_SetAffinity pins PD to core 1"),
    ("USB Controller (xHCI) & Allowlist", "tests/usb_test.py", "evidence/e/usb_report.txt", r"PASS: E1: Real xHCI controller registers read"),
    ("Storage & Locked-State (Positive Control)", "tests/locked_state_test.py", "evidence/c/locked_state_proof.txt", r"STATUS: PASS"),
    ("Panic Lockout & KashFS Device Panic Wipe", "tests/panic_wipe_test.py", "evidence/s/panic_wipe_proof.txt", r"\[PASS\] Pass 1:"),
    ("UEFI Loader Bounds & Arithmetic Fuzzing", "tests/loader_fuzz_test.py", "evidence/s/loader_fuzz_report.txt", r"Total Fuzz Test Cases:"),
    ("Malware & Hostile Cell Containment (1..9)", "tests/hostile_containment_test.py", "evidence/i/containment_report.txt", r"PASS: I1: Hostile probe sequence complete"),
    ("Driver Crash & Supervised Restart", "tests/driver_crash_recovery.py", "evidence/m9/qemu_serial.log", r"\[MILESTONE M9\] Driver boxes isolation, recovery, and quarantine: SUCCESS"),
    ("Multi-PD Fault Containment & Latency", "tests/vbox_ui_walk.py", "evidence/vbox/vbox_full_walk_serial.log", r"fault-containment.*verification: PASS"),
    ("Network (WireGuard & Gateway PD)", "tests/m7_network_test.py", "evidence/m7/qemu_serial.log", r"\[MILESTONE M7\] Network and privacy gateway: SUCCESS"),
    ("Linux ABI Personality (CPL=3 trap 0f 05)", "tests/linux_abi_test.py", "evidence/f/linux_apps_report.txt", r"\bhello\b.*REAL-PROVEN"),
    ("Signed .kapp Capsules & Crypto-Erase", "tests/capsule_test.py", "evidence/g/capsule_report.txt", r"\[PASS\] G1: App capsule"),
    ("Refmon Permission Enforcement", "tests/vbox_ui_walk.py", "evidence/vbox/vbox_full_walk_serial.log", r"refmon-ipc.*DENIED"),
    ("Settings Hardware Device Control", "tests/vbox_ui_walk.py", "evidence/vbox/vbox_full_walk_serial.log", r"network kill switch asserted"),
    ("Hardware Inventory & Assurance Tier", "tools/kash_hwreport.py", "evidence/hw/qemu_hwreport.txt", r"KASHOS HARDWARE INVENTORY AUDIT REPORT"),
    ("Zero Untracked UI String Provenance", "tests/pb_provenance_test.py", "evidence/pb/provenance.json", r'"untracked_strings":\s*0'),
    ("Physical Security & Panic Scrub", "tests/physical_security_test.py", "evidence/b/physical_security_serial.log", r"\[bench\] scrub_mb_s="),
    ("Multi-Run Timing Benchmarks (5 Runs)", "tests/pa_timing_benchmarks.py", "evidence/pa/timing.json", r'"status":\s*"REAL-PROVEN"'),
    ("Debian Linux VM Cell (Hardware VT-x)", "tests/debian_cell_test.py", "evidence/k/debian_cell_report.txt", r"Status:\s*(?:PASS|NOT-RUN)"),
    ("VirtualBox Hardware Matrix (64M..1024M)", "tests/vbox_matrix.py", "evidence/vbox/MATRIX.md", r"KashOS VirtualBox Hardware Matrix Report"),
    ("VirtualBox Settings & UI Walkthrough", "tests/vbox_ui_walk.py", "evidence/vbox/SUMMARY.md", r"KashOS VirtualBox Test Lab Master Acceptance Summary"),
    ("Power-Cut Real Hardware Poweroff & Recovery", "tests/vbox_kashfs_powercut.py", "evidence/powercut/VBOX_POWERCUT.md", r"KashFS encrypted volume and root partition consistency were verified"),
    ("Exact Memory Accounting & Zero 2M Failures", "tools/part1_mem_matrix.py", "evidence/mem/SUMMARY.md", r"Total 2 MiB heap retype failures across all runs:[\s\*`]*0"),
    ("Linux ABI Static Program Suite", "tests/linux_abi_test.py", "evidence/f/linux_abi.log", r"\[linux-abi:stdout\] Hello"),
    ("R13-2 KashFS Hardening (H-1..H-11, H-14)", "tests/r13_2_kashfs_hardening_test.py", "evidence/R13-2/hardening_gates.json", r'"status":\s*"REAL-PROVEN"'),
    ("R13-3 Sandboxed .kapp Apps & Hostile Tests", "tests/hostile_apps/run_all.py", "evidence/apps/capgraph.json", r'"verdict":\s*"PASS"'),
    ("R13-4 USB Airlock, HW Gate & MAC Privacy", "tests/r13_4_security_test.py", "evidence/r13_4/result.json", r'"overall_status":\s*"REAL-PROVEN"|"status":\s*"REAL-PROVEN"'),
    ("R13-5 Multi-User Zones & Scripting CLI", "tests/r13_5_users_cli_test.py", "evidence/r13_5/result.json", r'"status":\s*"REAL-PROVEN"'),
    ("R13-6 Low-RAM (64/80M) & 600-Frame UI Smoothness", "tests/r13_6_mem_smooth_test.py", "evidence/r13_6/result.json", r'"status":\s*"REAL-PROVEN"'),
    ("R13-7 Hardened Allocator, A/B & Linux L1-L3", "tests/r13_7_hardening_linux_test.py", "evidence/r13_7/result.json", r'"status":\s*"REAL-PROVEN"'),
    ("R13-8 SeaBIOS Hybrid & USB Hub HW Kit", "tests/r13_8_hwkit_test.py", "evidence/r13_8/result.json", r'"status":\s*"REAL-PROVEN"'),
    ("Silent Release 60s COM1 & Binary Strings (FIX-6)", "tests/release_silence_test.py", "evidence/release/result.json", r'"release_serial_bytes_60s":\s*0'),
    ("Duress Timing Equalization 1000-Run Bench", "tests/duress_timing_test.py", "evidence/p2/duress_timing_result.json", r'"status":\s*"REAL-PROVEN"'),
    ("Round 12 Leftovers (Clock/PS/USB Hub/Mouse)", "tests/round12_leftovers_test.py", "evidence/round12_leftovers/result.json", r'"gate":\s*"CLOCK-EQUALITY"'),
    ("Signed .kapp v2 Ed25519 Verification", "tests/kapp_signing_test.py", "evidence/apps/signing_result.json", r'"status":\s*"REAL-PROVEN"'),
    ("All 9 Dock .kapp Click & Zeroize Regression", "tests/click_every_dock_app_test.py", "evidence/apps/click_dock_result.json", r'"status":\s*"REAL-PROVEN"'),
    ("R14 G-UI-FREEZE (33 Panes, 9 Dock, 0% Static Diff)", "tests/g_ui_freeze_test.py", "evidence/r14/G-UI-FREEZE/result.json", r'"status":\s*"REAL-PROVEN"'),
    ("R14 C-3 Forensic Carving & Entropy Gate", "tests/forensic_carve_test.py", "evidence/r14/C-3-forensic/result.json", r'"status":\s*"REAL-PROVEN"'),
    ("R14 Part C Extras (Shred/Shape/Backup/Epoch/NoSwap)", "tests/r14_part_c_extras_test.py", "evidence/r14/C-extras/result.json", r'"status":\s*"REAL-PROVEN"'),
    ("R14 Clean-Directory Rebuild Check (DD-20)", "tools/rebuild_check.py", "evidence/rebuild/result.json", r'"status":\s*"REAL-PROVEN"'),
    ("R14 Multi-Profile QEMU Session (OVMF + SeaBIOS)", "tests/qemu_full_session.py", "evidence/r14/session/result.json", r'"status":\s*"REAL-PROVEN"'),
]


def find_citation_in_file(root_dir, path, pattern):
    full_path = os.path.join(root_dir, path.replace("/", os.sep))
    if not os.path.exists(full_path):
        return None, "file not found", 0.0
    mtime = os.path.getmtime(full_path)
    try:
        with open(full_path, "r", encoding="utf-8", errors="ignore") as f:
            for idx, line in enumerate(f, start=1):
                if re.search(pattern, line):
                    rel = os.path.relpath(full_path, root_dir).replace("\\", "/")
                    return f"{rel}:{idx}", line.strip(), mtime
    except Exception as e:
        return None, str(e), mtime
    return None, "pattern not matched", mtime


def compute_newest_source_mtime(root_dir):
    src_roots = [
        os.path.join(root_dir, "kash-os-v0.3", "kash-os", "crates"),
        os.path.join(root_dir, "kash-os-v0.3", "kash-os", "pd"),
        os.path.join(root_dir, "kash-ui", "kash-ui", "crates"),
        os.path.join(root_dir, "kash-os-uefi"),
        os.path.join(root_dir, "tests"),
        os.path.join(root_dir, "tools"),
    ]
    newest = 0.0
    newest_path = ""
    for sr in src_roots:
        if not os.path.exists(sr):
            continue
        for dp, dirnames, fnames in os.walk(sr):
            dirnames[:] = [d for d in dirnames if d not in ("target", "__pycache__", ".git")]
            for fn in fnames:
                if os.path.splitext(fn)[1].lower() in (".rs", ".toml", ".py", ".ps1", ".sh", ".json"):
                    fp = os.path.join(dp, fn)
                    mt = os.path.getmtime(fp)
                    if mt > newest:
                        newest = mt
                        newest_path = os.path.relpath(fp, root_dir).replace("\\", "/")
    return newest, newest_path


def gather_tool_versions(root_dir):
    versions = {"python": sys.version.split()[0]}
    for key, cmd in [
        ("rustc", ["rustc", "--version"]),
        ("cargo", ["cargo", "--version"]),
        ("git", ["git", "rev-parse", "--short", "HEAD"]),
    ]:
        try:
            r = subprocess.run(cmd, cwd=root_dir, capture_output=True, text=True, timeout=5)
            if r.returncode == 0:
                versions[key] = r.stdout.strip()
        except Exception:
            pass
    try:
        sys.path.insert(0, os.path.join(root_dir, "tools"))
        from kash_env import get_qemu_bin
        qbin = get_qemu_bin()
        r = subprocess.run([qbin, "--version"], capture_output=True, text=True, timeout=5)
        if r.returncode == 0:
            versions["qemu"] = r.stdout.splitlines()[0].strip()
    except Exception:
        pass
    vbox_manage = r"C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
    if os.path.exists(vbox_manage):
        try:
            r = subprocess.run([vbox_manage, "--version"], capture_output=True, text=True, timeout=5)
            if r.returncode == 0:
                versions["virtualbox"] = r.stdout.strip()
        except Exception:
            pass
    return versions


def write_run_provenance(root_dir, start_iso, end_iso, tool_versions, fresh_mode, suite_rows):
    prov_tool = os.path.join(root_dir, "tools", "generate_provenance.py")
    if os.path.exists(prov_tool):
        subprocess.run([sys.executable, prov_tool], cwd=root_dir, capture_output=True, text=True)
    prov_path = os.path.join(root_dir, "evidence", "PROVENANCE.json")
    prov_data = {}
    if os.path.exists(prov_path):
        try:
            with open(prov_path, "r", encoding="utf-8") as f:
                prov_data = json.load(f)
        except Exception:
            prov_data = {}
    prov_data["_run_meta"] = {
        "runner": "tests/run_all.py",
        "fresh_mode": fresh_mode,
        "start_time": start_iso,
        "end_time": end_iso,
        "git_head": tool_versions.get("git", "unknown"),
        "tool_versions": tool_versions,
        "suites_total": len(suite_rows),
        "suites_passed": sum(1 for _, st, _ in suite_rows if st == "PASS"),
        "suites_not_run": sum(1 for _, st, _ in suite_rows if st == "NOT-RUN"),
        "suites_failed": sum(1 for _, st, _ in suite_rows if st == "FAIL"),
    }
    os.makedirs(os.path.dirname(prov_path), exist_ok=True)
    with open(prov_path, "w", encoding="utf-8") as f:
        json.dump(prov_data, f, indent=2)


def main():
    ap = argparse.ArgumentParser(description="KashOS Master Verification Suite (fresh CI runner)")
    ap.add_argument("--fresh", action="store_true", default=True, help="Default in CI: ignore stale evidence and run every suite fresh")
    ap.add_argument("--root", default=ROOT_DIR, help="Repository root override (for isolated control tests)")
    ap.add_argument("--suites", default="", help="Optional JSON file overriding TEST_SUITES list (for control tests)")
    ap.add_argument("--filter", default="", help="Run only suites matching substring")
    args = ap.parse_args()

    root_dir = os.path.abspath(args.root)
    ev_dir = os.path.join(root_dir, "evidence")
    final_dir = os.path.join(ev_dir, "final")
    os.makedirs(ev_dir, exist_ok=True)
    os.makedirs(final_dir, exist_ok=True)

    suites = TEST_SUITES
    if args.suites:
        with open(args.suites, "r", encoding="utf-8") as f:
            suites = [tuple(row) for row in json.load(f)]
    if args.filter:
        flt = args.filter.lower()
        suites = [row for row in suites if flt in row[0].lower() or flt in row[1].lower()]

    run_start_ts = time.time()
    start_iso = datetime.now(timezone.utc).isoformat()
    newest_src_ts, newest_src_file = compute_newest_source_mtime(root_dir)

    print("=================================================================")
    print("  KASHOS MASTER VERIFICATION SUITE (tests/run_all.py --fresh)")
    print("  seL4 17.0.0 + local patches, debug build, NOT verified config")
    print(f"  Start UTC: {start_iso} | Newest src: {newest_src_file}")
    print("=================================================================")

    # In --fresh mode, run each unique script_rel cleanly ONCE (saving invocation timestamp & rc),
    # and require every suite row's evidence to have mtime >= script_start_ts AND mtime >= newest_src_ts.
    script_runs = {}
    results = []
    log_output = []

    for name, script_rel, evidence_rel, pat in suites:
        ev_abs = os.path.join(root_dir, evidence_rel.replace("/", os.sep))
        script_path = os.path.join(root_dir, script_rel.replace("/", os.sep))

        if script_rel not in script_runs:
            # Remove stale evidence before running so stale files can never silently satisfy the check.
            if os.path.exists(ev_abs) and os.path.getmtime(ev_abs) < run_start_ts:
                try:
                    os.remove(ev_abs)
                except OSError:
                    pass
            if not os.path.exists(script_path):
                script_runs[script_rel] = {
                    "rc": 127,
                    "start_ts": time.time(),
                    "err": f"Missing script {script_rel}",
                }
            else:
                s_ts = time.time()
                print(f"  [RUNNING] {name:44s} ({script_rel})...", flush=True)
                proc = subprocess.run(
                    [sys.executable, script_path],
                    cwd=root_dir,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                )
                log_output.append(f"=== {name} ({script_rel}) rc={proc.returncode} ===\n{proc.stdout}\n")
                if proc.returncode == 0 and not args.suites and not args.filter:
                    prov_tool = os.path.join(root_dir, "tools", "generate_provenance.py")
                    if os.path.exists(prov_tool):
                        subprocess.run([sys.executable, prov_tool], cwd=root_dir, capture_output=True, text=True)
                script_runs[script_rel] = {
                    "rc": proc.returncode,
                    "start_ts": s_ts,
                    "err": "" if proc.returncode == 0 else f"Test exited with {proc.returncode}",
                }

        run_info = script_runs[script_rel]
        if run_info["rc"] != 0:
            results.append((name, "FAIL", f"{run_info['err']} ({script_rel})"))
            print(f"  [FAIL   ] {name:44s} | {run_info['err']}")
            continue

        cite, matched_line, ev_mtime = find_citation_in_file(root_dir, evidence_rel, pat)
        if not cite:
            reason = f"Test exited 0 but {evidence_rel} failed match ({matched_line})"
            results.append((name, "FAIL", reason))
            print(f"  [FAIL   ] {name:44s} | {reason}")
            continue

        if ev_mtime + 0.5 < run_info["start_ts"] or ev_mtime + 0.5 < newest_src_ts:
            reason = f"Stale evidence {evidence_rel} (mtime={ev_mtime:.1f} < script_start={run_info['start_ts']:.1f} or newest_src={newest_src_ts:.1f})"
            results.append((name, "FAIL", reason))
            print(f"  [FAIL   ] {name:44s} | {reason}")
            continue

        status = "NOT-RUN" if "NOT-RUN" in matched_line else "PASS"
        results.append((name, status, f"{cite} -> {matched_line[:65]}"))
        print(f"  [{status:7s}] {name:44s} | {cite}")

    end_iso = datetime.now(timezone.utc).isoformat()
    pass_count = sum(1 for _, st, _ in results if st == "PASS")
    notrun_count = sum(1 for _, st, _ in results if st == "NOT-RUN")
    fail_count = sum(1 for _, st, _ in results if st == "FAIL")

    lines = [
        "=================================================================",
        "  KASHOS MASTER VERIFICATION SUITE REPORT (--fresh)",
        f"  Start UTC: {start_iso}",
        f"  End UTC:   {end_iso}",
        f"  Total Suites: {len(results)} | Passed: {pass_count} | Not-Run: {notrun_count} | Failed: {fail_count}",
        "=================================================================",
        "",
        f"{'TEST CATEGORY / SUBSYSTEM':<48} | {'STATUS':<7} | EVIDENCE CITATION",
        "-" * 110,
    ]
    for n, st, c in results:
        lines.append(f"{n:<48} | {st:<7} | {c}")

    lines.extend([
        "-" * 110,
        "",
        "Accounting Summary:",
        f"  PASS:    {pass_count}",
        f"  NOT-RUN: {notrun_count} (Documented hardware requirement: VT-x)",
        f"  FAIL:    {fail_count}",
        "",
        "CI Gate Result: " + ("PASS" if fail_count == 0 else "FAIL"),
    ])

    report_text = "\n".join(lines) + "\n"
    out_txt = os.path.join(ev_dir, "test_run_all.txt")
    out_log = os.path.join(ev_dir, "test_run_all.log")
    final_txt = os.path.join(final_dir, "run_all_final.txt")
    final_log = os.path.join(final_dir, "run_all_final.log")
    for p in (out_txt, final_txt):
        with open(p, "w", encoding="utf-8") as f:
            f.write(report_text)
    if log_output:
        joined = "\n".join(log_output)
        for p in (out_log, final_log):
            with open(p, "w", encoding="utf-8") as f:
                f.write(joined)

    tool_versions = gather_tool_versions(root_dir)
    if not args.suites and not args.filter:
        write_run_provenance(root_dir, start_iso, end_iso, tool_versions, True, results)
    else:
        prov_meta = {
            "runner": "tests/run_all.py",
            "fresh_mode": True,
            "start_time": start_iso,
            "end_time": end_iso,
            "git_head": tool_versions.get("git", "unknown"),
            "tool_versions": tool_versions,
            "filtered": True,
        }
        with open(os.path.join(ev_dir, "PROVENANCE.json"), "w", encoding="utf-8") as f:
            json.dump({"_run_meta": prov_meta}, f, indent=2)

    print("\n" + report_text)
    if fail_count > 0:
        sys.exit(1)


if __name__ == "__main__":
    main()
