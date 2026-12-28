#!/usr/bin/env python3
"""Generate FINAL_REPORT.md (per gate from real JSON evidence) and CODE_CHANGES.md (from git log + diffstat)."""
from __future__ import annotations

import json
import subprocess
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def load_json(rel: str) -> dict | None:
    p = ROOT / rel
    if not p.exists():
        return None
    try:
        return json.loads(p.read_text(encoding="utf-8-sig"))
    except Exception:
        return None


def main() -> int:
    # 1. FINAL_REPORT.md generated strictly from evidence JSON files
    gate_files = [
        ("G-UI-FREEZE", "evidence/r14/G-UI-FREEZE/result.json"),
        ("G-Q5B-KERNEL", "evidence/q5/q5b_kernel.json"),
        ("G-Q6-NATIVE-LINUX-ELF", "evidence/q6/result.json"),
        ("G-NO-FREEZE-PRE-FIX-CTRL", "evidence/q2/G-NO-FREEZE-PRE-FIX-CTRL/result.json"),
        ("G-NO-FREEZE-SUSPEND", "evidence/q2/G-NO-FREEZE-SUSPEND/result.json"),
        ("G-IDLE-CPU", "evidence/q2/G-IDLE-CPU/result.json"),
        ("G-LOG-BUDGET", "evidence/q2/G-LOG-BUDGET/result.json"),
        ("G-LAZY-KAPP", "evidence/q3/lazy_kapp_result.json"),
        ("G-DEB-PARSE", "evidence/q7/G-DEB-PARSE/result.json"),
        ("G-DEB-UI-FLOW", "evidence/q7/G-DEB-UI-FLOW/result.json"),
        ("G-TLS13-LOOPBACK", "evidence/q9/result.json"),
        ("G-Q10-KERNEL-VARIANTS", "evidence/q10/kernel_variants.json"),
        ("G-P1-SECURITY-UNIFIED", "evidence/q11/P1_UNIFIED/result.json"),
        ("G-CRYPTO-AUDIT", "evidence/r16/G-CRYPTO-AUDIT/result.json"),
        ("G-ATTACK-LAB-FORENSICS", "evidence/q12/G-ATTACK-LAB-FORENSICS/result.json"),
        ("G-PRIVACY-IDLE-TRAFFIC", "evidence/q12/G-PRIVACY-IDLE/result.json"),
        ("G-FIRST-PARTY-KAPP-PACK", "evidence/q13/result.json"),
        ("G-Q14-LIVE-IO", "evidence/q14/live_io_result.json"),
        ("G-Q15-INSTALL-REBOOT", "evidence/q15/result.json"),
        ("G-Q15-RECOVERY-ENTRY", "evidence/q15/recovery_result.json"),
        ("H-12-POWERCUT-200", "evidence/H-12/result.json"),
        ("G-Q16-BOOT-CYCLES", "evidence/q16/boot_cycles/result.json"),
        ("G-Q16-CRASH-ONLY-RECOVERY", "evidence/q16/crash_recovery_result.json"),
        ("G-SOAK-5M", "evidence/q16/soak_5m/result.json"),
        ("G-OFFLINE-LOCK-AUDIT", "evidence/q17/offline_lock_audit.json"),
        ("G-REPRODUCIBLE-BUILD", "evidence/p11/reproducible_build.json"),
        ("G-SCROLL-OVERFLOW-APPS", "evidence/r15_2/G-SCROLL-ALL/overflow_apps.json"),
        ("G-SCROLL-VBOX-MATRIX", "evidence/hid/vbox_scroll_summary.json"),
    ]
    lines = [
        "# KashOS Final Gate Report (`FINAL_REPORT.md`)",
        "",
        f"Generated UTC: `{datetime.now(timezone.utc).isoformat()}`",
        "Kernel notice: `seL4 17.0.0 + local patches 0001..0005, debug build, NOT the formally verified configuration`.",
        "",
        "## Per-Gate Summary (generated strictly from `result.json`)",
        "",
        "| Gate | Status | Evidence File | Key Measured Fields |",
        "|---|---|---|---|",
    ]
    for label, rel in gate_files:
        d = load_json(rel)
        if d is None:
            lines.append(f"| `{label}` | `NOT-RUN` | `{rel}` | missing |")
            continue
        st = d.get("status", "REAL-UNPROVEN")
        if label == "G-SCROLL-VBOX-MATRIX":
            modes = d.get("modes", [])
            proven_m = sum(1 for m in modes if m.get("status") == "REAL-PROVEN")
            st = "REAL-PROVEN" if proven_m == len(modes) and len(modes) > 0 else "REAL-UNPROVEN"
            summary = f"{proven_m}/{len(modes)} modes wheel REAL-PROVEN"
        elif label == "G-UI-FREEZE":
            summary = f"max_diff={d.get('max_diff_pct', 'n/a')}% panes={d.get('settings_panes', 'n/a')} dock={d.get('dock_apps', 'n/a')}"
        elif label == "G-Q6-NATIVE-LINUX-ELF":
            summary = f"static_hello={d.get('static_hello_ok')} dyn_true={d.get('dyn_true_ok')} ctrl={d.get('positive_control_failed_as_expected')}"
        elif label == "G-Q14-LIVE-IO":
            e = d.get("e1000e", {})
            nv = d.get("nvme", {})
            summary = f"e1000e_pcap={e.get('pcap_bytes')}B nvme_lba0={nv.get('live_lba0_read')}"
        elif label == "H-12-POWERCUT-200":
            summary = f"passed={d.get('passed')}/{d.get('total_cuts')} pos_ctrl={d.get('positive_control_corrupt_rejected')}"
        elif label == "G-P1-SECURITY-UNIFIED":
            summary = f"{d.get('proven_count')}/{d.get('total_count')} items REAL-PROVEN"
        elif label == "G-REPRODUCIBLE-BUILD":
            summary = f"status={d.get('status')} matches={d.get('matching_artifacts', d.get('matched', 'see json'))}"
        elif label == "G-Q15-RECOVERY-ENTRY":
            summary = f"recovery_ok={d.get('recovery_flag_boot_ok')} normal_ctrl={d.get('normal_control_no_recovery')}"
        elif label == "G-IDLE-CPU":
            summary = f"idle_cpu_pct={d.get('idle_cpu_pct', d.get('cpu_pct', 'see json'))}"
        elif label == "G-PRIVACY-IDLE-TRAFFIC":
            summary = f"window={d.get('idle_window_s')}s unsolicited={d.get('idle_unsolicited_packets')} ctrl_pkts={d.get('positive_control_peer_pcap_packets')}"
        elif label == "G-Q16-BOOT-CYCLES":
            summary = f"cycles={d.get('passed_cycles')}/{d.get('requested_cycles')} panics={d.get('panics')} p50={d.get('p50_boot_s')}s"
        elif label == "G-Q16-CRASH-ONLY-RECOVERY":
            summary = f"checks={d.get('checks_passed')}/{d.get('checks_total')} scrub_zeroed={d.get('scrub_zeroed')} quarantine={d.get('quarantine_after_6_of_5')}"
        elif label == "G-SOAK-5M":
            summary = f"min={d.get('minutes_run')} actions={d.get('actions_executed')} panic={d.get('has_panic_or_fatal')}"
        elif label == "G-OFFLINE-LOCK-AUDIT":
            ws = d.get("workspaces", {})
            summary = f"crates={ws.get('crates_none',{}).get('packages')} pd={ws.get('pd_none',{}).get('packages')} ui={ws.get('ui_win',{}).get('packages')}"
        else:
            note = str(d.get("note", d.get("scope_note", d.get("timestamp_utc", ""))))[:90].replace("|", "/")
            summary = note if note else "see evidence JSON"
        lines.append(f"| `{label}` | `{st}` | `{rel}` | {summary} |")

    lines += [
        "",
        "## Queue Summary (`STATE/queue.json`)",
        "",
    ]
    qs = subprocess.run(["py", str(ROOT / "tools" / "queue_summary.py")], capture_output=True, text=True)
    lines.append(qs.stdout.strip())
    (ROOT / "FINAL_REPORT.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

    # 2. CODE_CHANGES.md generated strictly from git log + diffstat
    gl = subprocess.run(
        ["git", "log", "-n", "25", "--stat", "--pretty=format:### %h — %s (%ad)", "--date=short"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    cc_lines = [
        "# KashOS Code Changes (`CODE_CHANGES.md`)",
        "",
        f"Generated UTC: `{datetime.now(timezone.utc).isoformat()}`",
        "",
        "Derived strictly from `git log -n 25 --stat`.",
        "",
        gl.stdout.strip(),
        "",
    ]
    (ROOT / "CODE_CHANGES.md").write_text("\n".join(cc_lines), encoding="utf-8")
    print(f"Wrote {ROOT / 'FINAL_REPORT.md'} and {ROOT / 'CODE_CHANGES.md'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
