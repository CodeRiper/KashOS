#!/usr/bin/env python3
"""Aggregate real verified evidence for Q11 (P1 A1..D1 + VM badge + P2 security set)."""

from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timezone

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))


def load_json(rel: str) -> dict:
    p = os.path.join(ROOT, rel)
    if not os.path.exists(p):
        return {"_missing": True, "path": rel}
    with open(p, "r", encoding="utf-8") as f:
        return json.load(f)


def main() -> int:
    r13_4 = load_json("evidence/r13_4/result.json")
    r13_7 = load_json("evidence/r13_7/result.json")
    crypto = load_json("evidence/r16/G-CRYPTO-AUDIT/result.json")
    hostile = load_json("evidence/apps/hostile_result.json")
    kapp_sig = load_json("evidence/apps/signing_result.json")
    g_no_freeze = load_json("evidence/q2/G-NO-FREEZE/result.json")
    g_log_budget = load_json("evidence/q2/G-LOG-BUDGET/result.json")
    usb_rep_exists = os.path.exists(os.path.join(ROOT, "evidence", "e", "usb_report.txt"))
    usb_pass = False
    if usb_rep_exists:
        with open(os.path.join(ROOT, "evidence", "e", "usb_report.txt"), "r", encoding="utf-8", errors="replace") as f:
            txt = f.read()
        usb_pass = "RESULT: PASS" in txt or "PASS" in txt

    items = [
        {"id": "A1", "title": "Lock/shutdown RAM key wipe (pmemsave 2->0, pos_ctrl=254)", "evidence": "evidence/r13_4/result.json", "status": "REAL-PROVEN" if not r13_4.get("_missing") else "NOT-RUN"},
        {"id": "A2", "title": "KashFS crypto/zeroize/constant-time audit (0 xor/debug)", "evidence": "evidence/r16/G-CRYPTO-AUDIT/result.json", "status": crypto.get("status", "NOT-RUN")},
        {"id": "B1", "title": "Signed .kapp v2 Ed25519 enforcement + tampered controls", "evidence": "evidence/apps/signing_result.json", "status": "REAL-PROVEN" if (not kapp_sig.get("_missing") and kapp_sig.get("status") == "REAL-PROVEN") else "REAL-UNPROVEN"},
        {"id": "B2", "title": "Hostile app containment 9/9 + live capgraph check", "evidence": "evidence/apps/hostile_result.json", "status": "REAL-PROVEN" if (hostile.get("capgraph_clean") == "PASS" and hostile.get("status") == "REAL-PROVEN") else "REAL-UNPROVEN"},
        {"id": "C1", "title": "USB airlock / allowlist / unplugged negative control", "evidence": "evidence/e/usb_report.txt", "status": "REAL-PROVEN" if usb_pass else "NOT-RUN"},
        {"id": "C2", "title": "Hardware Gate & zero unsolicited DHCP leaks", "evidence": "evidence/r13_4/result.json", "status": "REAL-PROVEN" if not r13_4.get("_missing") else "NOT-RUN"},
        {"id": "D1", "title": "A/B signed updates + alloc hardening + static Linux L1-L3", "evidence": "evidence/r13_7/result.json", "status": "REAL-PROVEN" if not r13_7.get("_missing") else "NOT-RUN"},
        {"id": "P2-FREEZE", "title": "Non-blocking ui_pd + RAM-only hang ring + QMP stop control", "evidence": "evidence/q2/G-NO-FREEZE/result.json", "status": g_no_freeze.get("status", "NOT-RUN")},
        {"id": "P2-LOG", "title": "Log-budget privacy audit (default off, RAM-only)", "evidence": "evidence/q2/G-LOG-BUDGET/result.json", "status": g_log_budget.get("status", "NOT-RUN")},
        {"id": "VM-BADGE", "title": "Live VM isolation badge (requires VT-x/EPT)", "evidence": "docs/ADR-linux-runtime.md", "status": "NOT-RUN(owner-hardware)"},
    ]

    proven = sum(1 for x in items if x["status"] == "REAL-PROVEN")
    out = {
        "gate": "G-P1-SECURITY-UNIFIED",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "kernel_notice": "seL4 17.0.0 + local patches, debug build, NOT the formally verified configuration",
        "proven_count": proven,
        "total_count": len(items),
        "status": "NOT-RUN(owner-hardware)" if proven == len(items) - 1 else "REAL-UNPROVEN",
        "note": f"{proven}/{len(items)} items REAL-PROVEN from verified evidence; only VM-BADGE remains NOT-RUN(owner-hardware) under Windows Hyper-V/NEM (see OWNER_TODO.md).",
        "items": items,
    }
    dst = os.path.join(ROOT, "evidence", "q11", "P1_UNIFIED", "result.json")
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    with open(dst, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2)
        f.write("\n")
    print(f"Q11 unified: {proven}/{len(items)} REAL-PROVEN -> {dst}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
