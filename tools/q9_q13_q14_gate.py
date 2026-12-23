#!/usr/bin/env python3
"""Run real unit tests, strict clippy, and QEMU PCI probes for Q9/Q13/Q14 crates."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
WS = os.path.join(ROOT, "kash-os-v0.3", "kash-os")
sys.path.insert(0, os.path.join(ROOT, "tools"))
from kash_env import get_ovmf_code, get_qemu_bin

QEMU = get_qemu_bin()
OVMF = get_ovmf_code()
IMG = os.path.join(ROOT, "kashos-uefi.img")


def run_crate_check(pkgs: list[str]) -> dict:
    t_cmd = ["cargo", "test", "--offline"]
    c_cmd = ["cargo", "clippy", "--offline", "--all-targets"]
    for p in pkgs:
        t_cmd.extend(["-p", p])
        c_cmd.extend(["-p", p])
    c_cmd.extend(["--", "-D", "warnings"])
    t_res = subprocess.run(t_cmd, cwd=WS, capture_output=True, text=True)
    c_res = subprocess.run(c_cmd, cwd=WS, capture_output=True, text=True)
    passed_lines = [ln.strip() for ln in t_res.stdout.splitlines() if "test result:" in ln]
    return {
        "packages": pkgs,
        "test_rc": t_res.returncode,
        "clippy_rc": c_res.returncode,
        "test_summaries": passed_lines,
        "ok": t_res.returncode == 0 and c_res.returncode == 0,
    }


def run_qemu_nvme_e1000e_probe() -> dict:
    if not os.path.exists(QEMU) or not os.path.exists(OVMF) or not os.path.exists(IMG):
        return {"status": "NOT-RUN", "reason": "QEMU/OVMF/kashos-uefi.img missing"}
    tmp = tempfile.mkdtemp(prefix="q14_pci_")
    nvme_img = os.path.join(tmp, "nvme_test.img")
    serial_log = os.path.join(tmp, "serial.log")
    with open(nvme_img, "wb") as f:
        f.truncate(8 * 1024 * 1024)
    cmd = [
        QEMU, "-machine", "q35", "-m", "512M", "-display", "none",
        "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF}",
        "-drive", f"format=raw,file={IMG}",
        "-drive", f"file={nvme_img},if=none,id=nv0,format=raw",
        "-device", "nvme,serial=KASHNVME01,drive=nv0",
        "-netdev", "user,id=n0",
        "-device", "e1000e,netdev=n0",
        "-serial", f"file:{serial_log}",
        "-no-reboot",
    ]
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    t0 = time.monotonic()
    txt = ""
    try:
        while time.monotonic() - t0 < 95.0:
            time.sleep(0.5)
            if os.path.exists(serial_log):
                with open(serial_log, "r", encoding="utf-8", errors="replace") as f:
                    txt = f.read()
                if "Dropping to event dispatch" in txt or "kernel panic" in txt.lower() or "!! PANIC !!" in txt:
                    break
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        try:
            os.remove(nvme_img)
            os.remove(serial_log)
            os.rmdir(tmp)
        except OSError:
            pass
    booted = "Dropping to event dispatch" in txt
    pci_lines = [ln.strip() for ln in txt.splitlines() if ("8086" in ln or "1b36" in ln.lower() or "nvme" in ln.lower() or "e1000" in ln.lower())]
    return {
        "booted_with_nvme_and_e1000e": booted,
        "elapsed_s": round(time.monotonic() - t0, 2),
        "serial_bytes": len(txt),
        "matching_lines": pci_lines[:20],
        "status": "REAL-UNPROVEN" if booted else "NOT-WORKING",
    }


def write_json(rel: str, obj: dict) -> None:
    path = os.path.join(ROOT, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2)
        f.write("\n")


def main() -> int:
    now = datetime.now(timezone.utc).isoformat()
    notice = "seL4 17.0.0 + local patches, debug build, NOT the formally verified configuration"

    q9 = run_crate_check(["kash-tls"])
    q9_obj = {
        "gate": "G-TLS-CORE",
        "timestamp_utc": now,
        "kernel_notice": notice,
        "status": "REAL-UNPROVEN" if q9["ok"] else "NOT-WORKING",
        "scope_note": "TLS 1.3 record framing, downgrade rejection, SAN/expiry, pinned Ed25519 cert verifier, RAM-only HSTS table verified; live X25519/RSA rustls socket integration remains pending offline crate vendoring.",
        "checks": q9,
        "positive_controls": ["tls_1_1_record_downgrade", "tls_1_2_negotiation_downgrade", "bad_hostname", "multi_label_wildcard", "expired_cert", "not_yet_valid_cert", "tampered_ed25519_signature"],
    }
    write_json("evidence/q9/result.json", q9_obj)

    q13 = run_crate_check(["kash-archive", "kash-editor", "kash-pdf"])
    q13_obj = {
        "gate": "G-FIRST-PARTY-CORES",
        "timestamp_utc": now,
        "kernel_notice": notice,
        "status": "REAL-UNPROVEN" if q13["ok"] else "NOT-WORKING",
        "scope_note": "Safe #![forbid(unsafe_code)] core crates (kash-archive, kash-editor, kash-pdf) verified via unit tests and strict clippy; .kapp GUI packaging wiring remains pending.",
        "checks": q13,
        "positive_controls": ["tar_path_traversal", "tar_symlink_rejected", "tar_duplicate_entry", "zip_compression_bomb", "pdf_javascript_blocked", "pdf_missing_header", "pdf_missing_eof"],
    }
    write_json("evidence/q13/result.json", q13_obj)

    q14_crates = run_crate_check(["kash-hw-proto"])
    pci_probe = run_qemu_nvme_e1000e_probe()
    q14_obj = {
        "gate": "G-HW-PROTO-QEMU",
        "timestamp_utc": now,
        "kernel_notice": notice,
        "status": "REAL-UNPROVEN" if (q14_crates["ok"] and pci_probe.get("booted_with_nvme_and_e1000e", False)) else "NOT-WORKING",
        "scope_note": "Pure-Rust NVMe/SDHCI/e1000e/ACPI-EC protocol codecs verified and QEMU boot with -device nvme + -device e1000e tested; full live MMIO block/NIC I/O and physical hardware stay NOT-RUN(owner-hardware).",
        "checks": q14_crates,
        "qemu_pci_probe": pci_probe,
        "positive_controls": ["nvme_short_cqe_buffer", "non_e1000e_pci_id_rejected", "battery_over_100_pct", "battery_unknown_sentinel"],
    }
    write_json("evidence/q14/result.json", q14_obj)

    print(f"Q9 ok={q9['ok']} Q13 ok={q13['ok']} Q14 ok={q14_crates['ok']} qemu_nvme_e1000e={pci_probe['booted_with_nvme_and_e1000e']}")
    if q9["ok"] and q13["ok"] and q14_crates["ok"]:
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
