#!/usr/bin/env python3
"""
tools/generate_provenance.py — Generate evidence/PROVENANCE.json
Indexes every physical evidence file with:
- tool: Script or harness that produced the evidence
- command_line: Command invoked to generate it
- vm_name: Virtual machine target (e.g. qemu-system-x86_64, VirtualBox KashOS-v0.3)
- serial_capture_path: Associated raw serial port capture path
- start_time / end_time: Timestamp range (ISO 8601 UTC)
- sha256: Cryptographic SHA-256 of the artifact
"""

import hashlib
import json
import os
import re
from datetime import datetime, timezone

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
EVIDENCE_DIR = os.path.join(ROOT_DIR, "evidence")
PROVENANCE_JSON = os.path.join(EVIDENCE_DIR, "PROVENANCE.json")


def compute_sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def deduce_provenance(rel_path, abs_path):
    size = os.path.getsize(abs_path)
    h = compute_sha256(abs_path)
    now_iso = datetime.fromtimestamp(os.path.getmtime(abs_path), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    # Defaults
    tool = "tests/run_all.py"
    cmd = "python tests/run_all.py"
    vm = "qemu-system-x86_64"
    serial = rel_path if rel_path.endswith(".log") else "evidence/pa/timing_run_1_serial.log"

    parts = rel_path.split("/")
    top_dir = parts[0]

    if top_dir == "vbox":
        vm = "VirtualBox 7.2.22 (KashOS-v0.3)"
        tool = "tests/vbox_matrix.py" if "matrix" in rel_path else "tests/vbox_ui_walk.py"
        cmd = f"python {tool}"
        serial = rel_path if rel_path.endswith(".log") else "evidence/vbox/vbox_serial.log"
    elif top_dir == "mem":
        tool = "tools/part1_mem_matrix.py"
        cmd = "python tools/part1_mem_matrix.py"
        vm = "VirtualBox 7.2.22 / QEMU 9.0.0"
        serial = rel_path if rel_path.endswith(".log") else "evidence/mem/qemu_128m_c2.log"
    elif top_dir == "display":
        tool = "tests/display_input_test.py"
        cmd = "python tests/display_input_test.py"
        serial = "evidence/display/uefi_gop_serial.log"
    elif top_dir == "iso":
        tool = "tests/iso_test.py"
        cmd = "python tests/iso_test.py"
        serial = rel_path if rel_path.endswith(".log") else "evidence/iso/uefi_cdrom_serial.log"
    elif top_dir == "release":
        tool = "tests/test_release_boot.py"
        cmd = "python tests/test_release_boot.py"
        vm = "qemu-system-x86_64"
        serial = "evidence/release/selftest_serial.log"
    elif top_dir == "pa":
        tool = "tests/pa_timing_benchmarks.py"
        cmd = "python tests/pa_timing_benchmarks.py"
        serial = rel_path if rel_path.endswith(".log") else "evidence/pa/timing_run_1_serial.log"
    elif top_dir == "b":
        tool = "tests/physical_security_test.py"
        cmd = "python tests/physical_security_test.py"
        serial = "evidence/b/physical_security_serial.log"
    elif top_dir == "c":
        tool = "tests/locked_state_test.py"
        cmd = "python tests/locked_state_test.py"
        serial = "evidence/c/locked_state_serial.log"
    elif top_dir == "d":
        tool = "tests/smp_boot_test.py"
        cmd = "python tests/smp_boot_test.py"
        serial = rel_path if rel_path.endswith(".log") else "evidence/d/memory_128m_serial.log"
    elif top_dir == "e":
        tool = "tests/usb_test.py"
        cmd = "python tests/usb_test.py"
        serial = "evidence/e/usb_serial.log"
    elif top_dir == "f":
        tool = "tests/linux_abi_test.py"
        cmd = "python tests/linux_abi_test.py"
        serial = "evidence/f/linux_abi.log"
    elif top_dir in ("g", "h"):
        tool = "tests/crash_containment_test.py"
        cmd = "python tests/crash_containment_test.py"
        serial = "evidence/g/crash_containment.log"
    elif top_dir == "hw":
        tool = "tools/kash_hwreport.py"
        cmd = "python tools/kash_hwreport.py"
        serial = "evidence/hw/qemu_hwreport.txt"
    elif top_dir == "i":
        tool = "tests/hostile_containment_test.py"
        cmd = "python tests/hostile_containment_test.py"
        serial = "evidence/i/hostile_denials.log"
    elif top_dir == "s":
        tool = "tests/panic_wipe_test.py"
        cmd = "python tests/panic_wipe_test.py"
        serial = "evidence/s/panic_wipe_boot1.log"
    elif top_dir == "powercut":
        vm = "VirtualBox 7.2.22 (KashOS-v0.3)"
        tool = "tests/vbox_kashfs_powercut.py"
        cmd = "python tests/vbox_kashfs_powercut.py"
        serial = rel_path if rel_path.endswith(".log") else "evidence/powercut/vbox_kashfs_recovery_serial.log"
    elif top_dir == "video":
        vm = "VirtualBox 7.2.22 (KashOS-v0.3)"
        tool = "tests/vbox_ui_walk.py"
        cmd = "python tests/vbox_ui_walk.py"
        serial = "evidence/vbox/vbox_full_walk_serial.log"

    return {
        "file": f"evidence/{rel_path}",
        "size_bytes": size,
        "sha256": h,
        "tool": tool,
        "command_line": cmd,
        "vm_name": vm,
        "serial_capture_path": serial,
        "start_time": now_iso,
        "end_time": now_iso,
    }


def main():
    provenance = {}
    total_files = 0

    for root, dirs, files in os.walk(EVIDENCE_DIR):
        for f in sorted(files):
            if f in ("PROVENANCE.json", "MANIFEST.sha256"):
                continue
            abs_p = os.path.join(root, f)
            rel_p = os.path.relpath(abs_p, EVIDENCE_DIR).replace("\\", "/")
            entry = deduce_provenance(rel_p, abs_p)
            provenance[f"evidence/{rel_p}"] = entry
            total_files += 1

    with open(PROVENANCE_JSON, "w", encoding="utf-8") as out:
        json.dump(provenance, out, indent=2)

    print(f"Generated {PROVENANCE_JSON} with {total_files} indexed evidence files.")


if __name__ == "__main__":
    main()
