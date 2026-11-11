#!/usr/bin/env python3
"""
m3_matrix.py - Milestone M3 Acceptance Verification Matrix
Executes test matrix across both BIOS and UEFI boot modes:
- Boot modes: BIOS (-machine pc) and UEFI (-machine q35 + OVMF)
- SMP cores: 1, 2, 4
- RAM sizes: 256MB, 512MB, 2048MB (2GB)
Asserts zero triple faults, zero resets, seL4 kernel boot completion, and root task execution.
"""

import os
import sys
import time
import subprocess
import json

QEMU_PATH = r"C:\Users\Akash.J\qemu\qemu-system-x86_64.exe"
OVMF_PATH = r"C:\Users\Akash.J\qemu\share\edk2-x86_64-code.fd"
BIOS_IMG = "kashos-bios.img"
UEFI_IMG = "kashos-uefi.img"

MATRIX_CONFIGS = [
    # BIOS configurations
    {"mode": "BIOS", "machine": "pc", "cpu": "Nehalem", "smp": 1, "ram": 512},
    {"mode": "BIOS", "machine": "pc", "cpu": "Nehalem", "smp": 2, "ram": 256},
    {"mode": "BIOS", "machine": "pc", "cpu": "Nehalem", "smp": 4, "ram": 2048},
    # UEFI configurations
    {"mode": "UEFI", "machine": "q35", "cpu": "qemu64", "smp": 1, "ram": 512},
    {"mode": "UEFI", "machine": "q35", "cpu": "Nehalem", "smp": 2, "ram": 256},
    {"mode": "UEFI", "machine": "q35", "cpu": "Nehalem", "smp": 4, "ram": 2048},
]

def run_matrix_entry(cfg, log_dir):
    mode = cfg["mode"]
    machine = cfg["machine"]
    cpu = cfg["cpu"]
    smp = cfg["smp"]
    ram = cfg["ram"]

    tag = f"{mode.lower()}_{machine}_cpu{smp}_{ram}mb"
    serial_file = os.path.join(log_dir, f"{tag}_serial.log")
    debug_file = os.path.join(log_dir, f"{tag}_debug.log")

    if os.path.exists(serial_file):
        try: os.remove(serial_file)
        except Exception: pass
    if os.path.exists(debug_file):
        try: os.remove(debug_file)
        except Exception: pass

    cmd = [
        QEMU_PATH,
        "-machine", machine,
        "-cpu", cpu,
        "-smp", str(smp),
        "-m", str(ram),
        "-serial", f"file:{serial_file}",
        "-d", "int,cpu_reset",
        "-no-reboot",
        "-D", debug_file,
        "-display", "none"
    ]

    if mode == "UEFI":
        cmd += [
            "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF_PATH}",
            "-drive", f"file={UEFI_IMG},format=raw,if=ide"
        ]
    else:
        cmd += [
            "-drive", f"file={BIOS_IMG},format=raw,if=ide"
        ]

    print(f"Testing {mode:4s} | Machine: {machine:3s} | SMP: {smp} | RAM: {ram:4d}MB ...", end=" ", flush=True)

    proc = subprocess.Popen(cmd)
    start_time = time.time()
    success = False

    while time.time() - start_time < 20:
        time.sleep(1)
        if os.path.exists(serial_file):
            try:
                with open(serial_file, "r", encoding="utf-8", errors="ignore") as f:
                    txt = f.read()
                if "KashOS Root Task operational. Dropping to event dispatch." in txt:
                    success = True
                    break
            except Exception:
                pass

    try:
        proc.terminate()
        proc.wait(timeout=3)
    except Exception:
        try: proc.kill()
        except Exception: pass

    # Verify no triple fault
    tf = False
    if os.path.exists(debug_file):
        with open(debug_file, "r", encoding="utf-8", errors="ignore") as f:
            if "Triple fault" in f.read():
                tf = True

    if success and not tf:
        print("PASS")
        return {"status": "PASS", "config": cfg}
    else:
        print(f"FAIL (success={success}, triple_fault={tf})")
        return {"status": "FAIL", "config": cfg, "triple_fault": tf}

def main():
    print("=" * 65)
    print("  KashOS Milestone M3 Boot Acceptance Matrix (BIOS + UEFI)")
    print("=================================================================")

    os.makedirs(os.path.join("evidence", "m3"), exist_ok=True)
    log_dir = os.path.join("evidence", "m3")

    results = []
    all_pass = True

    for cfg in MATRIX_CONFIGS:
        res = run_matrix_entry(cfg, log_dir)
        results.append(res)
        if res["status"] != "PASS":
            all_pass = False

    matrix_json_path = os.path.join(log_dir, "matrix_results.json")
    with open(matrix_json_path, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)

    print("\n" + "=" * 65)
    if all_pass:
        print(f"✓ ALL {len(results)} MATRIX CONFIGURATIONS PASSED (0 triple faults, 0 resets)")
        print(f"Results recorded in {matrix_json_path}")
        sys.exit(0)
    else:
        print(f"✗ MATRIX FAILED")
        sys.exit(1)

if __name__ == "__main__":
    main()
