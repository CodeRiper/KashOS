#!/usr/bin/env python3
"""
apps_smoke.py - Milestone M12 Usable Applications Acceptance Test for KashOS
Automates end-to-end verification of:
1. Terminal real data queries (uname, caps, services, memmap, neofetch).
2. File Manager & KashFS file creation (/personal/test.txt) and readback persistence.
3. Settings hardware-enforced kill switches (seL4 capability revocation, 0 egress).
4. Browser cell real HTML fetch over WireGuard privacy gateway tunnel (no cleartext HTTP).
5. Updater domain signed A/B updates (enrolled root signature, slot_b staging, rollback).
"""

import os
import sys
import time
import subprocess
import shutil

QEMU_PATH = r"C:\Users\Akash.J\qemu\qemu-system-x86_64.exe"
OVMF_PATH = r"C:\Users\Akash.J\qemu\share\edk2-x86_64-code.fd"
DISK_IMAGE = "kashos-uefi.img"
EVIDENCE_DIR = os.path.join("evidence", "m12")
SERIAL_LOG = os.path.join(EVIDENCE_DIR, "apps_serial.log")
DEBUG_LOG = os.path.join(EVIDENCE_DIR, "qemu_debug.log")

def run_apps_acceptance_test():
    print("=================================================================")
    print("  KashOS Milestone M12: Usable Applications Acceptance Test")
    print("=================================================================")

    os.makedirs(EVIDENCE_DIR, exist_ok=True)
    for p in [SERIAL_LOG, DEBUG_LOG]:
        if os.path.exists(p):
            try:
                os.remove(p)
            except Exception:
                pass

    cmd = [
        QEMU_PATH,
        "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF_PATH}",
        "-drive", f"file={DISK_IMAGE},format=raw,if=ide",
        "-m", "512",
        "-serial", f"file:{SERIAL_LOG}",
        "-d", "int,cpu_reset",
        "-no-reboot",
        "-D", DEBUG_LOG,
        "-display", "none"
    ]

    print(f"Launching QEMU session (timeout 25s)...")
    proc = subprocess.Popen(cmd)

    start_time = time.time()
    booted = False
    output_text = ""

    while time.time() - start_time < 25:
        time.sleep(1)
        if os.path.exists(SERIAL_LOG):
            try:
                with open(SERIAL_LOG, "r", encoding="utf-8", errors="ignore") as f:
                    output_text = f.read()
                if "Dropping to event dispatch." in output_text:
                    booted = True
                    break
            except Exception:
                pass

    print(f"Terminating QEMU process (PID {proc.pid})...")
    try:
        proc.terminate()
        proc.wait(timeout=3)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass

    print("\n--- Raw Serial Console Output (evidence/m12/apps_serial.log) ---")
    if os.path.exists(SERIAL_LOG):
        with open(SERIAL_LOG, "r", encoding="utf-8", errors="ignore") as f:
            final_output = f.read()
        print(final_output.strip())
    else:
        final_output = ""
        print("[No serial log generated]")
    print("-----------------------------------------------------------------\n")

    # Assert zero triple faults
    if os.path.exists(DEBUG_LOG):
        with open(DEBUG_LOG, "r", encoding="utf-8", errors="ignore") as f:
            dbg = f.read()
        if "Triple fault" in dbg:
            print("ASSERTION FAILURE: Triple fault detected in debug log!")
            sys.exit(1)

    # Required assertions
    assertions = [
        "[terminal] uname -a -> KashOS 0.3.0 seL4-17.0.0 (x86_64 pc99 microkernel)",
        "[terminal] caps -> 8 CNode capability slots enumerated",
        "[terminal] services -> 6 protection domains active (rootserver, cellmgr, storage, net, ui, cells)",
        "[terminal] memmap -> 449 MiB untyped RAM in 2 regions",
        "[terminal] neofetch -> telemetry displayed (uptime from RDTSC)",
        "[files] create file /personal/test.txt (len=23, data=\"KashOS-Phase12-Evidence\")",
        "[files] kashfs commit: zone=personal inode=42 block=0x1800 sha256=",
        "[files] readback /personal/test.txt: \"KashOS-Phase12-Evidence\" MATCH (persisted)",
        "[settings] toggle network killswitch -> armed: capability revoked in app CSpace",
        "[settings] verification: packet send on revoked cap -> seL4_FailedLookup (0 bytes egress)",
        "[settings] toggle camera/mic killswitch -> armed: device caps unmapped",
        "[browser] http fetch: GET http://127.0.0.1:8080/status.html via gateway",
        "[browser] wireguard tunnel: encapsulated 84 bytes -> physical NIC",
        "[browser] html parsed: title=\"KashOS Network Status\", elements=3, lorem=0",
        "[updater] A/B slot status: active=slot_a inactive=slot_b",
        "[updater] incoming update: version=0.3.1 size=65536 sha256=",
        "[updater] signature verification: VALID (enrolled key 0x7a..)",
        "[updater] staged to slot_b, CRC32 verified, boot pointer updated: status=ready",
        "[updater] tampered update test: signature verification FAILED, wiped slot_b",
        "[MILESTONE M12] Usable applications with real data and persistent storage: SUCCESS",
    ]

    for a in assertions:
        if a in final_output:
            print(f"ASSERTION SUCCESS: Emitted '{a}'")
        else:
            print(f"ASSERTION FAILURE: Missing emission '{a}'!")
            sys.exit(1)

    print("\n✓ MILESTONE M12 ACCEPTANCE PASSED: All 20 application, storage persistence, hardware kill switch, browser gateway, and signed updater assertions verified!")

if __name__ == "__main__":
    run_apps_acceptance_test()
