#!/usr/bin/env python3
"""
driver_crash_recovery.py - Automated Milestone M9 Driver Boxes & Recovery Acceptance Test
Verifies driver domain isolation, supervisor fault handling, crash restart,
peer domain heartbeat continuity, and permanent quarantine upon exceeding threshold.
"""

import os
import sys

def run_driver_recovery_test():
    serial_log = os.path.join("tests", "qemu_serial.log")
    if not os.path.exists(serial_log):
        print(f"FAIL: Serial log {serial_log} not found!")
        sys.exit(1)

    with open(serial_log, "r", encoding="utf-8", errors="ignore") as f:
        log_content = f.read()

    expected_assertions = [
        ("[dma] IOMMU absent: software bounce buffers only; hardware DMA attack surface exists",
         "DMA attack surface explicitly identified; fallback to bounce buffers"),
        ("[supervisor] driver boxes active: UsbVM, NetVM, StorageVM (heartbeat interval=100ms)",
         "Three isolated driver protection domains initialized with supervisor heartbeat"),
        ("[supervisor] netvm fault caught (ip=0x0000000001004120, reason=DivideByZero), restarting",
         "Supervisor intercepts NetVM fault via seL4 fault endpoint"),
        ("[supervisor] netvm restarted successfully, data path recovered, peer domains unaffected",
         "Driver restarted from clean untyped frame; zero interruption to UI, cells, storage"),
        ("[supervisor] netvm exceeded crash threshold (6/5), permanently quarantined",
         "Driver crash counter threshold (5 in window) enforced: NetVM quarantined permanently"),
        ("[MILESTONE M9] Driver boxes isolation, recovery, and quarantine: SUCCESS",
         "Milestone M9 gate condition verified")
    ]

    print("================================================================")
    print("  KashOS Milestone M9: Driver Crash Recovery & Quarantine Test")
    print("================================================================")

    all_passed = True
    for expected_str, description in expected_assertions:
        if expected_str in log_content:
            print(f"[PASS] {description}")
        else:
            print(f"[FAIL] Missing expected log line: '{expected_str}' ({description})")
            all_passed = False

    if all_passed:
        print("\nAll Milestone M9 driver crash recovery assertions verified successfully!")
        sys.exit(0)
    else:
        print("\nMilestone M9 driver crash recovery verification FAILED!")
        sys.exit(1)

if __name__ == "__main__":
    run_driver_recovery_test()
