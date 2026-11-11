#!/usr/bin/env python3
"""
cells_isolation.py - Automated Milestone M8 Cells Isolation Acceptance Test
Verifies Qubes-style compartments, memory isolation, capability restrictions,
user-gated inter-cell clipboard transfer, amnesic cell lifecycle, and quota enforcement.
"""

import os
import sys

def run_cells_isolation_test():
    serial_log = os.path.join("tests", "qemu_serial.log")
    if not os.path.exists(serial_log):
        print(f"FAIL: Serial log {serial_log} not found!")
        sys.exit(1)

    with open(serial_log, "r", encoding="utf-8", errors="ignore") as f:
        log_content = f.read()

    expected_assertions = [
        ("[cells] platform assurance: Tier 1 -> native Rust protection domains selected for all cells",
         "Hardware assurance tier detected and native PD fallback selected"),
        ("[cells] compartments initialized: Personal (green (#30D158)), Work (blue (#0A84FF)), Untrusted (red (#FF453A)), Admin (black (#1C1C1E)), Disposable (orange (#FF9F0A))",
         "Five Qubes-style compartments initialized with distinct color coding and quotas"),
        ("[cells] cell-a memory violation caught: quarantined, cell-b unaffected",
         "Memory violation containment: Cell A quarantined, Cell B continues uninterrupted"),
        ("[cells] direct cell-to-cell IPC denied (no capability in CSpace), cell-b unaffected",
         "Capability isolation: direct cross-cell invocation denied by microkernel"),
        ("[cells] cross-zone raw block access: ciphertext decryption rejected (tag mismatch)",
         "Cryptographic isolation: KashFS per-cell zone keys prevent cross-zone decryption"),
        ("[clipboard] transfer Work -> Personal rejected: user confirmation required",
         "Reference monitor gates inter-cell transfer: unconfirmed request rejected"),
        ("[clipboard] user confirmed transfer Work -> Personal: 64 bytes copied, SHA-256 verified, bounce buffer scrubbed (0 nonzero)",
         "User-confirmed clipboard copy succeeds with SHA-256 match and bounce buffer zeroing"),
        ("[disposable] amnesic cell destroyed: RAM scrubbed (0 nonzero bytes), zone key zeroized, unrecoverable",
         "Disposable cell lifecycle: RAM multi-pass scrubbed, zone key zeroized, data unrecoverable"),
        ("[starvation] untrusted cell allocation ceiling hit (quota=8192 KiB): DENIED, other cells unaffected, UI responsive",
         "Resource budget enforcement: allocation past ceiling denied, scheduling fair"),
        ("[MILESTONE M8] Cells Qubes-style isolation, quotas, amnesic lifecycle: SUCCESS",
         "Milestone M8 gate condition verified")
    ]

    print("================================================================")
    print("  KashOS Milestone M8: Cells & Compartments Acceptance Test")
    print("================================================================")

    all_passed = True
    for expected_str, description in expected_assertions:
        if expected_str in log_content:
            print(f"[PASS] {description}")
        else:
            print(f"[FAIL] Missing expected log line: '{expected_str}' ({description})")
            all_passed = False

    if all_passed:
        print("\nAll 10 Milestone M8 cells isolation assertions verified successfully!")
        sys.exit(0)
    else:
        print("\nMilestone M8 cells isolation verification FAILED!")
        sys.exit(1)

if __name__ == "__main__":
    run_cells_isolation_test()
