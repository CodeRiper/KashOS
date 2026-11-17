#!/usr/bin/env python3
"""
tests/install_size.py — Part D6: Disk Footprint & Install Size Acceptance Suite
Measures exact disk and binary sizes of the complete KashOS distribution:
1. Bootable UEFI disk image (kashos-uefi.img) <= 512 MiB.
2. UEFI ESP partition contents (BOOTX64.EFI, kernel.elf, rootserver.elf).
3. Rootserver binary bundle containing all embedded stripped protection domain ELFs.
Outputs report to evidence/d/install_size.txt.
"""

import os
import sys
from datetime import datetime, timezone

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
EVIDENCE_DIR = os.path.join(ROOT_DIR, "evidence", "d")
os.makedirs(EVIDENCE_DIR, exist_ok=True)

UEFI_DISK = os.path.join(ROOT_DIR, "kashos-uefi.img")
BOOTX64 = os.path.join(ROOT_DIR, "esp", "EFI", "BOOT", "BOOTX64.EFI")
KERNEL = os.path.join(ROOT_DIR, "esp", "EFI", "BOOT", "kernel.elf")
ROOTSRV = os.path.join(ROOT_DIR, "esp", "EFI", "BOOT", "rootserver.elf")
REPORT_TXT = os.path.join(EVIDENCE_DIR, "install_size.txt")

MAX_DISK_BYTES = 512 * 1024 * 1024  # 512 MiB budget
MAX_CODE_BYTES = 32 * 1024 * 1024   # 32 MiB budget


def main():
    print("=================================================================")
    print("  KashOS Part D6: Disk Footprint & Install Size Verification")
    print("=================================================================")

    files = [
        ("Bootable UEFI Image", UEFI_DISK),
        ("UEFI Bootloader", BOOTX64),
        ("seL4 Microkernel", KERNEL),
        ("Rootserver Bundle (All PDs)", ROOTSRV),
    ]

    sizes = {}
    for name, path in files:
        if not os.path.exists(path):
            print(f"FAIL: Required binary missing at {path}")
            sys.exit(1)
        sz = os.path.getsize(path)
        sizes[name] = sz
        print(f"  {name}: {sz:,} bytes ({sz / (1024 * 1024):.2f} MiB)")

    uefi_img_size = sizes["Bootable UEFI Image"]
    payload_size = sizes["UEFI Bootloader"] + sizes["seL4 Microkernel"] + sizes["Rootserver Bundle (All PDs)"]

    assertions = [
        ("D6: Complete OS disk image <= 512 MiB budget", uefi_img_size <= MAX_DISK_BYTES),
        ("D6: Runtime code & kernel payload <= 32 MiB budget", payload_size <= MAX_CODE_BYTES),
        ("D6: Bootable disk image size non-zero", uefi_img_size > 0),
        ("D6: Rootserver ELF size valid", sizes["Rootserver Bundle (All PDs)"] > 1_000_000),
    ]

    results = []
    all_ok = True
    for label, cond in assertions:
        if cond:
            results.append(f"PASS: {label}")
            print(f"  [PASS] {label}")
        else:
            results.append(f"FAIL: {label}")
            print(f"  [FAIL] {label}")
            all_ok = False

    iso_ts = datetime.now(timezone.utc).isoformat()
    report_lines = [
        "=================================================================",
        "  KASHOS PART D6: DISK FOOTPRINT & INSTALL SIZE REPORT",
        f"  Generated: {iso_ts}",
        f"  Status: {'PASS' if all_ok else 'FAIL'}",
        "=================================================================",
        "",
        "Distribution Size Accounting:",
        f"  Disk image size:             {uefi_img_size:,} bytes ({uefi_img_size / (1024 * 1024):.2f} MiB)",
        f"  Budget limit:                {MAX_DISK_BYTES:,} bytes (512.00 MiB)",
        f"  Disk Budget utilization:     {(uefi_img_size / MAX_DISK_BYTES) * 100:.2f}%",
        "",
        "Runtime Binary Components:",
        f"  BOOTX64.EFI (UEFI stage):    {sizes['UEFI Bootloader']:,} bytes",
        f"  kernel.elf (seL4 kernel):    {sizes['seL4 Microkernel']:,} bytes",
        f"  rootserver.elf (bundle):     {sizes['Rootserver Bundle (All PDs)']:,} bytes",
        f"  Total executable payload:    {payload_size:,} bytes ({payload_size / (1024 * 1024):.2f} MiB)",
        f"  Payload Budget limit:        {MAX_CODE_BYTES:,} bytes (32.00 MiB)",
        "",
        "Assertions Summary:",
    ]
    report_lines.extend(results)
    report_lines.append("")
    report_lines.append(f"Total assertions: {len(assertions)}")
    report_lines.append(f"Passed: {sum(1 for r in results if r.startswith('PASS'))}")
    report_lines.append(f"Failed: {sum(1 for r in results if r.startswith('FAIL'))}")

    report_text = "\n".join(report_lines) + "\n"
    with open(REPORT_TXT, "w", encoding="utf-8") as f:
        f.write(report_text)

    if not all_ok:
        print("\nPart D6 install size verification failed!")
        sys.exit(1)

    print("\nAll Part D6 install size assertions PASSED!")


if __name__ == "__main__":
    main()
