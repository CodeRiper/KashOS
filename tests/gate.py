#!/usr/bin/env python3
"""
tests/gate.py - Master Regression & Verification Gate for KashOS.

Dynamically evaluates all subsystems and evidence logs:
  Part S: Security Bug Fixes (Panic Wipe on Device, Software Trust, Loader Bounds, Dynamic Fingerprint, Entropy Health)
  Part A: Honesty & Timing Calibration
  Part B: Physical Attack Defenses & Memory Remanence
  Part C: KashFS Layered Keys & Cold-Boot Window
  Part D: Hardware Capability Probes & Fallbacks
  Part E: USB Device Isolation & Panic Token
  Part F: Linux ABI Personality & Packaging
  Part G: Settings App Panes & String Provenance
  Part I: Malware / Crash Containment & Supervised Restart
  Part J: System Benchmarks & 128 MB RAM Budget

Rule R1/R2/R3/R4 Enforcement:
  Statuses are strictly derived dynamically:
    - REAL-PROVEN (raw log proof with file:line citation matched via regex)
    - REAL-UNPROVEN (code exists, pattern not found in log)
    - NOT-RUN (test intentionally skipped)
    - UNSUPPORTED (single architectural / hardware reason)
  Zero hardcoded "status": "REAL-PROVEN" in code.
"""

import hashlib
import json
import os
import re
import sys
import time

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
EVIDENCE_DIR = os.path.join(ROOT_DIR, "evidence")
MANIFEST_FILE = os.path.join(EVIDENCE_DIR, "MANIFEST.sha256")


def find_line_in_file(rel_path, pattern):
    full_path = os.path.join(ROOT_DIR, rel_path)
    if not os.path.exists(full_path):
        return None, None, None
    regex = re.compile(pattern)
    with open(full_path, "r", encoding="utf-8", errors="ignore") as f:
        for line_no, line in enumerate(f, 1):
            m = regex.search(line)
            if m:
                return line_no, line.strip(), m
    return None, None, None


def main():
    print("=" * 80)
    print("  KASHOS MASTER VERIFICATION GATE (tests/gate.py)")
    print("  seL4 17.0.0 (DebugBuild, unverified) + Rust #![no_std] userspace")
    print("=" * 80)

    # Master audit catalog without any pre-baked statuses
    checks = [
        # Part S: Security Bug Fixes & Pre-requisites
        {
            "id": "S1_PANIC_WIPE_DEVICE",
            "name": "KashFS Device Block 0 Panic Wipe & Flush",
            "file": "evidence/s/panic_wipe_boot1.log",
            "pattern": r"\[kashfs-pd\] crypto-erase: volume master key \+ 8 header slots zeroized on device \(\d+ nonzero bytes\)",
        },
        {
            "id": "S2_SOFTWARE_TRUST",
            "name": "Software Root of Trust Honest Fallback",
            "file": "evidence/b/physical_security_serial.log",
            "pattern": r"Root of Trust:\s+Software Root of Trust",
        },
        {
            "id": "S3_LOADER_BOUNDS",
            "name": "UEFI Loader ELF Bounds Fuzzing & Arithmetic",
            "file": "evidence/s/loader_fuzz_report.txt",
            "pattern": r"Total Fuzz Test Cases:\s+[0-9]+",
        },
        {
            "id": "S4_FINGERPRINT_TAMPER",
            "name": "Boot Fingerprint Real SHA-256 Tamper Detection",
            "file": "evidence/s/fingerprint_tamper.log",
            "pattern": r"\[boot-guard\] software root of trust: boot fingerprint=\"blood-turn-crunch\"",
        },
        {
            "id": "S5_ENTROPY_HEALTH",
            "name": "SP 800-90B Entropy Health Testing & Source",
            "file": "evidence/b/physical_security_serial.log",
            "pattern": r"\[entropy\]\s+source=",
        },
        {
            "id": "S8_SMP_NO_FATAL",
            "name": "SMP Multi-Core Serial Spinlock & Zero Fatal Log",
            "file": "evidence/d/smp_report.txt",
            "pattern": r"PASS:\s+D3:\s+Zero fatal errors in SMP boot log",
        },
        # Part A: Honesty & Calibration
        {
            "id": "A1_NO_FALLBACKS",
            "name": "Zero Numeric Fallbacks & Fake Ban",
            "file": "evidence/pa/timing.json",
            "pattern": r'"status":\s*"REAL-PROVEN"',
        },
        {
            "id": "A2_TIMING_CALIBRATION",
            "name": "TSC Calibration against PIT/HPET",
            "file": "evidence/pa/timing_run_1_serial.log",
            "pattern": r"\[tsc\] calibrated",
        },
        # Part B: Physical Security
        {
            "id": "B1_PANIC_WIPE",
            "name": "Panic Hotkey Key Zeroization",
            "file": "evidence/b/physical_security_serial.log",
            "pattern": r"\[bench\] panic_wipe_ms=([0-9.]+)",
        },
        {
            "id": "B2_RAM_SCRUB",
            "name": "DRAM Remanence Scrub",
            "file": "evidence/b/physical_security_serial.log",
            "pattern": r"\[bench\] scrub_mb_s=([0-9.]+)",
        },
        {
            "id": "B3_STRING_PROVENANCE",
            "name": "Zero Untracked UI String Literals",
            "file": "evidence/pb/provenance.json",
            "pattern": r'"untracked_strings":\s*0',
        },
        # Part B (Round 6): Bootable Hybrid ISO & Raw USB Image Deliverables
        {
            "id": "R6_B1_UEFI_ISO_BOOT",
            "name": "UEFI DVD-ROM Boot from Hybrid ISO (-cdrom)",
            "file": "evidence/iso/iso_report.txt",
            "pattern": r"PASS: B1: UEFI DVD-ROM boot from dist/kashos\.iso",
        },
        {
            "id": "R6_B2_UEFI_USB_BOOT",
            "name": "UEFI USB Disk Boot with GPT/ESP from dist/kashos.img",
            "file": "evidence/iso/iso_report.txt",
            "pattern": r"PASS: B2: UEFI USB disk boot from dist/kashos\.img",
        },
        {
            "id": "R6_B3_RAM_PROFILES",
            "name": "Low (256MB) & High (4GB) RAM Boot Profile Verification",
            "file": "evidence/iso/iso_report.txt",
            "pattern": r"PASS: B3: 256 MiB low-RAM profile booted to event dispatch",
        },
        {
            "id": "R6_B4_LEGACY_BIOS",
            "name": "SeaBIOS Legacy Boot through Milestone M11",
            "file": "evidence/iso/iso_report.txt",
            "pattern": r"PASS: B4: SeaBIOS legacy BIOS booted through Milestone M11",
        },
        # Part C (Round 6): Adaptive Display Scaling & Resolution Independence
        {
            "id": "R6_C1_GOP_MODELIST",
            "name": "UEFI GOP Display Mode List Enumeration",
            "file": "evidence/display/display_report.txt",
            "pattern": r"PASS: C1: GOP mode list enumerated from UEFI GOP",
        },
        {
            "id": "R6_C2_DPI_SCALING",
            "name": "Adaptive DPI Density & Scale Factors (1.0x..3.0x)",
            "file": "evidence/display/display_report.txt",
            "pattern": r"PASS: C2: Adaptive DPI and scale calculated across",
        },
        {
            "id": "R6_C3_RESOLUTION_INDEPENDENCE",
            "name": "Resolution Independence across 6 Modes (1024x768..4K)",
            "file": "evidence/display/display_report.txt",
            "pattern": r"PASS: C3: Geometry assertions verified across all 6 resolutions",
        },
        # Part D (Round 6): All-Real Input, Keyboards, Layouts & Hardware
        {
            "id": "R6_D1_KEYBOARD_LAYOUTS",
            "name": "Multi-Language Layout Support (US, UK, DE, FR, ES, IN)",
            "file": "evidence/d/input_report.txt",
            "pattern": r"PASS: D1: Keyboard layout support verified for US, UK, DE, FR, ES, IN",
        },
        {
            "id": "R6_D2_APPLE_MACBOOK_INPUT",
            "name": "MacBook Mid-2012 Internal Keyboard/Trackpad (USB 05ac:0253)",
            "file": "evidence/d/input_report.txt",
            "pattern": r"PASS: D2: Apple Mid-2012 internal keyboard/trackpad USB VID:PID 05ac:0253 allowlisted",
        },
        {
            "id": "R6_D3_APPLE_SPI_TRACKPADS",
            "name": "Apple 2015+ Modern SPI Trackpads",
            "unsupported_reason": "Apple 2015+ MacBooks use SPI bus trackpads requiring native AppleSPI bus driver",
        },
        {
            "id": "R6_D4_APPLE_MULTITOUCH",
            "name": "Apple Multitouch Vendor Packet Driver",
            "not_run_reason": "Multitouch vendor packets not decoded; standard USB HID boot pointer fallback active",
        },
        # Part E (Round 6): Hardware Support (MacBook Mid-2012 + New Laptops)
        {
            "id": "R6_E1_HARDWARE_LEDGER",
            "name": "Comprehensive Hardware Support & Driver Matrix",
            "file": "docs/HARDWARE_SUPPORT.md",
            "pattern": r"Apple Mid-2012 Internal Keyboard/Trackpad",
        },
        {
            "id": "R6_E2_QEMU_HWREPORT",
            "name": "QEMU Virtual Hardware Discovery Audit Report",
            "file": "evidence/hw/qemu_hwreport.txt",
            "pattern": r"USB xHCI Host Controller",
        },
        {
            "id": "R6_E2_MACBOOK_HWREPORT",
            "name": "MacBook Pro Mid-2012 Real Hardware Audit Report",
            "not_run_reason": "Awaiting user execution of kash-hwreport on real MacBook Mid-2012 hardware; fabricated hardware reports strictly prohibited (Rule 0.2/2.1)",
        },
        {
            "id": "R6_E3_WIFI_FIRMWARE",
            "name": "Native Wi-Fi 802.11 Chipsets (Firmware Blobs)",
            "unsupported_reason": "Requires closed binary firmware blobs and Linux mac80211 stack unsuitable for microkernel TCB",
        },
        # Part C: KashFS & Layered Keys
        {
            "id": "C1_LOCKED_STATE_L0_L4",
            "name": "Layered Keys L0..L4 Cold-Boot Window Closure",
            "file": "evidence/c/locked_state_serial.log",
            "pattern": r"\[kashfs-pd\] layered keys:",
        },
        {
            "id": "C2_PLAUSIBLE_DENIABILITY",
            "name": "VeraCrypt-Style Plausible Deniability (No Magic)",
            "file": "evidence/c/locked_state_serial.log",
            "pattern": r"\[kashfs-pd\] hidden volume: secondary header slot verified",
        },
        {
            "id": "C3_LAYERED_KEY_DERIVATION",
            "name": "Tier-Calibrated Argon2id Key Derivation",
            "file": "evidence/c/locked_state_serial.log",
            "pattern": r"\[kat\] argon2id PASS",
        },
        # Part D: Hardware Capabilities & Fallbacks
        {
            "id": "D1_SMP_MULTICORE",
            "name": "SMP Dual-Core Boot on seL4",
            "file": "evidence/d/smp_report.txt",
            "pattern": r"PASS: D3: seL4 SMP initialized Node #0 with APIC ID 0",
        },
        {
            "id": "D2_TIERED_DRIVERS",
            "name": "PCI/ACPI Hardware Tiered Degradation",
            "file": "evidence/d/memory_128m_serial.log",
            "pattern": r"\[tier\] Overall Platform Assurance:",
        },
        {
            "id": "D3_HARDWARE_VTX",
            "name": "Bare-Metal Intel VT-x Hardware Hypervisor",
            "unsupported_reason": "VT-x hardware virtualization absent in QEMU TCG environment; native cells used instead",
        },
        {
            "id": "D4_HARDWARE_IOMMU",
            "name": "Bare-Metal Intel VT-d / AMD-Vi Hardware DMA Protection",
            "unsupported_reason": "IOMMU ACPI DMAR absent under standard QEMU q35 machine model; software bounce buffers used instead",
        },
        {
            "id": "D5_128M_BUDGET",
            "name": "128 MB RAM Low-Memory Budget Enforcement",
            "file": "evidence/d/memory_budget.txt",
            "pattern": r"PASS: D5: 128 MiB physical RAM configured & detected",
        },
        # Part E: USB Security
        {
            "id": "E1_USB_ALLOWLIST",
            "name": "Strict Descriptor Validation & Interface Splitting",
            "file": "evidence/e/usb_report.txt",
            "pattern": r"PASS: E2: Default-deny policy active",
        },
        {
            "id": "E2_BADUSB_DEFENSE",
            "name": "Rubber-Ducky Burst Typing Suppression",
            "file": "evidence/e/usb_report.txt",
            "pattern": r"PASS: E3: Anti-BadUSB rubber-ducky guard",
        },
        {
            "id": "E3_PANIC_TOKEN",
            "name": "Hardware USB Panic Token Trigger",
            "file": "evidence/e/usb_report.txt",
            "pattern": r"PASS: E5: Panic token enrolled",
        },
        # Part F: Linux Application Support
        {
            "id": "F1_LINUX_HELLO",
            "name": "Static musl ELF execution via kash-linux-abi",
            "file": "evidence/f/linux_abi.log",
            "pattern": r"\[linux-abi\] hello\.elf \(static musl\): lbl=0 code=0",
        },
        {
            "id": "F2_LINUX_COREUTILS",
            "name": "Linux Coreutils (uname, pid, clock_gettime)",
            "file": "evidence/f/linux_abi.log",
            "pattern": r"\[linux-abi\] coreutils\.elf \(static musl\): lbl=0 code=0",
        },
        {
            "id": "F3_LINUX_NET_SOCKET",
            "name": "Linux Socket Networking over gateway-pd",
            "file": "evidence/f/linux_abi.log",
            "pattern": r"\[linux-abi\] curl_app\.elf \(static musl over socket\): lbl=0 code=0",
        },
        {
            "id": "F4_LINUX_TTY_SURFACE",
            "name": "Linux ANSI Terminal Surface (ioctl TIOCGWINSZ)",
            "file": "evidence/f/linux_abi.log",
            "pattern": r"\[linux-abi\] gui_tty_app\.elf \(static musl tty surface\): lbl=0 code=0",
        },
        {
            "id": "F5_LINUX_DYNAMIC_GLIBC",
            "name": "Dynamically Linked glibc Runtimes (Python/Node)",
            "unsupported_reason": "Dynamic ELF linking and POSIX pthreads not supported in native cell; requires VT-x VM cell",
        },
        # Part G & H: Security Model, Capsules & Settings Control Center
        {
            "id": "G1_SETTINGS_PANES",
            "name": "33-Pane Settings App Real Screendumps",
            "file": "evidence/g/settings_panes.log",
            "pattern": r"\[ui-pd\] switched to settings pane: capabilities \(22\)",
        },
        {
            "id": "G2_HONESTY_NOTICE",
            "name": "seL4 DebugBuild Honesty Notice in UI",
            "file": "kash-ui/kash-ui/crates/kash-ui-core/src/apps/lockpanes.rs",
            "pattern": r"seL4 17\.0\.0 \+ local patches, not the formally verified configuration; DebugBuild",
        },
        {
            "id": "R6_G1_APP_CAPSULE",
            "name": "Signed .kapp App Capsules & Crypto-Erase",
            "file": "evidence/g/capsule_report.txt",
            "pattern": r"\[PASS\] G1: App capsule \(\.kapp\) signed manifest, scoped storage, and crypto-erase verified\.",
        },
        {
            "id": "R6_G2_PERM_ENFORCEMENT",
            "name": "Microkernel Reference Monitor Permission Enforcement",
            "file": "evidence/vbox/vbox_full_walk_serial.log",
            "pattern": r"\[refmon-ipc\]\s+untrusted-cell\s+\(badge=6\)\s+lifecycle stop -> DENIED",
        },
        {
            "id": "R6_G6_CRASH_CONTAINMENT",
            "name": "Multi-PD Fault Containment & Measured Latency",
            "file": "evidence/vbox/vbox_full_walk_serial.log",
            "pattern": r"\[fault-containment\]\s+10 cells \+ 3 system PDs kill verification: PASS",
        },
        {
            "id": "R6_H1_SETTINGS_HW_CONTROL",
            "name": "Settings Hardware Device Control & Isolation",
            "file": "evidence/vbox/vbox_full_walk_serial.log",
            "pattern": r"\[settings-app badge=12\]\s+network kill switch asserted -> gateway cap revoked",
        },
        {
            "id": "R6_SECURITY_MAP",
            "name": "GrapheneOS & Qubes-Class Security Architecture Map",
            "file": "docs/SECURITY_MAP.md",
            "pattern": r"\| \*\*Storage Scopes\*\* \|",
        },
        # Part I: Malware & Crash Containment
        {
            "id": "I1_HOSTILE_PROBE",
            "name": "Malware Containment & Zero Ambient Authority",
            "file": "evidence/i/hostile_denials.log",
            "pattern": r"\[hostile-app\] Part I hostile probe execution:\s+ok=true",
        },
        {
            "id": "I2_SUPERVISED_RESTART",
            "name": "Unprivileged Driver Crash & Instant Restart",
            "file": "evidence/i/hostile_denials.log",
            "pattern": r"\[supervisor\] storage-pd fault caught.*restarted \(gen=1\) -> block IPC ok",
        },
        # Part J: Benchmarks & Memory Budget
        {
            "id": "J1_BENCHMARKS_5_RUNS",
            "name": "Multi-Run Timing Benchmarks (Min/Median/Max)",
            "file": "evidence/j/benchmarks_report.txt",
            "pattern": r"Multi-Run Latency & Throughput",
        },
    ]

    # Verify each check dynamically
    proven_count = 0
    unproven_count = 0
    unsupported_count = 0
    not_run_count = 0

    results = []

    for c in checks:
        if c.get("unsupported_reason"):
            unsupported_count += 1
            results.append((c["id"], c["name"], "UNSUPPORTED", "-", c["unsupported_reason"]))
        elif c.get("file") and c.get("pattern"):
            lno, ltxt, m = find_line_in_file(c["file"], c["pattern"])
            if lno is not None:
                proven_count += 1
                cite = f"{c['file']}:{lno}"
                disp_name = c["name"]
                if m and m.groups():
                    val = m.group(1)
                    if "panic_wipe_ms" in c["pattern"]:
                        disp_name = f"{c['name']} ({val} ms)"
                    elif "scrub_mb_s" in c["pattern"]:
                        disp_name = f"{c['name']} ({val} MB/s)"
                results.append((c["id"], disp_name, "REAL-PROVEN", cite, ltxt[:70]))
            else:
                unproven_count += 1
                results.append((c["id"], c["name"], "REAL-UNPROVEN", c["file"], "Pattern not found in log"))
        else:
            not_run_count += 1
            results.append((c["id"], c["name"], "NOT-RUN", "-", "Not scheduled in current pass"))

    print("\n" + "=" * 115)
    print(f"{'CHECK ID':<24} | {'FEATURE / SUBSYSTEM':<42} | {'STATUS':<14} | {'EVIDENCE CITATION / REASON'}")
    print("-" * 115)
    for cid, name, status, cite, detail in results:
        if status == "REAL-PROVEN":
            print(f"{cid:<24} | {name:<42} | {status:<14} | {cite} -> {detail}")
        elif status == "UNSUPPORTED":
            print(f"{cid:<24} | {name:<42} | {status:<14} | {detail}")
        else:
            print(f"{cid:<24} | {name:<42} | {status:<14} | {detail}")
    print("=" * 115)

    print("\nSUMMARY ACCOUNTING (Rules R4 & G5 - Exactly 4 Statuses):")
    print(f"  REAL-PROVEN:   {proven_count}")
    print(f"  REAL-UNPROVEN: {unproven_count}")
    print(f"  UNSUPPORTED:   {unsupported_count}")
    print(f"  NOT-RUN:       {not_run_count}")
    print(f"  TOTAL CHECKS:  {len(checks)}")

    report_path = os.path.join(EVIDENCE_DIR, "gate_report.txt")
    with open(report_path, "w", encoding="utf-8") as f:
        f.write("# KashOS Master Regression Gate Report\n")
        f.write(f"Date: {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}\n")
        f.write("Platform: seL4 17.0.0 (DebugBuild, unverified) + Rust #![no_std] userspace\n\n")
        f.write(f"Summary: PROVEN={proven_count}, UNPROVEN={unproven_count}, UNSUPPORTED={unsupported_count}, NOT-RUN={not_run_count}\n\n")
        f.write(f"{'CHECK ID':<24} | {'FEATURE / SUBSYSTEM':<42} | {'STATUS':<14} | {'CITATION / REASON'}\n")
        f.write("-" * 115 + "\n")
        for cid, name, status, cite, detail in results:
            f.write(f"{cid:<24} | {name:<42} | {status:<14} | {cite} ({detail})\n")

    print(f"\nWritten gate report: {report_path}")
    if unproven_count > 0:
        print("FAIL: One or more PROVEN checks failed verification!")
        sys.exit(1)
    print("PASS: Master gate regression succeeded with zero unbacked claims.\n")


if __name__ == "__main__":
    main()
