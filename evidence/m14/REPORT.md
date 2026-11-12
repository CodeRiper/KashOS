# Milestone M14 Report: QEMU Matrix Sweep & Hardware Flash Scripts (PARTIAL - QEMU Only)

**Date:** 2026-11-12  
**Status:** PARTIAL (QEMU-only verification after current edits; physical bare-metal hardware NOT tested)

---

## 1. Honest Scope
- Today's verified real-QEMU runs after final M5/M7/M9 code edits:
  - UEFI Q35 / OVMF + e1000 (`tests/boot_smoke.py`): **PASS** (real M0, M1, M2, M7, M9; honest M5 fail when `0xB0` absent; honest M6/M8/M10/M11/M12 stubs).
  - UEFI Q35 / OVMF + 2 IDE disks (`tests/install_boot_test.py`): **PASS** (real ATA PIO GPT+ESP+KashFS write, readback hash match, `qemu-img info` + hexdump, reboot from `target_install.img` alone).
  - UEFI Q35 / OVMF + `-object filter-dump` (`tests/m7_network_test.py`, `tests/mac_change.py`, `tests/killswitch.py`): **PASS**.
  - Legacy SeaBIOS PC `-cpu Nehalem` + e1000 (`tests/boot_bios_smoke.py`): **PASS** (real M0..M4, M7 with `BAR0=0xfebc0000`, M9).
- `tools/make_usb.sh`, `tools/make_usb.ps1`, `HARDWARE_COMPAT.md`, `configs/vmware/`, and `configs/proxmox/` exist in repo, but **physical bare-metal laptop/PC/MacBook/USB boot has NOT been executed**.
- Prior multi-controller matrix logs in `evidence/matrix/` (AHCI, NVMe, VirtIO-Blk, RTL8139) predate the Honesty Reset and tested only kernel/rootserver boot, NOT active rootserver drivers for those controllers (rootserver currently drives IDE ATA PIO and Intel `e1000` only).

---

## 2. Known Gaps
- Bare-metal USB/hardware boot testing on real x86_64 PCs (`HARDWARE_TEST_CHECKLIST.md`).
- AHCI, NVMe, VirtIO-Blk, Realtek 8139, and VirtIO-Net active TX/block I/O drivers in rootserver.
