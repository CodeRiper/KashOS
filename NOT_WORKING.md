# KashOS What Is Not Working & Honest Unsupported Ledger

**Date:** 2026-12-15
**Version:** KashOS v0.3-hardened (`R13-8`)
**Kernel Notice:** `seL4 17.0.0 + local patches, debug build, NOT the formally verified configuration` (`KernelVerificationBuild=OFF`, `KernelIOMMU=OFF` in default image).
**Audit Compliance:** Strictly `REAL-PROVEN` / `REAL-UNPROVEN` / `NOT-RUN` / `NOT-WORKING` / `UNSUPPORTED`. Zero simulations or fabricated claims.

---

## 1. Features Honestly Not Working, Not Run, or Unsupported

| Subsystem / Feature | Status | Date Observed | Exact Observed Reason / Failure |
|---|---|---|---|
| **Sub-`80 MiB` QEMU Desktop & `64 MiB` VirtualBox Boot** | `UNSUPPORTED` (`qemu_64m` = CLI-only; `vbox_64m` = OOM) | 2026-12-14 | `qemu_64m` boots `/dev/tty3` CLI-only (`44096 KiB` total untyped, `29880 KiB` used, `14215 KiB` free) cleanly without GUI; `qemu_80m` & `vbox_96m` reach full Desktop (`vbox_80m` reaches CLI-only; `vbox_64m` fails EFI/seL4 OOM). |
| **USB 1.1 UHCI & OHCI Controllers (`qemu_usb_tablet`, `vbox_usbtablet`)** | `NOT-WORKING` | 2026-12-03 | `usb_pd` implements xHCI and EHCI only; UHCI (`-usb -device usb-tablet`) and OHCI (`--usb-ohci=on --usb-xhci=off`) emit `0` `usb_abs` events (`px_diff=0`, `tel=False` in `evidence/round12_leftovers/result.json`). |
| **USB Mass Storage Write-Back / EHCI MSC Transfer** | `NOT-RUN` / `UNSUPPORTED` | 2026-12-09 | Boot-time default-deny (`NOT-RUN`) and unlocked xHCI Airlock read-only SCSI BOT ingestion (`8192 B`, `2` clean objects, `1` ELF rejected in RAM scratch) are `REAL-PROVEN` (`R13-4`). Writable FAT/exFAT exports back to USB sticks remain `UNSUPPORTED`, and SCSI BOT data transfers over EHCI (`--usb-ehci`) or external physical hubs remain `NOT-RUN`. |
| **Hidden Unimplemented Dock Stubs (`Music`, `Player`, `Messages`)** | `UNSUPPORTED` | 2026-12-07 | Hidden cleanly per `DEC-013` because no audio output driver or cellular/IP messaging transport exists yet. (All 9 exposed Dock apps — `Terminal`, `Files`, `Settings`, `Browser`, `Notes`, `Calculator`, `Photos`, `ActivityMonitor`, `About` — now run as isolated, Ed25519-signed `.kapp` v2 PDs with verified `capgraph.json`; see `reports/R13_3_REPORT.md`.) |
| **Hardware IOMMU / VT-d DMA Isolation on Standard Test VMs** | `UNSUPPORTED` | 2026-11-19 | `[dma] IOMMU absent: software bounce buffers only`. Standard QEMU `q35` and VirtualBox omit DMAR/VT-d unless `build-sel4-iommu/kernel.elf` is booted with `-device intel-iommu`. |
| **Hardware Camera / Microphone / PWM Display Backlight** | `UNSUPPORTED` | 2026-11-19 | `Camera="No device"`, `Mic="No device"`, `Brightness="No hardware backlight control (GOP frame)"`; excluded from measured Security Center score (`CheckSource::ConfigOnly`). |
| **Python 3 / Interactive POSIX Scripts in Native Cells** | `NOT-WORKING` | 2026-12-01 | `python3: not installed (no interpreter cell running)`. Fake `python.rs` deleted; `KashShell` built-ins only (`ps`, `mem`, `caps`, `perms`, etc.); POSIX shell scripting expansion in `R13-5`. |
| **External WireGuard Peer Fetch (Browser)** | `NOT-RUN` | 2026-12-02 | `[network] No peer configured` when no user peer config exists in KashFS (`wg.kashos.test` purged in `FIX-4`). |
| **Debian Linux VM Cell (Nested VT-x)** | `NOT-RUN` | 2026-11-19 | Hardware nested Intel VT-x / AMD SVM unavailable under Windows QEMU TCG test host. |
| **Dynamic glibc Binaries & Linux GUI (`L4–L6`) / Firefox ESR** | `NOT-WORKING` | 2026-12-15 | Dynamic ELF (`ld-linux-x86-64.so.2`), Wayland, DRM KMS, and `>100 MiB` runtime dependencies remain absent/out-of-scope; static musl ELFs (`L1`) + VFS/brk/mmap/futex (`L2`) + freestanding `busybox.elf` multicall (`L3`) execute (`tests/linux_abi_test.py`, `tests/r13_7_hardening_linux_test.py`). |
| **Hardware Memory Tagging (MTE) on `x86_64`** | `UNSUPPORTED` | 2026-12-15 | ARMv8.5-A MTE does not exist on `x86_64`; Settings UI and `HwStatus` honestly report `"Not available"` / `"UNSUPPORTED on x86_64"`, while `pd_rt` enforces unmapped guard pages, pre/post canaries, zero-on-free, and 32-slot quarantine instead. |
| **Bare-Metal Physical Hardware Verification (incl. MacBook Pro mid-2012)** | `NOT-RUN` | 2026-12-15 | All verified runs executed on `QEMU 9.0.0` (OVMF & SeaBIOS) and `Oracle VirtualBox 7.2`. Hybrid GPT+MBR/SeaBIOS, `8087:0024` RMH hub + EHCI/xHCI HID behind hub, and `parse_hwreport.py` / `make_usb` safety controls are verified in VMs, while bare-metal physical runs await user `HWREPORT.TXT` submissions. |

---

## 2. Summary

All unimplemented, unverified, or hardware-absent capabilities are listed verbatim above with exact observed metrics/errors from raw logs and JSON gates.
