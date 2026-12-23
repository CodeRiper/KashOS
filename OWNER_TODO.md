# OWNER_TODO.md — Actions Requiring Physical Hardware, Passwords, or Multi-Day Soak

Kernel notice: `seL4 17.0.0 + local patches, debug build, NOT the formally verified configuration`.
This file lists every action the automated agent cannot execute in this Windows Hyper-V/NEM environment.

## 1. WSL Build Toolchain (unblocks `Q10` / `G-KERNEL-REPRO` kernel builds)
WSL `sudo` requires a password. Run once inside WSL Debian:
```bash
sudo apt update && sudo apt install -y cmake ninja-build lld clang llvm git python3-pip
```
Verify from Windows PowerShell:
```powershell
wsl -e bash -lc "which cmake ninja ld.lld clang && echo READY"
```
Then run:
```powershell
py tools/kernel_repro_gate.py
```

## 2. Bare-Metal VT-x/EPT Linux VM Cell (`Q6` / `Q8` Stage 3 — Firefox ESR / dynamic glibc)
Windows Hyper-V/VBS NEM disables nested VT-x inside VirtualBox. On a real VT-x/EPT Linux host (without Hyper-V):
```bash
bash tools/linux_cell_hw_test.sh
```
Send back generated logs from `/tmp/kash_linux_cell*` or `evidence/linux_cell/`.

## 3. MacBook Pro Mid-2012 & Modern Laptop (`Q1` Stage B / `Q14` / `Q15` — `NOT-RUN(owner-hardware)`)
- Note: Intel i5-3210M has no VT-d / TPM / TXT; HDD present.
- Boot `kashos-uefi.img` (UEFI) or `kashos-bios.img` (BIOS/CSM) from USB.
- Capture `HWREPORT.TXT` (`py tools/parse_hwreport.py <path>`) and raw HID trackpad dump (`tools/capture_hid_reports.py`).
- Verify Stage A scroll fallbacks (right-12% edge scroll, `Alt+drag`, middle-button drag, `PageUp`/`PageDown`) until Stage B Apple multitouch reports are captured.
- Test internal-disk install (A2 wipe + canary check) and handover wipe (C1) only on a disposable test drive.

## 4. Long Stability & Security Campaigns (`Q12` / `Q16`)
- 30-minute zero-unsolicited-traffic packet capture: capture QEMU NIC `-object filter-dump` for 1800 s on idle desktop.
- 4h / 72h soak: `py tests/soak_test.py` (extended duration).
- 200 power-cut campaign: `py tests/h12_qemu_powercut_200.py`.
- 24h fuzzing: `py tools/run_r13_2_fuzzers.py` (per-parser runs).
- Independent third-party audit: share `docs/AUDIT_PACK.md` + `evidence/p11/SBOM.json` + `evidence/p11/TCB_REPORT.md`.
