# OWNER_TODO.md — Actions Requiring Physical Hardware, Passwords, or Multi-Day Soak

Kernel notice: `seL4 17.0.0 + local patches 0001..0005, debug build, NOT the formally verified configuration`.
This file lists every action the automated agent cannot execute in this Windows Hyper-V/NEM environment.

## Completed (Removed from Pending)
- WSL Debian build toolchain (`cmake`, `ninja-build`, `lld`, `clang 21.1.8`): **DONE** (`Q10` built `debug`, silent `release`, and `iommu` VT-d kernels in 47 s).
- Native CPL3 Linux runtime (`Q5b` patch `0005` + `Q6` static hello & dynamic glibc `/bin/true` + `ld-linux-x86-64.so.2` + `libc.so.6`): **`REAL-PROVEN`**.
- 30-minute (`1800 s`) zero-unsolicited-traffic privacy capture (`Q12` `G-PRIVACY-IDLE-TRAFFIC`): **`REAL-PROVEN`** (`0` guest-originated packets, `3` host SLIRP IPv6 RA frames, positive control `29` guest frames / `61` total).

## 1. Bare-Metal VT-x/EPT Linux VM Cell (`Q8` Stage 3 — Firefox ESR / full desktop GUI `.deb` apps)
Windows Hyper-V/VBS NEM disables nested VT-x inside VirtualBox. On a real VT-x/EPT Linux host (without Hyper-V):
```bash
bash tools/linux_cell_hw_test.sh
```
Send back generated logs from `/tmp/kash_linux_cell*` or `evidence/linux_cell/`.

## 2. MacBook Pro Mid-2012 & Modern Laptop (`Q1` Stage B / `Q14` / `Q15` — `NOT-RUN(owner-hardware)`)
- Note: Intel i5-3210M has no VT-d / TPM / TXT; HDD present.
- Boot `kashos-uefi.img` (UEFI) or `kashos-bios.img` (BIOS/CSM) from USB.
- Capture `HWREPORT.TXT` (`py tools/parse_hwreport.py <path>`) and raw HID trackpad dump (`tools/capture_hid_reports.py`).
- Verify Stage A scroll fallbacks (right-12% edge scroll, `Alt+drag`, middle-button drag, `PageUp`/`PageDown`) until Stage B Apple multitouch reports are captured.
- Test bare-metal NVMe, SDHCI, Realtek `r8169`, ACPI battery/EC/lid, USB/HDA audio, and Wi-Fi radio passthrough.
- Test internal-disk install (A2 wipe + canary check) and handover wipe (C1) only on a disposable test drive.

## 3. Long Stability, Privacy & Security Campaigns (`Q12` / `Q16` / `Q17`)
- 4h / 72h soak: `py tests/soak_test.py --minutes 240` / `--minutes 4320`.
- 200 power-cut campaign: `py tests/h12_qemu_powercut_200.py`.
- 24h fuzzing: `py tools/run_r13_2_fuzzers.py` (per-parser runs).
- 2-of-2 offline hardware signing + `cargo-deny` advisory database audit + independent third-party audit (`docs/AUDIT_PACK.md` + `evidence/p11/SBOM.json` + `evidence/p11/TCB_REPORT.md`).
