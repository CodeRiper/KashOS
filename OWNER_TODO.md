# OWNER_TODO.md — Actions Requiring Physical Hardware or Human Password

Kernel notice: `seL4 17.0.0 + local patches, debug build, NOT the formally verified configuration`.
This file lists only actions that the automated agent cannot complete itself (passwords, physical machines, multi-day soak runs).

## 1. WSL Build Toolchain (unblocks `G-KERNEL-REPRO` kernel builds & Q10 `build=REAL-PROVEN`)
WSL `sudo` requires a password. Run once inside WSL Debian:
```bash
sudo apt update && sudo apt install -y cmake ninja-build lld clang llvm git python3-pip
```
After installing, re-run from Windows PowerShell:
```powershell
wsl -e bash -lc "which cmake ninja ld.lld clang && echo READY"
```

## 2. VirtualBox Manual Scroll Check (backup if COM `IMouse::putMouseEvent` is unavailable)
- Focus the `KashOS-v0.3` VirtualBox window, unlock desktop, place cursor over **Settings**.
- Scroll mouse wheel / two-finger trackpad down and up -> confirm the pane list moves smoothly in both directions.
- Test with `ps2`, `usb`, `usbtablet`, `usbmultitouch`, `usbmtscreenpluspad` modes.

## 3. MacBook Pro Mid-2012 (Real Hardware — `NOT-RUN(owner-hardware)`)
- Note: Intel i5-3210M has no VT-d / TPM / TXT; HDD present.
- Boot KashOS from USB, run `hwprobe` / capture `HWREPORT.TXT`, and test Stage A scroll fallbacks (edge-scroll right 12%, middle-drag, Alt+drag, PageUp/PageDown).
- Send back `HWREPORT.TXT` and any HID descriptor dump before Stage B multitouch tuning.

## 4. Long Soak / Multi-Hour Runs (Q16 — optional if interrupted by session limit)
Commands will be filled in as each Q16 harness is finalized.
