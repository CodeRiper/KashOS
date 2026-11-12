# Milestone M6 Report: Input & UI Compositor (Honest STUB / SIMULATED Ledger)

**Date:** 2026-11-12  
**Status:** SIMULATED / STUB (Not implemented as a real seL4 PD)

---

## 1. Current State
- `kash-os-v0.3/kash-os/pd/rootserver/src/ui.rs` reads PS/2 controller status port `0x64` (`[ps2] ioport 0x64 status=0x1c`) and prints:
  `[M6] STUB: GOP framebuffer mapping and isolated kash-ui PD input loop not implemented`
- `kash-ui (2)/kash-ui` (`149 passed` in `cargo test`) is a Windows/host-tested software compositor crate; it does NOT run on seL4 with GOP framebuffer mapping or real keyboard/mouse IRQ dispatch.
- Fake drive lists (`VirtIO-Blk`, `Apple MacBook Pro`, `Dell Latitude`, `"Simulated Target Disk"`) in `installer.rs` were removed and replaced with `[UNAVAILABLE]` when no drives are present.
- Previous screendump PNGs in `evidence/m6/` predate the honesty reset and should not be cited as an isolated seL4 `kash-ui` PD.

---

## 2. Raw Serial Output (`tests/qemu_serial.log:187-191`)
```
-----------------------------------------------------------------
  KashOS Milestone M6: Input & UI Compositor (STUB)
-----------------------------------------------------------------
[ps2] ioport 0x64 status=0x1c
[M6] STUB: GOP framebuffer mapping and isolated kash-ui PD input loop not implemented
```

---

## 3. Gaps Required for `REAL`
- Map UEFI GOP framebuffer Device Untyped frames into a dedicated unprivileged `kash-ui` seL4 domain.
- Wire PS/2 IRQ handling and cross-domain IPC input dispatch (`seL4_IRQHandler`) into `kash-ui`.
