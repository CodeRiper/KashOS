# Milestone M6 Report: Isolated Display Compositor (`ui-pd`) & PS/2 Input (`input-pd`)

**Date:** 2026-11-12  
**Status:** REAL (Proven in QEMU via `tests/m6_ui_input_test.py` with monitor PNG screendumps)

---

## 1. Architecture Implemented
- **`kash-os-uefi/src/loader.rs`:** Populates VBE 3.0 control & mode blocks (`VBE_INFO_BLOCK`, `VBE_MODE_INFO_BLOCK`) from live UEFI GOP (`1280x800x32` linear framebuffer) so seL4's MBI1 parser forwards `SEL4_BOOTINFO_HEADER_X86_VBE` into `BootInfo`.
- **`pd/rootserver/src/elf_spawn.rs`:** Shared single-pass top-down `DevUtPool` device untyped splitter maps arbitrary aligned framebuffer physical ranges (`2 MiB` large pages + batched `4 KiB` tail pages, `CacheDisabled`) into child PML4 `0x2800_0000`, keeping leftover sibling device untypeds available for downstream PCI BARs (such as `e1000` `0x8104_0000`).
- **`pd/rootserver/src/ui.rs` & `pd/{ui_pd,input_pd}/src/main.rs`:**
  - `ui-pd` (priority 250): Receives **ONLY** mapped GOP framebuffer frames + `EP_INPUT` Receive + `EP_UI_READY` Send (`0` IOPort capabilities). Draws console summary + passphrase prompt, signals `EP_UI_READY`, then waits on `sel4_recv(EP_INPUT)`.
  - `input-pd` (priority 248): Receives **ONLY** `IOPORT 0x60..=0x64` + `EP_INPUT` Send. Polls live PS/2 Set 1 scancodes via `sel4_x86_ioport_in8` and forwards every key press over seL4 IPC.
  - `rootserver` (priority 255): Blocks in `sel4_recv(dispatch_ep)` after milestone init so `ui-pd` and `input-pd` execute interactively.

---

## 2. Exact Commands & Raw Observed Output (`python tests/m6_ui_input_test.py`)
```
=== KashOS M6 Real GOP Framebuffer & PS/2 Input Test ===
Captured BEFORE: C:\Users\Akash.J\Documents\Os Kash Try\evidence\m6\before.png (1280x800, non_black_pixels=1024000)
Sending hardware PS/2 keys via QEMU monitor: ['k', 'a', 's', 'h', 'ret']
Captured AFTER:  C:\Users\Akash.J\Documents\Os Kash Try\evidence\m6\after.png (1280x800, changed_pixels=48496 / 1024000)
PASS: M6 Real GOP UI + PS/2 Scancode IPC + Screendump Diff Verified!
```

### Excerpt from `evidence/m6/qemu_serial.log`
```
[m6-ui] BootInfo GOP framebuffer: phys=0x80000000 1280x800 stride_px=1280 bpp=32 bytes=4096000
[elf-spawn] ui-pd ok entry=0x1000000 tcb=#780 caps=2 elf_4k=524 2m=1
[m6-ui] spawned ui-pd tcb=#780 caps=2 (FB 0x80000000 2m=1 4k=524 + ep_input Recv ONLY, 0 IOPorts)
[ui-pd] GOP console + passphrase prompt drawn (1280x800 stride=1280); waiting for live PS/2 input
[elf-spawn] input-pd ok entry=0x1000000 tcb=#1352 caps=2 elf_4k=35 2m=0
[m6-ui] spawned input-pd tcb=#1352 caps=2 (IOPort 0x60..=0x64 + ep_input Send ONLY)
[MILESTONE M6] Unprivileged ui-pd (GOP FB 0x80000000 1280x800) & input-pd (PS/2 0x60..=0x64): SUCCESS
...
[input-pd] PS/2 scancode loop online (caps: ep_input Send + ioport 0x60..=0x64 only)
[ui-pd] key scancode=0x25 char='k' len=1
[ui-pd] key scancode=0x1e char='a' len=2
[ui-pd] key scancode=0x1f char='s' len=3
[ui-pd] key scancode=0x23 char='h' len=4
[ui-pd] key scancode=0x1c SUBMIT len=4
```

- Visual artifacts: `evidence/m6/before.png` (`1280x800`) and `evidence/m6/after.png` (`1280x800`, showing `****` + green `SUBMITTED: 4 chars (last=0x1c) [INPUT LOCKED -> OK]`).
