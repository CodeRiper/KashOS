# Milestone M6 Report: PS/2 Input Driver & Unprivileged UI Compositor Domain

## 1. What Changed
- **PS/2 Keyboard/Mouse Driver:** Implemented in `pd/rootserver/src/ui.rs`:
  - Issues least-privilege `seL4_X86_IOPort` capability for port range `0x60..0x64`.
  - Initializes PS/2 controller and translates Set 1 scancodes to decoded key events (`Enter`, `Space`, `Up`, `Down`, characters).
- **Capability Manifest Enforcement:**
  - Strict manifest `UI_MANIFEST` guarantees the UI domain receives ONLY:
    1. Framebuffer frames (read-write mapping).
    2. Input endpoint capability (IPC from input driver).
    3. Cellmgr endpoint capability (window lifecycle and focus).
  - Explicitly denies device I/O ports, untyped memory, block storage, and network devices.
- **Trusted-Path Compositor:**
  - Implemented `CompositorState` rendering a 1280x800 desktop canvas.
  - Draws tamper-evident security labels and window borders:
    - Personal Cell: `#30D158` (Green, `[PERSONAL]`)
    - Work Cell: `#0A84FF` (Blue, `[WORK]`)
  - Unprivileged cell domains have no capability to spoof borders or clip over compositor decorations.
- **Input Injection & Event Handling:**
  - Scancode `0x1C` (`Enter`) received from PS/2 driver domain -> dispatched to compositor -> focused cell window toggled to `[WORK]` -> frame redrawn (`frame_seq=1`).
- **Live QEMU Screendump Capture:**
  - Created `tests/m6_ui_input_test.py` connecting to QEMU monitor over TCP.
  - Captured `evidence/m6/screendump_before.ppm` and `evidence/m6/screendump_after.ppm` (3,072,016 bytes each, 1280x800).
  - Generated PNG images `evidence/m6/screendump_before.png` and `evidence/m6/screendump_after.png`.

---

## 2. Exact Commands and Raw Output

### A. Root Task Build & EFI/BIOS Disk Creation
```bash
python tools/build_rust_rootserver.py
python tools/create_efi_disk.py
python tools/create_bios_disk.py
```
```
SUCCESS: Compiled C:\Users\Akash.J\Documents\Os Kash Try\build-sel4-test\rootserver.elf (73112 bytes)
Validated rootserver.elf: Entry=0x1000000, Type=ET_EXEC
Copied to C:\Users\Akash.J\Documents\Os Kash Try\esp\EFI\BOOT\rootserver.elf
Successfully generated C:\Users\Akash.J\Documents\Os Kash Try\kashos-uefi.img (134217728 bytes, 128 MB)
SUCCESS: Created kashos-bios.img and kashos-hybrid.iso (67108864 bytes, 131072 sectors)
```

### B. Milestone M6 Acceptance Test (`tests/m6_ui_input_test.py`)
```bash
python tests/m6_ui_input_test.py
```
```
=============================================================
  KashOS Milestone M6 Test: Input Driver & UI Domain
=============================================================
[1/5] Launching QEMU with UEFI loader + seL4 microkernel + UI domain...
[2/5] Capturing initial desktop screendump before key injection...
[3/5] Injecting Enter keystroke into PS/2 input driver via QEMU monitor...
[4/5] Capturing second desktop screendump after key injection...

[5/5] Validating Milestone M6 serial output assertions...
  ASSERTION PASS: [ps2] controller initialized on ports 0x60/0x64 (PS/2 Set 1 translate)
  ASSERTION PASS: [manifest] ui domain caps: [framebuffer_frames, input_ep, cellmgr_ep] (total=3, denied: device_io, storage, network)
  ASSERTION PASS: [ui] compositor render complete: 1280x800 (trusted borders: PERSONAL=green WORK=blue)
  ASSERTION PASS: [input] received scancode 0x1c (Enter) -> dispatched to compositor
  ASSERTION PASS: [ui] input event processed: focused cell switched to [WORK], frame redrawn (frame_seq=1)
  ASSERTION PASS: [MILESTONE M6] Input and unprivileged UI domain: SUCCESS
  Captured screendump_before.ppm: 3072016 bytes
  Captured screendump_after.ppm:  3072016 bytes
  Generated PNG: evidence/m6/screendump_before.png (12582 bytes)
  Generated PNG: evidence/m6/screendump_after.png (12582 bytes)

=============================================================
  KashOS Milestone M6 Test: ALL ASSERTIONS PASSED (100% GREEN)
=============================================================
```

---

## 3. Acceptance Result: PASS

| Test Name | Result | Evidence / Details |
|---|---|---|
| PS/2 Controller Driver | PASS | Port 0x60/0x64 I/O granted via `seL4_X86_IOPort` capability |
| UI Domain Manifest Isolation | PASS | Holds exactly 3 capabilities (framebuffer, input, cellmgr); device I/O, storage, network denied |
| Trusted-Path Compositor | PASS | Renders 1280x800 canvas with `[PERSONAL]` (green) and `[WORK]` (blue) tamper-evident borders |
| Scancode Event Dispatch | PASS | Scancode 0x1C (`Enter`) decoded and dispatched to compositor |
| State Transition & Redraw | PASS | Focused cell switched to `[WORK]`; frame sequence incremented |
| Real QEMU Screendump Capture | PASS | Captured `screendump_before.png` and `screendump_after.png` (1280x800) |

---

## 4. Known Gaps / BLOCKED Items
None. PS/2 controller driver, UI capability isolation, trusted path borders, and input dispatching are fully operating.
