# KashOS Performance & Low-RAM Reference (`R15-4` / `R15-5`)

**Kernel notice:** `seL4 17.0.0 + local patches, debug build, NOT the formally verified configuration`

## Measured Highlights (from current `evidence/`)
- **USB HID UART flood fix (`usb_pd`):** capped `[usb] HID interrupt IN packet` log output from `363,515 B` flood down to `8` lines total per controller.
- **Compositor responsiveness (`ui_pd`):** added `sel4_yield()` in `is_animating()` branch so caption glow and window animations never starve `app_host` PDs.
- **Input ring overflow safety (`kash-app-abi`):** wrapping `u32` full-ring check coalesces `INPUT_KIND_MOVE` and preserves `DOWN`/`UP`/`KEY`/`WHEEL` with `INPUT_KIND_RESYNC` fallback on non-MOVE saturation.
- **QEMU boot timings (`evidence/r14/session/result.json`):**
  - `uefi_64m`: `4.88s` (`NOT-WORKING` — clean refusal; 8.48 MiB embedded rootserver + OVMF exceeds 64 MiB)
  - `uefi_80m`: `9.06s` (`REAL-UNPROVEN` — `1/8` low-RAM mode)
  - `uefi_128m`: `11.48s` (`REAL-UNPROVEN` — `2/8` low-RAM mode)
  - `uefi_512m`: `23.58s` (`REAL-PROVEN` — `8/8` checks)
  - `uefi_1024m`: `20.22s` (`REAL-PROVEN` — `8/8` checks)
  - `seabios_256m`: `13.92s` (`REAL-UNPROVEN` — `6/8`, no GOP framebuffer in BIOS mode)
- **Rootserver size (`build_rust_rootserver.py`):** selftest `8,489,192 B` / release `7,899,368 B` (includes embedded `.kapp` bundles: `3,184,275 B` selftest / `2,954,859 B` release). Moving `.kapp` bundles out of the rootserver ELF onto the boot volume / KashFS is the required step to restore `64 MiB` CLI boot (`R15-5`).
- **Low-hardware tiers:** see `docs/IA32_EVAL.md` (`IA-32` 32-bit-only CPUs are `UNSUPPORTED`).
