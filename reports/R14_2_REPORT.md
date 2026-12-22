# KashOS Round 14 — Milestone R14-2 Report (Restored Original UI in Isolated PDs)

> **Kernel & Assurance Notice:** `seL4 17.0.0 + local patches, debug build, NOT the formally verified configuration`. Status: **research-grade, unaudited**.

## Summary

Replaced the thin R13-3 app rewrites (`apps_pd/src/bin/*.rs`) on the Dock with the full original `kash-ui-core` `App` implementations running inside isolated per-app Protection Domains (`kash-os-v0.3/kash-os/pd/app_host/`). Shared all 5 embedded fonts (`2,820,620 B`) in a single root-owned read-only `KFNT` slab at `0x3C00_0000` (`rootserver/src/fonts_slab.rs`), shrinking `ui_pd.stripped` from `4,068,960 B` to `1,250,936 B`.

Visual fixes applied and re-verified live in QEMU:
- Raised `Calculator` window height `470 -> 504` so the bottom row (`0`, `.`, `=`) renders unclipped (`overlap 330x470 diff=0.0000%`).
- Added `force_dark_bg: bool` to `draw_caption` in `desktop.rs` so `Terminal` and `Calculator` display crisp white `– □ ✕` caption glyphs.
- Replaced hardcoded `"128 GB available"` in `apps/files.rs` with live `cx.sys.backend.with(|b| b.storage())` reporting (`zone-isolated` when absent).
- Removed legacy `b"[terminal-app badge=10] dlist IPC: 0 fb caps"` strings and banned palette hex constants from `cell_pd/src/main.rs:704-727`.

## Gate Table

| Gate | Requirement | Status | Command | Positive Control | Evidence |
|---|---|---|---|---|---|
| `G-UI-FREEZE` | 33 Settings panes + SHA-256, 9 Dock icons, pixel diff <= 2.0% vs `ui_baseline/`, 0 banned palette hits | `REAL-PROVEN` | `py tests\g_ui_freeze_test.py` | 32 Settings panes -> FAIL; 8 Dock icons -> FAIL | `evidence/r14/G-UI-FREEZE/result.json` (`max diff=0.0000%`, `banned_hits=0`) |
| `CLICK-EVERY-DOCK-APP` | Click all 9 Dock icons live in QEMU, verify PD launch, pixel diff, close, RAM zeroize | `REAL-PROVEN` | `py -u tests\click_every_dock_app_test.py` | Unclicked pair diff=0 | `evidence/apps/click_dock_result.json` (`9/9`, all `wipe_nz=0`) |
| `DD-16` | Hostile probes 1..9 + live `capgraph.json` + ABI/media fuzzers with restored `app_host` apps | `REAL-PROVEN` | `py -u tests\hostile_apps\run_all.py` | Injected forbidden cap edge -> `FAIL`; fuzzer `--inject-bug` -> non-zero exit | `evidence/apps/hostile_result.json` (`c1..c9=true`, `ui_p50=0.4ms`, `ui_p95=0.7ms`, `wipe_nz=0`) |
| `DD-17` | Low-RAM 64/80/96 MiB QEMU boot check | `REAL-UNPROVEN` | `py -u tests\r13_6_mem_smooth_test.py` | `-m 64M` caught 8.46 MiB `AllocatePool` panic; fixed via page-streaming in `kash-os-uefi/src/loader.rs`, pending re-run | `kash-os-uefi/src/loader.rs` |

## Per-App Release `.kapp` Bundle Sizes (Stripped ELF / Signed `.kapp`)

| App | Stripped ELF (B) | Signed `.kapp` (B) | Declared Quota |
|---|---:|---:|---|
| `terminal_app` | 365,504 | 365,972 | 8,192 KiB |
| `files_app` | 327,264 | 327,732 | 8,192 KiB |
| `settings_app` | 773,904 | 774,353 | 8,192 KiB |
| `browser_app` | 456,208 | 456,673 | 8,192 KiB |
| `notes_app` | 145,184 | 145,636 | 8,192 KiB |
| `calculator_app` | 135,448 | 135,888 | 8,192 KiB |
| `photos_app` | 349,920 | 350,399 | 8,192 KiB |
| `monitor_app` | 173,488 | 173,936 | 8,192 KiB |
| `about_app` | 209,808 | 210,254 | 8,192 KiB |
| `hostile_app` | 3,976 | 4,423 | 4,096 KiB |

Total 9 release `.kapp` bundles: `2,940,843 B`.

## Screenshots
- `evidence/apps/dock_Settings_open.png` (33-pane sidebar + Appearance Liquid Glass)
- `evidence/apps/dock_Terminal_open.png` (crisp light caption icons, no bottom debug footer)
- `evidence/apps/dock_Files_open.png` (`5 items · zone-isolated`)
- `evidence/apps/dock_Calculator_open.png` (unclipped `0 . =` row + light caption icons)
- `evidence/apps/dock_ActivityMonitor_open.png` (live `IpcBackend` stats)
- `ui_baseline/settings_pane_00.png` .. `settings_pane_32.png` (all 33 baseline panes)

## What I Still Cannot Prove
- Real bare-metal MacBook / x86-64 hardware behavior (USB hubs, GPU modes, trackpad).
- Independent cryptographic or seL4 local-patch audit.
- Formally verified seL4 configuration (this is a debug build with local patches).
- Manual VirtualBox owner checklist (not yet executed by owner).
