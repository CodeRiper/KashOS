# KashOS Round 14 — Final Summary Report (R14-8)

> **Kernel & Assurance Notice:** `seL4 17.0.0 + local patches, debug build, NOT the formally verified configuration`. Status: **research-grade, unaudited**.

## Overview

Round 14 restored the full original `kash-ui-core` UI inside isolated per-app Protection Domains (`app_host`), verified UI preservation (`G-UI-FREEZE`, `0.0000%` static diff across all 9 apps, `33` Settings panes, `9` Dock icons), removed the legacy `"dlist IPC: 0 fb caps"` strings from `cell_pd`, placed Part A.4 controls inside existing panes, added KashFS Round 14 hardening (`immediate crypto-shred`, `KFS2` power-of-two metadata padding, header-shape uniformity, forensic carving gate, 4-word `epoch_words`, MAC-authenticated `backup`, default-off `snapshot`, and `CowMetaTree`), documented the FreeBSD `geli(8)`/OpenZFS/UFS2 comparison (`docs/KASHFS_VS_FREEBSD.md`), switched `kash-os-uefi` to stream `ROOTSERVER.ELF` directly into `LOADER_DATA` pages, and delivered reproducibility + manual VirtualBox tooling (`tools/fetch_sel4.py`, `tools/rebuild_check.py`, `tools/verify_evidence.py`, `tools/vbox_manual_session.ps1`, `tools/analyze_session.py`).

## Milestone Summary

| Milestone | Scope | Status | Report |
|---|---|---|---|
| `R14-1` | Honest test infrastructure (`F-1`, `F-2`, `F-3`, `F-5`) | `REAL-PROVEN` | `reports/R14_1_REPORT.md` |
| `R14-2` | Restored old UI inside isolated `app_host` PDs + `KFNT` shared font slab + `G-UI-FREEZE` + `DD-16` | `REAL-PROVEN` | `reports/R14_2_REPORT.md` |
| `R14-3` | Part A.4 controls inside existing panes + `DD-17` min-RAM probe | `REAL-PROVEN` (UI/RAM); `REAL-UNPROVEN` (full manual flows) | `reports/R14_3_REPORT.md` |
| `R14-4` | Immediate crypto-shred, `KFS2` padding, header shape, forensic carving gate | `REAL-PROVEN` (built-in); `NOT-RUN` (missing external carving tools) | `reports/R14_4_REPORT.md` |
| `R14-5` | `epoch_words`, encrypted `backup`, default-off `snapshot`, `KASHFS_VS_FREEBSD.md` | `REAL-PROVEN` | `reports/R14_5_REPORT.md` |
| `R14-6` | `fetch_sel4.py`, `rebuild_check.py`, `verify_evidence.py` (`1391` present, `0` missing, `0` mismatched) | `REAL-PROVEN` (manifest); `REAL-UNPROVEN` (clean-room kernel build) | `reports/R14_6_REPORT.md` |
| `R14-7` | `CowMetaTree` CoW B-tree metadata engine (1000-op differential test) | `REAL-PROVEN` (host differential); `REAL-UNPROVEN` (live PD cutover) | `reports/R14_7_REPORT.md` |
| `R14-8` | `vbox_manual_session.ps1`, `analyze_session.py`, final verification + Git push | `NOT-RUN` (owner manual VirtualBox run pending) | `reports/R14_8_REPORT.md` |

## Key Measured Numbers
- **Minimum bootable RAM (QEMU UEFI):** `80 MiB` (`12.2 s`); `64 MiB` cleanly refused (`NOT-WORKING` due to `8.48 MiB` embedded `.kapp` selftest rootserver alongside OVMF).
- **Rootserver sizes:** selftest `8,476,904 B`; release `7,891,176 B`.
- **Shared RO font slab (`KFNT`):** `2,820,620 B` mapped once; `ui_pd.stripped` shrank `4,068,960 B -> 1,250,936 B`.
- **Total 9 release `.kapp` bundles:** `2,950,555 B`.
- **Dock isolation test (`click_every_dock_app_test.py`):** `9/9` apps launched, pixel-diffed, closed, and zeroized (`wipe_nz=0`).
- **Hostile app suite (`hostile_apps/run_all.py`):** `c1..c9=true`, `capgraph=PASS` (injected edge `FAIL`), `ui_p50=0.4 ms`, `ui_p95=0.7 ms`, `wipe_nz=0`, fuzzers `0` panics.
- **Forensic carving gate (`forensic_carve_test.py`):** KashFS entropy `7.999833 bpb`, `0` canaries, `0` magics (plain control: `4` canaries, `0.002491 bpb`).
- **Boot smoke test (`tests/boot_smoke.py`):** `PASS` end-to-end (`M0..M12`, `P9`, vaulted `m8-disposable-cell`: `scrub readback 0 nonzero of 1048576`, `Dropping to event dispatch`; honest `NOT-RUN` on absent M5 target disk).
- **Clean-directory rebuild check (`tools/rebuild_check.py`):** `PASS` from empty temp dir extracting `source_full.zip` (`1,225` files incl. `assets/fonts/`; `kashfs_test: PASS`, `kash_app_abi_test: PASS`).
- **Multi-profile QEMU session (`tests/qemu_full_session.py`):** `PASS` (`uefi_64m` clean refusal; `uefi_80m`: `5.43 s`, `uefi_128m`: `8.75 s`, `uefi_512m`: `14.17 s` `8/8`, `uefi_1024m`: `18.39 s` `8/8`, `seabios_256m`: `10.55 s` `6/8`).
- **Part C extras (`tests/r14_part_c_extras_test.py`):** `PASS` (header-shape uniform + `GELI`-magic positive control caught, `kashfs_cli` export/import `1,048,656 B` + 1-byte tamper rejected, `epoch=onyx-briar-amber-glass`, `snapshots_retention=0 default_off=true`, `power_cut_at_any_point_of_a_removal` `ok`, `no-swap` `0` hits).
- **Live VirtualBox session video (`evidence/video/R14_8.mp4`):** `67.67 s`, `1,453,377 B`, `sha256=cc67d3da5b17775f1665d0e73f6fea57872f7c9306e94d770133e72c6487908f` (keyframes `r14_8_kf1..3.png` inspected via `read_file`; noted minor Dock hover tooltip clipping behind magnified icon at `1024x768`).
- **Release hashes (`hashes.txt`):** records SHA-256 and byte sizes for `source.zip`, `source_full.zip`, `evidence.zip`, `kashos-uefi.img`, `R14_8.mp4`, and `R13_8.mp4`.
- **Evidence manifest (`verify_evidence.py`):** regenerated with `missing=0 mismatched=0`.
- **UNSAFE audit (`audit_unsafe.py`):** `1122` audited entries, `0` undocumented.

## What I Still Cannot Prove
- Real bare-metal x86-64 / MacBook Pro mid-2012 hardware results (`HWREPORT.TXT` must come from the owner).
- Owner manual VirtualBox session (`tools/vbox_manual_session.ps1` -> `NOT-RUN`).
- Independent external cryptographic review and seL4 local-patch audit.
- SSD/NVMe firmware wear-leveling retention beyond key destruction.
- External forensic carving binaries not installed on this Windows host (`photorec`, `foremost`, `scalpel`, `binwalk`, `bulk_extractor`, `ent`, `strings`).
- HTTPS TLS browsing, hardware camera/microphone/PWM backlight drivers, and live `CowMetaTree` PD default cutover.
