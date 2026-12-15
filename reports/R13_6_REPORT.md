# KashOS Round 13 Milestone `R13-6` Report (Part 8 Memory Target & 600-Frame Smoothness)

- **Baseline:** `seL4 17.0.0 + local patches, debug build, NOT the formally verified configuration`.
- **Date:** 2026-12-14
- **Status Summary:** `R13-6` verified (`REAL-PROVEN` across host meminfo tests, QEMU TCG `64–1024 MiB` & VirtualBox `80–1024 MiB` RAM sweeps, 7,200-frame live VM smoothness benchmarks, 6 GOP scaling captures, and positive control).

---

## 1. What Changed

1. **Resolution-Aware UI Heap & Low-RAM Stability (`pd_rt/src/proto.rs`, `rootserver/src/ui.rs`, `ui_pd/src/main.rs`, `desktop.rs`):**
   - Added `ui_heap_pages_for(ram_mib, fb_w, fb_h)` and `ui_heap_bytes_for(ram_mib, fb_w, fb_h)` in `pd_rt/src/proto.rs` (`88 MiB` for `1920x1080`, `144 MiB` for `2560x1600` when `>= 384 MiB`), eliminating the `8.29 MB` allocation OOM on high-resolution GOP boots while preserving the low-RAM `<= 1280x800` memory footprint.
   - Guarded `MemProfile::Low` (`1x1` low-RAM wallpaper buffer) in `desktop.rs::can_dock_only` and `cards_cache` bbox capture against out-of-bounds reads, unlocking `-m 80` QEMU TCG Desktop reliably alongside `-m 64` `/dev/tty3` CLI-only mode.
2. **Smoothness & Zero-Division Compositor Fast-Paths (`gfx.rs`, `comp.rs`, `icons.rs`, `dock.rs`, `lock.rs`, `desktop.rs`, `ui_pd/src/main.rs`):**
   - Replaced `/ 255` integer division in `ShadowStamp::apply`/`apply_stretched` with shift-add SWAR blending and precomputed `row_span` bounds.
   - Pre-checked `safe_in` bounds in `blit_scaled_fast`, quantized `IconCache::level_for` to `{32, 64}` (removing `64x64`/`96x96` raster rebuilds mid-magnification), added `blit_icon_fast`, cached `pill_strip_glass` pre-shadow, skipped redundant tooltip stamp/`stroke_rrect`/`pbg` hashing during `Dock::busy()`, added `ws_osd_cache` + `drag_bg` border-strip restoration, and implemented `MACRO_PX = 64` + `CHUNK_PX = 16` single-pass `dirty_blit` with `p_sl == s_sl` fast row skipping.

---

## 2. Measured RAM & Smoothness Results

### 2.1 Memory Matrix (`evidence/mem/SUMMARY.md`)
- **QEMU TCG Minimum Reaching Desktop:** `80 MiB` (`total=60416 KiB`, `used=29880 KiB`, `free=30535 KiB`, `bs_reclaim=44124 KiB`, `2M Fails=0`)
- **QEMU TCG Minimum Reaching `/dev/tty3` CLI:** `64 MiB` (`total=44096 KiB`, `used=29880 KiB`, `free=14215 KiB`, `bs_reclaim=44112 KiB`, `2M Fails=0`)
- **VirtualBox 7.2 Minimum Reaching Desktop:** `96 MiB` (`total=62656 KiB`, `used=29880 KiB`, `free=32775 KiB`, `2M Fails=0`); `80 MiB` reaches `/dev/tty3` CLI; `64 MiB` fails OOM (`NO`).
- **Regression Check:** `vbox_512m_c2` and `vbox_1024m_c1` both reach Desktop cleanly (`2M Fails=0`, `First Error=None`).

### 2.2 600-Frame Compositor Benchmarks (`evidence/ui/frametimes.csv`, `n=600` each)

| Operation | QEMU TCG `p50` (ms) | QEMU TCG `p95` (ms) | Limit | VirtualBox `p50` (ms) | VirtualBox `p95` (ms) | Limit | Status |
|---|---:|---:|---:|---:|---:|---:|---|
| `window_open` | `0.013` | `0.014` | `<= 33.0` | `0.001` | `0.002` | `<= 16.7` | `REAL-PROVEN` |
| `window_close` | `0.013` | `0.030` | `<= 33.0` | `0.000` | `0.001` | `<= 16.7` | `REAL-PROVEN` |
| `window_drag` | `9.309` | `13.667` | `<= 33.0` | `2.730` | `7.197` | `<= 16.7` | `REAL-PROVEN` |
| `dock_magnify` | `8.630` | `14.260` | `<= 33.0` | `1.950` | `5.090` | `<= 16.7` | `REAL-PROVEN` |
| `lock_to_desktop` | `0.013` | `6.376` | `<= 33.0` | `0.001` | `0.905` | `<= 16.7` | `REAL-PROVEN` |
| `workspace_switch` | `0.013` | `5.658` | `<= 33.0` | `0.001` | `3.237` | `<= 16.7` | `REAL-PROVEN` |

---

## 3. Gate Table

| Gate | Requirement | Status | Positive Control | Evidence |
|---|---|---|---|---|
| `G-MEM-64-1024` | Reclaim boot-services RAM, RO page share, low-RAM CLI (`64 MiB`) + Desktop (`80 MiB` QEMU, `96 MiB` VBox), `0` `2M` fails | `REAL-PROVEN` | `vbox_64m` fails OOM as expected | `evidence/mem/SUMMARY.md`, `evidence/r13_6/qemu_{64m_cli,80m_desktop}.png` |
| `G-UI-FRAMETIMES` | `600` frames x `6` ops (`evidence/ui/frametimes.csv`): `p95 <= 33.0 ms` (QEMU TCG) & `<= 16.7 ms` (VirtualBox 7.2) | `REAL-PROVEN` | Tightened `0.01 ms` threshold fails gate (`expected=FAIL`, `observed=FAIL`) | `evidence/r13_6/result.json` (`qemu_max_p95=14.26ms`, `vbox_max_p95=7.197ms`) |
| `G-UI-SCALING-6` | 6 OVMF GOP scaling screenshots (`800x600`, `1024x768`, `1280x800`, `1440x900`, `1920x1080`, `2560x1600`) | `REAL-PROVEN` | Inspected via `read_file` | `evidence/ui/scale_*.png` (`6/6` captured) |
| `G-R13-6-VIDEO` | Live `1024 MiB` VirtualBox walkthrough (`60–120 s`: boot, unlock, Dock sweep, `/dev/tty3` `free`/`memmap`/`ls`/`ps`, 9 apps, `F12`) | `REAL-PROVEN` | Keyframes `r13_6_kf1..3.png` verified via `read_file` | `evidence/video/R13_6.mp4` (`78.27 s`, `1,170,079 B`) |

---

## 4. Reproduction Commands (Windows)

```powershell
pushd kash-ui\kash-ui; cargo test -p kash-ui-core --offline; popd
python -u tools\build_rust_rootserver.py
python -u tests\r13_6_mem_smooth_test.py
python -u tools\record_r13_6_video.py
```

---

## 5. Artifacts & SHA-256

| Artifact | SHA-256 | Notes |
|---|---|---|
| `evidence/r13_6/qemu_64m_cli.png` | `e83b204638f587a422fd97ea752c81702e03b54d0d193a8441b96cedc631a835` | QEMU `-m 64` `/dev/tty3` `free` (`44096 KiB` total) |
| `evidence/r13_6/qemu_80m_desktop.png` | `88fadc27bb2b65cb7b67a7fd6baf3b508c246e67ca286d0bcb41b5e1ad7870dd` | QEMU `-m 80` low-RAM Desktop |
| `evidence/ui/frametimes.csv` | `2e8bd7f589c7bd72037dbc1807c3c71128367ded1598daf6cfa418afc559f819` | `7,200` measured frame timings (`QEMU TCG` + `VirtualBox 7.2`) |
| `evidence/mem/SUMMARY.md` | `49c4fa881b64d2c7907e56512ca92a2f17107159382141b5541d7bc4a56acc9d` | Full `64–1024 MiB` untyped memory matrix |
| `evidence/ui/scale_800x600.png` | `ba20db4bc96bc79a728a827f62ec9b03008645c06089d6b91c13f8eba88dc704` | `800x600` GOP scaling capture |
| `evidence/ui/scale_1024x768.png` | `d51f497bf7c57dc9d6d3ba6e8056079952ef29163d06f982d9ba301d0593f3d4` | `1024x768` GOP scaling capture |
| `evidence/ui/scale_1280x800.png` | `7902aaf8073727d649e218120f88ac5bf6e94cb2f54f386e7368a3fedb7486cf` | `1280x800` GOP scaling capture |
| `evidence/ui/scale_1440x900.png` | `7ad473f9a7f1649cdc576a6eb36669c22b172a70e52a6d37df847aab9a3ca324` | `1440x900` GOP scaling capture |
| `evidence/ui/scale_1920x1080.png` | `b1585fb500b14162b89d81dbabe9de985f156b42cbb6284b6952aeb9e9be7a50` | `1920x1080` GOP scaling capture |
| `evidence/ui/scale_2560x1600.png` | `2c5eed33600fd96cc7a97d75fed6483b572d502214e4a4167c98bd759c4de82c` | `2560x1600` GOP scaling capture |
| `evidence/video/R13_6.mp4` | `1bc8789ccdc09a3b588d7851c5c7c9f74247a724a6087119a505cb35b7b108ff` | `78.27 s` (`1,170,079 B`) VirtualBox session walkthrough |

---

## 6. What I Still Cannot Prove

- Graphical Desktop below `80 MiB` on QEMU (`64 MiB` boots `/dev/tty3` CLI-only cleanly) or below `96 MiB` on VirtualBox (`80 MiB` boots `/dev/tty3`, `64 MiB` hits EFI/seL4 OOM).
- Physical bare-metal frame timing and thermal behavior on real target hardware (`MacBook Pro mid-2012`), which requires user-supplied hardware runs (`R13-8`).
- `R13-7` (`pd_rt` hardened allocator, signed kernel/rootserver/PD A/B updates, Linux `L1–L3` BusyBox applets) and `R13-8` hardware kit remain next.
