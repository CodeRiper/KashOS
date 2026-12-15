# Round 13 Milestone `R13-3` Report — Strict `.kapp` Sandbox & Live VirtualBox Verification

- **Date:** 2026-12-07
- **Kernel / Build Baseline:** `seL4 17.0.0 + local patches, debug build, NOT the formally verified configuration`
- **Artifacts Summary:**
  - Signed `.kapp` bundle check: `tests/kapp_signing_test.py`
  - Hostile containment, capability graph & fuzzers: `tests/hostile_apps/run_all.py`, `evidence/apps/capgraph.json`, `evidence/apps/fuzz_r13_3.json`, `evidence/apps/hostile_result.json`, `evidence/apps/hostile_vm_serial.log`
  - Interactive 9-app Dock click/command/zeroize suite: `tests/click_every_dock_app_test.py`
  - Live VirtualBox GUI recording: `tools/record_r13_3_video.py`, `evidence/video/R13_3.mp4` (`62.07 s`, `977,648` bytes), `evidence/video/r13_3_kf1.png`, `r13_3_kf2.png`, `r13_3_kf3.png`
  - Host UI unit suite (`kash-ui-core`): `164 passed; 0 failed; 1 ignored` (`0.21s`, `--offline`)
  - Release / CI hygiene: `tools/audit_unsafe.py --write` (`981` audited entries, `0` undocumented), `tools/no_fake_check.py` (`CI Gate: PASS`, `351` files / `101286` lines), `tools/generate_provenance.py` (`1279` indexed evidence files)

## 1. Key Engineering Changes
1. **Isolated `.kapp` v2 Protection Domains (`G-APP`):**
   - Replaced in-process application stubs for all 9 visible Dock applications (`Terminal`, `Files`, `Settings`, `Browser`, `Notes`, `Calculator`, `Photos`, `ActivityMonitor`, `About`) with standalone Ed25519-signed `.kapp` v2 ELF PDs spawned by `rootserver` (`kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs`).
   - Removed bottom debug/telemetry IPC footers across all apps (`[terminal-app badge=10] dlist IPC: 0 fb caps`) so apps render clean application surfaces.
   - Fixed root CNode exhaustion (`Untyped Retype` past slot 4096) by adding `APP_SLOT_STRIDE = 144` slot-range recycling (`free_slot_ranges` + tail coalescing) in `close_kapp_by_badge` and `ensure_root_high_vspace` in `init_launcher`.
2. **Compositor Retained-Scene & Volatile `InputRing` Fixes:**
   - Cleared `self.windows_force_dirty = false` at the end of `Desktop::frame()` (`kash-ui-core/src/desktop.rs`), restricted `draw_remote_window()` glass blur to the `42 px` `WIN_TITLE_H` titlebar, matched `RemoteSurface::for_kind` dimensions (`Calculator` `320x442`, `About` `520x382`, others `640x462`), and cached idle/lock frames (`lock_scene_valid`, `frame_clean`, `Lock::snap_settled`).
   - Replaced unsynchronized ring pointer accesses in `apps_pd/src/lib.rs` with volatile `head`/`tail` reads/writes, dropped initial black `seq=1` flush in `AppSurface::new`, removed the `prio 235` `sel4_yield()` busy-spin in `ui_pd/src/main.rs`, and scoped dock bounce animation to `MemProfile::High`.

## 2. Gate Results & Positive Controls

| Gate | Status | Command / Method | Direct Observed Result & Positive Control |
|---|---|---|---|
| `G-APP-SIGN` | `REAL-PROVEN` | `python tests/kapp_signing_test.py` | `PASS: 9/9 bundles + 2 positive controls verified.` (tampered signature & unsigned bundle rejected). |
| `G-APP-CAPGRAPH` | `REAL-PROVEN` | `python tests/hostile_apps/run_all.py` | `capgraph=PASS (pos_ctrl=FAIL)` against live seL4 CNode snapshot in `evidence/apps/capgraph.json`; synthetic capability leak triggers deterministic positive-control failure. |
| `G-APP-HOSTILE` | `REAL-PROVEN` | `python tests/hostile_apps/run_all.py` | QEMU selftest run: `pass=true sign=true capgraph=true c1=true c2=true c3=true c4=true c5=true c6=true c7=true c8=true c9=true wipe_nz=0` (`evidence/apps/hostile_result.json`). All 9 containment probes (`c1..c9`) blocked without privilege escalation or stale memory after exit (`wipe_nz=0`). |
| `G-APP-UI-LATENCY` | `REAL-PROVEN` | `tests/hostile_apps/run_all.py` (120-frame `UI_CMD_BENCH_FRAME`) | `ui_p50=0.4ms`, `ui_p95=0.7ms` on QEMU selftest (`evidence/apps/hostile_result.json`). |
| `G-APP-FUZZ` | `REAL-PROVEN` | `fuzz_kash_app_abi` & `fuzz_media_decoders` (`evidence/apps/fuzz_r13_3.json`) | `fuzz_kash_app_abi`: `250000` iters (`0.398s`, `628718.4 execs/s`), `0` panics, `positive_control_caught=true`. `fuzz_media_decoders`: `250000` iters (`0.039s`, `6355436.7 execs/s`), `0` panics, `positive_control_caught=true`. |
| `G-APP-DOCK-9` | `REAL-PROVEN` | `python tests/click_every_dock_app_test.py` | `PASS: 9/9 apps clicked, verified launched, pixel-diffed, closed, and zeroized` (Terminal `988403`/`327172` + real `ls`/`ps` execution, Files `357487`/`326466`, Settings `354945`/`326853`, Browser `352751`/`325442`, Notes `355179`/`327345`, Calculator `192078`/`165252`, Photos `355942`/`327214`, ActivityMonitor `359450`/`327624`, About `272382`/`231204`; every app exit verified `wipe_nz=0` and slot recycling). |
| `G-APP-VIDEO` | `REAL-PROVEN` | `python tools/record_r13_3_video.py` | Live `1024 MiB` VirtualBox `1024x768` GUI video recorded at `evidence/video/R13_3.mp4` (`62.066667 s`, `977,648 B`); visual keyframes `r13_3_kf1..3.png` show lock screen, Terminal `ls`/`ps`/`caps`, and About window cleanly rendered on `VBOX HARDDISK`. |
| Hidden stubs (`Music`, `Player`, `Messages`) | `UNSUPPORTED` | Design choice (`DEC-013`) | Hidden from Dock until real audio and messaging drivers/transports exist (`NOT_WORKING.md`). |

---

## 3. What I Still Cannot Prove

- **Microarchitectural side-channels & physical DMA hardware isolation (`KernelIOMMU=OFF`):** Standard QEMU/VirtualBox boots run without Intel VT-d / AMD-Vi DMAR enforcing device DMA; cross-cell containment relies on seL4 CSpace/VSpace isolation plus unmapped page-table faults rather than physical IOMMU hardware on these VMs.
- **Audio & messaging apps (`Music`, `Player`, `Messages`):** Hidden (`UNSUPPORTED`) because no real AC'97/HDA audio driver or end-to-end messaging transport exists in-tree.
- **Untrusted native apps beyond `.kapp` ABI / static ELFs:** Dynamic shared-library ELF apps (`ld.so` / Firefox) remain out of scope (`NOT-WORKING` / `UNSUPPORTED`).
- **Formal kernel verification:** Running `seL4 17.0.0 + local patches, debug build, NOT the formally verified configuration`.
