# STATE/HANDOFF.md — Exact Resume Point

Kernel notice: `seL4 17.0.0 + local patches, debug build, NOT the formally verified configuration`.

## Completed & Committed This Session
1. **`bf331ac`** — Pre-Q1 baseline: `STATE/queue.json` (`Q1..Q17`), `STATE/LOG.md`, `OWNER_TODO.md`, `tools/queue_summary.py`, renamed `G-NO-FREEZE` → `G-INPUT-FLOOD`, verified `tools/sel4_upgrade.py check` live via GitHub REST API (`17.0.0` up to date).
2. **`60f3468`** — **Q1 (`REAL-PROVEN`)**: Found and fixed the real VirtualBox 7.2.22 scroll bugs:
   - `80ee:0021` USB tablet sends wheel in **byte 1** (`00 fe 00 00 07 1c 8a 35`), fixed `wheel_off: 1` at all 4 sites in `kash-os-v0.3/kash-os/pd/usb_pd/src/main.rs`.
   - `80ee:0022` (MultiTouch screen) was misclassified as `RelativeMouse`, and `80ee:0023` (MultiTouch touchpad) was missing from `system/usb_allowlist.toml`. Both fixed.
   - Stage A touchpad fallbacks (right-12% edge scroll, zero-race `Alt+drag` via `flags & 0x04`, middle-button drag) + `UiSyncState` `natural_scroll`/`scroll_speed` sync added in `kash-app-abi`, `ui_pd`, `app_host`.
   - Verified live in VirtualBox 7.2.22: `usbtablet` `diff_down=4.1946%` (`hid_lines=24`), `usbmultitouch` `diff_down=4.1181%` (`hid_lines=25`), `usbmtscreenpluspad` `diff_down=4.149%` (`hid_lines=26`), visually confirmed Settings sidebar scrolled down cleanly. QEMU `usb_tablet`: `7.0755%`, `pgdn=4.9763%`, `desktop=0.0%`, `no-ring-fullcheck rc=101`. `G-UI-FREEZE`: `0.0000%` max diff across all 9 apps.
3. **`4e0f893`** — **Q2 (`REAL-UNPROVEN`) + Q5 (`REAL-PROVEN`)**:
   - Q2: Non-blocking `nb_send_svc` wrappers in `ui_pd` (eliminated blocking one-way sends in compositor event loop), RAM-only `HANG_RING_MS` (zeroized on lock/shutdown), adaptive idle backoff + heartbeat seq in `app_host`, `G-LOG-BUDGET` `REAL-PROVEN` (`82` files, `0` violations, `3474/16384 B`, `pc=True`), `G-NO-FREEZE` `REAL-PROVEN` (`p95=5.13ms`, `max=191.27ms`, `diff=45.2%`, `pc=1506.4ms`). Still open: arbitrary `kashfs_pd`/`refmon` TCB-suspend selftest hook & measured `G-IDLE-CPU` %.
   - Q5: `docs/ADR-linux-runtime.md` recorded live `systeminfo` (Hyper-V/VBS active) and `VBox.log` (NEM disables nested VT-x); native CPL3 Linux syscall ABI chosen as primary route, VM cell kept `NOT-RUN(owner-hardware)`.
4. **Q7 (committing)** — Safe `#![forbid(unsafe_code)]` Rust crate `kash-os-v0.3/kash-os/crates/kash-deb` (`clippy -D warnings` clean, zero `indexing_slicing`), 16-case malicious corpus, `amd64`/`all` arch gate, tar safety, `.desktop` parser, 13 default-DENY permissions, SHA-256 dep verify, `.kapp` v2 `linux-app` manifest builder, `G-DEB-PARSE` `REAL-PROVEN` (`test_rc=0`, `clippy_rc=0`, `pc=True`).

## Exact Next Commands on Resume
1. Check `py tools/queue_summary.py` and continue non-stop starting with:
   - **Q3**: Move the 9 embedded `.kapp` bundles (`3.19 MiB` selftest / `2.97 MiB` release) out of `rootserver` into boot volume / KashFS loader blob to restore `64 MiB` CLI boot and push `80 MiB` desktop / `seabios_256m` toward `8/8`.
   - **Q2 leftovers**: Add `selftest`-only `SUP_CMD_SUSPEND_SVC` for `kashfs_pd`/`refmon` 6s suspension test + measured `G-IDLE-CPU`.
   - **Q6 + Q7 UI + Q8**: Upgrade `kash-linux-abi` toward dynamic glibc CPL3 loader (`mmap`, `brk`, `arch_prctl`, `futex`, `clone`), wire Files DMG-style drag-to-Applications sheet & Settings per-app 13-permission page (keeping `G-UI-FREEZE` `0.0000%`), test text browser (`w3m`/`lynx`) and `netsurf-fb`.
   - **Owner hardware / password items**: tracked in `OWNER_TODO.md` (WSL `sudo apt install cmake ninja-build lld clang llvm git python3-pip` unlocks `G-KERNEL-REPRO` builds).
