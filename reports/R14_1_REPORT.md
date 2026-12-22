# KashOS Round 14 — Milestone `R14-1` Report (Honest Test Infrastructure & Findings `F-1`, `F-2`, `F-3`, `F-5`)

- **Generated (UTC):** `2026-12-18T09:51:00Z`
- **Master Run Window (`tests/run_all.py --fresh`):** `2026-12-18T08:08:46.642905+00:00` to `2026-12-18T09:48:03.082612+00:00`
- **Microkernel Notice:** `seL4 17.0.0 + local patches, debug build, NOT the formally verified configuration`
- **Assurance Status:** `research-grade, unaudited` (no bare-metal run or independent crypto/seL4 patch audit yet)

---

## 1. Gate Table (`R14-1`: Findings `F-1`, `F-2`, `F-3`, `F-5`)

| Gate ID | Requirement | Status | Verification Command | Positive Control Result | Evidence (`file:line`) |
|---|---|---|---|---|---|
| **F-1** | Fix `tests/run_all.py --fresh` to delete/ignore stale evidence, enforce `exit == 0` + mtime freshness (`>= script_start_ts` and `>= newest_src_ts`) + regex match, record provenance, and pass all runnable suites cleanly | `REAL-PROVEN` | `python -u tests/run_all.py --fresh` + `python tests/test_run_all.py` | **PASS** (3/3 in `tests/test_run_all.py`: stale pre-existing file caught as `FAIL`; broken code / exit-0 missing-pattern caught as `FAIL`) | `evidence/final/run_all_final.txt:52-56` (`PASS: 38`, `NOT-RUN: 1`, `FAIL: 0`, `CI Gate Result: PASS`) |
| **F-2** | Auto-generate `CLAIMS.md` from structured `claims.json` via `tools/verify_claims.py`, validating file existence, regex/`json_path`, thresholds, source freshness, and positive control linkage | `REAL-PROVEN` | `python tools/verify_claims.py` + `python tests/test_verify_claims.py` | **PASS** (4/4 in `tests/test_verify_claims.py`: planted value mismatch, missing file, missing pos-ctrl, and stale evidence each exit `1`) | `CLAIMS.md:7` (`51` claims checked: `REAL-PROVEN=45, NOT-RUN=2, NOT-WORKING=2, UNSUPPORTED=2`) |
| **F-3** | Remove author-name/wrong-cipher/fixed-hardware defaults (`"akash"`, `"AES-CTR"`, constant killswitch text) and extend `tools/no_fake_check.py` across `pd/**` & `kash-ui-core/src/**` | `REAL-PROVEN` | `python tools/no_fake_check.py` + `python tests/test_no_fake_check.py` + `python tools/audit_unsafe.py --check` | **PASS** (10/10 planted traps in `tests/test_no_fake_check.py` caught across `NO-HARDCODED-IDENTITY`, `NO-WRONG-CRYPTO-LABEL`, `NO-CONSTANT-DEVICE-STATE`, `UI-CANNED-OUTPUT`, `pd/**`) | `evidence/pb/provenance.json:7` (`"untracked_strings": 0`) & `UNSAFE.md:6` (`1082` entries audited, `0` undocumented) |
| **F-5** | Retire obsolete pre-R13-3 tests (`DECISIONS.md`) and re-run every gate on the final unmodified tree after OS/test fixes | `REAL-PROVEN` | `python -u tests/run_all.py --fresh` | Each underlying suite carries its own positive control (`C-01..C-59` in `claims.json`) | `docs/DECISIONS.md:134` (`DEC-025`) & `evidence/final/run_all_final.txt:1-56` |

### Master Suite Summary (`evidence/final/run_all_final.txt`)

- **Total Suites:** `39` (`38 PASS`, `1 NOT-RUN`, `0 FAIL`)
- **Non-PASS Row:** `Debian Linux VM Cell (Hardware VT-x)` -> `NOT-RUN` (`evidence/k/debian_cell_report.txt:4`, QEMU TCG host lacks nested VT-x)
- **Host Crate Unit Test Runs (post-final edit, `--offline`, Rust `1.99.0` `b940084d7`):**
  - `kashfs`: `cargo test --manifest-path kash-os-v0.3/kash-os/Cargo.toml -p kashfs --offline` -> **79 lib + 2 `dudect_timing` passed, 0 failed**
  - `kash-ui-core`: `cargo test --manifest-path kash-ui/kash-ui/Cargo.toml -p kash-ui-core --offline` -> **170 lib passed, 0 failed** (1 doc-test ignored in `pointer.rs`)
  - `kash-rootserver`: `cargo test --manifest-path kash-os-v0.3/kash-os/pd/rootserver/Cargo.toml --offline` -> **54 passed, 0 failed**
  - F-1/F-2/F-3 meta-tests: `tests/test_no_fake_check.py` (**10/10 OK**), `tests/test_verify_claims.py` (**4/4 OK**), `tests/test_run_all.py` (**3/3 OK**)

### Notable Real Bugs Discovered & Fixed While Making `--fresh` Green

1. **64 MiB UEFI Boot Relocation Overwrite (`kash-os-uefi/src/loader.rs`, `main.rs`):** Reading/staging `ROOTSERVER.ELF` before `ExitBootServices` could land below `ki_p_reg.end` (`0xC12000`), colliding with kernel BSS zeroing at `64 MiB`. Fixed via `alloc_pages_safe` + `apply_post_exit_relocations()` after `ExitBootServices`.
2. **80 MiB Desktop Unlock Heap Budget (`kash-os-v0.3/kash-os/pd/pd_rt/src/proto.rs`):** `ui_heap_pages(ram_mib <= 128)` raised from `768` pages (`3 MiB`) to `1280` pages (`5 MiB`) so 80 MiB desktop unlock fits without OOM (`24,635 KiB` free).
3. **`ui-pd` Lock/Unlock Deadlocks & Dirty Flag (`kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs`):**
   - Removed duplicate `OP_PANIC_LOCK` send during `SUP_CMD_LOCKDOWN` that caused an AB-BA IPC deadlock across `ui-pd`, `kashfs-pd`, and `rootserver`.
   - Fixed `step_frames()` multi-frame dirty tracking so `dirty_blit()` never skips settled post-unlock frames; switched `SUP_CMD_USB_SESSION` in `UI_CMD_DESKTOP_START` to `sel4_nbsend`.
   - Settled `Notes` open animation (`20` frames vs `4`) before `bench600` `window_drag` measurement (dropping VirtualBox `window_drag` p95 from `18.717 ms` to `8.027 ms`).
4. **`kashfs` `H-3` Truncation Check Ordering (`kash-os-v0.3/kash-os/crates/kashfs/src/fs.rs`):** Moved `store.layout().total != expected_total` before `read_chain()` in `mount_anchored_with_deadline()` so truncating a block returns `Error::Tamper` deterministically even when randomized `H-5` metadata chunks occupy the trailing block.
5. **Hardened Authoring/Identity Defaults & Test Harness Hygiene (`tools/`, `tests/`, `kashfs`):** Removed hardcoded `"akash"`, `"AES-CTR"`, `"Logged in as kash..."`; fixed B4 SeaBIOS early termination (`tests/iso_test.py`), 2-disk installer readiness waits (`tests/panic_wipe_test.py`, `tests/r13_2_kashfs_hardening_test.py`), VirtualBox medium detach/poweroff waits (`tools/vbox_lab.py`, `tests/round12_leftovers_test.py`, `tests/vbox_ui_walk.py`, `tests/vbox_matrix.py`), `FileBlockDev` handle reuse (`duress_timing_bench.rs`), and WinRT clock widget crop (`tests/round12_leftovers_test.py`).

---

## 2. UI & Screenshots Status

- **`G-UI-FREEZE` (`R14-2`):** Not part of `R14-1`. The 33-pane isolated Settings migration via `app_host` is tracked honestly as `NOT-WORKING` (`CLAIMS.md:30` -> `C-20`, `docs/DECISIONS.md:134` -> `DEC-025`) until `R14-2`.
- **Freshly Captured Screenshots & Video in This Run (`2026-12-18`):**
  - Low-RAM QEMU (`evidence/r13_6/qemu_64m_cli.png`, `evidence/r13_6/qemu_80m_desktop.png`)
  - 6 GOP Scaling Resolutions (`evidence/ui/scale_800x600.png` .. `evidence/ui/scale_2560x1600.png`)
  - Clock & PS Equality (`evidence/round12_leftovers/desktop_clock.png`, `clock_menubar.png`, `clock_widget.png`, `gui_terminal_ps.png`, `tty3_ps.png`)
  - VirtualBox Walkthrough & Video (`evidence/vbox/ui_walk/*/after.png`, `evidence/video/kashos_vbox_session.webm`, `evidence/video/kashos_session.mp4`)
  - R13-4 Airlock / HW Gate / Lock (`evidence/r13_4/notes_open.png`, `settings_open.png`, `settings_hw_off.png`, `locked_after.png`)
  - All 9 Dock Clicks (`evidence/apps/dock_*_{before,open,closed}.png`)

---

## 3. What I Still Cannot Prove

1. **Formally verified seL4 configuration:** Kernel remains `seL4 17.0.0 + local patches, debug build, NOT the formally verified configuration`.
2. **Real bare-metal hardware execution (`C-34` / `NOT-RUN`):** No user `HWREPORT.TXT` on physical PC or MacBook Pro mid-2012 has been collected yet.
3. **Independent cryptographic & seL4 patch audit:** Implementation remains `research-grade, unaudited`.
4. **SSD flash translation layer / wear-leveling retention:** Documented in `THREAT_MODEL.md`; software/ATA/NVMe sanitize cannot inspect hidden vendor spare blocks.
5. **Untested / Out-of-Scope / Pending Items (`CLAIMS.md`):**
   - `C-20` (`NOT-WORKING`): 33-pane Settings & full legacy `kash-ui-core` apps inside isolated PDs (scheduled for `R14-2`).
   - `C-23` (`NOT-RUN`): Debian Linux VM Cell (requires nested VT-x unavailable under QEMU TCG).
   - `C-30` (`NOT-WORKING`): Firefox ESR (out of scope under low-RAM/no DRM-Wayland).
   - `C-31`, `C-33` (`UNSUPPORTED`): Camera/Microphone & ACPI PWM backlight control (absent in VM / GOP framebuffer only).
   - USB 1.1 pointers (`qemu_usb_tablet`, `vbox_usbtablet`): `NOT-WORKING` (`5/7` pointer configs `REAL-PROVEN` in `evidence/round12_leftovers/result.json`).
   - `F-4` clean-directory full rebuild packaging (`tools/rebuild_check.py`, `create_source_zip.py --full`, `evidence.zip`): scheduled for `R14-6`.

---

## 4. Measured Memory Matrix & Frame-Time Tables

### 4.1 System Memory Matrix (`evidence/mem/SUMMARY.md`, `0` 2 MiB OOM Failures)

| Profile / Platform | Min Boot RAM | Min Desktop RAM | Used / Total / Free (`KiB`) | BootServices Reclaimed (`KiB`) | RO Shared Saved (`KiB`) |
|---|---|---|---|---|---|
| QEMU TCG (`x86_64`) CLI-only (`tty3`) | `64 MiB` | — | `31,940 / 45,504 / 13,563` | `44,596` | `24` |
| QEMU TCG (`x86_64`) Desktop | `80 MiB` | `80 MiB` | `31,940 / 56,576 / 24,635` | `44,432` | `24` |
| VirtualBox 7.2 (`EFI + SATA`) | `80 MiB` (CLI) | `96 MiB` | `31,940 / 59,776 / 27,835` | `29,208` | `24` |
| VirtualBox 7.2 (`64 MiB EFI`) | **NO** | **NO** | N/A | N/A | N/A |

Per-app peak memory table (`ui-pd` + `.kapp` isolated `app_host` PDs) will be populated when `R14-2` replaces the thin `.kapp` binaries with `app_host`; current `.kapp` UT quota is `4,096 KiB` (`2m=1`, zeroized on close with `0` nonzero bytes).

### 4.2 Compositor 3,600-Frame Benchmark (`evidence/r13_6/result.json` & `evidence/ui/frametimes.csv`)

Limits: QEMU TCG `p95 <= 33.0 ms`; VirtualBox 7.2 `p95 <= 16.7 ms` (`n=600` frames per op).

| Operation | QEMU TCG `p50` (`ms`) | QEMU TCG `p95` (`ms`) | QEMU TCG `max` (`ms`) | VirtualBox `p50` (`ms`) | VirtualBox `p95` (`ms`) | VirtualBox `max` (`ms`) |
|---|---|---|---|---|---|---|
| `window_open` | `2.208` | `4.893` | `284.501` | `0.825` | `3.710` | `72.953` |
| `window_close` | `2.124` | `4.492` | `60.201` | `0.903` | `6.123` | `38.690` |
| `window_drag` | `9.133` | `14.953` | `269.452` | `3.421` | `8.027` | `56.675` |
| `dock_magnify` | `8.904` | `14.145` | `167.980` | `2.439` | `7.342` | `27.470` |
| `lock_to_desktop` | `2.178` | `8.333` | `47.897` | `1.018` | `7.600` | `21.832` |
| `workspace_switch` | `2.799` | `6.513` | `121.544` | `1.135` | `4.073` | `22.767` |

---

## 5. Files Changed

Overall `git diff --stat`: `401 files changed, 94311 insertions(+), 78270 deletions(-)` (primarily refreshed logs, CSVs, screenshots, and video under `evidence/`).

Non-`evidence/` modified/added/deleted workspace files:
- **UEFI & Kernel/OS Crates & PDs:** `kash-os-uefi/src/{loader.rs,main.rs}`, `kash-os-v0.3/kash-os/crates/kashfs/{src/fs.rs,src/lib.rs,examples/duress_timing_bench.rs}`, `kash-os-v0.3/kash-os/pd/{Cargo.lock,apps_pd/Cargo.toml,apps_pd/src/bin/{files,settings,terminal}.rs,kashfs_pd/src/main.rs,pd_rt/src/proto.rs,ui_pd/src/main.rs}`
- **UI Crates:** `kash-ui/kash-ui/crates/kash-ui-core/src/{apps/terminal.rs,desktop.rs,shell/lock.rs,ui.rs,users.rs,vfs.rs}`, `kash-ui/kash-ui/crates/kash-ui-host/src/main.rs`
- **Ledgers & Docs:** `CLAIMS.md`, `claims.json` (new), `HARDWARE_COMPAT.md`, `UNSAFE.md`, `docs/DECISIONS.md`
- **Build & Tooling:** `tools/{verify_claims.py (new),build_kapps.py,build_rust_rootserver.py,create_efi_disk.py,kapp_tool/src/main.rs,kash_env.py,no_fake_check.py,part1_mem_matrix.py,vbox_lab.py}`, `dist/{SBOM.json,apps/*.kapp}`, `build-sel4-test/*`, `esp/EFI/BOOT/*`
- **Tests:** `tests/{run_all.py,test_run_all.py (new),test_verify_claims.py (new),test_no_fake_check.py,pb_provenance_test.py,driver_crash_recovery.py,iso_test.py,kapp_signing_test.py,locked_state_test.py,display_input_test.py,boot_bios_smoke.py,pa_timing_benchmarks.py,panic_wipe_test.py,physical_security_test.py,r13_2_kashfs_hardening_test.py,r13_4_security_test.py,round12_leftovers_test.py,smp_boot_test.py,vbox_kashfs_powercut.py,vbox_matrix.py,vbox_ui_walk.py}`, deleted obsolete `tests/p8_apps_test.py` and `tests/pg_settings_panes_test.py`

---

## 6. Current Artifacts & Deliverable Hashes

Full clean-directory rebuild bundling (`source_full.zip`, `evidence.zip`, `tools/rebuild_check.py`) belongs to **`R14-6`** (`F-4`). Current verified artifacts in-tree:

| Artifact | SHA-256 | Notes |
|---|---|---|
| `dist/kashos.iso` | `328455A040054E80AE8C2D23412BD21628A57E58FAE24F79AD8359075B15750A` | Release UEFI ISO (`0 B` COM1 userspace output) |
| `dist/kashos-selftest.iso` | `41FA91E79CAB16D7E4A20517840198501D3C19B869989C62735D45D69D625FE3` | Selftest ISO |
| `dist/kashos.img` | `EE0BBAB47C37269847F170ED0D5A3550ED5378FFB4F7ACB51E35B2986754200E` | Hybrid UEFI + SeaBIOS disk image |
| `evidence/MANIFEST.sha256` | `DDD6241E9EA48E2946B09F0D903474941F4888BFFB2610DD3306C5AB131A7D4D` | `1,388` hashed evidence entries |
