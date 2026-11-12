# Phase P4 Report — Real `kash-ui-core` Desktop Compositor, PS/2 Mouse & Display-List App Cells on seL4

- **Date:** 2026-11-12
- **Kernel:** `seL4 17.0.0 + local patches` (debug build, `KernelVerificationBuild=OFF`, `KernelIOMMU=OFF`, `KernelIsMCS=OFF`, NOT upstream verified)
- **Status:** PASS

## 1. What Changed
1. **`kash-ui` workspace split (`crates/kash-ui-core` + `crates/kash-ui-host`):**
   - Split `#![no_std]` compositor crate `kash-ui-core` from host preview binary `kash-ui-host`; deleted hardcoded fake `HwStatus` defaults (`"Formal Verification Active"`, hardcoded `Feat::On`, `"duress_nuke_vault"`, `"948271"`) in `kash-ui-core/src/{security.rs,desktop.rs}` in favor of `HwStatus::unmeasured()`, updated `Terminal` `neofetch` to query live `cx.sys.sec.hw` + `cpuid`, and added `dlist.rs` (`AppDisplayList`, `DlistOp`).
   - Updated `tools/no_fake_check.py` (`205` scanned files) and optimized `squircle_sd(n=5)` via 4-step Newton-Raphson (`149/149` host tests passing).
2. **Large-ELF / Multi-PD Scaling (`tools/create_bios_disk.py`, `tools/build_rust_rootserver.py`, `pd/rootserver/src/elf_spawn.rs`):**
   - Moved Legacy BIOS module load slots to `mod0_paddr = 0x02000000` (`rootserver.elf` = `5,378,560` bytes), `mod1_paddr = 0x03000000`; raised `CHILD_STACK_TOP = 0x0200_0000`; replaced fixed 512-page ELF arrays with dynamic `Vec` + `12-bit` `ELF_VAULT_CNODE` rollover and `page_shared_later` mapping so `ui-pd` (`elf_4k = 1688` frames) maps cleanly.
   - Granted `ui-pd` bounded `2 MiB` heap (`24 x 2M = 48 MiB` at `>=440 MiB` RAM; `14 x 2M = 28 MiB` at `256 MiB` RAM) from secondary `>=2 MiB` untypeds (`EXHAUSTED_2M_MASK`).
3. **8042 PS/2 Aux Mouse, `ui-pd` Dirty-Rect Blitter & Unprivileged Display-List Apps:**
   - `pd/input_pd/src/main.rs` enables the 8042 aux mouse (`0xA8`, clock enable, IntelliMouse wheel probe, `0xD4/0xF4 ack=0xfa, wheel=true`) and forwards keyboard scancodes + aux mouse bytes to `ui-pd`.
   - `pd/ui_pd/src/main.rs` drives `kash-ui-core::Desktop::with_profile(1280, 800, false, MemProfile::Low)`, `Ps2Decoder`, `Pointer`, `prev_fb` dirty-span MMIO blitter (`dirty_blit`), and renders received `AppDisplayList` banners inside Terminal, Files, and Settings.
   - `pd/rootserver/src/p4_desktop.rs` & `pd/cell_pd/src/main.rs` spawn `terminal-app` (`badge=10`), `files-app` (`badge=11`), and `settings-app` (`badge=12`) with `caps=3` (`0` FB/IOPort caps), submitting real display lists over seL4 IPC.

## 2. Exact Verification Commands & Observed Results
- `python tools/no_fake_check.py` -> PASS (`Scanned 205 source/test files (55642 lines)`)
- `cargo test --manifest-path "kash-os-v0.3/kash-os/Cargo.toml" --offline` -> PASS (`243 passed`, `0 failed` across 11 crate unit-test binaries)
- `cargo test --manifest-path "kash-ui/kash-ui/Cargo.toml" --offline` -> PASS (`149 passed`, `0 failed` in `kash-ui-core`)
- `python tests/p4_desktop_test.py` -> PASS (`evidence/p4/qemu_serial.log`, `evidence/p4/desktop_before.png`, `evidence/p4/desktop_1280x800.png`):
  - `[p4-apps] terminal-app(tcb=#3573 caps=3) files-app(tcb=#3616 caps=3) settings-app(tcb=#3659 caps=3): 0 FB caps, display-list IPC ok=true/true/true`
  - `[ui-pd] received display-list from app badge=10 slot=0 seq=1 ops=2 (FillRect+Text)` (and `badge=11 slot=1`, `badge=12 slot=2`)
  - `[input-pd] PS/2 aux mouse enabled (0xD4/0xF4 ack=0xfa, wheel=true)`
  - `[ui-pd] kash-ui-core desktop ready (1280x800, heap=48MiB, dirty-rect blit spans=800 px=1024000, dock_terminal=(581,755))`
  - Closed-loop PS/2 cursor movement converged `(640,400) -> (581,753)` over `dock_terminal=(581,755)`; click opened `[ui-pd] window opened kind=Terminal rect=(220,70,720,440)`; key submit `uname` blitted `[ui-pd] key submit blit spans=2656 px=18836`.
  - Pixel diff inside `Terminal` rect `(220,70,720,440)`: `316800 px` changed (`desktop_before.png` vs `desktop_1280x800.png`), `717` distinct sampled colors.

## 3. PASS / FAIL Regression Table

| Suite | Result | Raw Proof Path |
|---|---|---|
| `kash-os` host unit tests | PASS (`243` passed) | — |
| `kash-ui-core` host unit tests | PASS (`149` passed) | — |
| `python tools/no_fake_check.py` | PASS (`205` files) | — |
| `python tests/p4_desktop_test.py` | PASS (`316800 px` changed) | `evidence/p4/qemu_serial.log`, `evidence/p4/desktop_before.png`, `evidence/p4/desktop_1280x800.png` |
| `python tests/p3_cells_test.py` | PASS | `evidence/p3/qemu_serial.log`, `evidence/p3/cells_desktop.png` |
| `python tests/p5_network_test.py` | PASS | `evidence/p5/qemu_serial.log`, `evidence/p5/wg_peer.log`, `evidence/p5/egress.pcap` |
| `python tests/m7_network_test.py` | PASS | `evidence/m7/qemu_serial.log`, `evidence/m7/egress.pcap`, `evidence/m7/wg_peer.log` |
| `python tests/mac_change.py` | PASS | `evidence/m7/boot1_serial.log`, `evidence/m7/boot2_serial.log` |
| `python tests/killswitch.py` | PASS (`e1000 TPT=0`) | `evidence/m7/killswitch_serial.log`, `evidence/m7/killswitch_egress.pcap` |
| `python tests/p2_boot_flow_test.py` | PASS (`5/5`, `delta=953954 px`) | `evidence/p2/install_serial.log`, `evidence/p2/unlock_serial.log`, `evidence/p2/desktop.png` |
| `python tests/install_boot_test.py` | PASS | `evidence/m5/qemu_serial.log`, `evidence/m5/reboot_serial.log` |
| `python tests/p1_privilege_test.py` | PASS | `evidence/p1/qemu_serial.log` |
| `python tests/m6_ui_input_test.py` | PASS | `evidence/m6/before.png`, `evidence/m6/after.png`, `evidence/m6/qemu_serial.log` |
| `python tests/driver_crash_recovery.py` | PASS | `evidence/m9/qemu_serial.log` |
| `python tests/boot_smoke.py` | PASS | `evidence/phase-1/qemu_serial.log` |
| `python tests/boot_bios_smoke.py` | PASS | `evidence/m4/qemu_bios_serial.log` |

## 4. Known Gaps (Scoped to Subsequent Phases P6–P12)
- `kash-ui-core` Settings hardware security panel currently displays `HwStatus::unmeasured()` placeholders until Phase P6 wires real CR0/CR4/EFER readbacks, fault probes, and ACPI DMAR/IVRS detection over IPC.
- Full M12 app backends (Files -> `kashfs-pd`, Settings killswitches -> `gateway-pd`/`refmon-pd`, Browser -> `net`, Updater) remain scoped to Phase P8.
