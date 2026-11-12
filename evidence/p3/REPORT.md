# Phase P3 (Milestone M8) Report — Real Multi-Cell Isolation, Untyped Quotas, Amnesia, Read-Only Surfaces & Live Gesture Clipboard

- **Date:** 2026-11-12
- **Kernel:** `seL4 17.0.0 + local patches` (debug build, `KernelVerificationBuild=OFF`, `KernelIOMMU=OFF`, `KernelIsMCS=OFF`, NOT upstream verified)
- **Status:** PASS

## 1. What Changed
1. **Declarative cell manifests & priority/quota provisioning (`system/kash.toml`, `pd/rootserver/src/manifest.rs`, `pd/rootserver/src/cells.rs`):**
   - Added `[cell.personal]` (`zone=1, prio=232, quota_kib=131072`), `[cell.work]` (`zone=2, prio=232, quota_kib=65536`), `[cell.untrusted]` (`zone=3, prio=226, quota_kib=32768`), and `[cell.disposable]` (`zone=4, prio=226, quota_kib=1024, disposable=true`) parsed with zero `unsafe` in `manifest.rs`.
   - Honest non-MCS scheduling note: because the seL4 kernel is built with `KernelIsMCS=OFF` (scheduled-context MCS caps absent), CPU starvation protection uses strict seL4 TCB priorities (`ui-pd=235 > personal/work=232 > untrusted/disposable=226 > input-pd=220`).
   - Enforced real untyped-RAM allocator quotas on `m8-untrusted-cell`: `CMD_CELL_ALLOC_FLOOD` allocates & writes 2 MiB RAM frames at `0x4000_0000` via `OP_CELL_ALLOC_2M` until denied cleanly at `32768 KiB` (`err=10 seL4_NotEnoughMemory from allocator`). Concurrent `work` and `personal` `OP_PING` heartbeats (`work_ok=true`, `personal_ok=true`) and `ui-pd` compositor frame timings (`before=3.1ms`, `during-flood=3.0ms`) remain responsive under allocation flood.
2. **Disposable RAM-only amnesia cell (`pd/rootserver/src/{cells.rs,elf_spawn.rs}`, `pd/kashfs_pd/src/main.rs`):**
   - Spawned `m8-disposable-cell` (`role=7`) with `256 x 4 KiB` (`1 MiB`) RAM frames at `0x4000_0000` (`CMD_CELL_TOUCH_DISP` writes `0xD5` across all `1,048,576` bytes) plus an ephemeral RAM-only `kashfs-pd` encrypted zone (`OP_KFS_DISP_WRITE` `/disp.bin`, `33 B`).
   - On close, rootserver suspends/revokes `m8-disposable-cell`, unmaps and 3-pass scrubs (`0xFF`/`0x55`/`0x00` + `mfence` + readback) all `256` frames (`0 nonzero of 1048576`), and `OP_KFS_DISP_WIPE` zeroizes the ephemeral zone key (`0 nonzero of 32`; raw scan `0 plaintext hits`).
3. **Read-Only/Write-Only compositor surfaces & trusted borders (`pd/rootserver/src/ui.rs`, `pd/ui_pd/src/main.rs`, `pd/cell_pd/src/main.rs`):**
   - Each cell's `128x64` BGRA surface (`8 x 4 KiB` frames) is mapped RW into the owning cell (`0x3600_0000`), strictly `RIGHTS_READ_RECV` (Read-Only) into `ui-pd` (`child_slot = 640..664`), and deleted from `rootserver` after init.
   - `m8-untrusted-cell` deliberately attempts to paint a green `#30D158` spoof border inside its own buffer; `ui-pd` wraps each client pane in a trusted 6 px outer border (`#30D158` Personal, `#0A84FF` Work, `#FF453A` Untrusted) upon live PS/2 `F9` (`0x43`) and captures `evidence/p3/cells_desktop.png`.
4. **Live PS/2 `F10` UI gesture & cross-cell clipboard (`pd/refmon_pd/src/main.rs`, `pd/ui_pd/src/main.rs`, `pd/rootserver/src/main.rs`):**
   - Fixed `refmon-pd` seL4 `msg_len=0` register masking (for `OP_PING`/`OP_STATUS` when prior IPC left registers populated) and dynamic destination badge tracking (`work_mailbox_dst = mr1 as u8`).
   - Verified pre-gesture `work -> personal` transfer is denied (`NoUserGesture`) and forged `untrusted` (`badge=6`) gesture is rejected; then hardware PS/2 `F10` (`0x44`) drives `input-pd -> ui-pd -> refmon Gesture(badge=2) -> EP_UI_READY -> work->personal 64B ALLOWED (tx_lbl=0 rx_lbl=0 len=64 match=true bounce 0)`.

## 2. Exact Verification Commands & Observed Results
- `cargo test --manifest-path "kash-os-v0.3/kash-os/Cargo.toml" --offline` -> PASS (`243 passed`)
- `cargo test --manifest-path "kash-ui/kash-ui/Cargo.toml" --offline` -> PASS (`149 passed`)
- `python tools/no_fake_check.py` -> PASS (`Scanned 125 source/test files (32829 lines)`)
- `python tests/p3_cells_test.py` -> PASS (`evidence/p3/qemu_serial.log`, `evidence/p3/cells_desktop.png`):
  - `[cellmgr] quota personal=131072KiB work=65536KiB untrusted=32768KiB disposable=1024KiB (from system/kash.toml)`
  - `[ui-pd] frame time before=3.1ms (tsc=7924631)` / `[ui-pd] frame time during-flood=3.0ms (tsc=7619867)`
  - `[cellmgr] concurrent heartbeats during flood: work_ok=true personal_ok=true`
  - `[cell untrusted] alloc loop: denied at 32768 KiB (err=10 seL4_NotEnoughMemory from allocator)`
  - `[disposable] destroyed: scrub readback 0 nonzero of 1048576; zone key zeroized; raw scan: 0 plaintext hits`
  - `[clipboard] work->personal 64B: no gesture -> DENIED; forged(badge=6) -> REJECTED; pre_ok=true`
  - `[ui-pd] PS/2 F10 -> refmon Gesture(badge=2) resp_lbl=0`
  - `[clipboard] work->personal 64B: ui gesture(badge=2) -> ALLOWED (tx_lbl=0 rx_lbl=0 len=64 match=true bounce 0)`
  - `PIXEL PASS: 3 trusted borders verified (#30D158, #0A84FF, #FF453A); Untrusted spoof border trapped inside Read-Only surface.`

## 3. PASS / FAIL Regression Table

| Suite | Result | Raw Proof Path |
|---|---|---|
| `kash-os` host unit tests | PASS (`243` passed) | — |
| `kash-ui` host unit tests | PASS (`149` passed) | — |
| `python tools/no_fake_check.py` | PASS (`125` files) | — |
| `python tests/p3_cells_test.py` | PASS | `evidence/p3/qemu_serial.log`, `evidence/p3/cells_desktop.png` |
| `python tests/p5_network_test.py` | PASS | `evidence/p5/qemu_serial.log`, `evidence/p5/wg_peer.log`, `evidence/p5/egress.pcap` |
| `python tests/m7_network_test.py` | PASS | `evidence/m7/qemu_serial.log`, `evidence/m7/egress.pcap`, `evidence/m7/wg_peer.log` |
| `python tests/mac_change.py` | PASS | `evidence/m7/boot1_serial.log`, `evidence/m7/boot2_serial.log` |
| `python tests/killswitch.py` | PASS (`e1000 TPT=0`) | `evidence/m7/killswitch_serial.log`, `evidence/m7/killswitch_egress.pcap` |
| `python tests/p2_boot_flow_test.py` | PASS (`5/5` sub-tests) | `evidence/p2/install_serial.log`, `evidence/p2/unlock_serial.log`, `evidence/p2/desktop.png` |
| `python tests/install_boot_test.py` | PASS | `evidence/m5/qemu_serial.log`, `evidence/m5/reboot_serial.log` |
| `python tests/p1_privilege_test.py` | PASS | `evidence/p1/qemu_serial.log` |
| `python tests/m6_ui_input_test.py` | PASS | `evidence/m6/before.png`, `evidence/m6/after.png`, `evidence/m6/qemu_serial.log` |
| `python tests/driver_crash_recovery.py` | PASS | `evidence/m9/qemu_serial.log` |
| `python tests/boot_smoke.py` | PASS | `evidence/phase-1/qemu_serial.log` |
| `python tests/boot_bios_smoke.py` | PASS | `evidence/m4/qemu_bios_serial.log` |

## 4. Known Gaps (Scoped to Subsequent Phases P4–P12)
- Kernel is compiled with `KernelIsMCS=OFF` (no MCS SchedulingContext caps), so CPU throttling uses fixed TCB priority levels rather than hard MCS replenishment budgets.
- `ui-pd` currently renders fixed-layout cell surfaces and prompts rather than the full `kash-ui-core` window manager and PS/2 mouse compositor (scoped to Phase P4).
