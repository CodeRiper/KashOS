# Round 12 FIX-1 Report — Real Authentication, Zero Bypass (`V1`)

- **Gate Status:** `REAL-PROVEN`
- **Root Cause & Changes:**
  - Removed empty-passphrase unlock bypass from [lock.rs](file:///c:/Users/Akash.J/Documents/Os%20Kash%20Try/kash-ui/kash-ui/crates/kash-ui-core/src/shell/lock.rs); `Lock::submit` rejects `self.pass.is_empty()` in all builds except an explicit `#[cfg(feature = "test-bypass")]` positive-control feature.
  - Enforced type-level transition proof `UnlockProof::Kernel(KernelVerified)` for `Desktop::enter`, only constructible after `kashfs-pd` IPC verification (`UI_CMD_DESKTOP_START`, badge 5).
  - Fixed `Lock::tick_lockout_extra` in `lock.rs` and `ui_pd/src/main.rs` so real wall-clock backoff timers clear accurately on slow TCG frames.
  - Wired two-stage first-run Partition 2 install capture (`primary` + `duress`) in `pd/ui_pd/src/main.rs` when `has_hdb_target && !has_hda_vol`.
  - Fixed `kashfs_pd` `OP_PANIC_LOCK` (`mr0 == 1`) to use `fs.abandon()` (RAM key wipe only) and reserve on-disk volume header zeroization strictly for `mr0 == 2` (`WipeRequested`).
- **Verification & Positive Control:**
  - Host suite: `CARGO_INCREMENTAL=0 cargo test --manifest-path kash-ui/kash-ui/Cargo.toml -p kash-ui-core --lib --offline` -> `162 passed; 0 failed` (`UI_EXIT=0`).
  - Positive control: `--features kash-ui-core/test-bypass -- lock_empty_password_rejected` -> `FAILED` at `crates/kash-ui-core/src/shell/lock.rs` (`BYPASS_EXIT=101`), proving test sensitivity.
  - Full connected QEMU P2 boot flow: `python -u tests/p2_boot_flow_test.py` -> `5/5` passed (`Install Partition 2 + Duress Slot 7`, `wrong pass -> error.png`, `power-cycle -> unlock -> desktop.png`, `-m 256` reduced tier `m=16384KiB t=4`, `Duress wipe -> right pass rejected` with `6.094%` timing delta).
  - Live VirtualBox check: [round12_02_empty_rejected.png](file:///c:/Users/Akash.J/Documents/Os%20Kash%20Try/evidence/vbox/round12_02_empty_rejected.png) confirms empty Return remains locked with `Incorrect passphrase`.
