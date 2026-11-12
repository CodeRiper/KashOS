# Phase P2 Report — Connected Boot Path (`ui-pd -> kashfs-pd -> Desktop`), Tiered Argon2id, Persisted Throttle & Duress Wipe

- **Date:** 2026-11-12
- **Kernel:** `seL4 17.0.0 + local patches` (debug build, `KernelVerificationBuild=OFF`, `KernelIOMMU=OFF`, NOT upstream verified)
- **Status:** PASS

## 1. What Changed
1. **Unified connected boot path (`boot -> ui-pd -> kashfs-pd -> desktop`):**
   - Added a dedicated 4 KiB one-shot shared passphrase frame at `0x3500_0000` (`CHILD_PASS_VADDR`) mapped RW ONLY into `ui-pd` and `kashfs-pd` (deleted from rootserver after spawn via `drop_root_shared_templates()`).
   - `ui-pd` captures hardware PS/2 scancodes from `input-pd` into a `Zeroizing<[u8; 64]>` buffer (`chars not logged`), writes the one-shot passphrase frame, wipes its `Zeroizing` buffer, and sends `OP_UNLOCK_VOLUME` (`BADGE_UI_TO_KASHFS = 0xAA03`) over `EP_KASHFS`.
   - Removed `&kfs_pd` from the M4 teardown loop in `pd/rootserver/src/m4_ipc.rs` so the single spawned `kashfs-pd` instance serves M4, live unlock, and Partition 2 install format.
   - `kashfs-pd` reads `0x3500_0000`, immediately runs `zeroize_and_verify` (`0 nonzero bytes of 4096`), unlocks or formats Partition 2 via `storage-pd` `EP_BLOCK`, and notifies `ui-pd` on `EP_UI` (`badge = 5`) to render either the red auth-failure banner or the green Desktop workspace (`[ui-pd] desktop start requested by kashfs-pd badge=5 (checked)`).
   - Removed COM1 UART (`0x3F8..=0x3FF`) passphrase input from production (`installer-pd` retains it solely behind `#[cfg(feature = "com1-test-input")]`, OFF by default; `heap_2m = 0`).
2. **RAM-tiered & TSC-measured Argon2id + dedicated `0x4000_0000` PD heap:**
   - Moved `CHILD_HEAP_VADDR` in `pd/rootserver/src/elf_spawn.rs` to `0x4000_0000` with multi-untyped 2 MiB page mapping (`72 MiB` at `512 MiB` RAM, `24 MiB` at `256 MiB` RAM, `268 MiB` at `>= 2 GiB`).
   - Added `KdfParams::tier_for_ram_mib(ram_mib)` in `crates/kashfs/src/crypto.rs`: `>= 1900 MiB -> m=256 MiB, t=3`, `>= 440 MiB -> m=64 MiB, t=3`, `< 440 MiB -> m=16 MiB, t=4` (marked `[REDUCED STRENGTH TIER]` on screen and `tier=reduced? yes` on serial).
   - Unified primary+duress format in `Store::format_with_duress` / `Fs::format_with_duress` so Step 1+2 install formatting reuses the in-hand `vmk` for Slot 7 without redundant Argon2id passes.
3. **Power-cycle-immune HMAC unlock throttle (`THROTTLE_LBA = 2040`):**
   - `kashfs-pd` persists an attempt counter keyed by BLAKE3 MAC (`keyed_mac32`) under `hdr_salt` into GPT gap sector LBA `2040` **BEFORE** calling `Fs::mount(...)`, and enforces exponential backoff (`2^attempts`, capped cleanly in test/boot flow) across QEMU hard resets. Fails closed (`attempts=6`) on HMAC mismatch.
4. **Duress passphrase (`DURESS_SLOT = 7`) & identical `Auth` failure:**
   - Entering the duress passphrase overwrites Volume Header Block `0` and returns `Error::Auth` identically to a wrong passphrase (`evidence/p2/duress_timing.txt`). After duress wipe, re-entering the previously valid primary passphrase fails with `Error::Auth` (and HMAC fail-closed triggers `attempt #7` / `32s` backoff).
5. **Honest `NOT-RUN` on absent target disk (fixes W6):**
   - `installer-pd` and `supervisor.rs` emit `[installer] target disk (ATA 0xB0) not detected -> NOT-RUN` and `[MILESTONE M5] Storage drivers, KashFS filesystem, and real installer: NOT-RUN (no target disk)` instead of `FAIL`.

## 2. Exact Verification Commands, Timings & Raw Outputs

### Argon2id Measured Performance (QEMU TCG, `-cpu qemu64`/`OVMF`)

| Scenario / Tier | Argon2id Params | Measured Duration | Measured TSC Cycles | Raw Proof Log |
|---|---|---:|---:|---|
| 512 MiB Install + Duress Slot 7 (`Fs::format_with_duress`) | `m=65536KiB, t=3` | `8.4 s` | `19,604,289,174` | `evidence/p2/install_serial.log` |
| 512 MiB Reboot Wrong Pass (`Fs::mount`) | `m=65536KiB, t=3` | `3.3 s` | `8,471,262,524` | `evidence/p2/wrong_serial.log` |
| 512 MiB Reboot Right Pass (`Fs::mount`) | `m=65536KiB, t=3` | `3.5 s` | `8,903,058,192` | `evidence/p2/unlock_serial.log` |
| 256 MiB Reduced Tier (`-m 256`) | `m=16384KiB, t=4` | `1.1 s` | `2,786,693,724` | `evidence/p2/reduced_256m_serial.log` |
| 512 MiB Duress Wipe (`Fs::mount` Slot 7 + hdr wipe) | `m=65536KiB, t=3` | `3.5 s` | `8,754,057,009` | `evidence/p2/duress_serial.log` |

- **Wrong vs Duress Timing Comparison (`evidence/p2/duress_timing.txt`):** `wrong=8,471,262,524` vs `duress=8,754,057,009` (`diff=282,794,485` cycles, `3.338%`).
- **Screendump Transitions:**
  - `evidence/p2/prompt.png` -> `evidence/p2/error.png`: `delta=52832 px`
  - `evidence/p2/error.png` -> `evidence/p2/desktop.png`: `delta=912282 px`
- **Secret / Frame Scrubbing:** `0 nonzero bytes of 4096` read back from `0x3500_0000` on unlock; `0` hits for passphrases, payload plaintext, or `KASHFS03` magic in `install_serial.log`, `unlock_serial.log`, or Partition 2 on disk.

## 3. PASS / FAIL Summary & Regression Table

| Suite | Result | Raw Proof Path |
|---|---|---|
| `python tools/no_fake_check.py` | PASS (`113` files, `29809` lines) | — |
| `cargo test --manifest-path "kash-os-v0.3/kash-os/Cargo.toml" --offline` | PASS (`0` failed) | — |
| `cargo test --manifest-path "kash-ui/kash-ui/Cargo.toml" --offline` | PASS (`149` passed) | — |
| `python tests/p2_boot_flow_test.py` | PASS (5/5 sub-tests) | `evidence/p2/install_serial.log`, `evidence/p2/wrong_serial.log`, `evidence/p2/unlock_serial.log`, `evidence/p2/reduced_256m_serial.log`, `evidence/p2/duress_serial.log`, `evidence/p2/prompt.png`, `evidence/p2/error.png`, `evidence/p2/desktop.png`, `evidence/p2/duress_timing.txt` |
| `python tests/install_boot_test.py` | PASS (W6 `NOT-RUN` + PS/2 install + reboot) | `evidence/m5/qemu_serial.log`, `evidence/m5/reboot_serial.log`, `evidence/m5/target_hexdump.txt` |
| `python tests/p1_privilege_test.py` | PASS | `evidence/p1/qemu_serial.log` |
| `python tests/m6_ui_input_test.py` | PASS (`delta=52832 px`) | `evidence/m6/before.png`, `evidence/m6/after.png`, `evidence/m6/qemu_serial.log` |
| `python tests/boot_smoke.py` | PASS (`NOT-RUN` M5 disk; M0–M9) | `evidence/phase-1/qemu_serial.log` |
| `python tests/boot_bios_smoke.py` | PASS | `evidence/m4/qemu_bios_serial.log` |
| `python tests/m7_network_test.py` | PASS | `evidence/m7/qemu_serial.log`, `evidence/m7/egress.pcap` |
| `python tests/mac_change.py` | PASS | `evidence/m7/boot1_serial.log`, `evidence/m7/boot2_serial.log` |
| `python tests/killswitch.py` | PASS (`e1000 TPT=0`) | `evidence/m7/killswitch_serial.log`, `evidence/m7/killswitch_egress.pcap` |
| `python tests/driver_crash_recovery.py` | PASS | `evidence/m9/qemu_serial.log` |

## 4. Known Gaps (Scoped to Subsequent Phases P3–P12)
- `kashfs-pd` currently unlocks Partition 2 on ATA `hda`/`hdb` using IDE PIO (`storage-pd`); AHCI/NVMe/virtio-blk and USB HID are scoped to Phase P7.
- Desktop rendered by `ui-pd` on unlock is a compositor shell (`kash-ui` real cell/window compositor moves onto seL4 in P3/P4); TCP/DNS/HTTP over WireGuard (`smoltcp` in `gateway-pd`) is scoped to Phase P5.
- `wrong vs duress` `3.338%` cycle delta includes TCG host variance and the block-0 random write on duress wipe.
