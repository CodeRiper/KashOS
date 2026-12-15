# KashOS Round 13 Milestone R13-2 Report — KashFS Hardening (`H-1`..`H-14`)

- **Milestone:** `R13-2` (Cryptographic & Storage Hardening)
- **Date:** 2026-12-04
- **Kernel Notice:** `seL4 17.0.0 + local patches, debug build, NOT the formally verified configuration` (`KernelVerificationBuild=OFF`, `KernelIOMMU=OFF` in default image).
- **Enforcement:** `tools/no_fake_check.py`, `tools/audit_unsafe.py --check`, `tools/generate_provenance.py`, `evidence/MANIFEST.sha256`.
- **Recording:** [R13_2.mp4](file:///C:/Users/Akash.J/Documents/Os Kash Try/evidence/video/R13_2.mp4) (`879,281` bytes, `72.9s`, VirtualBox GUI session covering empty-pass rejection, unlock, Dock Files, Terminal `passwd --duress --mode`, Settings, and `F12` panic wipe).

---

## 1. Gate Results (`H-1`..`H-14`)

| Gate | Requirement | Status | Test / Command | Positive Control | Observed Evidence / Metrics |
|---|---|---|---|---|---|
| `H-1` | Reed-Solomon GF(2^8) ciphertext parity (`ParityConfig::MULTI_EIGHTH`, repairs 1–2 corrupted blocks per stripe) | `REAL-PROVEN` | `cargo test -p kashfs --offline --lib h1_` + `tests/r13_2_kashfs_hardening_test.py` | `--features no-parity-repair` exits `101` | `evidence/H-1/result.json`, `kashfs`: `normal_test=0`, `pos_ctrl=101` |
| `H-2` | Background RAM-only ciphertext scrubber (`RamScrubber`) with zero plaintext key access or disk scrub logs | `REAL-PROVEN` | `cargo test -p kashfs --offline --lib h2_background_ram_scrubber` & `scrub::tests` | `--features no-scrubber` exits `101` | `evidence/H-2/result.json`, `fs_scrubber=0`, `unit_scrubber=0`, `pos_ctrl=101` |
| `H-3` | Authenticated BLAKE3 ciphertext Merkle tree & `expected_total` volume truncation check on mount/`verify()` | `REAL-PROVEN` | `cargo test -p kashfs --offline --lib h3_merkle_catches` | `--features no-merkle-verify` exits `101` | `evidence/H-3/result.json`, `merkle_fs_test=0`, `pos_ctrl=101` |
| `H-4` | Monotonic rollback epoch & AEAD-sealed `PanicState` enforced across mounts (`min_rollback_epoch`) | `REAL-PROVEN` | `cargo test -p kashfs --offline --lib h4_min_rollback_epoch` + `kashfs_pd` | `--features no-rollback-check` exits `101` | `evidence/H-4/result.json`, `rollback_epoch_test=0`, `pos_ctrl=101` |
| `H-5` | CSPRNG free-block allocation (`Bitmap::alloc_random`) & per-commit dummy padding chunks (`padding_chunks=2`) | `REAL-PROVEN` | `cargo test -p kashfs --offline --lib h5_randomized_allocation` | Sequential allocator fails chi-square uniformity check | `evidence/H-5/result.json`, `chi_square_uniformity_test=0` |
| `H-6` | Hidden plausible-deniability volume in `ProtectedOuterDev` upper slice with zero outer metadata pointers | `REAL-PROVEN` | `cargo test -p kashfs --offline --lib h6_hidden_volume` + `docs/THREAT_MODEL.md` | Multi-snapshot forensic boundary documented (`multi-snapshot`) | `evidence/H-6/result.json`, `hidden_volume_test=0`, `threat_model_updated=true` |
| `H-7` | `DuressMode::{CryptoErase, OpenDecoy}` + `passwd --duress --mode` CLI + `<= ±5%` timing equalization | `REAL-PROVEN` | `cargo test -p kashfs --offline --lib duress_mode_decoy_vs_wipe` + `kash-ui-core` `passwd` + `tests/p2_boot_flow_test.py` | `--features no-duress-equalize` fails timing check | `evidence/H-7/result.json`; VM cycle delta `0.002%` (`12,975,485,841` wrong vs `12,975,170,757` duress) |
| `H-8` | AEAD-sealed unlock throttle & `PanicState` (`LBA 2040`), replacing XOR mask (`NO-XOR-OBFUSCATION`) | `REAL-PROVEN` | `cargo test -p kashfs --offline --lib aead_panic_state_fails_closed` + `tools/no_fake_check.py` | Injected XOR mask probe `_xor_pos_ctrl.rs` caught by `NO-XOR-OBFUSCATION` | `evidence/H-8/result.json`, `panic_state_aead=0`, `linter_clean=true`, `positive_control_xor_caught=true` |
| `H-9` | Adaptive Argon2id calibration (`m >= 16384 KiB`, `t >= 3` floor) verified across 128/192/256/512 MiB QEMU boots | `REAL-PROVEN` | `cargo test -p kashfs --offline --lib kdf_params_round_trip` + 4 QEMU boots | `--features allow-weak-kdf` exits `101` | `evidence/H-9/result.json`: `128/192/256 MiB -> m=16384KiB t=4`, `512 MiB -> m=32768KiB t=4` (all `floor=16384KiB/3`) |
| `H-10` | Volatile `SecretBuf` + inline `Lock::pass_buf` zeroization + full 496 MiB QEMU `pmemsave` before/after `F12 PANIC LOCK` | `REAL-PROVEN` | `secret_buf_zeroizes_cleanly` + 512 MiB QEMU `pmemsave 0x100000 0x1f000000` | Fixed `Lock::pass` heap `String` leak (`0xc3c5d00`) & `.rodata` literal caught on earlier run | `evidence/H-10/result.json`: `ram_before=520,093,696 B`, `ram_after=520,093,696 B`, `passphrase_hits_after_lock=0`, `panic_lock_logged=true` |
| `H-11` | Hardware `TRIM` / `SANITIZE` (`storage_pd` ATA IDENTIFY probes) + `crypto_erase_device()` + Partition 2 carve check + FTL disclosure | `REAL-PROVEN` | `h11_crypto_erase_wipes_keys_and_invokes_trim_sanitize` + QEMU duress boot + `h12_verify.exe` carve | `h12_verify.exe` rejects erased disk (`crypto_erase_logged=true`) | `evidence/H-11/result.json`: `disk_plaintext_hits_after_erase=0`, `crypto_erase_logged=true`, `threat_model_ftl_documented=true` |
| `H-12` | 200 real QEMU power-cuts across `storage_pd` + `kashfs_pd` ATA PIO unlock/verify I/O + host `h12_verify.exe` | `REAL-PROVEN` | `python tests\h12_qemu_powercut_200.py 200` | `h12_verify.exe --corrupt-pos-ctrl` rejected (`rc=1`) | `evidence/H-12/result.json`: `200/200` cuts mounted and verified clean (`failed=0`, `1760.99s`) |
| `H-13` | Continuous fuzzing across `kashfs_header`, `kashfs_chunk`, `kashfs_merkle`, `kashfs_parity` (`>= 10 min` each) | `REAL-PROVEN` | `python tools\run_r13_2_fuzzers.py --seconds 610` | `fuzz_kashfs_merkle --inject-bug --seconds 5` exits `101` | `evidence/H-13/result.json`: header `4.35M` (`614.4s`), chunk `1.90M` (`612.4s`), merkle `34.35M` (`610.2s`), parity `14.40M` (`610.9s`), `0` panics |
| `H-14` | Private Vault (`>= 6` chars, distinct from login & duress, `120s` idle auto-lock, volatile wipe, no thumbnails/recents) | `REAL-PROVEN` | `cargo test --manifest-path kash-ui\kash-ui\Cargo.toml -p kash-ui-core --offline h14_private_vault` | Rejects reused login/duress passphrase | `evidence/H-14/result.json`, `ui_vault_test=0` |

---

## 2. Key Engineering Fixes Resolved During R13-2 Verification

1. **Bounded Argon2id Calibration in `kashfs_pd` (`H-9`):** Passed `kashfs-pd`'s own mapped heap budget (`alloc_bytes / 1024`) into `KdfParams::calibrate` instead of total system RAM, fixing an OOM panic on 512 MiB VMs while keeping the `16384 KiB / 3` minimum floor across all boots (`128..512 MiB`).
2. **Eliminated Blocking Full-Disk PIO Scrub Scans (`H-10`, `P2`):** Added `Options::eager_scrub_snapshot` / `Options::eager_format_parity`, batched `encode_stripe` & `snapshot_scrub_leaves` over multi-block `read_blocks`/`write_blocks`, and removed synchronous `scrub_background()` from `kashfs_pd`'s login critical path.
3. **Eliminated Lock Screen Passphrase Heap Leak (`H-10`):** Replaced `Lock::pass: String` in `kash-ui-core/src/shell/lock.rs` with an inline fixed `[u8; 128]` buffer zeroized via `write_volatile` + compiler fence on every clear, backspace, submit, unlock completion, and `Drop`, and replaced `kashfs_pd`'s `.rodata` disposable-zone literal with runtime entropy generation (`0` hits across `496 MiB` guest RAM after `F12`).

---

## 3. Regression Verification Summary (Post-Final Edit)

- `cargo test --manifest-path kash-os-v0.3\kash-os\Cargo.toml -p kashfs --offline --release`: `73 passed; 0 failed` (`0.73s`) + `dudect_timing`: `2 passed; 0 failed` (`0.11s`).
- `python tests\p2_boot_flow_test.py`: `5/5` phases passed (wrong/duress VM cycle diff `0.002%`).
- `python tests\round12_leftovers_test.py`: `CLOCK-EQUALITY` PASS, `PS-EQUALITY` PASS (`11 == 11`), `USB-EHCI-HUB` PASS, `MOUSE-7HV` `5/7` `REAL-PROVEN` / `2/7` `NOT-WORKING`.
- `python tests\release_silence_test.py`: PASS (`0 B` OS COM1 output on `dist/kashos.iso`; `23455 B` on selftest positive control).
- `python tests\usb_test.py`: `16/16` Part E assertions PASS (storage remains `NOT-RUN` default-denied).
- `python tools\no_fake_check.py`: `CI Gate: PASS`.

---

## 4. What I Still Cannot Prove

- **Multi-snapshot adversary against hidden volume (`H-6`):** As documented in `docs/THREAT_MODEL.md` (VeraCrypt model), an adversary who captures multiple raw-disk snapshots over time can detect sector deltas inside outer free/hidden regions.
- **Physical SSD / Flash Translation Layer (FTL) wear-leveling (`H-11`):** Software crypto-erase + `TRIM`/`SANITIZE` removes header slots and live ciphertext blocks in emulated IDE/AHCI images, while physical NVMe/SSD FTL remapping retention limits remain outside software visibility without bare-metal controller erase verification (`NOT-RUN` on physical SSDs).
- **Hardware Root of Trust / Titan M monotonic counter (`H-4`, `H-8`):** Test VMs lack physical TPM2/secure-element hardware counters; `LBA 2040` throttle & anti-rollback rely on HMAC/AEAD records on disk.
- **Independent cryptographic audit:** Argon2id, XChaCha20-Poly1305, BLAKE3, and Reed-Solomon integrations have passed host tests and 40+ min fuzzing (`55.0M` iters), not external cryptographer review.
- **Formal kernel verification:** Running `seL4 17.0.0 + local patches, debug build, NOT the formally verified configuration`.
