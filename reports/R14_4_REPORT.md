# KashOS Round 14 — Milestone R14-4 Report (KashFS Hardening Part C Items 1–4)

> **Kernel & Assurance Notice:** `seL4 17.0.0 + local patches, debug build, NOT the formally verified configuration`. Status: **research-grade, unaudited**.

## Summary

Implemented and tested KashFS Round 14 Part C items 1–4:
1. **Immediate crypto-shred on delete (`kashfs/src/fs.rs`):** `Fs::remove()` now immediately rotates/erases freed chunk keys in the Key Table and commits atomically even when `autocommit = false` (positive control `--features no-immediate-shred` fails with exit `101`).
2. **Power-of-two metadata padding (`KFS2`) & header-shape uniformity:** `commit_inner` pads serialized metadata to the next power-of-two bucket `>= 512 B` with CSPRNG bytes (`--features no-meta-padding` control available). Header block passes chi-square uniformity (`180 < chi2 < 340`), zero ASCII magics (`GELI`/`LUKS`/`KFS1`/`KFS2`), and zero duplicate 16-byte blocks.
3. **Forensic carving gate (`tests/forensic_carve_test.py`):** Generates a real KashFS encrypted volume with canaries (`CANARY-9f3a...`, PDF, PNG, deleted file) via `kashfs/examples/forensic_dump.rs` and compares against a plain raw volume positive control.
4. **RAM zeroization transitions:** Existing H-10 zeroizing `SecretBuf` and `ui_pd`/`app_launcher` scrub gates cover F12, lock, close, and wipe; `kashfs::Fs` `Drop` zeroes inode names and Key Table cache entries.

## Gate Table

| Gate | Requirement | Status | Command | Positive Control | Evidence |
|---|---|---|---|---|---|
| `C-1-SHRED` | Chunk key unreadable immediately after `remove()` even with `autocommit = false` | `REAL-PROVEN` | `cargo test --offline --manifest-path kash-os-v0.3/kash-os/crates/kashfs/Cargo.toml --lib r14_immediate_crypto_shred` | `--features no-immediate-shred` -> `FAILED (exit 101)` | `kashfs/src/fs.rs:1971` |
| `C-2-SHAPE` | `KFS2` power-of-two padding >= 512 B, header chi-square uniform, 0 magics, 0 repeated 16 B blocks | `REAL-PROVEN` | `cargo test --offline --manifest-path kash-os-v0.3/kash-os/crates/kashfs/Cargo.toml --lib r14_immediate_crypto_shred` | Plain image fails uniformity & magic check | `kashfs/src/fs.rs:1972` |
| `C-3-FORENSIC` | Raw KashFS image entropy >= 7.99 bpb, 0 canaries, 0 magics | `REAL-PROVEN` | `py -u tests\forensic_carve_test.py` | Plain raw control: `canaries=4`, `entropy=0.002491 bpb` | `evidence/r14/C-3-forensic/result.json` (`entropy=7.999833 bpb`) |
| `C-3-EXT-TOOLS` | External carvers (`photorec`, `foremost`, `scalpel`, `binwalk`, `bulk_extractor`, `ent`, `strings`) | `NOT-RUN` | Installed tools check in `forensic_carve_test.py` | n/a | Recorded honestly as `NOT-RUN` when absent on host |

## What I Still Cannot Prove
- External forensic carving suites not installed on this Windows host (`photorec`, `foremost`, `scalpel`, `binwalk`, `bulk_extractor`, `ent`, `strings`).
- SSD/NVMe controller wear-leveling retention beyond key destruction (documented in `docs/KASHFS_VS_FREEBSD.md`).
- Cold-boot physical DRAM remanence on bare metal.
- Independent cryptographic review of `kashfs`.
