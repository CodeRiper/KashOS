# KashOS Round 14 — Milestone R14-5 Report (KashFS Hardening Part C Items 5–8 + FreeBSD Comparison)

> **Kernel & Assurance Notice:** `seL4 17.0.0 + local patches, debug build, NOT the formally verified configuration`. Status: **research-grade, unaudited**.

## Summary

Implemented and tested KashFS Round 14 Part C items 5–8 and documented the comparison against FreeBSD UFS2, OpenZFS, and `geli(8)`:
- **Item 5 (`merkle::epoch_words`):** Deterministic 4-word human-readable storage epoch fingerprint derived from `BLAKE3("kashfs/v1/storage-epoch-words" || generation || merkle_root)`. Verified to change across commits/rollbacks.
- **Item 6 (`kashfs::backup`):** MAC-authenticated ciphertext export/import bundle (`KFSBAK01`) wrapping raw encrypted blocks, Merkle root, and keyed BLAKE3 MAC. Verified roundtrip plus 1-byte tamper and wrong-key rejection before touching the destination device.
- **Item 7 (`kashfs::snapshot`):** Optional snapshot policy defaulting to **OFF** (`retention = 0`). Deleting or expiring a snapshot returns only unshared orphan chunk IDs for immediate crypto-shredding.
- **Item 8 (No-swap / RAM-only temp):** Verified KashOS has no swap partition, no hibernation image, and RAM-only volatile caches; documented in `docs/KASHFS_VS_FREEBSD.md` alongside FreeBSD `geli(8)` and OpenZFS caveats.

## Gate Table

| Gate | Requirement | Status | Command | Positive Control | Evidence |
|---|---|---|---|---|---|
| `C-5-EPOCH` | 4-word storage epoch fingerprint changes on new commit/rollback | `REAL-PROVEN` | `cargo test --offline ... --lib r14_immediate_crypto_shred` | `assert_ne!(w_before, w_after)` | `kashfs/src/merkle.rs`, `kashfs/src/fs.rs` |
| `C-6-BACKUP` | Encrypted ciphertext export/import roundtrip; 1-byte tamper & wrong key refused | `REAL-PROVEN` | `cargo test --offline ... --lib backup::tests` | Flip 1 byte -> `Error::Tamper`; wrong key -> `Error::Tamper` | `kashfs/src/backup.rs` |
| `C-7-SNAPSHOTS` | Default `retention=0`; delete/expiry returns only unshared orphan chunks | `REAL-PROVEN` | `cargo test --offline ... --lib snapshot::tests` | `take()` returns `None` when disabled | `kashfs/src/snapshot.rs` |
| `C-8-DOC` | `docs/KASHFS_VS_FREEBSD.md` cites `geli(8)`, OpenZFS leaks, UFS2, honest limits | `REAL-PROVEN` | Manual review | n/a | `docs/KASHFS_VS_FREEBSD.md` |

## What I Still Cannot Prove
- Offline full-disk rollback detection without a hardware TPM2 NV monotonic counter.
- Multi-snapshot adversary visibility of hidden-volume free space.
- Independent cryptographic review.
