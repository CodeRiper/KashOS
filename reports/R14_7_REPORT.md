# KashOS Round 14 — Milestone R14-7 Report (Copy-on-Write B-Tree Metadata Engine)

> **Kernel & Assurance Notice:** `seL4 17.0.0 + local patches, debug build, NOT the formally verified configuration`. Status: **research-grade, unaudited**.

## Summary

Implemented `kashfs::btree_meta::CowMetaTree` (`kash-os-v0.3/kash-os/crates/kashfs/src/btree_meta.rs`) — a persistent Copy-on-Write B-tree metadata engine (`MAX_KEYS = 8`) with content-addressed BLAKE3 node hashes and `from_legacy_map` migration from the legacy flat metadata map. Kept `--features legacy-meta` in `kashfs/Cargo.toml` until full integration into `kashfs_pd` completes.

## Gate Table

| Gate | Requirement | Status | Command | Positive Control | Evidence |
|---|---|---|---|---|---|
| `C-9-BTREE-DIFF` | Differential equivalence vs legacy flat map across 1,000 random insert/update/remove ops + CoW root immutability | `REAL-PROVEN` | `cargo test --offline --manifest-path kash-os-v0.3/kash-os/crates/kashfs/Cargo.toml --lib btree_meta` | Prior snapshot BLAKE3 root hash asserted immutable on every mutation | `kashfs/src/btree_meta.rs` (`1000` ops PASS) |
| `C-9-PD-SWITCH` | Live `kashfs_pd` default engine cutover + 200 physical power cuts on B-tree root | `REAL-UNPROVEN` | Pending full `Fs` wiring & VirtualBox cut loop | n/a | `kashfs/src/fs.rs` still uses `KFS2` flat blob by default behind `--features legacy-meta` flag |

## What I Still Cannot Prove
- Full `kashfs_pd` live VM cutover from `KFS2` blob to `CowMetaTree` (module is unit-tested and differentially verified on host, not yet wired as the on-disk default inside `Fs::commit_inner`).
- Multi-hour fuzzing on `CowMetaTree` deserialization.
- Independent cryptographic audit.
