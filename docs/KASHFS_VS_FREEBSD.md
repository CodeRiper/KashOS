# KashFS vs FreeBSD Storage (UFS2, OpenZFS, GELI)

> **Status notice:** `seL4 17.0.0 + local patches, debug build, NOT the formally verified configuration`. KashFS is **research-grade, unaudited** until an independent cryptographic review and real-hardware runs complete.

## Research Summary (FreeBSD `geli(8)`, OpenZFS, UFS2)

- **FreeBSD `geli(8)`** (sector-level disk encryption layer):
  - Defaults to AES-XTS (128/256-bit keys) or CBC. Optional per-sector HMAC authentication (`-a`, off by default, ~11% capacity overhead at 4 KiB sectors).
  - The `geli(8)` manpage explicitly notes: *"geli will not protect your data against replay attacks"* (an attacker can restore older sectors).
  - Generates a random Master Key at init with two user key slots derived via PKCS#5v2 (~2 s calibrated). Metadata sits in the provider's **last sector** with a default backup written to `/var/backups/<provider>.eli`.
  - `geli kill` destroys in-memory Master Key copies and detaches. `kern.geom.eli.overwrites` defaults to 5 passes (not meaningful on wear-leveled SSDs). `onetime` provides random-key ephemeral swap.
  - Anti-forensic weaknesses: recognizable metadata header in the last sector, no replay protection, and external metadata backup files.
- **OpenZFS** (native encryption & copy-on-write):
  - Strong integrity via end-to-end checksums, Merkle tree, scrub, and copy-on-write commits.
  - Native encryption does **not** encrypt dataset names, snapshot names, properties, `zfs history`, cachefile paths/device names/timestamps, hostnames, GUIDs, or sizes.
  - Snapshots preserve historical versions of deleted data (forensically recoverable).
  - ARC caches require substantial RAM, unsuitable for 64–96 MiB targets.
- **UFS2**:
  - Soft updates + optional journaling (SU+J). Tiny RAM footprint, no checksums, no encryption; deleted inodes and blocks remain recoverable.

## Comparison Table

| Property | UFS2 | OpenZFS | GELI layer | KashFS (R13) | KashFS (R14) |
|---|---|---|---|---|---|
| Confidentiality | none | per-dataset, metadata leaks | AES-XTS whole disk | XChaCha20-Poly1305 per 4 KiB chunk, per-chunk key | kept |
| Integrity | none | checksums, Merkle | optional HMAC | AEAD tag + BLAKE3 Merkle + RS parity | kept |
| Replay / rollback | none | snapshots worsen | none (documented) | monotonic counter (`LBA 2040`) | + 4-word storage epoch fingerprint (`merkle::epoch_words`) |
| Header identifiable | yes | yes | yes (last sector) | random-looking | kept + chi-square & no-magic unit/forensic tests |
| Delete = unrecoverable | no | no (snapshots) | n/a | crypto-shred chunk key on commit | **immediate** crypto-shred inside `Fs::remove()` (`--features no-immediate-shred` control) |
| Hidden volume | no | no | no | yes (`H-6`) | kept, limits documented below |
| Panic wipe | no | no | `geli kill` | header + slot destroy, duress | kept |
| Metadata size padding | none | none | n/a | unpadded blob | `KFS2` power-of-two CSPRNG padding (`>= 512 B`) |
| Encrypted export/import | no | `zfs send` | `dd` | none | `kashfs::backup` MAC-authenticated ciphertext bundle |
| Snapshots | no | on (forensic risk) | n/a | none | optional, **off by default** (`retention = 0`), crypto-shreds orphan keys on delete/expiry |
| Metadata engine | static cylinder | CoW MOS/dnode | n/a | flat RAM blob | CoW B-tree (`kashfs::btree_meta`, differential 1000-op test vs legacy) |
| RAM footprint | tiny | large (ARC) | small | small | small (fits 64–96 MiB target) |
| Swap / temp policy | disk swap possible | zvol swap possible | `onetime` random-key swap | no swap | **no swap, no disk temp**; RAM-only caches |
| SSD wear-leveling caveat | all | all | all | documented | documented honestly in UI + docs |

## Honest Limits (What KashFS Does NOT Defend Against)

1. **SSD / flash wear-leveling:** Controllers remap physical blocks silently; overwriting old blocks is best-effort. Real erasure relies strictly on destroying the encryption key (and hardware sanitize/TRIM where supported).
2. **Offline full-disk rollback without a trusted counter:** Without TPM2 NV monotonic counters, an adversary who clones the entire disk at `t=0` and restores it at `t=1` can revert the disk state unless the user compares the 4-word storage epoch fingerprint recorded out-of-band.
3. **Hidden volume multi-snapshot adversary:** An adversary observing multiple snapshots of the outer volume can notice unallocated space that never changes (the same limitation VeraCrypt documents).
4. **Access-pattern and coarse size leakage:** Power-of-two metadata padding (`KFS2`) and dummy padding chunks reduce exact leakage, not eliminate it.
5. **Seized unlocked machine:** Cold-boot / live RAM extraction while unlocked can read keys in memory; KashFS mitigates this via zeroizing buffers on lock/sleep/panic/shutdown and optional auto-reboot, not against an unlocked adversary holding the machine.
6. **No independent cryptographic audit:** All designs remain **research-grade, unaudited**.
