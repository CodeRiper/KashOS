# KashFS (reference core v0.2)

An encrypted filesystem core for your own OS, aimed at the Raspberry Pi Zero 2 W and old PCs.
Rust, `no_std`-ready, `#![forbid(unsafe_code)]`, crypto only from audited crates.
The specification is the document "KashFS Specification v0.1" (sections 1 to 15) plus `docs/SPEC-v0.2.md` (what changed in v0.2).

**Status: draft. NOT audited. NOT for real secrets yet.**
**I could not compile it: my sandbox has no Rust toolchain and no internet.** Please run

```
cargo check          # first: fixes compile errors (send them to me, I will fix them)
cargo test           # then: all tests (needs the default features: std + cascade)
cargo bench --bench throughput   # optional: MB/s of the crypto pipeline on YOUR machine
```

## Namespace

```
/                    virtual root (not on disk)
|- system/           OS core, configuration          read-only at runtime, programs allowed
|- application/
|   |- cli/          command-line programs           read-only at runtime, programs allowed
|   `- gui/          graphical programs              read-only at runtime, programs allowed
|- driver/           drivers, kernel modules         read-only at runtime, programs allowed
`- personal/         ALL user data                   writable, NEVER executable, double-encrypted, locks
```

Each zone is its own encrypted volume with its own keys (`zone.rs`). Read-only zones change only in
update mode. `/application` only accepts `cli` and `gui` at its top level.

## What is new in v0.2

**Faster**
- Multi-block device I/O: `BlockDev::read_blocks/write_blocks` (default = loop). Neighbouring chunks go out
  as ONE call. Override them with SD CMD18/CMD25 in your driver.
- Group commit: `Fs::set_commit_every(n)`. A commit with nothing to do costs nothing.
- `Options::overwrite_on_erase(false)` for flash: the key is destroyed either way; skipping the overwrite saves writes.
- `benches/throughput.rs` measures serial vs threads vs double encryption.

**More secure**
- Hedged keys: every chunk key and the volume key mix fresh random bytes with a secret, so a weak or
  repeating random generator does not give keys away. The chunk nonce is the chunk id.
- `CheckedRng` refuses stuck or repeating generators.
- The volume key is no longer kept in RAM. Changing a passphrase asks for the current one.
- Tamper lockdown: stored data that fails its tag while running gives `Error::Tamper`, the zone is shut
  down (keys wiped, nothing more written) and its device is set aside (`Kash::take_quarantined`).
- Rollback anchor: `Fs::anchor()` / `Kash::anchor()` + `mount_anchored` refuse an older copy of the disk.
  Keep the anchor in a TPM NV counter or on a USB token, NOT on the disk.
- `Fs::verify()` re-checks every chunk. `Fs::scrub_free()` destroys keys of uncommitted leftovers.
- `zeroize` features on aes, ctr, argon2 and blake3 (expanded keys and hash state are wiped).

**Crash safety (v0.2.1)**
- The Key Table was rewritten in place, so a power cut in the middle of one 4 KiB write could break a whole block
  and lose up to 126 keys. A Key Table block is now 8 separately sealed 512-byte units (112 keys per block), so a cut
  leaves every unit either old or new. This assumes a 512-byte sector write is all-or-nothing.
- `sim.rs` records every write and flush, rebuilds the disk after a cut at any point (everything arrived / unflushed
  writes lost / last write torn at 1, 3 or 7 sectors) and the tests mount each result: it must mount, a file must be
  the old or the new version and never damaged, and when a delete counts as done the old chunks must not open any more.
- `cargo +nightly fuzz run metadata` and `cargo +nightly fuzz run header` (in `fuzz/`) hammer the two parsers.

**More private**
- Duress passphrase: `Store::set_duress_passphrase`. Typing it at unlock destroys the header, then looks like a wrong passphrase.
- File names are looked up by a keyed hash (no name is a lookup key) and wiped from RAM when dropped.
- Idle auto-lock (`Kash::touch` / `tick`) and `Kash::panic_wipe(zone)`.

**From your seL4 document**
- Universal formats via block abstraction: `Fs::create_volume`, `open_volume`, `Volume: BlockDev`, `read_at` / `write_at`.
  Give a container domain ONLY a `Volume`; a bug in its FAT32/ext4 parser stays inside that one file.
- Lockdown on any integrity failure, root-of-trust anchor, zeroization, driver and key service in separate domains
  (see docs/SPEC-v0.2.md). Not adopted: XTS-AES (no authentication, slow on this Pi); see the table there.

## Files

| File | Content |
|---|---|
| `src/blockdev.rs` | `BlockDev` trait (implement it for your SD driver), RAM and file devices |
| `src/crypto.rs` | keys, `Rng`, `CheckedRng`, hedged keys, Argon2id profiles, `combine_factors`, AEAD, AES layer |
| `src/header.rs` | random-looking header, 7 passphrase slots + 1 duress slot |
| `src/parallel.rs` | `Pool` trait, `Serial`, `Threads` (std scoped threads) |
| `src/store.rs` | chunks, Key Table (bounded cache), A/B root records, multi-block batches, erase |
| `src/fs.rs` | files and directories for one zone, commit, recovery, lockdown, anchor, verify, scrub |
| `src/fs/volume.rs` | ranged I/O, sparse volumes, `Volume` as a block device |
| `src/zone.rs` | zones, policies, path router, update mode, lock, idle lock, panic, quarantine |
| `src/sim.rs` | power-loss simulator (host only): rebuilds the disk as it looks after a cut at any point |
| `fuzz/` | cargo-fuzz targets for the metadata parser and the header unlock |
| `benches/throughput.rs` | MB/s check |
| `docs/SPEC-v0.2.md` | v0.2 changes, your seL4 design compared, domain layout, sources |

## Use

```rust
use kashfs::{blockdev::MemDev, crypto::{KdfParams, OsRng}, store::Options, zone::{Kash, Zone}};

let kdf = KdfParams::PI_ZERO_2W;          // 64 MiB, 3 passes, 4 lanes (TEST only in tests)
let mut k = Kash::new();
for z in Zone::ALL {
    k.create_zone(z, MemDev::new(8192), OsRng, b"passphrase", kdf, true, Options::new())?;
}
k.write_file("/personal/diary.txt", b"dear diary")?;         // double-encrypted, committed at once
k.create_volume("/personal/disk.img", 1 << 20)?;             // a 1 MiB sparse disk for a container
{
    let mut v = k.volume("/personal/disk.img")?;             // implements BlockDev: hand ONLY this out
    // v.write_block(0, &[0u8; 4096])?; v.flush()?;
}
k.set_idle_lock(5 * 60 * 1000);                              // lock /personal after 5 minutes idle
// kernel: k.touch(now_ms) on activity, k.tick(now_ms) from a timer
let anchor = k.anchor(Zone::Personal)?;                      // save it in a TPM counter / USB token
k.remove("/personal/diary.txt")?;                            // chunk keys destroyed
```

Second secret: `crypto::combine_factors(passphrase, keyfile_or_tpm_secret)`, pass the 32 bytes as the "passphrase".

## Port to the Pi Zero 2 W

- `BlockDev` with an SD driver that uses DMA (PIO is about 3x slower) and multi-block commands; 4 MiB-aligned region.
- `Rng`: BCM283x hardware RNG (discard the warm-up words) + jitter + saved seed, mixed into a ChaCha20 generator,
  wrapped in `CheckedRng`. Refuse to start until seeded.
- `Pool` with persistent workers on cores 1 to 3.
- Build with `--no-default-features --features cascade` for `aarch64-unknown-none` (or `armv7a-none-eabihf`).
- NEON ChaCha: RustCrypto `chacha20` has an aarch64 NEON backend that must be switched on; check the version.
- Optional TPM 2.0 on the SPI header (for example Infineon SLB9670 modules): sealed second secret and an NV counter for the anchor.
- Keep the boot partition tiny and secret-free: the Pi boot ROM cannot verify it.

## Honest limits

- **Flash (SD, eMMC, SSD):** old copies of pages may survive inside the controller. Overwriting a header or Key Table
  block is best effort. Keep a second secret off the card and destroy that for a real wipe. The duress passphrase and
  `panic_wipe` are best effort on flash for the same reason, and do nothing against a copy of the card made earlier.
- **Boot partition:** the Pi Zero 2 W has no secure boot; someone with physical access can replace the kernel.
- **Torn header writes:** the header is one block rewritten in place. A cut during a passphrase change can damage only
  the slot being changed (slot 0 sits inside the first sector). Keep your main passphrase in slot 0 and change other
  slots, not slot 0, on a device that may lose power.
- **Orphans of an aborted commit** (new metadata written, root not switched) keep a live key until `scrub_free()`,
  and may contain the names from the aborted change.
- **Rollback across power-off** is only detected if you keep the anchor outside the disk.
- **Cold boot / RAM:** while a zone is unlocked its keys must be in RAM. Zeroize shortens the exposure and lock removes
  it, but a running unlocked machine is not protected. Names handed to callers (`DirEntry`) are the caller's to wipe.
- **Uncommitted writes** keep a live key until `scrub_free()`; /personal commits after every change by default.
- **Metadata scale:** v0.2 still rewrites all metadata at each commit (fine for thousands of files, not millions;
  large sparse volumes are stored compactly). The B-tree design (M3) removes this.
- **Deniability:** weak on flash. No hidden zone yet.
- **Double encryption:** the inner key is derived from the chunk key: it guards against a cipher break or bug in one
  layer, not against theft of the key.
- **IOMMU:** the Pi Zero 2 W has none for the SD controller; keep the driver domain tiny instead.
- Stack: a few 4 KiB arrays per call; use pooled buffers in a small-stack kernel.
- After an I/O error from `commit()` remount.

## Roadmap

M2 log-structured allocator (4 MiB segments, cleaner) and power-loss simulator; M3 CoW B-tree metadata with
keyed-hash names; M4 kernel glue (VFS, SD DMA driver with multi-block commands, RNG, unlock screen, TPM);
M5 persistent worker pool, NEON ChaCha, benchmarks on the real Pi; M6 epoch key rotation, optional hidden zone for
hard disks; M7 fuzzing, `cargo audit`, external review.
