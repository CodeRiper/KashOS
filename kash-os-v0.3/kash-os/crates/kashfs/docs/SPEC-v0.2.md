# KashFS Specification: version 0.2 changes

This file adds to the document "KashFS Specification v0.1" (sections 1 to 15). Where it disagrees with
that document, this file wins. The Rust crate is `kashfs` v0.2 (still an uncompiled draft).

## 1. Faster

| Change | Why it helps |
|---|---|
| Multi-block device I/O: neighbouring chunks are read and written with one call (`read_blocks`, `write_blocks`); override them with SD multi-block commands | An SD card pays a delay per command, and a multi-block command pays it once. SD drivers in Linux and Zephyr gained throughput from multi-block transfers (sources 33, 34, 35). |
| Group commit and no-op commit: `set_commit_every(n)`; a commit with nothing changed writes nothing | Every commit rewrites the metadata, switches the root record and erases the old chain. Fewer commits means far fewer writes. |
| `overwrite_on_erase(false)` for flash | The key is what erases. Overwriting old ciphertext on flash only costs time and wear, because the controller remaps it anyway. Keep it on for hard disks. |
| `benches/throughput.rs` | Measures serial, 2 and 4 threads, with and without double encryption, so you tune on the real Pi instead of guessing. |

Still true: the SD card is the limit (about 20 to 43 MB/s on a Zero 2 W), so all of this is about not wasting
card time. No speed-up numbers are claimed until you run the benchmark and a real SD test.

## 2. More secure

- **Hedged keys.** Headless boards can start with very little randomness. A study of network devices found
  many that generated weak keys at first boot (source 36), and MITRE's list of embedded-device mitigations
  includes making the generator wait for enough entropy (source 37). KashFS now mixes fresh random bytes with a
  secret and a context for every chunk key (secret: a key derived from the volume key; context: chunk id and a
  counter) and for the volume key itself (secret: the key derived from your passphrase). If the random
  generator is weak or repeats, keys stay secret and distinct. The chunk nonce is now the chunk id as well, so
  two chunks never share a key and nonce pair.
- **Generator health check.** `CheckedRng` refuses output that is stuck or repeats. Wrap your Pi generator in it.
- **Volume key not kept in RAM.** Only subkeys stay. Changing a passphrase or setting the duress passphrase
  asks for a current passphrase.
- **Tamper lockdown.** If stored data fails its tag while running, the call returns `Tamper`, the zone is shut
  down at once (keys wiped, nothing committed) and its device is set aside for you to inspect
  (`Kash::take_quarantined`). At mount, a correct passphrase with metadata that fails its tag also returns `Tamper`.
- **Rollback anchor.** `Fs::anchor()` returns the generation and the tag of the root metadata. Store it outside
  the disk and give it to `mount_anchored`: an older copy of the card is refused with `Rollback`.
- **Integrity walk and scrub.** `verify()` re-checks every chunk. `scrub_free()` replaces the key of every free
  chunk, which closes the uncommitted-write gap from section 8 of the v0.1 document.
- **Zeroize features** are enabled on aes, ctr, argon2 and blake3, so expanded keys and hash state are wiped
  when dropped.

## 3. More private

- **Duress passphrase.** Header slot 7 is reserved. Typing that passphrase at unlock destroys the header and then
  looks like a wrong passphrase, the same idea as the nuke passphrase in Kali Linux (source 38). It helps only
  against someone watching you type on the device. A copy of the card made earlier is unaffected, and on flash the
  card may keep an old header.
- **Names by keyed hash.** Lookups use a keyed hash of the directory and the name, different for every volume, so
  no file name is a lookup key in RAM. Names stored in entries are wiped when dropped.
- **Idle auto-lock** (`touch`, `tick`) and `panic_wipe(zone)`.
- **Still visible to an examiner:** the device size, that a random-looking region exists, and write timing. Cover
  traffic (dummy writes) and scattered allocation would hide more but cost speed and card life, so they are not in v0.2.

## 4. Your seL4 design, compared with KashFS

| Your document | KashFS v0.2 | Verdict |
|---|---|---|
| Filesystem in user space, isolated from the kernel | KashFS is a library that needs only `BlockDev`, `Rng` and `Pool`. Run it as separate service domains (section 5). | Adopted as the deployment model |
| Layer 1: storage driver in its own domain, bound by an IOMMU | The driver domain implements `BlockDev` over IPC and never sees a key. IOMMU: I know of none for the Pi Zero 2 W's SD controller, but a card cannot choose DMA addresses, because the driver programs the DMA engine. So keep the driver domain tiny with one DMA buffer. An IOMMU matters for PCIe or USB disks on bigger boards. | Adopted, adjusted for this board |
| Layer 2: XTS-AES-256 | Not used. XTS has no authentication: a changed block decrypts to garbage instead of giving an error. It is also slow without AES instructions on this chip, and Raspberry Pi recommends a ChaCha-based cipher for it (source 5). KashFS uses XChaCha20-Poly1305 per chunk with the tag in the parent pointer, and optional AES-256-CTR inside. | Replaced on purpose |
| Master key from a TPM or secure element | `combine_factors(passphrase, secret)`: pass the TPM-unsealed secret as the second factor. The Pi Zero 2 W has no TPM, but SPI TPM 2.0 modules (Infineon SLB9670) exist for all Pi models (source 39). | Supported; needs add-on hardware |
| Zeroize after every use | Done for chunk keys, plaintext buffers, job buffers, Argon2 memory, expanded keys, file names, and now the volume key. Limit: while a zone is unlocked its keys must be in RAM, so zeroize narrows the exposure but does not protect a running machine. Published cold-boot attacks used AES key schedules left in RAM; ChaCha uses its key directly. Lock on idle and power off when done. | Done, with an honest limit |
| Layer 3: Merkle tree, root hash in root-task memory, lockdown on mismatch | The pointers carry Poly1305 tags up to the root record, which is a Merkle-style tree. The in-RAM metadata is the trusted copy. Any mismatch gives `Tamper` and lockdown. Correction: a root hash in RAM is lost at power-off, so rollback across reboots needs an anchor in a TPM NV counter or on a USB token. | Adopted, with one correction |
| Layer 4: universal formats through a block abstraction, one container domain per format | `create_volume`, `open_volume`, and `Volume` implements `BlockDev`, plus `read_at` and `write_at`. Volumes are sparse and copy-on-write. Hand a container domain only its `Volume`. | Adopted |
| Threats: cold boot, bus sniffing, malicious input | Bus sniffing and swapped cards: everything on the card is ciphertext with tags. Malicious input: the metadata parser is bounds-checked and the core forbids unsafe code, and foreign parsers live in container domains. Cold boot: see above. | Covered, limits stated |

## 5. Running KashFS as isolated domains

```
 session domain  (asks the passphrase; open_zone / lock / touch / tick)
        |  IPC
 KashFS server domain  (owns the keys and one Kash; the only code that sees paths and plaintext)
        |  IPC                          |  IPC (one Volume each)
 storage driver domain              container domains (FAT32 parser, database, ...)
 (SD registers + 1 DMA buffer,      (no keys, no other files)
  implements BlockDev, no keys)
 rng domain (BCM RNG + jitter) feeds the server;  crypto workers (Pool) run on spare cores
```

seL4 lists Raspberry Pi 3B, 4B and 5B among its supported platforms. The Zero 2 W is not listed, although it uses
the same SoC as the Pi 3 (sources 40, 41, 2). Microkit lists only the Pi 4B (source 42), so Microkit on a Zero 2 W
would need a platform port. You do not need seL4: the same split works in your own kernel with separate address spaces.

## 6. Added Pi hardware (optional)

An SPI TPM 2.0 gives you three things at once: a sealed second secret for /personal, a monotonic NV counter to
hold the rollback anchor, and a hardware random source for the generator. It adds hardware and a TPM driver. It
does not fix the unsigned boot partition.

## 7. Updated roadmap

M2 log-structured allocator with 4 MiB segments and a power-loss simulator. M3 copy-on-write B-tree metadata
(removes the whole-metadata rewrite). M4 kernel glue, SD DMA driver with multi-block commands, RNG, TPM.
M5 persistent workers, NEON ChaCha, benchmarks on the Pi. M6 epoch key rotation and an optional hidden zone for
hard disks. M7 fuzzing and review.

## 8. Crash safety (v0.2.1)

**A weakness found and fixed.** The Key Table was rewritten in place. If power was cut in the middle of a 4 KiB write,
the whole block could fail its tag and up to 126 chunk keys would be lost. Now a Key Table block is 8 independently
sealed 512-byte units (24 B nonce, 14 keys, 16 B tag each), 112 keys per block (overhead 0.89% instead of 0.78%). A
cut leaves every unit either old or new. This relies on a 512-byte sector write being all-or-nothing. Mirrored copies
would not do here: a stale copy would keep an erased key on disk.

**Power-loss simulator (`sim.rs`).** It records every write and flush, then rebuilds the disk as it could look after a
cut at any event, in three ways: everything written before the cut arrived, writes since the last flush were lost, or
the last write was torn (only its first 1, 3 or 7 sectors arrived). The tests mount every one of those disks and check:

1. it mounts (never `Corrupt` or `Tamper`);
2. a file is exactly the old version or exactly the new version, never damaged (removal, replacement, creation and a
   volume write are covered);
3. when a delete counts as done, the old chunks cannot be opened any more, even with the passphrase;
4. mounting a second time gives the same result.

**Fuzzing.** `fuzz/` has cargo-fuzz targets for the metadata parser and the header unlock. Both must never panic.

**Known open issues.** A header write is one block in place: a cut during a passphrase change can damage the slot that
is being changed. Chunks and metadata written by an aborted commit keep a live key until `scrub_free()`, and may carry
the names from the aborted change. The simulator tests are written but not yet run: they are the first thing to run.

## Sources added in v0.2 (numbers continue the v0.1 list; sources 2 and 5 are in that list)

2. https://docs.zephyrproject.org/latest/boards/raspberrypi/rpi_zero_2w/doc/index.html (Zero 2 W uses the Pi 3 SoC)
5. https://www.raspberrypi.com/documentation/security/security-architecture.html (Adiantum recommended for this chip)
33. https://lkml.iu.edu/hypermail/linux/kernel/2112.2/07389.html (Linux SD host driver patch on multi-block performance)
34. https://pigweed.googlesource.com/third_party/github/zephyrproject-rtos/zephyr/+/9a94168e781adc5fdb27d07ebe21c754559200b2 (Zephyr SD multi-block change)
35. https://calsol.berkeley.edu/2011/03/04/optimizing-sd-card-writes (multi-block SD writes pay the card delay once)
36. https://factorable.net/paper.html (Mining your Ps and Qs: weak keys from low entropy at first boot)
37. https://emb3d.mitre.org/mitigations/MID-047.html (MITRE EMB3D entropy mitigation)
38. https://www.kali.org/blog/emergency-self-destruction-luks-kali/ (nuke passphrase)
39. https://pinout.xyz/pinout/letstrust_tpm (SPI TPM 2.0 module for Raspberry Pi)
40. https://docs.sel4.systems/Hardware/ (seL4 supported platforms)
41. https://research.csiro.au/tsblog/sel4-raspberry-pi-3 (seL4 on the Raspberry Pi 3)
42. https://docs.sel4.systems/projects/microkit/platforms.html (Microkit supported platforms)
