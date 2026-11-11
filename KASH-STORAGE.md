# Storage: KashFS integration

Version 0.1, added in v0.3. Code: `crates/kashfs` (the filesystem you supplied, unmodified
except for one addition noted below), `crates/kash-storage` (the glue to Kash's policy and
cell model), `pd/storage` (the seL4 protection domain). Tags as in the other documents:
**[fact]**, **[design]**, **[assumption]**.

## 1. What KashFS already gives Kash

Your filesystem already matches Kash's zero-trust rules closely, which is why the
integration is thin:

* **Four fixed zones**, each its own independent encrypted filesystem with its own keys:
  `/system`, `/application`, `/driver` (read-only at run time, writable only in "update
  mode") and `/personal` (writable, double-encrypted, its keys exist only while the user is
  logged in). This already matches the read-only template zones and the one writable,
  user-unlocked zone that `ARCHITECTURE.md` section 3.2 calls for.
* **Per-chunk keys**, so deleting a file destroys its key material: crypto-erase is built
  in, not bolted on.
* **Anchors** (`Anchor { generation, head_tag }`) let a caller refuse an older copy of a
  zone's disk: exactly the rollback defence `kash-lock`'s auto-reboot and duress-wipe design
  needs (`GRAPHENE_PARITY.md` row 11, lesson 3).
* **Quarantine on tampering**: a zone that fails an authenticated check is shut down and its
  device handed back, instead of limping on with unverified data. This is the storage
  equivalent of `kash-driver`'s crash supervisor (`DRIVERS.md` section 4): both refuse to
  trust something that just failed a check.
* **No `unsafe`**, audited RustCrypto/BLAKE3 crates, `no_std` option with `alloc`. Fits
  "no home-made crypto" and "small, testable, panic-free trusted code" directly.

## 2. What the integration adds, and why

| Problem | Kash's rule | How `kash-storage` closes the gap |
|---|---|---|
| KashFS is **path-based**. A VMM that can say "/personal/cells/work.img" could ask for any path. | Identity comes from the channel, never from the message (`kash-abi` rule 4). | `StorageService::disk_read/write/flush/info` take `(caller: CellId, sel: DiskSel)`. `sel` is `Data(n)` ("my n-th disk") or `Template` ("my boot image") — **never a path**. The path is found from the cell policy, inside the server, where the VMM cannot reach it. |
| A native app's handle, if it were a path, could be pointed at any path by a bug one call later. | Capabilities, not paths (`kash_fs_api::Vfs`'s own design). | `ScopedVfs` (`vfs.rs`) implements `Vfs` itself: every handle is rooted under one directory, rights only shrink, handles are generation-checked. It passes the **same conformance suite** as every other filesystem in Kash. |
| The cell policy's `Sensitivity::Secret` promise ("no network, `Trusted`/`System` only") must hold **on disk**, not just in RAM. | Policy rule R6. | `bind.rs` rule B5: a `Secret` volume must live in `/personal` (so its keys evaporate when the user logs out) and must be a directory tree (so it is never handed to a VM as a raw disk). |
| Two VMs must never share a disk (corruption, covert channel). | — (new rule, storage-specific). | Rule B7: a VM disk (`Backing::Disk`) must have **exactly one** holder in the cell policy. Checked before the system boots, not at run time. |
| "Erase a cell's data" must really erase it, not just unlink a directory entry an attacker could recover. | Crypto-erase, not file deletion. | `reset_cell_data` deletes the volume **file**: KashFS's own per-chunk key deletion does the rest. |
| Failed-attempt counting must happen **before** the check (`GRAPHENE_PARITY.md` lesson 1), and an older disk must be refused. | `kash-lock` rules. | `StorageService::unlock` calls `Lock::begin_attempt` and your `persist` callback **before** calling `open_zone_anchored`, and always passes the last known `Anchor`. |

## 3. One addition to your code

`crates/kashfs/src/zone.rs` gained four methods (clearly marked "added by the Kash OS
integration" in the file): `volume_read`, `volume_write`, `volume_flush`, `volume_blocks`.
They exist because `Kash::volume(path)` returns a borrowed `Volume<'_, D, R>`, and the
storage server needs to serve many short block requests from different cells without
holding that borrow across a yield point, while still going through `target()`/`after()` so
a `Tamper` found while serving a disk quarantines the zone exactly like every other call
does, and a read-only template zone can be **read** without entering update mode. Everything
else in `crates/kashfs` is exactly what you uploaded.

## 4. The storage server

```
 VM cell  -- "read block N of my disk 0" (DiskSel::Data(0), no path) -->  storage PD
 trusted UI -- "erase work's data" / "unlock /personal" -->               storage PD
                                                                                |
                                                             kash_storage::StorageService
                                                                /          |          \
                                                      kash-policy      kash-lock     kashfs
                                                    (who may touch    (throttle,    (zones,
                                                     what — B1-B9)     duress)      crypto)
                                                                                |
                                                                 block driver PD (its own
                                                                 protection domain, boxed
                                                                 in by kash-driver's rules)
```

* **`bind.rs`**: nine static rules (B1 to B9, table above and in the file) that check the
  storage layout against the cell policy before anything boots.
* **`vfs.rs`**: `ScopedVfs`, the capability-style `kash_fs_api::Vfs` adapter for native apps
  and services.
* **`service.rs`**: `StorageService`, the run-time object. `disk_read`/`disk_write` for VMs;
  `vfs` for native holders; `reset_cell_data` for crypto-erase; `unlock`/`hard_lock`/
  `apply_orders`/`checkpoint_anchors` for the `kash-lock` integration; `drain_events` for
  tamper and rollback notices to the UI and the driver supervisor.
* **`pd/storage`**: the Microkit protection domain. Like `pd/cellmgr`, it is a **fail-closed
  skeleton**: the block device and the RNG are `todo!()` stubs, so nothing can silently
  report success before you wire the real driver queue and a real hardware RNG source.

## 5. Where keys live, end to end

```
 passphrase --Argon2id--> zone key --(per-zone)--> per-file key --(per-chunk)--> chunk key
     |                        |                          |                          |
  never stored          in RAM only while       in the zone's metadata,      wraps each 4 KiB
                         the zone is open         itself encrypted            chunk; delete the
                         (user_unlock zones:      with the zone key           file -> chunk keys
                          only while logged in)                                are gone for good
```

Combined with `kash-lock`: the **failure counter** lives in tamper-resistant storage
(outside KashFS, see `kash-lock`'s `Snapshot`), the **anchor** lives outside the disk it
protects (see `AnchorStore`, also outside KashFS), and only the **zone key** lives inside
KashFS's own header, which is exactly where the duress wipe (`wipe_locked_device`) and
GrapheneOS-style auto-reboot (`Kash::lock`, called by `StorageService::hard_lock`) destroy
it from.

## 6. Honest limits

1. **None of this has been compiled.** Like the rest of Kash, it was written and
   cross-checked by hand (syntax balance, import resolution, a line-by-line re-read of every
   KashFS signature it calls) but never run through `rustc`. Run `cargo test -p kash-storage`
   first.
2. **`ScopedVfs::rename`** of a file is copy-then-remove (not crash-atomic: a crash between
   the two leaves the data under the new name but not yet removed from the old one) and
   never renames a directory — see the doc comment in `vfs.rs` for the exact reasons.
3. **`ScopedVfs::write`** is a read-modify-write of the whole file (KashFS has no partial
   writes for plain files, only for volumes), capped at `MAX_TREE_FILE` (16 MiB). Big data
   belongs in a `Backing::Disk` volume, not a tree.
4. **The driver dependency is a stub.** `pd/storage`'s `DriverDev` and `HwRng` are `todo!()`.
   Until they are implemented, the storage PD cannot boot — on purpose: see `docs/ROADMAP.md`
   milestone H1.
5. **`StorageConfig::reference`** (sizes, paths) is an example for the reference cell policy,
   not a recommendation. Pick real sizes for your hardware.
