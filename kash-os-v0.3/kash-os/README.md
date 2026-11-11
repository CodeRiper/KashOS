# Kash OS: userspace foundation (v0.3)

A starting point for a very security- and privacy-focused operating system on the **seL4**
microkernel, with a **Rust** userspace, **Debian applications in isolated cells**, **drivers
confined in their own space**, **every app sandboxed**, and **storage built on KashFS**, an
encrypted, crypto-erasable, zoned filesystem.

**Read first:** [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) (research, design, threat model,
honest limits) and [`docs/ROADMAP.md`](docs/ROADMAP.md) (how to get to a booting system).
Also: [`docs/GRAPHENE_PARITY.md`](docs/GRAPHENE_PARITY.md), [`docs/DRIVERS.md`](docs/DRIVERS.md),
[`docs/APP_SANDBOX.md`](docs/APP_SANDBOX.md). New in v0.3: [`docs/STORAGE.md`](docs/STORAGE.md).

## What is in this folder

| Path | What it is | Status |
|------|------------|--------|
| `crates/kash-abi` | Strict, canonical IPC wire format. | Written, **not compiled yet** |
| `crates/kash-policy` | Cell policy: 11 static rules plus the runtime engine (life cycle, user-gesture transfers, rate limit, audit). | Written, **not compiled yet** |
| `crates/kash-driver` | **Driver space:** rules D1 to D10, crash supervisor, USB port policy. | Written, **not compiled yet** |
| `crates/kash-lock` | **Session security:** unlock throttling, duress wipe, idle lock, auto-reboot. | Written, **not compiled yet** |
| `crates/kash-perm` | **Apps:** manifests, sandbox profiles, permission broker (default deny, instant revocation, indicators). | Written, **not compiled yet** |
| `crates/kash-sandbox` | Builds the bubblewrap sandbox command line from an app's current grants. `std`. | Written, **not compiled yet** |
| `crates/kash-fs-api` | The contract a filesystem implements to plug into Kash, plus a reference `MemFs` and a conformance suite. | Written, **not compiled yet** |
| `crates/kashfs` | **Your filesystem.** Encrypted, zoned, crypto-erasable. Integrated unmodified except four added methods (see `docs/STORAGE.md`). | Your code; **not compiled yet** |
| `crates/kash-storage` | Binds cell-policy volumes to KashFS paths (9 rules), a capability-style `Vfs` adapter, and the storage server. | Written, **not compiled yet** |
| `pd/cellmgr` | Microkit protection domain connecting the policy engine to seL4. Fail-closed skeleton. | Skeleton |
| `pd/storage` | Microkit protection domain around `kash-storage`. Fail-closed skeleton. | Skeleton |
| `system/kash.system` | Microkit system description sketch. | Sketch, not validated |
| `guest/` | Hardening for the Debian guest kernel and sysctls. | Starting point |
| `docs/` | Architecture, roadmap, GrapheneOS map, drivers, app sandbox, Debian guest recipe. | |

**Honest status:** all Rust code was written without access to a compiler. Run
`cargo test --workspace` first. The 157 tests (including random and exhaustive property tests) are meant to catch
mistakes in the logic too, but expect a few small compile errors on the first run.

## First steps

```sh
# on any computer with Rust installed (https://rustup.rs)
cargo test --workspace
```

Then follow `docs/ROADMAP.md` from milestone M0 (and the H1 to H7 hardening milestones).

## Design rules (short)

1. **No ambient authority.** Everything a cell, driver or app can do is an explicit grant.
2. **Identity is the seL4 channel**, never a field in a message.
3. **No silent data flow between cells.** Every transfer needs a fresh, single-use gesture.
4. **No memory left behind.** Cells and drivers are wiped before they can restart.
5. **Drivers are hostile and boxed in:** own registers, own IRQs, one DMA window behind an
   IOMMU, one service to talk to.
6. **Default deny for apps.** Only the trusted UI changes a grant. Revocation cuts data off
   at once. Sensor indicators cannot be hidden.
7. **Count before you check.** Failed unlock attempts are counted and saved before the
   passphrase is compared.
8. **Fail closed.** An invalid policy never runs. A stub never reports success.
9. **Small, testable, panic-free trusted code:** `no_std`, no heap, no `unsafe`.
10. **Do not write your own crypto.** Use audited crates.

## Storage

`crates/kashfs` is the filesystem; `crates/kash-storage` is the glue to the cell policy. Read
`docs/STORAGE.md` first. If you replace `kashfs` with a different filesystem, implement
`kash_fs_api::Vfs` (with a `BlockDev` below it) and run
`kash_fs_api::conformance::run(&mut my_fs, kash_fs_api::VolumeId(0))` (enable the `reference`
feature of `kash-fs-api` in your dev-dependencies); `kash-storage`'s `ScopedVfs` is a worked
example of such an adapter.
