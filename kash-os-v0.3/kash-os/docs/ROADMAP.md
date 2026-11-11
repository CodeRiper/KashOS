# Roadmap: from these crates to a booting Kash

Each milestone has an **exit test**. Do not move on until it passes.

## M0: tools and a green test run (1 to 3 days)

1. On any computer with Rust (`rustup`, stable): `cargo test --workspace` in this folder.
   **I could not run this where I wrote the code.** Expect a few small compile errors; fix
   them (or send me the output and I will fix them). *Exit: all tests pass.*
2. On a Linux machine, get a working seL4 + Rust + QEMU build:
   clone <https://github.com/seL4/rust-microkit-demo>, follow its README, and run the
   hello-world and IPC examples on `qemu_virt_aarch64`. *Exit: you see the PD print text.*
3. Read the Microkit manual (the `latest` PDF linked in ARCHITECTURE.md), chapters on
   protection domains, channels, protected procedure calls and virtual machines.

## M1: the cell manager on QEMU (about 1 week)

* Move `pd/cellmgr` into the demo's workspace. Copy its toolchain file, target spec and
  `sel4-microkit` dependency line. Fix the items marked `VERIFY`.
* Add a stub `ui` PD and two stub cell PDs. Wire a timer so `now_ms()` is real.
* *Exit:* start a cell from the UI; a gesture then a transfer is allowed; a transfer
  without a gesture, with an old gesture, or a replayed gesture is refused. (The engine tests
  already prove the logic; this proves the wiring.)

## M2: one Debian VM (1 to 2 weeks)

* Build libvmm's Linux example for QEMU. Replace its root filesystem with a minimal Debian
  (see `DEBIAN_GUEST.md`) and your hardened kernel config (`guest/`).
* *Exit:* log in on the serial console; `uname -a`; run a small program from a `.deb`.

## M3: storage and your filesystem (2 to 4 weeks, depends on your FS)

* virtIO block through the sDDF block virtualiser.
* A `crypt` PD that implements `BlockDev` with per-sector authenticated encryption and keys
  from the vault. Your filesystem on top.
* *Exit:* `kash_fs_api::conformance::run` passes on your filesystem. Reboot keeps data. Flip
  one bit on the raw disk image: the next read fails with `Integrity` (it must not return
  wrong data).

## M4: networking (2 to 3 weeks)

* sDDF virtIO net (or Ethernet driver) -> virtualisers -> **firewall PD, default deny**,
  one profile per cell -> gateway cells (Tor, VPN).
* *Exit:* the browser cell reaches the internet only through Tor; direct attempts are
  dropped; the personal cell cannot reach the browser cell's address.

## M5: many cells and the full life cycle (2 weeks)

* Three VMMs as children of `cellmgr`. Implement the Boot, Halt and Wipe orders.
* *Exit:* plant a known string in a guest, stop the cell, read its RAM region from
  `cellmgr`: it is all zeros before the next boot. Reset returns a clean template.

## M6: real hardware with an IOMMU (3 to 6 weeks)

* Tier A hardware (see ARCHITECTURE.md section 7). Enable the IOMMU/SMMU in the system
  description. Measured boot and sealing of the vault master key.
* *Exit:* a DMA test from a device behind the IOMMU cannot touch memory outside its
  mapping. Boot with a modified image: the vault refuses to unlock.

## M7: GUI (4 to 8 weeks)

* Compositor PD, input virtualiser, virtIO GPU (2D, software rendering), then a GPU driver
  VM if you need acceleration.
* *Exit:* two windows with unforgeable cell labels; a guest cannot draw outside its window
  or imitate a label; keystrokes only reach the focused cell.

## M8: hardening and evidence (continuous, start early)

* Fuzz `kash-abi` and `kash-fs-api` (`cargo fuzz`). Add model checking or proofs (for
  example Kani) for `Bucket`, `Rights` and the lifecycle state machine.
* `cargo deny check`, `cargo vet` or `cargo audit`; pin every dependency; reproducible
  builds; sign releases offline.
* Publish your threat model. Get an independent review before you tell anyone it is secure.

## M9: research items

* A Starnix-style Linux personality (run Debian binaries without a VM).
* Dynamic cells (the `dynamic-microkit` fork) or "slots".
* A Rust VMM to replace parts of libvmm.
* Verified or model-checked drivers for the most exposed paths.

---

## Added in v0.2: hardening milestones

These can run in parallel with M3 to M7. Each one has an exit test.

### H1: lock and vault (needs M3)

* Wire `kash-lock` to the vault PD. Persist `Snapshot` **before** every check. Use a TPM NV
  counter if the machine has one, a sealed file otherwise (and write down that this is
  weaker). Zero RAM at the very start of every boot, before USB or any DMA device is on.
* *Exit:* pull the power during guess number N: the counter still counts it. Reboot during a
  lockout: the delay starts again. Duress secret wipes in every state.

### H2: driver space on QEMU (needs M1)

* Write the supervisor PD (parent of the driver PDs). Create the DMA pool. Move the virtIO
  net and block drivers out of any shared PD.
* QEMU's virtIO slots share a page, so rule D2 will complain: either place the devices in
  separate pages or mark the build "development, drivers not isolated from each other".
* *Exit:* kill a driver on purpose: it restarts only after its memory is zeroed; kill it
  again and again: the delay doubles and it ends in quarantine.

### H3: permission broker and trusted UI (needs M7)

* A broker PD that holds `Broker`. The trusted UI prompts the user and is the only caller of
  `set_grant`. Indicators drawn by the compositor.
* *Exit:* an app with no grant gets no network; revoking the camera stops the stream within
  one frame and the indicator disappears.

### H4: in-guest launcher (needs M2)

* A small launcher in the guest that gets `effective(app)` from the host, calls
  `render_bwrap`, loads the seccomp filter, applies Landlock and `exec`s bubblewrap.
  Install hardened_malloc, AppArmor profiles and a portal backend.
* *Exit:* from inside a sandboxed app you cannot read another app's folder, see its
  processes, reach the network without the grant, or open the X11 or D-Bus sockets.

### H5: policy to system file generator

* A host tool that reads the cell policy and the driver set and **writes** the Microkit
  system description, so the two can never disagree. Add a test that fails if a channel
  exists that the policy does not allow.

### H6: attestation

* Measured boot into the TPM and a protocol to show the measurements to a second device.

### H7: fuzzing and proofs for the new crates

* Fuzz the supervisor and the lock state machines with random event sequences. Check with a
  model checker (for example Kani) that the failure counter never goes down except on a
  correct unlock, and that a quarantined driver is never booted.

---

## Added in v0.3: storage milestones

### H8: storage on QEMU (needs M1, M3's block driver)

* Implement `pd/storage`'s `DriverDev` over the real block driver queue (`kash-driver`
  role `Role::BlockVirtualiser`) and `HwRng` over a real entropy source.
* Wire `kash-abi` requests for disk and vfs operations (see the `TODO` in
  `pd/storage/src/main.rs::protected`).
* *Exit:* `cargo test -p kash-storage` passes on the host, then the same scenarios pass
  against the real block driver in QEMU: a cell reads back exactly what it wrote; a second
  cell cannot read the first cell's blocks even by guessing block numbers.

### H9: unlock and duress wired to storage (needs H1, H8)

* Connect `kash-lock`'s `Lock` and `StorageService::unlock`/`apply_orders`/`hard_lock` to
  the vault PD and the trusted UI.
* *Exit:* three wrong passphrases in a row throttle; the throttle survives a simulated power
  cut (persist happens before the check, per `kash-lock`'s own exit test); the duress
  passphrase wipes `/personal`'s keys and the zone becomes permanently unreadable even with
  the correct passphrase.

### H10: crypto-erase in the trusted UI (needs H8)

* A "forget this cell" action in the UI that stops the cell, calls `reset_cell_data`, and
  confirms with the person before doing it (it is irreversible).
* *Exit:* after erasing, the cell's old data cannot be recovered from the raw disk image
  even with full access to it (verify by inspecting the image directly, not just through
  the API).
