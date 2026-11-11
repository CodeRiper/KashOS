# Kash OS: architecture, threat model and honest limits

Version 0.1, 23 October 2026.

Tags used in this document:

* **[fact]** comes from a source listed in section 10. I read it in October 2026.
* **[design]** is my proposal for Kash. You can change it.
* **[assumption]** I could not confirm it. Check it before you rely on it.

---

## 1. What Kash is, and what it is not

**Goal.** An operating system for laptops, desktops and single-board computers where every
group of applications lives in its own isolated **cell**. It is built on the seL4 microkernel,
with a Rust userspace, and it runs unmodified Debian applications inside the cells. Privacy
is the default: no telemetry, no network unless the policy gives it, no data moving between
cells unless the human asked for it.

**Not goals for version 1:** phones, Android apps, GPU acceleration, a formally verified
userspace, replacing the firmware.

---

## 2. What exists today (research, October 2026)

* **[fact]** seL4 16.0.0 and Microkit 2.3.0 were released on 22 July 2026. Microkit 2.3.1
  followed on 18 September 2026.
* **[fact]** Microkit is a *static* framework. You describe every protection domain (PD),
  memory region and channel in one file at build time. At most **63 PDs** can exist.
  Mainline Microkit does not create new PDs at run time. A separate fork (`dynamic-microkit`)
  explores that.
* **[fact]** Microkit supports AArch64, RISC-V 64 and x86-64. Version 2.3.0 added x86-64
  IOMMU configuration, a domain scheduler (time partitioning), capability sharing between
  PDs, per-PD FPU control and AArch64 platforms that run in EL1.
* **[fact] What "verified" really covers.** seL4's proofs apply to specific kernel
  configurations. AArch64 including hypervisor mode (EL2) has a functional-correctness proof.
  The verified x86-64 configuration does **not** include VT-x virtualisation. **No verified
  configuration includes IOMMU/SMMU.** Microkit always uses the "MCS" kernel configuration,
  whose proofs are due to finish for RISC-V in 2026 and for AArch64 in 2027. So a Microkit
  system with VMs is only partly inside the proofs today. Confidentiality proofs for AArch64
  were completed in August 2026.
* **[fact]** seL4 16.0.0 fixed a VM-escape bug in the unverified x86-64 VT-x configuration.
  Real bugs do live in the VM layer, which is exactly the layer Kash depends on.
* **[fact]** Rust: the seL4 Foundation maintains `rust-sel4` (crates `sel4`, `sel4-microkit`,
  a root-task runtime and more) and a `rust-microkit-demo`. A PD is a `no_std` Rust program
  with a `#[protection_domain]` entry point and a `Handler` trait.
* **[fact]** VMs: `libvmm` runs Linux guests under Microkit on AArch64 and x86-64. On x86-64
  it needs an **Intel** CPU with VT-x. It provides virtIO block, net, console and sound. It
  is written in C and is young research software.
* **[fact]** Drivers: the sDDF / LionsOS projects have native drivers for serial, timer,
  Ethernet (several chips and virtIO) and storage (i.MX8 SD, virtIO, NVMe on x86). **GPU and
  sound are done by Linux driver VMs.** I found no native USB or Wi-Fi drivers in the lists I
  read.
* **[fact]** DMA protection: seL4 has Intel VT-d and Arm SMMUv2 support, but those
  configurations are outside the verified set.
* **[assumption]** Boards: Microkit's platform page listed Raspberry Pi 4B, several i.MX8M
  boards, ZCU102, ROCKPro64 and others. That page looked older than the rest, so check the
  current list for your board.
* **[fact]** Running Linux programs: the seL4 lead's advice is that Linux libraries and
  programs are a virtualisation case: run Linux in a VM, or paravirtualise. The closest
  "run Linux binaries natively" design is Fuchsia's *Starnix* (a user-space Linux syscall
  layer).

---

## 3. The design

### 3.1 Layers

```
+--------------------------------------------------------------------------+
| CELLS  (one VM each, Debian inside)                                      |
|  personal   work   browser(Tor)   untrusted(Tor)   disposable(Tor,amnesic)|
+--------------------------------------------------------------------------+
| TRUSTED CORE  (native Rust PDs, small, audited)                          |
|  cellmgr + policy   vault (keys)   ui (compositor+input)                 |
|  crypt (block AEAD)   YOUR FILESYSTEM                                    |
+--------------------------------------------------------------------------+
| DRIVERS and SERVICES  (assumed hostile, boxed in)                        |
|  net driver + virtualisers + firewall PD   block driver   timer          |
|  usbvm (Linux driver VM)   netvm (Wi-Fi, Linux driver VM)                |
+--------------------------------------------------------------------------+
| Microkit (static system)  on  seL4 kernel (MCS)                          |
+--------------------------------------------------------------------------+
| Hardware: VT-x or EL2, IOMMU/SMMU, measured boot, TPM or equivalent      |
+--------------------------------------------------------------------------+
```

### 3.2 Cells **[design]**

A cell is the unit of isolation and of policy. The policy (`kash-policy`) gives each cell:
a kind (`Service`, `Vm`, `DriverVm`), a trust level (`System` to `Disposable`), resource
limits (RAM, CPU budget per period, transfer size) and a list of explicit grants (`Cap`).
There is **no "allow all"**. An empty list is valid and means "compute in a box".

Cells run from **read-only templates**. Their private data lives on their own encrypted
volumes. A `Disposable` cell never gets writable storage and is wiped on every stop.

### 3.3 Why a static core, and the 63-PD limit **[design]**

Every VM needs its own VMM PD. Kash itself needs roughly 15 to 20 PDs for the core and the
drivers (see the table below). That leaves room for about 10 to 20 cells running **at the
same time**, not dozens like Qubes.

| Group | PDs (estimate) |
|-------|----------------|
| cellmgr, vault, ui, crypt, your filesystem | 5 |
| input, display/GPU, timer, serial | 4 |
| network driver, 2 virtualisers, firewall, gateway cells (VPN/Tor) | 5 to 7 |
| block driver and virtualiser | 2 |
| usbvm + its VMM, netvm + its VMM | 4 |
| **Core total** | **about 20** |
| One VMM per running cell | 1 each |

Options if you need more cells: (a) "slots": a fixed number of VMM slots that the cell
manager re-assigns to different personas, wiping between uses; (b) follow the
`dynamic-microkit` fork; (c) build your own root-task based manager (more flexible, much
harder to analyse).

### 3.4 Data paths **[design]**

| Resource | How it works |
|----------|--------------|
| **Network** | Cell -> virtIO-net -> virtualiser -> **per-cell firewall profile** (default deny) -> gateway cell (Tor or VPN) -> network driver or `netvm`. Hostile cells can never use `Direct`. Random MAC per boot. |
| **Storage** | Cell -> virtIO-blk -> block virtualiser -> **crypt PD** (per-volume key from the vault, authenticated encryption) -> block driver. The driver sees only ciphertext. Your filesystem sits above crypt, sees plaintext sectors and never a key. |
| **Display** | Each VM draws into its own shared-memory framebuffer. The **compositor** composes windows and draws the title bar and coloured border itself, so a guest can never fake "this is the bank cell". |
| **Input** | Only the focused cell receives keystrokes. Copy and paste hotkeys are consumed by the UI and become *gestures*. |
| **USB** | Only `usbvm` owns the controller. Devices go to a cell only by a user action in the UI. |
| **Wi-Fi** | `netvm` owns the card. It only ever sees outer traffic (already inside VPN or Tor). |
| **Audio** | Playback through a mediated service. Microphone and camera are off by default. |
| **Clipboard, files, URLs** | Cell asks `cellmgr`. Allowed only if policy links the cells **and** the trusted UI recorded a fresh, single-use gesture for exactly that transfer. Every decision is logged without the content. |

### 3.5 Debian compatibility **[design]**

* **Phase A (the plan for v1): Debian inside VMs.** Every `.deb` works, because it is real
  Linux. This is the same idea as Qubes OS. See `DEBIAN_GUEST.md`.
* **Phase B (research): a Starnix-style Linux personality.** A Rust server translates Linux
  syscalls so Debian ELF binaries run directly as seL4 processes, with no VM per app group.
  It can cut memory use a lot and shrink the attack surface, but it is a very large project
  (Fuchsia needed a whole team). Do not start it before phase A works.
* **[assumption]** Debian `armhf` (32-bit) on older Cortex-A CPUs needs 32-bit Arm
  virtualisation support in both seL4 and libvmm. Check before you plan around it.

### 3.6 Keys, boot and updates **[design]**

* **Boot:** firmware Secure Boot (UEFI) or verified boot (U-Boot) -> signed boot image ->
  measured into a TPM 2.0 if the machine has one.
* **Vault PD:** holds the master key, derives one key per volume (HKDF with the volume id),
  never exports a key, zeroizes memory after use. The master key is protected by the user's
  passphrase through a memory-hard KDF (Argon2id) and, where possible, sealed to the boot
  measurement.
* **Crypto:** use audited crates (`argon2`, `hkdf`, `chacha20poly1305` or AES-GCM-SIV,
  `zeroize`, `subtle`). **Never write your own crypto primitives.**
* **Updates:** A/B signed system images. Templates are updated inside a template cell and
  then published read-only. Offline signing key. Reproducible builds.
* **Telemetry:** none. No system component talks to the network except the updater, in a
  cell of its own.

---

## 4. Security properties and what enforces them

| # | Property | Enforced by | Tested by |
|---|----------|-------------|-----------|
| 1 | A cell can only talk to the peers its policy names | seL4 channels from the system file, plus rule R4 | `validate::tests::r4_*` |
| 2 | A cell that holds secrets never has a network | rule R6 | `r6_*` and the random-policy property test |
| 3 | Hostile cells never get raw hardware or a direct route | rules R5, R7 | `r5_*`, `r7_*` |
| 4 | No silent cross-cell data flow | gesture engine | `engine::tests::a_gesture_is_single_use` and others |
| 5 | No RAM left behind when a cell stops | lifecycle state machine | `start_stop_wipe_start`, `reset_*` |
| 6 | One cell cannot starve the others | MCS budgets and rule R3 | `r3_*` |
| 7 | The IPC parser cannot be confused | strict, canonical wire format | `decode_never_panics_and_encoding_is_canonical` |
| 8 | A cell cannot learn which other cells exist | `Status` returns only the caller's own state | by construction in `kash-abi` |
| 9 | The audit log cannot leak content | log records have no payload fields | by construction in `engine::AuditRecord` |
| 10 | Identity cannot be forged | sender = kernel-checked channel, never a message field | by construction in `kash-abi` rule 4 |

---

## 5. Threat model

| Attacker | What Kash does | Weak points |
|----------|----------------|-------------|
| Malicious website or document | Isolated cell; Tor route; no storage in untrusted cells; disposable cells | A browser exploit still owns that cell's data |
| Attacker with root inside one Linux guest | Stays inside the VM. Needs a VMM or seL4 VM-interface bug to escape | The VM layer is the least-verified part (section 2) |
| Malicious USB device | `usbvm` is untrusted, has no storage, and is behind the IOMMU | Needs a working IOMMU (see 7) |
| Buggy or malicious driver using DMA | IOMMU/SMMU confines it | **Without an IOMMU this is not defended** |
| Network attacker | Default-deny per-cell firewall; VPN/Tor gateways | The gateway cells are part of the trusted path |
| Supply chain (crates, tools) | `cargo-deny`, pinned versions, review, reproducible builds | Needs discipline; see ROADMAP M8 |
| Stolen powered-off device | Full-volume encryption, keys in the vault | Evil-maid needs measured boot plus a user check |
| Cache and timing side channels | Optional domain scheduler, core pinning, SMT off | Cannot be fully removed on shared hardware |
| Malicious firmware or CPU | **Out of scope** | |
| The user pasting secrets into the wrong place | Gestures, visible cell labels, audit log | Human error is always possible |

---

## 6. Honest comparison with Qubes OS and GrapheneOS

I cannot honestly promise "more secure than Qubes or GrapheneOS". Choosing seL4 does not
make a whole system secure by itself. What you *can* aim for is a smaller, more analysable
trusted base, and then **prove it with evidence**: tests, fuzzing, reviews and audits.

**Qubes OS** *(general knowledge; check qubes-os.org)* uses the Xen hypervisor with a
Linux admin domain, service qubes (`sys-net`, `sys-usb`, `sys-firewall`), template-based
VMs, disposable VMs and policy-controlled inter-VM calls. It has years of real use and wide
hardware support.

* Where Kash could be better: a much smaller kernel with machine-checked proofs for some
  configurations; capability-based static architecture; native Rust services instead of a
  Linux admin domain; per-cell CPU budgets; mandatory RAM wipe; a small policy engine you
  can test and fuzz.
* Where Qubes is better today: maturity, hardware support, GPU and GUI, USB and Wi-Fi that
  work on most laptops, a large community, and many VMs at once.
* Honest note: the gesture idea is similar to Qubes' secure copy and paste. It is not new.
  The VM layer (libvmm) is much younger than Xen.

**GrapheneOS** *(general knowledge; check grapheneos.org)* is a hardened Android for Google
Pixel phones. Its strength comes from exploit mitigations (a hardened memory allocator,
hardware memory tagging on recent Pixels), a strong permission model, verified boot with the
user's own keys, and the Pixel's security hardware. It supports Pixels only, because those
hardware security features are required. Kash cannot match this on phones: it has no modem,
camera or GPU stack, and no equivalent secure-element support. Kash targets a different
device class (laptops, desktops, single-board computers).

---

## 7. Hardware tiers

| Tier | Hardware | Status |
|------|----------|--------|
| **A (best assurance)** | Intel x86-64 with VT-x **and** VT-d. Microkit 2.3 has x86-64 IOMMU support and libvmm supports Intel x86-64. | **[fact]** basis; test on your exact CPU |
| A (Arm) | Arm board with a working SMMU. seL4 has SMMUv2 support (unverified). | **[assumption]** check Microkit support for your board |
| **B (development, low assurance)** | Cheap Arm boards such as Raspberry Pi 4B. | **[assumption]** I believe the Pi 4's SoC has no general SMMU for its DMA devices; I could not confirm this in my sources, so check the datasheet. Without it, do not give DMA-capable devices to VMs and prefer small native drivers. |
| **C (native cells only)** | AMD x86-64. libvmm's README requires Intel VT-x. | **[fact]**; no Debian VMs, only native Rust cells |

Memory rule of thumb **[assumption]**: a light Debian cell needs about 256 MiB; a browser
cell about 1 GiB. A 4 GiB machine runs 2 to 3 cells, an 8 GiB machine 5 to 6.

---

## 8. Things I could not verify (check before you build on them)

1. Exact `sel4-microkit` API names used in `pd/cellmgr/src/main.rs` (marked `VERIFY`).
2. The Microkit system file in `system/kash.system` was never run through the Microkit tool.
3. Current Microkit platform list and IOMMU/SMMU support per board.
4. Debian `armhf` guests (section 3.5).
5. Whether libvmm's virtIO set is enough for your GUI (virtio-gpu 2D, virtio-input).
6. All Rust code in `crates/` was written without a compiler. Run `cargo test` first.

---

## 9. Decisions needed from you

1. **First target machine:** QEMU only, an Intel x86-64 laptop with VT-d, or an Arm board
   (which one)?
2. **VMM language:** keep libvmm (C) at first and only write Rust around it, or start a Rust
   VMM now? (I recommend: keep libvmm first.)
3. **Wi-Fi and USB through Linux driver VMs:** acceptable? (There is no native alternative
   yet; Qubes does the same.)
4. **GUI approach:** compositor with virtio-gpu 2D first (software rendering), GPU later.
5. **Your filesystem:** which properties does it need (journaling, snapshots, integrity)?
   Tell me and I will extend `kash-fs-api` to match.

---

## 10. Sources

* seL4 and Microkit releases, notes and manual: <https://github.com/seL4/microkit/pull/565/files>,
  <https://docs.sel4.systems/projects/microkit/manual/latest/microkit_user_manual.pdf>
* Microkit platforms: <https://docs.sel4.systems/projects/microkit/platforms.html>
* seL4 verified configurations: <https://docs.sel4.systems/projects/sel4/verified-configurations.html>
* seL4 FAQ: <https://sel4.systems/About/FAQ.html>
* seL4 16.0.0: <https://zenodo.org/records/21491847>
* Proofcraft news 2026 (proof progress): <https://proofcraft.systems/news-2026/>
* Rust on seL4: <https://github.com/seL4/rust-sel4>,
  <https://docs.sel4.systems/projects/rust/tutorial/microkit/hello-world.html>,
  <https://docs.sel4.systems/projects/rust/tutorial/microkit/ipc.html>,
  <https://github.com/seL4/rust-microkit-demo>
* libvmm: <https://github.com/au-ts/libvmm>
* LionsOS and sDDF drivers: <https://lionsos.org/>, <https://lionsos.org/docs/components/drivers/>,
  <https://github.com/au-ts/sddf/blob/main/docs/drivers.md>
* IOMMU / SMMU for seL4: <https://sel4.systems/Foundation/Summit/2023/slides/day2-12-mao.pdf>
* Linux compatibility discussion on the seL4 list:
  <https://lists.sel4.systems/hyperkitty/list/devel@sel4.systems/message/4NZZSPV3BB7RGIBMSKYQGC5EW2RVMZ3C>
* Fuchsia Starnix RFC:
  <https://fuchsia.googlesource.com/fuchsia/+/2f81d35035ac570d51c2d2f808409f46d3e70b19/docs/contribute/governance/rfcs/0082_starnix.md>
* Qubes OS and GrapheneOS statements are from general knowledge plus 2026 guides; confirm on
  their own sites.

---

## 11. Version 0.2 additions

v0.2 adds four crates and three documents. Nothing in sections 1 to 10 was removed.

| New | What it is | Document |
|-----|------------|----------|
| `kash-driver` | Driver-space rules D1 to D10, crash supervisor, USB port policy | `DRIVERS.md` |
| `kash-lock` | Unlock throttling, duress wipe, idle lock, auto-reboot | `GRAPHENE_PARITY.md` |
| `kash-perm` | App manifests, sandbox profiles, the permission broker | `APP_SANDBOX.md` |
| `kash-sandbox` | Builds the bubblewrap command line from an app's current grants | `APP_SANDBOX.md` |

Changes to `kash-policy`: a new `Sensor` grant (microphone, camera, motion) replaces the
old raw-hardware microphone and camera; new rule **R11** (hostile cells never get sensors);
`Policy::cpu_ppm()`; and the reference volume IDs are now public.

New properties, in the style of section 4:

| # | Property | Enforced by |
|---|----------|-------------|
| 11 | A driver reaches only its own registers, IRQs and one DMA window | `kash-driver` D2 to D4 |
| 12 | A driver can only talk to the service in front of its device class | D6, by the `Role` type |
| 13 | A crashed driver restarts only after a wipe, with growing delays, and ends in quarantine | `Supervisor` |
| 14 | An app has no permission the user did not grant, and none above its cell's ceiling | `Broker` |
| 15 | An ungranted permission does not exist inside the sandbox | `render_bwrap` and its 2,048-case test |
| 16 | Guessing the passphrase cannot be sped up by cutting power or changing the clock | `Lock` |

New things I could not verify:

1. All of the new Rust code was also written without a compiler.
2. The addresses and IRQs in `kash-driver/src/reference.rs` are **made up**.
3. Microkit's behaviour when a parent restarts a child driver PD (is its memory zeroed?).
4. Whether your Arm SoC has an SMMU that Microkit can configure.
5. `bwrap --disable-userns` needs bubblewrap 0.8 or newer.
6. Support for the Wayland security-context protocol in your compositor.

Extra sources used in v0.2: the sDDF design papers
(<https://trustworthy.systems/projects/drivers/sddf-design.pdf>), the Thunderclap paper
(<https://thunderclap.io/>), the bubblewrap manual
(<https://manpages.debian.org/testing/bubblewrap/bwrap.1>), the Landlock manual
(<https://man.archlinux.org/man/landlock.7>), the hardened_malloc README
(<https://github.com/GrapheneOS/hardened_malloc>) and the GrapheneOS pages listed in
`GRAPHENE_PARITY.md`.

---

## 12. Version 0.3 additions: your filesystem, integrated

v0.3 integrates the filesystem you supplied (`crates/kashfs`) and adds `crates/kash-storage`
and `pd/storage`. Nothing in sections 1 to 11 was removed. Full detail in `STORAGE.md`.

| New | What it is |
|-----|------------|
| `crates/kashfs` | Your filesystem, unmodified except for four added methods in `zone.rs` (see `STORAGE.md` section 3) |
| `crates/kash-storage` | Binds policy volumes to KashFS paths (rules B1-B9), a capability-style `Vfs` adapter, and the storage server logic |
| `pd/storage` | The Microkit protection domain around it. Fail-closed skeleton, like `pd/cellmgr`. |

New properties, in the style of section 4:

| # | Property | Enforced by |
|---|----------|-------------|
| 17 | A VM can only ever read or write **its own** disk: the request names no path, only "my disk" | `StorageService::resolve`, by construction (no path field exists to send) |
| 18 | A `Secret` policy volume's keys exist only while the user is logged in, and are never handed to a VM as a raw disk | rule B5 |
| 19 | A VM disk is never shared between two cells | rule B7 |
| 20 | Erasing a cell's data destroys its keys, not just a directory entry | `reset_cell_data`, backed by KashFS's per-chunk keys |
| 21 | A failed unlock attempt is counted and persisted *before* the passphrase is checked | `StorageService::unlock`, reusing `kash-lock`'s rule (`GRAPHENE_PARITY.md` lesson 1) |
| 22 | An older copy of a zone's disk is refused | KashFS anchors, checked by `unlock` |

Things I could not verify, in addition to the section 8 list: whether your exact
`rust-sel4` revision's async/blocking model suits KashFS's synchronous `BlockDev` trait
directly, or needs a small shim in `pd/storage`'s `DriverDev` (see `STORAGE.md` section 6).
