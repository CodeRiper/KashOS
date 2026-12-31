<div align="center">

# KashOS — Capability-Isolated Microkernel OS

**A compartmentalized, privacy-first `x86_64` operating system built on seL4 17.0.0 + freestanding Rust `#![no_std]` protection domains, self-healing encrypted KashFS storage, and hardware-enforced app isolation.**

[![Site](https://img.shields.io/badge/Interactive%20Site-coderiper.github.io%2FKashOS-0ea5e9?style=for-the-badge)](https://coderiper.github.io/KashOS/)
[![Release](https://img.shields.io/badge/Release-v0.14.0--vmm8-6366f1?style=for-the-badge)](https://github.com/CodeRiper/KashOS/releases)
[![Master Suite](https://img.shields.io/badge/tests%2Frun__all.py-34%20PASS%20%7C%201%20NOT--RUN%20%7C%200%20FAIL-10b981?style=for-the-badge)](#6-measured-verification-results)
[![Posture](https://img.shields.io/badge/Status-research--grade%2C%20unaudited-f59e0b?style=for-the-badge)](#7-honest-disclosure--what-is-not-working--not-run)

<br/>

<img src="docs/assets/img/desktop_overview.png" alt="KashOS Desktop Compositor" width="48%" />
<img src="docs/assets/img/fhd_perm_prompt.png" alt="KashOS Refmon Permission Prompt" width="48%" />

</div>

---

> **Honest Microkernel & Audit Notice**
> - **Posture:** **research-grade, unaudited** — all passing claims below were measured in `QEMU 9.0.0` (x86_64 TCG: OVMF UEFI & SeaBIOS MBR) and `Oracle VirtualBox 7.2.22` on Windows 11. Physical bare-metal runs (including MacBook Pro mid-2012) remain **`NOT-RUN`**, and third-party cryptography + `seL4-patches/` audits are still required.
> - **Kernel Boundary:** **`seL4 17.0.0 + local patches, debug build, NOT the formally verified configuration`** (`KernelVerificationBuild=OFF`, `KernelIOMMU=OFF` in standard VM test boots).

---

## 1. Project Goal & Design Philosophy

Modern monolithic kernels run drivers, filesystems, networking stacks, and window managers in one shared privilege ring where a single parser bug exposes the whole machine. **KashOS** separates every subsystem into isolated **Protection Domains (PDs)** and **user-app cells**:

- **Capability Confinement (`seL4` + `refmon-pd`):** No application receives ambient filesystem, network, USB, or inter-app IPC capabilities. Cross-domain access requires an explicit badged capability minted by `refmon-pd` after a system-drawn UI prompt.
- **No-Fake, Zero-Simulation Engineering:** Built under automated CI checks (`tools/no_fake_check.py`) that fail on hardcoded mocks, stub pass flags, or unverified test strings, paired with positive controls (deliberately broken `--features no-*` flags must make gates fail).
- **Sub-100 MiB Memory Footprint:** Engineered for aging hardware as well as modern VMs — reaching interactive `/dev/tty3` CLI at **`64 MiB`** and the full composited desktop at **`80 MiB`** on QEMU (`96 MiB` on VirtualBox).
- **Forensic & Hardware Defense:** Ciphertext-only Reed-Solomon self-healing storage (`KashFS`), `LBA 2040` monotonic rollback throttle, duress credential timing equalization, RAM-only scratch USB Airlock, hardware capability kill switches, and unified hardened heap protection across all 13 PD crates.

---

## 2. System Architecture

```text
+-----------------------------------------------------------------------------------+
| SANDBOXED .kapp v2 APPS (Ed25519 Signed, Zero Ambient Caps, Per-App Zones)        |
|  Terminal | Files | Settings | Browser | Notes | Calculator | Photos | ActMon | About
|  [Linux ABI Cell (L1-L3): Static musl ELFs & busybox.elf via syscall trap 0f 05]  |
+-----------------------------------------------------------------------------------+
| TRUSTED SYSTEM PROTECTION DOMAINS (Freestanding Rust #![no_std] + Guard Pages)    |
|  rootserver (supervisor) | refmon-pd | policy-pd | ui-pd (Liquid Glass 16b/32b)   |
|  kashfs-pd (XChaCha20-Poly1305 + Argon2id + RS Parity + BLAKE3 Merkle + LBA 2040) |
|  storage-pd (AHCI/NVMe/ATA) | usb-pd (xHCI/EHCI Airlock) | net-pd | gateway-pd    |
+-----------------------------------------------------------------------------------+
| MICROKERNEL & BOOT LAYER                                                          |
|  seL4 17.0.0 (debug build + local patches) <- Hybrid UEFI GOP + SeaBIOS MBR Boot  |
+-----------------------------------------------------------------------------------+
```

---

## 3. What Is Currently Working (`REAL-PROVEN` in VMs)

| Subsystem | Verified Capability & Measured Metrics | Evidence / Report |
|---|---|---|
| **Hybrid Boot (UEFI + SeaBIOS MBR)** | Identical `160 MiB` layout (`GPT` + `FAT32 ESP @ LBA 2048` + `KashFS @ LBA 262144` + SeaBIOS MBR) boots natively in OVMF UEFI and legacy SeaBIOS | [`reports/R13_8_REPORT.md`](reports/R13_8_REPORT.md) |
| **Sandboxed `.kapp` v2 Apps** | All **9** exposed Dock apps run as isolated Ed25519-signed `.kapp` PDs (`capgraph.json` verifies `0` forbidden inter-app edges; `9/9` hostile probes blocked; Dock open -> diff -> close -> zeroize) | [`reports/R13_3_REPORT.md`](reports/R13_3_REPORT.md) |
| **KashFS Encrypted Self-Healing FS** | Post-encrypt Reed-Solomon parity (`H-1`), RAM scrubber (`H-2`), BLAKE3 Merkle tree (`H-3`), `LBA 2040` rollback guard (`H-4`), hidden second volume (`H-6`), adaptive Argon2id (`16 MiB` floor), `200/200` QEMU power-cuts (`1,760.99 s`), `55.0M` fuzzer iterations (`0` crashes), `520 MB` `pmemsave` zero-hit RAM wipe | [`reports/R13_2_REPORT.md`](reports/R13_2_REPORT.md) |
| **Duress Timing Equalization** | Wrong passphrase vs. duress path equalized over `1,000` paired trials: **`0.315%` mean diff** / **`2.073%` p95** (`0.812%` in VM; positive control `--features no-duress-equalize` fails at `111.207%`) | [`reports/R13_1_REPORT.md`](reports/R13_1_REPORT.md) |
| **USB Airlock & Hardware Kill-Switches** | Default-deny boot USB policy; external hub (`0409:55aa` / `8087:0024`) + xHCI/EHCI downstream HID routing; RAM-only SCSI BOT scratch blocks ELF drops; live Network/USB capability revocation (`EP_FRAME_TX` delete + TCB suspend); `0xCF9` lock-screen reset; random MAC with `0` DHCP Option 12/61 leaks | [`reports/R13_4_REPORT.md`](reports/R13_4_REPORT.md), [`reports/R13_8_REPORT.md`](reports/R13_8_REPORT.md) |
| **Multi-User Zones & Scripting CLI** | AEAD `/system` user store; strict 3-user isolation (`bob` & `admin` denied `alice`'s zone); First-Run Admin wizard; `if`/`for`/vars/`$?` scripting shell + pure-Rust SHA-256 / BLAKE3 | [`reports/R13_5_REPORT.md`](reports/R13_5_REPORT.md) |
| **Memory & 600-Frame Compositor** | **`64 MiB` CLI** & **`80 MiB` Desktop** on QEMU TCG; **`96 MiB` Desktop** on VirtualBox; `0` 2 MiB heap retype failures across `32/32` RAM profiles; `p95 <= 14.26 ms` (QEMU TCG) & `p95 <= 7.197 ms` (VirtualBox) across 3,600 frames; 6 adaptive scaling modes (`800x600` to `2560x1600`) | [`reports/R13_6_REPORT.md`](reports/R13_6_REPORT.md) |
| **Hardened Heap, A/B Updates & Linux L1–L3** | Unified `FreeListAllocator` (guard `#PF` pages, 16B redzone canaries, zero-on-free, 32-slot quarantine) across all **13/13** PD workspace packages; Ed25519 + monotonic rollback A/B updates; static musl ELF + `busybox.elf` multicall (`selftest`, `echo`, `uname`, `id`, `cat`, `false`) | [`reports/R13_7_REPORT.md`](reports/R13_7_REPORT.md) |
| **Silent Release Serial (`FIX-6`)** | Release ISO produces **`0 B`** on COM1 over 60s boot + idle (`selftest` positive control produces `23,455 B`) | [`reports/R13_1_REPORT.md`](reports/R13_1_REPORT.md) |
| **Security Audit Fixes (`S1–S10`)** | Client endpoint rights restricted to `0x9`/`0x1` (`s1_recv_denied=true`), offline Ed25519 `.kapp` signing seed removed from tree, bound notification lock/wipe, `refmon` `OP_PANIC_LOCK` authorization, hardcoded `b"kash"` removed (user chooses 4+ char session passphrase in live mode), W^X refused, signed quota/priority `220 < ui-pd 228` enforced | [`UNSAFE.md`](UNSAFE.md), [`evidence/security_audit_s1_s10/`](evidence/security_audit_s1_s10) |
| **Firefox ESR in seL4 VT-x/EPT Linux VM (`VMM-6..VMM-8`)** | Unmodified **Firefox ESR `140.15.0esr`** inside Alpine Linux `6.6.142-0-virt` (`640 MiB` guest RAM + `virtio-blk` ext4), native frosted KashOS rounded title bar (`1:1` `960×720` pixel-exact rendering + red radial `×` glow), glossy native Dock/Launchpad icons, zero-dependency static `X11` + `XTEST` input bridge (`tools/kash_xinput.c` verified live typing `about:about` + clicks), `RTC IRQ 8` edge-deadlock fix, CNode slot + 640 MiB frame reuse (`reused_frames=true`), `−` minimize & blocking `ui-pd` with fair prio `220` scheduling so `Files` & `System Settings` render smoothly alongside Firefox | [`tools/kash_xinput.c`](tools/kash_xinput.c), [`kash-os-v0.3/kash-os/pd/rootserver/src/vtx_linux.rs`](kash-os-v0.3/kash-os/pd/rootserver/src/vtx_linux.rs) |

---

## 3b. Latest `VMM-8` Live Captures (WSL2 KVM + `seL4 VT-x/EPT`)

<div align="center">
<table>
  <tr>
    <td align="center" width="50%">
      <img src="docs/assets/img/vmm8_firefox_about_about_live.png" alt="Firefox ESR about:about live inside KashOS" /><br/>
      <sub><b>Firefox ESR `140.15.0esr` (`about:about`)</b> — real mouse click &amp; keyboard typing over `kash_xinput` (`XTEST`) inside native `1:1` `960×720` KashOS window</sub>
    </td>
    <td align="center" width="50%">
      <img src="docs/assets/img/vmm8_files_and_settings_live.png" alt="Files and System Settings running live alongside minimized Firefox" /><br/>
      <sub><b>Native `Files` &amp; `System Settings`</b> — fair priority `220` scheduling &amp; blocking `ui-pd` keep native `.kapp` apps responsive while Firefox runs minimized</sub>
    </td>
  </tr>
</table>
</div>

> **Honest VM Networking Note:** `virtio-net` passthrough from the Linux VM cell to `net-pd` / `gateway-pd` is **not wired yet** (`NOT-WORKING` for live external HTTPS browsing inside Firefox ESR). Local X11 interaction (`about:about`, URL bar, checkboxes, scrolling, menus, minimize, close & reopen) is `REAL-PROVEN` in WSL2 KVM.

---

## 4. Visual Showcase (Real VirtualBox & QEMU Captures)

<div align="center">
<table>
  <tr>
    <td align="center" width="50%">
      <img src="docs/assets/img/settings_liquid_glass.png" alt="Settings Liquid Glass" /><br/>
      <sub><b>System Settings &amp; Liquid Glass</b> (`settings-app`, badged UI + Policy IPC)</sub>
    </td>
    <td align="center" width="50%">
      <img src="docs/assets/img/terminal_caps_ps.png" alt="Terminal ps and caps" /><br/>
      <sub><b>Sandboxed Terminal (`ps` &amp; `caps`)</b> showing 12 live seL4 PDs &amp; capability slots</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%">
      <img src="docs/assets/img/qemu_80m_desktop.png" alt="80 MiB Desktop" /><br/>
      <sub><b>80 MiB RAM Boot</b> reaching full GUI Desktop on QEMU x86_64 TCG</sub>
    </td>
    <td align="center" width="50%">
      <img src="docs/assets/img/linux_abi_protections.png" alt="Linux ABI BusyBox & Protections" /><br/>
      <sub><b>Linux L1–L3 (`busybox.elf`) &amp; Guard Page Protections</b> inside isolated `cell-pd`</sub>
    </td>
  </tr>
</table>
</div>

Full VirtualBox/QEMU screen recordings (`R13_1.mp4` – `R13_8.mp4`) are included in [`docs/assets/video/`](docs/assets/video) and playable on the interactive [KashOS Website](https://coderiper.github.io/KashOS/).

---

## 5. Quick Start: Run or Download Release Packages

Download pre-built bootable images and the source/audit bundle from **[GitHub Releases (`v0.13.0-r13`)](https://github.com/CodeRiper/KashOS/releases/tag/v0.13.0-r13)**:
- `kashos-uefi.img` (`160 MiB`) — Hybrid GPT + SeaBIOS MBR + KashFS encrypted raw disk image (boots on UEFI and legacy SeaBIOS)
- `kashos-bios.img` (`160 MiB`) — Identical layout configured for legacy BIOS / SeaBIOS boot
- `kashos-hybrid.iso` (`64 MiB`) / `kashos.iso` (`~70 MiB`) — Bootable UEFI optical media
- `kashos-usb.img` (`128 MiB`) — Raw USB image (`tools/make_usb.ps1` / `tools/make_usb.sh` enforces Disk 0 refusal, exact disk-name confirmation, and SHA-256 read-back)
- `source.zip` & `AUDIT_REPORT.pdf` — Complete reproducible source bundle with `evidence/MANIFEST.sha256` & `evidence/PROVENANCE.json`

### Boot in QEMU (Windows / WSL / Linux)

```powershell
# Interactive QEMU helper (Windows):
powershell -ExecutionPolicy Bypass -File .\run_kashos_qemu.ps1

# Or boot the Hybrid UEFI+SeaBIOS disk directly under SeaBIOS (128 MiB RAM):
qemu-system-x86_64 -machine q35 -cpu Haswell -m 128M `
  -drive format=raw,file=kashos-uefi.img,if=ide `
  -device qemu-xhci -device usb-kbd -device usb-tablet -serial stdio
```

### Run Verification Suite Locally

```powershell
# Master 35-suite gate runner (expects 34 PASS, 1 NOT-RUN VT-x, 0 FAIL):
python -u tests\run_all.py

# Zero-simulation & unsafe ledger checks:
python tools\no_fake_check.py
python tools\audit_unsafe.py --check

# Host Rust unit tests across core crates:
cargo test --manifest-path kash-os-v0.3\kash-os\Cargo.toml -p kashfs --release --offline
cargo test --manifest-path kash-os-v0.3\kash-os\Cargo.toml -p pd_rt --features updater
cargo test --manifest-path kash-os-v0.3\kash-os\Cargo.toml -p kash-linux-abi
cargo test --manifest-path kash-os-v0.3\kash-os\pd\rootserver\Cargo.toml -p kash-rootserver
cargo test --manifest-path kash-ui\kash-ui\Cargo.toml -p kash-ui-core
```

---

## 6. Measured Verification Results

- **`tests/run_all.py` (final build):** **35 Suites | 34 PASS | 1 NOT-RUN** *(Debian Linux VM Cell — Hardware VT-x absent on TCG test host)* **| 0 FAIL** — see raw log [`evidence/test_run_all.txt`](evidence/test_run_all.txt).
- **Host Unit Tests:** **320 passed, 0 failed, 1 ignored** across `pd_rt`, `pd_rt --features updater`, `kash-linux-abi`, `kash-rootserver` (`54` tests), `kashfs --release` (`79` lib + `2` `dudect_timing`), and `kash-ui-core` (`170` lib + `1` ignored doctest).
- **`UNSAFE.md` Per-Block Audit:** `1,333` documented entries, `0` undocumented blocks (`tools/audit_unsafe.py --check`).
- **600-Frame Compositor Latency (`evidence/ui/frametimes.csv`):**
  - QEMU TCG (`p95 <= 33.0 ms`): `window_open` `0.014 ms`, `window_close` `0.030 ms`, `window_drag` `13.667 ms`, `dock_magnify` `14.260 ms`, `lock_to_desktop` `6.376 ms`, `workspace_switch` `5.658 ms`.
  - VirtualBox 7.2 (`p95 <= 16.7 ms`): `window_open` `0.002 ms`, `window_close` `0.001 ms`, `window_drag` `7.197 ms`, `dock_magnify` `5.090 ms`, `lock_to_desktop` `0.905 ms`, `workspace_switch` `3.237 ms`.

---

## 7. Honest Disclosure — What Is `NOT-WORKING` / `NOT-RUN` / `UNSUPPORTED`

Per Round 13 honesty rules (full details in [`NOT_WORKING.md`](NOT_WORKING.md), [`CLAIMS.md`](CLAIMS.md), [`THREAT_MODEL.md`](THREAT_MODEL.md), and [`AUDIT_REPORT.md`](AUDIT_REPORT.md)):

| Feature / Scope | Status | Reason |
|---|---|---|
| **Bare-Metal Physical Hardware (incl. MacBook Pro mid-2012)** | `NOT-RUN` | Tested in QEMU 9.0.0 & VirtualBox 7.2 only; awaits physical `HWREPORT.TXT` submissions via `tools/parse_hwreport.py`. |
| **Debian Linux VM Cell (Nested VT-x)** | `NOT-RUN` | Hardware nested Intel VT-x / AMD SVM unavailable on the Windows QEMU TCG test host. |
| **USB 1.1 UHCI / OHCI (`qemu_usb_tablet`, `vbox_usbtablet`)** | `NOT-WORKING` | `usb_pd` implements xHCI and EHCI only (`0` input events on legacy UHCI/OHCI). |
| **Linux VM Internet (`virtio-net` → `gateway-pd`)** | `NOT-WORKING` | External web browsing inside the `seL4 VT-x/EPT` Firefox ESR Linux VM awaits `virtio-net` bridging; local X11 clicks/typing/reopen (`VMM-8`) are `REAL-PROVEN`. |
| **Linux ABI `L4–L6` (Native non-VM `glibc`/Wayland)** | `UNSUPPORTED` | Full unmodified Linux GUI apps run via the hardware-isolated `seL4 VT-x/EPT` Linux `6.6.142` VM cell (`VMM-6..VMM-8`), not native syscall translation; static musl (`L1–L3`) runs inside `cell-pd`. |
| **Hardware Memory Tagging (`MTE`) on `x86_64`** | `UNSUPPORTED` | Absent on `x86_64`; UI shows `"Not available"`; substituted in software with guard `#PF` pages, redzone canaries, zero-on-free, and 32-slot quarantine. |
| **Hidden Dock Media Stubs (`Music`, `Player`, `Messages`)** | `UNSUPPORTED` | Removed from UI cleanly (`DEC-013`) due to absent audio codec / messaging transport. |
| **Camera / Mic / PWM Brightness / TPM2 NV / IOMMU Default** | `UNSUPPORTED` / `NOT-RUN` | Absent on standard test VMs (`KernelIOMMU=OFF` in default image; software bounce buffers + HMAC `LBA 2040` throttle used). |
| **Formal seL4 Verification & External Audit** | Required | Uses `seL4 17.0.0 + local patches, debug build, NOT the formally verified configuration`; requires external cryptography + `seL4-patches/` review. |

---

## 8. Repository Map

- [`kash-os-uefi/`](kash-os-uefi) — Custom Rust UEFI bootloader (`KSEG`, GOP probing, `BootServices` reclaim measurement)
- [`boot/bios/`](boot/bios) — SeaBIOS MBR + Stage 2 hybrid loader matching the UEFI/KashFS disk geometry
- [`kash-os-v0.3/kash-os/`](kash-os-v0.3/kash-os) — Workspace crates (`kashfs`, `kash-linux-abi`, `kash-driver`, `kash-trust`, `pd_rt`) and seL4 Protection Domains (`rootserver`, `kashfs_pd`, `ui_pd`, `refmon_pd`, `policy_pd`, `usb_pd`, `net_pd`, `gateway_pd`, `storage_pd`, `apps_pd`, etc.)
- [`kash-ui/`](kash-ui) — Retained-scene Liquid Glass compositor, window manager, lock screen, Settings panes, & KashShell
- [`reports/`](reports) — Milestone reports `R13_1_REPORT.md` – `R13_8_REPORT.md` with gate tables and *"What I Still Cannot Prove"* sections
- [`docs/`](docs) — Architecture/threat-model docs + the live **GitHub Pages website** ([`docs/index.html`](docs/index.html))
- [`tests/`](tests) & [`tools/`](tools) — `run_all.py` suite, hostile containment tests, VirtualBox/QEMU harnesses, fuzz runners, USB flash scripts
