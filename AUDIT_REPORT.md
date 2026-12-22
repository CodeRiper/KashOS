# KashOS Round 14 Technical Audit Report (with Round 13 Baseline)

- **Date:** 2026-12-22
- **Scope:** Round 14 Milestones `R14-1` through `R14-8` (superseding Round 13 baseline below)
- **Label:** **research-grade, unaudited** (awaiting user bare-metal hardware runs, owner manual VirtualBox walkthrough, and independent third-party cryptography & seL4 patch review)
- **Microkernel Boundary:** `seL4 17.0.0 + local patches, debug build, NOT the formally verified configuration` (`KernelVerificationBuild=OFF`, `KernelIOMMU=OFF` on standard QEMU/VirtualBox boots)
- **Test Environments:** `QEMU 9.0.0` (x86_64 TCG: OVMF UEFI & SeaBIOS MBR) and `Oracle VirtualBox 7.2` on Windows 11. Physical bare-metal and manual VirtualBox owner checklist remain `NOT-RUN`.

## 0. Round 14 Executive Delta
- Restored the full original `kash-ui-core` UI (`33` Settings panes, `9` Dock apps) inside isolated per-app `app_host` PDs sharing a single read-only `KFNT` font slab (`2,820,620 B`; `ui_pd.stripped`: `4,068,960 B -> 1,250,936 B`).
- `G-UI-FREEZE`: `0.0000%` static pixel diff across all `9` apps; both `32`-pane and `8`-Dock-icon positive controls failed as required.
- Removed legacy `b"[terminal-app badge=10] dlist IPC: 0 fb caps"` literals and banned palette constants from `cell_pd/src/main.rs:704-727`.
- Vaulted `m8-disposable-cell`'s 256 frame caps into an 8-bit CNode (`4` root slots instead of `258`), resolving the selftest `#4096` root-CNode overflow.
- Added KashFS Round 14 hardening: immediate crypto-shred on delete (`--features no-immediate-shred` exits `101`), `KFS2` power-of-two metadata padding + header uniformity, forensic carving gate (`entropy=7.999833 bpb`, `0` canaries, `0` magics vs plain control `4` canaries / `0.002491 bpb`), `epoch_words`, encrypted `backup` MAC bundle, default-off `snapshot`, and `CowMetaTree` (1,000-op differential test).
- Switched `kash-os-uefi` to stream `ROOTSERVER.ELF` directly into `LOADER_DATA` pages; measured minimum bootable RAM is **`80 MiB`** (`12.2 s`); **`64 MiB`** is honestly `NOT-WORKING` (clean refusal due to `8.48 MiB` embedded `.kapp` selftest rootserver alongside OVMF).
- See `reports/R14_1_REPORT.md` .. `reports/R14_8_REPORT.md` and `docs/KASHFS_VS_FREEBSD.md`.

---

## 1. Round 13 Baseline Executive Summary & Honest Posture

Round 13 refactored and verified KashOS end-to-end under strict no-fake / zero-simulation / positive-control rules:
- Removed Round 12 leftovers (`FIX-4` purged hardcoded `wg.kashos.test` / `M5_PERSIST_PAYLOAD`; `FIX-6` silenced release COM1 `0 B` over 60s; duress timing difference equalized to `0.315%` mean / `2.073%` p95 across `1000` host pairs and `0.812%` in VM; `54` rootserver host unit tests; `UNSAFE.md` per-block coverage with `1,080` audited entries, `0` undocumented).
- Hardened KashFS (`H-1..H-14`): post-encrypt Reed-Solomon parity, RAM-only scrubber, BLAKE3 Merkle tree, monotonic `LBA 2040` rollback guard, CSPRNG block placement + random padding (`chi-square` uniform), hidden second volume, AEAD-sealed panic state, adaptive Argon2id, `pmemsave` `520 MB` zero-hit RAM wipe proof, `200/200` real QEMU power-cuts (`1760.99 s`), `55.0M` total fuzzer iterations across 4 targets (`>= 610 s` each, `0` panics), and Private Vault isolation.
- Isolated all `9` exposed apps as Ed25519-signed `.kapp` v2 PDs with live CNode `capgraph.json` (`0` forbidden edges), `9/9` hostile containment traps, Dock pixel-diff + memory wipe (`wipe_nz=0`), and hidden stubs (`Music`, `Player`, `Messages`) removed per `DEC-013`.
- Enforced USB Airlock (`DENY ALL` default, hub/MSC/BadUSB blocking, RAM-only scratch SCSI BOT ingestion), live hardware capability revocation switches, Lockdown `0xCF9` hardware reset, per-connection random MAC (`0` DHCP Option 12/61 leaks), and AEAD `5 h` TTL log.
- Implemented multi-user AEAD `/system` database (`bob` & `admin` denied `alice`'s secret-keyed zone), First-Run Admin Setup wizard, Part 6 scripting shell (`if`/`for`/vars/`$?`) & pure-Rust `SHA-256`/`BLAKE3`, strict `UI-CANNED-OUTPUT` linting.
- Tuned memory & smoothness (`64 MiB` CLI-only / `80 MiB` Desktop on QEMU TCG; `96 MiB` Desktop / `80 MiB` CLI-only on VirtualBox; `600` frames x `6` compositor ops `<= 14.26 ms` p95 on QEMU TCG and `<= 7.197 ms` p95 on VirtualBox 7.2; `6/6` GOP resolutions `800x600..2560x1600`).
- Unified `FreeListAllocator` hardened heap across all `13/13` workspace PD packages, shared multi-image Ed25519 + monotonic A/B updater (`Kernel`, `Rootserver`, `PdImage`), honest `"Not available"` / `"UNSUPPORTED on x86_64"` MTE reporting, and Linux ABI `L1–L3` (`busybox.elf` static multicall inside isolated `cell-pd`), while keeping `L4–L6` / dynamic `glibc` / Firefox `NOT-WORKING` / `UNSUPPORTED`.
- Built Hybrid UEFI + SeaBIOS MBR disk images (`kashos-uefi.img` == `kashos-bios.img` layout), EHCI + xHCI Hub downstream HID routing, real-report-only `tools/parse_hwreport.py`, and system-disk-locked `tools/make_usb.{ps1,sh}`.

---

## 2. Consolidated Round 13 Gate Ledger (`R13-1`..`R13-8`)

| Milestone | Key Gates Covered | Status | Positive Control Verified | Evidence Root |
|---|---|---|---|---|
| `R13-1` | `FIX-4`, `FIX-6` (`0 B` release COM1), `ROOT-TESTS` (`54`), `UNSAFE-AUDIT` (`1,080` entries), `DURESS-TIMING`, `CLOCK/PS-EQUALITY`, `MOUSE-7HV` (`5/7` `REAL-PROVEN`, UHCI/OHCI `NOT-WORKING`), `R13-1` UI/video | `REAL-PROVEN` (`2` legacy USB `NOT-WORKING`) | Hardcoded payload traps, `--features no-duress-equalize` (`111.2%`), static mismatch, legacy palette trap | `STATUS.md#0`, `evidence/video/R13_1.mp4` |
| `R13-2` | KashFS `H-1`..`H-14` (`200` power-cuts, `4` fuzzers `>= 10m` / `55.0M` iters, `520 MB` `pmemsave` RAM scrub, Vault) | `REAL-PROVEN` | `--features no-parity-repair`, `no-scrubber`, `no-merkle-verify`, `no-rollback-check`, `--inject-bug` | `evidence/H-1`..`H-14`, `evidence/video/R13_2.mp4`, `reports/R13_2_REPORT.md` |
| `R13-3` | `.kapp` v2 Ed25519 apps, live `capgraph.json`, `9` hostile containment probes (`c1..c9`), `9/9` Dock pixel+zeroize, ABI/media fuzzers (`250k` each) | `REAL-PROVEN` (`3` unbuilt apps hidden `UNSUPPORTED`) | Tampered `.kapp` sig, synthetic cap leak, planted decoder bug | `evidence/apps/`, `evidence/video/R13_3.mp4`, `reports/R13_3_REPORT.md` |
| `R13-4` | USB Airlock SCSI BOT scratch + ELF block, Hardware Gate revokes, Lockdown wipe + `0xCF9` reset, `pmemsave` `0` hits, random MAC link-flap, `5h` AEAD log | `REAL-PROVEN` | `--features no-usb-sanitizer`, `--features no-log-key-destroy`, `238` pre-lock RAM markers | `evidence/r13_4/result.json`, `evidence/video/R13_4.mp4`, `reports/R13_4_REPORT.md` |
| `R13-5` | AEAD `/system` multi-user accounts, 3-user secret-keyed zone isolation, First-Run Admin UI, Part 6 scripting CLI + `SHA-256`/`BLAKE3` | `REAL-PROVEN` | `--features no-user-zone-isolation` exits `101`, `test_no_fake_check.py` `7/7` | `evidence/r13_5/result.json`, `evidence/video/R13_5.mp4`, `reports/R13_5_REPORT.md` |
| `R13-6` | Min RAM (`64 MiB` CLI, `80 MiB` Desktop QEMU; `96 MiB` Desktop VBox), `600x6` frame benchmark (`p95 <= 14.26 ms` TCG / `7.197 ms` VBox), `6/6` GOP resolutions | `REAL-PROVEN` (`vbox_64m` `OOM`) | `vbox_64m` OOM (`NO`), `0.01 ms` threshold fails gate | `evidence/r13_6/result.json`, `evidence/ui/frametimes.csv`, `evidence/video/R13_6.mp4` |
| `R13-7` | Hardened `FreeListAllocator` across `13/13` PD crates, guard `#PF`, Ed25519 multi-image A/B + rollback, x86_64 MTE `"Not available"`, Linux `L1–L3` (`busybox.elf`) | `REAL-PROVEN` (`MTE` & `L4–L6`/glibc `NOT-WORKING`/`UNSUPPORTED`) | `--features no-hardened-alloc` (`rc=101`), `no-update-verify` (`rc=101`), `busybox false=1`, corrupt ELF | `evidence/r13_7/result.json`, `evidence/video/R13_7.mp4`, `reports/R13_7_REPORT.md` |
| `R13-8` | Hybrid UEFI/SeaBIOS identical layout (`LBA 262144`), Hub downstream HID behind xHCI/EHCI, real-only `parse_hwreport.py`, hardened `make_usb.{ps1,sh}` | `REAL-PROVEN` (`Bare-metal` `NOT-RUN`) | Unapproved boot hub `DENIED`, malformed HWREPORT exits `1`, `make_usb.ps1 -DiskNumber 0` lockout | `evidence/r13_8/result.json`, `evidence/video/R13_8.mp4`, `reports/R13_8_REPORT.md` |

---

## 3. Explicit Non-Claims, Unsupported Subsystems & Needed Reviews

| Item | Honest Status | Exact Boundary / Reason |
|---|---|---|
| Bare-Metal Physical PCs & MacBook Pro mid-2012 | `NOT-RUN` | Hypervisor verification only (`QEMU 9.0 TCG`, `VirtualBox 7.2`); awaits user boot + physical `HWREPORT.TXT` submission. |
| Formal seL4 Proof Guarantees | `UNSUPPORTED` (in this build) | `seL4 17.0.0 + local patches, debug build, NOT the formally verified configuration`; requires upstream verification check & independent seL4 patch review. |
| Hardware Memory Tagging (MTE) | `UNSUPPORTED` | No MTE hardware on `x86_64`; substituted with guard pages, redzone canaries, zero-on-free, and 32-slot quarantine. |
| Nested VT-x Linux VM Cells (`L4–L6` / Dynamic glibc / Firefox / Chromium) | `NOT-WORKING` / `UNSUPPORTED` | No nested VT-x/EPT on Windows QEMU TCG test host; dynamic `ld-linux-x86-64.so.2`, Wayland, DRM KMS out of scope under `<100 MiB` RAM target. |
| USB 1.1 UHCI / OHCI (`qemu_usb_tablet`, `vbox_usbtablet`) | `NOT-WORKING` | `usb_pd` supports xHCI & EHCI only (`0` events on UHCI/OHCI). |
| Physical Hardware Titan M / TPM2 NV Counter | `NOT-RUN` (absent on default test VMs) | Software HMAC `LBA 2040` throttle & Ed25519 manifest checks enforced; SSD FTL wear-leveling limits documented in `docs/THREAT_MODEL.md`. |
| Third-Party Cryptography & Kernel Audit | Required | Crypto primitives, `kashfs`, `kash-wg`, and `seL4-patches/` require independent external review before production use. |

---

## 4. Whole-System Measured Summary (Observed Artifacts Only)

- **Minimum Tested RAM:** `64 MiB` CLI-only `/dev/tty3` (`QEMU TCG`), `80 MiB` full GUI Desktop (`QEMU TCG`), `96 MiB` full GUI Desktop (`VirtualBox 7.2`; `80 MiB` reaches `/dev/tty3`; `64 MiB` fails EFI/seL4 OOM).
- **UI Smoothness (`evidence/ui/frametimes.csv`):** `600` frames x `6` operations (`3,600` frames per hypervisor): QEMU TCG `p95` `0.014–14.260 ms` (`<= 33.0 ms`), VirtualBox 7.2 `p95` `0.001–7.197 ms` (`<= 16.7 ms`).
- **Audited `unsafe` Surface:** `1,080` per-block justified entries in `UNSAFE.md` (`0` undocumented).
- **Fuzzing Effort (`H-13` + `R13-3`):** `55.0M` iterations across 4 KashFS fuzzers (`>= 610 s` each, `0` crashes) + `500k` iterations across `.kapp` ABI & media decoder fuzzers (`0` crashes).
- **Integrity Gate:** `tools/audit_unsafe.py --check`, `tools/no_fake_check.py`, `tools/generate_provenance.py`, and `evidence/MANIFEST.sha256`.
