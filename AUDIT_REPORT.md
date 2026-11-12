# Technical Audit Report: KashOS v0.3 (Real M4 IPC, M5 Argon2id, M6 GOP+PS/2, M7 WireGuard `Noise_IK`, M9)

**Workspace:** `c:\Users\Akash.J\Documents\Os Kash Try`  
**Audit Date:** 2026-11-12  
**Verification Basis:** Actual QEMU serial logs, QEMU monitor PNG screendumps, QEMU `-object filter-dump` packet captures + live `wg_peer.py` peer logs, host `qemu-img info` + raw disk hexdumps, QEMU reboot Argon2id unlock verification, `cargo test --offline` host test counts, and `tools/no_fake_check.py` CI gate output.

---

## 1. Architecture & Kernel Configuration

- **Boot Path:** Dual 64-bit UEFI (`kash-os-uefi`, `BOOTX64.EFI`, `53,760` bytes) and Legacy SeaBIOS MBR/Stage 2 (`boot/bios/mbr.s`, `boot/bios/stage2.s`) load seL4 and transition to 32-bit protected mode (`CR0.PG=0`) with Multiboot 1 info, VBE 3.0 GOP framebuffer (`1280x800x32` on UEFI), and ACPI RSDP in `config_table`.
- **Microkernel (`kernel.elf`):** seL4 `17.0.0 + local patches` (`seL4-17.0.0/src/arch/x86/kernel/boot_sys.c` config_table RSDP), compiled with `KernelVerificationBuild=OFF`, `KernelIOMMU=OFF`, and `DebugBuild=ON`. It is **NOT** an upstream-verified configuration.
- **Root Task (`pd/rootserver`) & Isolated Child PDs (`pd/*_pd`):** `#![no_std]` Rust Ring 3 (`CPL=3`) rootserver (`532,992` bytes stripped) built via Cargo (`tools/build_rust_rootserver.py`), embedding stripped `ET_EXEC` child ELFs (`policy_pd`, `kashfs_pd`, `refmon_pd`, `cell_pd`, `ui_pd`, `input_pd`).
- **Host-Tested Workspace Crates:** `kash-os-v0.3/kash-os/Cargo.toml` (`242 passed`, `1` doc-test ignored) and `kash-ui/kash-ui/Cargo.toml` (`149 passed`, `1` doc-test ignored).

---

## 2. Subsystem Honesty & Verification Matrix

| Milestone | Feature / Subsystem | Status | Proof Source / File | Exact Measured Evidence |
| :---: | :--- | :---: | :--- | :--- |
| **M0** | UEFI Loader (`BOOTX64.EFI`), VBE GOP & BootInfo | **REAL** | `kash-os-uefi/src/loader.rs:586-628`, `pd/rootserver/src/main.rs:232-390` | `tests/boot_smoke.py` (`tests/qemu_serial.log`): seL4 drops to CPL=3, forwards `SEL4_BOOTINFO_HEADER_X86_VBE` (`0x80000000 1280x800`), `0` triple faults. |
| **M1** | Child Domain Spawning, Fault Isolation & CapFault | **REAL** | `pd/rootserver/src/main.rs:142-228,450-646` | `tests/boot_smoke.py`: `child-a` `#PF` at `addr=0xdead0000`, killed & scrubbed (`0` nonzero bytes), `child-b` emits `heartbeat 2`, `child-c` hits `seL4_FailedLookup`. |
| **M2** | Live CPUID Probe, Hardware Entropy & Assurance Tier | **REAL** | `pd/rootserver/src/hwprobe.rs:1-205`, `crates/kash-hwprobe/src/lib.rs:1-603` | `cargo test -p kash-hwprobe` (`6 passed`), `evidence/m2/hwprobe.json`: emits `vtx=0`, `Native cells only`, `iommu=absent`, `tpm=absent`. |
| **M3** | Legacy BIOS MBR + Stage 2 Multiboot Handoff | **REAL** | `boot/bios/mbr.s`, `boot/bios/stage2.s`, `tests/boot_bios_smoke.py` | `tests/boot_bios_smoke.py` (`tests/qemu_bios_serial.log`): SeaBIOS `-cpu Nehalem` boots `rootserver.elf` (`0` triple faults), passes M4 IPC & M9. |
| **M4** | Separate Policy, RefMon, KashFS & Cell IPC Domains | **REAL** | `pd/rootserver/src/m4_ipc.rs:1-383`, `pd/{policy_pd,refmon_pd,kashfs_pd,cell_pd}/src/main.rs` | `tests/boot_smoke.py`, `tests/boot_bios_smoke.py`: 7 spawned seL4 PDs; badge-enforced allow/deny, forged-gesture rejection (`badge=4`), `64 B` bounce scrub (`nonzero=0`), `kashfs-pd` `0 plaintext hits`, SHA-256 audit chain (`events=14`). |
| **M5** | ATA PIO Installer, Argon2id KashFS & Reboot Unlock | **REAL** | `pd/rootserver/src/storage.rs`, `tests/install_boot_test.py` | Absent `0xB0` fails closed; COM1 passphrase + Argon2id (`4 MiB, 2 iters`) + random 32B salt + XChaCha20-Poly1305 (`evidence/m5/qemu_serial.log`); `0` plaintext/passphrase hits in 32 MiB Partition 2 (`evidence/m5/target_hexdump.txt`); reboot fails wrong passphrase (`Auth`) and unlocks right passphrase (`"KashOS-M5-Argon2id-XChaCha20-Persisted"`). |
| **M6** | Isolated GOP Framebuffer `ui-pd` & PS/2 `input-pd` | **REAL** | `pd/rootserver/src/ui.rs`, `pd/{ui_pd,input_pd}/src/main.rs`, `tests/m6_ui_input_test.py` | `ui-pd` (only FB frames `0x80000000` + `EP_INPUT` Recv, `0` IOPorts) & `input-pd` (`0x60..=0x64` + `EP_INPUT` Send); `sendkey k a s h ret` renders `****` & green submit (`changed_pixels=48496/1024000`, `evidence/m6/before.png`, `after.png`). |
| **M7** | PCI `e1000` RX/TX, DHCP (No Hostname), WireGuard `Noise_IKpsk2` & Killswitch | **REAL** | `crates/kash-wg/src/lib.rs`, `pd/rootserver/src/network.rs`, `tests/m7_network_test.py`, `tests/wg_peer.py` | `Boot 1 MAC: 1a:6e:7d:83:21:ab != Boot 2 MAC: 4a:2c:13:29:a7:d3`; DHCP ACK `10.0.2.15` omitting Option 12 & 61; ARP `10.0.2.2`; `Noise_IKpsk2` Type 1 (`148 B`) <-> Type 2 (`92 B`) + Type 4 (`47 B` ping / `60 B` pong) captured in `evidence/m7/egress.pcap` & `evidence/m7/wg_peer.log`; killswitch `TPT=0`; `-nic none` fail-closed. |
| **M8** | Multi-Cell Qubes Isolation, Quotas & Clipboard IPC | **STUB** | `pd/rootserver/src/cells.rs` | Prints `[M8] STUB: multi-cell seL4 VSpace/CSpace quarantine, quotas, and clipboard IPC not wired`. |
| **M9** | Driver Boxes Fault Recovery, Scrub & Quarantine | **REAL** | `pd/rootserver/src/driverbox.rs:35-383`, `tests/driver_crash_recovery.py` | Spawns `storage-peer` & `netvm-driver`; catches `#DE` (`label=3`), scrubs (`scrub_nonzero=0`), restarts (`0x4f4b`), quarantines at `6/5` while `storage-peer` reaches `heartbeat #3`. |
| **M10** | Runtime Hardware Protections (NX / CR4 / Guard / Canary) | **STUB** | `pd/rootserver/src/protections.rs` | Prints `[M10] STUB: runtime CR4 readback and NX/guard/canary fault probes not implemented`. |
| **M11** | Anti-Forensics Wipe Throughput, Throttle & Stateless Disk Hash | **STUB** | `pd/rootserver/src/opsec.rs` | Prints `[M11] STUB: persistent unlock throttle and stateless disk hash checks not implemented`. |
| **M12** | Terminal, Files, Settings Killswitches, Browser & Updater | **STUB** | `pd/rootserver/src/apps.rs`, `kash-ui/kash-ui/crates/kash-ui/src/apps/secpanes.rs` | Prints `[M12] STUB`; `kash-ui` kill switches labeled `"UI preference only (not enforced)"`. |
| **M13** | Assurance Fuzz Harness & Reproducible Build | **PARTIAL** | `tests/m13_assurance.py`, `evidence/m13/reproducible_build.json` | Python loop fuzz harness (`250,000` iterations, NOT Rust `cargo-fuzz`); deterministic rebuild SHA-256 verified. |
| **M14** | QEMU Boot Coverage & Physical Flash Scripts | **PARTIAL** | `tests/boot_smoke.py`, `tests/boot_bios_smoke.py`, `tools/make_usb.sh` | Verified in QEMU SeaBIOS & OVMF UEFI; physical bare-metal hardware testing NOT performed. |

---

## 3. Executed Commands & Observed Raw Test Outputs

### 3.1 Zero-Simulation Linter & Host Unit Tests
- `python tools/no_fake_check.py`: `Scanned 107 source/test files (26337 lines) and documentation ledgers. CI Gate: PASS`
- `cargo test --manifest-path "kash-os-v0.3/kash-os/Cargo.toml" --offline`: **242 passed, 0 failed** (1 doc-test ignored in `kash_fs_api`; includes `kash_wg`: 2 passed, `kashfs`: 57 passed, `kash_policy`: 45 passed).
- `cargo test --manifest-path "kash-ui/kash-ui/Cargo.toml" --offline`: **149 passed, 0 failed** (1 doc-test ignored).
- Combined host tests: **391 passed, 0 failed**.

### 3.2 All 8 Live QEMU Integration Tests (`0` Failed)
1. `python tests/boot_smoke.py`: **PASS** (UEFI OVMF, `qemu_egress.pcap` `2669 B`, real M0/M1/M2/M4/M6/M7/M9)
2. `python tests/boot_bios_smoke.py`: **PASS** (Legacy SeaBIOS `-cpu Nehalem`, `0` triple faults, M4 IPC & M9)
3. `python tests/install_boot_test.py`: **PASS** (ATA PIO GPT/ESP/Argon2id KashFS, `0` plaintext hits in 32 MiB Partition 2, reboot wrong-pass `Auth` -> right-pass unlock)
4. `python tests/m6_ui_input_test.py`: **PASS** (GOP FB `0x80000000` in `ui-pd`, PS/2 `0x60..=0x64` in `input-pd`, `before.png` vs `after.png` delta `48,496 px`)
5. `python tests/m7_network_test.py`: **PASS** (DHCP no Option 12/61, ARP, `kash-wg` `Noise_IKpsk2` + Type 4 ping/pong with `wg_peer.py`, `egress.pcap`, `-nic none` fail-closed)
6. `python tests/mac_change.py`: **PASS** (`1a:6e:7d:83:21:ab != 4a:2c:13:29:a7:d3`)
7. `python tests/killswitch.py`: **PASS** (`e1000 TPT=0`, only `2/2` pre-killswitch WG packets on wire)
8. `python tests/driver_crash_recovery.py`: **PASS** (`netvm-driver` `#DE` recovery & `6/5` quarantine, `storage-peer` isolated)

---

## 4. Open Security & Architecture Gaps
1. **Unverified Microkernel Config:** seL4 runs with `KernelVerificationBuild=OFF`, `KernelIOMMU=OFF`, and `DebugBuild=ON` (`iommu=absent`).
2. **Remaining Stubs (M8, M10, M11, M12):** Quota enforcement, CR4/NX runtime fault probes, persistent unlock throttling, and full app PDs remain stubs.
3. **Host-Only UI Desktop:** `kash-ui` (`149 passed`) runs on host; `ui-pd` on seL4 currently renders a GOP console + PS/2 passphrase prompt.
4. **Driver Privileges:** IDE ATA PIO (`storage.rs`) and Intel `e1000` (`network.rs`) currently execute inside `rootserver`; moving them into unprivileged storage/netvm PDs remains future work.
