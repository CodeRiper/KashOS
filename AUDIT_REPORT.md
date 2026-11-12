# Technical Audit Report: KashOS v0.3 (Honesty Reset + Real M5 / M7 / M9)

**Workspace:** `c:\Users\Akash.J\Documents\Os Kash Try`  
**Audit Date:** 2026-11-12  
**Verification Basis:** Actual QEMU serial logs, QEMU `-object filter-dump` packet captures, host `qemu-img info` + raw disk hexdumps, QEMU reboot persistence verification, `cargo test` host test counts, and `tools/no_fake_check.py` CI gate output.  

---

## 1. Honest Architecture & Kernel Configuration

- **Boot Path:** Dual 64-bit UEFI (`kash-os-uefi`, `BOOTX64.EFI`, `53,760` bytes) and Legacy SeaBIOS MBR/Stage 2 (`boot/bios/mbr.s`, `boot/bios/stage2.s`) load seL4 and transition to 32-bit protected mode (`CR0.PG=0`) with Multiboot 1 info and ACPI RSDP passed in `config_table`.
- **Microkernel (`kernel.elf`):** seL4 `17.0.0 + local patches` (`seL4-17.0.0/src/arch/x86/kernel/boot_sys.c` config_table RSDP), compiled with `KernelVerificationBuild=OFF`, `KernelIOMMU=OFF`, and `DebugBuild=ON`. It is **NOT** an upstream-verified configuration.
- **Root Task (`pd/rootserver`):** `#![no_std]` Rust Ring 3 (`CPL=3`) initial thread (`rootserver.elf`, `123,832` bytes), built directly with `rustc --target x86_64-unknown-none`.
- **Host-Tested Workspace Libraries:** `kash-os-v0.3/kash-os/crates/*` (`240 passed`, `1` doc-test ignored) and `kash-ui (2)/kash-ui` (`149 passed`, `1` doc-test ignored) are unit-tested on Windows host only and do **NOT** execute as standalone seL4 PDs yet.

---

## 2. Subsystem Honesty & Verification Matrix

| Milestone | Feature / Subsystem | Status | Proof Source / File | Exact Measured Evidence |
| :---: | :--- | :---: | :--- | :--- |
| **M0** | UEFI Loader (`BOOTX64.EFI`), 32-bit Handoff & BootInfo | **REAL** | `kash-os-uefi/src/main.rs:26-167`, `pd/rootserver/src/main.rs:232-354` | `tests/boot_smoke.py` (`tests/qemu_serial.log`): seL4 drops to CPL=3, `457 MiB` usable Untyped RAM across `63` regions, `1280x800` GOP, `0` triple faults. |
| **M1** | Child Domain Spawning, Fault Isolation & CapFault | **REAL** | `pd/rootserver/src/main.rs:142-228,450-625` | `tests/boot_smoke.py`: `child-a` `#PF` caught at `addr=0xdead0000`, killed & scrubbed (`0` nonzero bytes), `child-b` emits `heartbeat 2`, `child-c` hits `seL4_FailedLookup`. |
| **M2** | Live CPUID Probe, Hardware Entropy & Assurance Tier | **REAL** | `pd/rootserver/src/hwprobe.rs:1-205`, `crates/kash-hwprobe/src/lib.rs:1-603` | `cargo test -p kash-hwprobe` (`6 passed`), `evidence/m2/hwprobe.json`: emits `vtx=0`, `svm=1`, `Native cells only`, `iommu=absent`, `tpm=absent`. |
| **M3** | Legacy BIOS MBR + Stage 2 Multiboot Handoff | **REAL** | `boot/bios/mbr.s`, `boot/bios/stage2.s`, `tests/boot_bios_smoke.py` | `tests/boot_bios_smoke.py` (`tests/qemu_bios_serial.log`): SeaBIOS `-cpu Nehalem` boots `rootserver.elf`, runs M0..M9 cleanly with `0` triple faults. |
| **M4** | Reference Monitor, Audit Chain & Bounce Buffer | **PARTIAL** | `pd/rootserver/src/refmon.rs:1-360` | Runs in-process inside `rootserver`; cross-domain client service PDs are NOT spawned separately. |
| **M5** | Real 32-bit ATA PIO GPT/ESP/KashFS Installer & Reboot | **REAL** | `pd/rootserver/src/storage.rs:174-310,509-840`, `tests/install_boot_test.py` | Absent `0xB0` fails closed; installs to 160 MiB `evidence/m5/target_install.img` with SHA-256 readback match (`85ade58202e2ab38`, `41b046bc4d3543af`, `dfc4eacbd5885ce8`); Partition 2 plaintext scan `0 hits` (`evidence/m5/target_hexdump.txt`); QEMU OVMF reboot reads/decrypts `KASHFS03` (`sha256=0c31d3a6c5c13b37`). |
| **M6** | PS/2 Input Driver & `kash-ui` Framebuffer PD | **SIMULATED** | `pd/rootserver/src/ui.rs`, `kash-ui/.../installer.rs` | Reads port `0x64` (`status=0x1c`) and prints `[M6] STUB`; GOP framebuffer mapping and isolated `kash-ui` PD are NOT implemented. |
| **M7** | PCI `0xCF8..=0xCFF`, Random MAC, e1000 MMIO/DMA TX & Killswitch | **REAL** | `pd/rootserver/src/network.rs:165-607`, `tests/m7_network_test.py`, `tests/mac_change.py`, `tests/killswitch.py` | Issues `0xCF8..=0xCFF` (`0` kernel warnings); detects `e1000 (8086:100e)` (`BAR0=0x81040000` UEFI, `0xfebc0000` BIOS); fails closed under `-nic none`; maps BAR0 Device Untyped (`CacheDisabled`); proves distinct per-boot MACs (`7e:6c:0a:76:48:9b != 96:64:7b:12:60:cb`); captures 2 real UDP:51820 frames via QEMU `-object filter-dump` (`evidence/m7/egress.pcap`, `236` B); killswitch enforces `e1000 TPT=0`. |
| **M8** | Multi-Cell Qubes Isolation, Quotas & Clipboard IPC | **STUB** | `pd/rootserver/src/cells.rs` | Prints `[M8] STUB: multi-cell seL4 VSpace/CSpace quarantine, quotas, and clipboard IPC not wired`. |
| **M9** | Driver Boxes Fault Recovery, Scrub & Quarantine | **REAL** | `pd/rootserver/src/driverbox.rs:35-383`, `tests/driver_crash_recovery.py` | Spawns `storage-peer` (`tcb=#345`) and `netvm-driver` (`tcb=#353`); catches real `#DE` (`label=3, ip=0x1000009`); suspends & scrubs (`scrub_nonzero=0`), restarts (`rax=1`), receives `0x4f4b` IPC + concurrent `peer_hb=2`; quarantines at `6/5` while `storage-peer` reaches `heartbeat #3`. |
| **M10** | Runtime Hardware Protections (NX / CR4 / Guard / Canary) | **STUB** | `pd/rootserver/src/protections.rs` | Prints `[M10] STUB: runtime CR4 readback and NX/guard/canary fault probes not implemented`. |
| **M11** | Anti-Forensics Wipe Throughput, Throttle & Stateless Disk Hash | **STUB** | `pd/rootserver/src/opsec.rs` | Prints `[M11] STUB: persistent unlock throttle and stateless disk hash checks not implemented`. |
| **M12** | Terminal, Files, Settings Killswitches, Browser & Updater | **STUB** | `pd/rootserver/src/apps.rs`, `kash-ui/.../secpanes.rs` | Prints `[M12] STUB`; `kash-ui` kill switches labeled `"UI preference only (not enforced)"`. |
| **M13** | Assurance Fuzz Harness & Reproducible Build | **PARTIAL** | `tests/m13_assurance.py`, `evidence/m13/reproducible_build.json` | Python loop fuzz harness (`250,000` Python iterations, NOT Rust `cargo-fuzz`); real deterministic rebuild SHA-256 verified (`rootserver.elf`: `66b06766...`, `kashos-uefi.img`: `473fb1b6...`). |
| **M14** | QEMU Boot Coverage & Physical Flash Scripts | **PARTIAL** | `tests/boot_smoke.py`, `tests/boot_bios_smoke.py`, `tools/make_usb.sh` | Verified in QEMU SeaBIOS & OVMF UEFI; physical bare-metal hardware testing NOT performed. |

---

## 3. Executed Commands & Observed Raw Test Outputs

### 3.1 Zero-Simulation Linter (`tools/no_fake_check.py`)
- Command: `python tools/no_fake_check.py`
- Output: `Scanned 155 source/test files (40698 lines) and documentation ledgers. OK: All scanned source files and ledgers pass zero-simulation checks. CI Gate: PASS`

### 3.2 Host Rust Unit Tests
- `cargo test --manifest-path "kash-os-v0.3/kash-os/Cargo.toml"`: **240 passed, 0 failed** (`kash_abi`: 7, `kash_driver`: 36, `kash_fs_api`: 10 + 1 ignored doc-test, `kash_hwprobe`: 6, `kash_lock`: 25, `kash_perm`: 24, `kash_policy`: 45, `kash_sandbox`: 9, `kash_storage`: 21, `kashfs`: 57).
- `cargo test --manifest-path "kash-ui (2)/kash-ui/Cargo.toml"`: **149 passed, 0 failed** (1 ignored doc-test).
- Combined host tests: **389 passed, 0 failed**.

### 3.3 Real M5 Proof (`python tests/install_boot_test.py`)
```
[1/4] Absent slave ATA 0xB0:
  [installer] target disk (ATA 0xB0) not detected -> FAIL
[2/4] Install to blank 160 MiB ATA 0xB0 (evidence/m5/target_install.img):
  [installer] ATA PIO GPT write+readback: write_sha256=85ade58202e2ab38 readback_sha256=85ade58202e2ab38 -> MATCH
  [installer] ATA PIO ESP verify: write_sha256=41b046bc4d3543af readback_sha256=41b046bc4d3543af -> MATCH
  [installer] ATA PIO KashFS write+readback (LBA 262144): write_sha256=dfc4eacbd5885ce8 readback_sha256=dfc4eacbd5885ce8 -> MATCH
[3/4] Host qemu-img info + raw hexdump (evidence/m5/target_hexdump.txt):
  virtual size: 160 MiB (167772160 bytes)
  Searched KashFS encrypted Partition 2 (33,554,432 bytes, LBA >= 262144): 0 plaintext hits.
[4/4] Reboot directly from target_install.img alone (evidence/m5/reboot_serial.log):
  [m5-reboot] GPT + KASHFS03 header detected on ATA 0xA0 (kashfs_lba=262144)
  [m5-reboot] read KashFS file from ATA 0xA0 LBA 262144: "KashOS-M5-ATA-PIO-Persisted-File" (sha256=0c31d3a6c5c13b37) VERIFIED
```

### 3.4 Real M7 Proof (`tests/m7_network_test.py`, `tests/mac_change.py`, `tests/killswitch.py`)
```
[network] NIC probe: e1000 (8086:100e) detected on PCI 00:03.0 BAR0=0x81040000 BAR1=0x0000c001
Boot 1 MAC: 7e:6c:0a:76:48:9b != Boot 2 MAC: 96:64:7b:12:60:cb
QEMU filter-dump PCAP (evidence/m7/egress.pcap): 2 packets -> 198.51.100.1:51820 UDP len=56
[network] killswitch enforced: dropped_non_wg=1 dropped_killswitch=2 (e1000 TPT=0)
-nic none: [network] NIC not detected on PCI bus 0 -> FAIL
```

### 3.5 Real M9 Proof (`tests/driver_crash_recovery.py`)
```
[supervisor] domains spawned: storage-peer(tcb=#345) netvm-driver(tcb=#353)
[peer] storage-peer heartbeat #1
[supervisor] netvm real fault caught (label=3, ip=0x0000000001000009, crash=1), suspending & scrubbing
[peer] storage-peer heartbeat #2 (during recovery)
[supervisor] netvm restarted & sent IPC 0x4f4b (scrub_nonzero=0, peer_hb=2)
[supervisor] netvm exceeded crash threshold (6/5), permanently quarantined
[peer] storage-peer heartbeat #3 after netvm quarantine (isolated)
```

---

## 4. Open Security & Architecture Gaps
1. **Unverified Microkernel Config:** seL4 runs with `KernelVerificationBuild=OFF`, `KernelIOMMU=OFF`, and `DebugBuild=ON`. Physical DMA attack surface remains open (`iommu=absent`).
2. **Unimplemented Real Subsystems:** M6 (`kash-ui` on GOP), M8 (multi-cell compartments), M10 (runtime CR4/NX/canary probes), M11 (anti-forensic benchmark & stateless disk hashing), M12 (UI app IPC), and M4 separate client PDs remain `STUB` / `SIMULATED` / `PARTIAL`.
3. **Storage & Networking Scope in Rootserver:** Rootserver currently implements Primary IDE ATA PIO and Intel `e1000` MMIO TX only (no AHCI/NVMe/VirtIO-Blk or RX/Noise IK inside seL4 rootserver yet).
4. **No Physical Bare-Metal Validation Yet:** All runtime evidence is from QEMU TCG emulation.
