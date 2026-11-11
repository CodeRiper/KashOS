# KashOS Truth Ledger (STATUS.md)

- **Phase:** MILESTONE M2 - HARDWARE PROBE & ASSURANCE TIERS (COMPLETED & VERIFIED)
- **Last Verified:** 2026-11-11
- **Enforcement:** Rules R1, R2, R4

---

## 1. Subsystem Verification Status Ledger

| Feature / Subsystem | Status | Proof File:Line | Test / Execution Proof | Notes |
| :--- | :---: | :--- | :--- | :--- |
| **UEFI Bootloader GOP Display** | **REAL** | `kash-os-uefi/src/main.rs:26-70` | `evidence/m2/qemu_serial.log:10-11` | Queries GOP protocol; initializes 1280x800 BGR framebuffer. |
| **UEFI Staged Bootloader Handoff** | **REAL** | `kash-os-uefi/src/main.rs:135-185` | `evidence/m2/qemu_serial.log:44` | Exits boot services, switches to 32-bit protected mode (`CR0.PG=0`), passes Multiboot info in EBX. |
| **seL4 Microkernel Boot** | **REAL** | `seL4-17.0.0/src/arch/x86/kernel/boot_sys.c:709` | `evidence/m2/qemu_serial.log:45-163` | seL4 17.0.0 (patched, debug build) boots, maps memory, scans ACPI, drops to user space. |
| **Pure Rust Ring 3 Root Task** | **REAL** | `pd/rootserver/src/main.rs:55-180` | `tests/boot_smoke.py`, `evidence/m2/qemu_serial.log` | Pure `#![no_std]` Rust root task executes at `CPL=3`, parses `seL4_BootInfo`, validates 449 MiB untyped RAM across 61 regions, verifies ACPI RSDP, calibrated TSC (2495 MHz), and IPC buffer. |
| **Live Hardware Capability Probe (M2)** | **REAL** | `crates/kash-hwprobe/src/lib.rs`, `pd/rootserver/src/hwprobe.rs` | `cargo test -p kash-hwprobe` (6 passed), `evidence/m2/qemu_serial.log`, `evidence/m2/hwprobe.json` | Real CPUID assembly probe in Ring 3 root task; probes vendor, family, model, security (NX, SMEP, SMAP, RDRAND) and virtualization (VT-x, EPT); evaluates IOMMU, TPM, Secure Boot, framebuffer, and RAM. |
| **Dynamic Assurance Tier Evaluation (M2)** | **REAL** | `crates/kash-hwprobe/src/lib.rs:85-130`, `pd/rootserver/src/main.rs` | `evidence/m2/hwprobe.json`, `evidence/m2/qemu_serial.log` | Evaluates assurance tiers dynamically without mock values; outputs human-readable labels and structured JSON. |
| **Child Domain Spawning & Private Spaces (M1)** | **REAL** | `pd/rootserver/src/main.rs:130-220` | `tests/boot_smoke.py`, `evidence/m2/qemu_serial.log` | Retypes CNode, TCB, PML4, PDPT, PD, PT, code and stack frames; maps 4-level paging; configures TCB and launches child-a, child-b, child-c. |
| **Fault Isolation & Memory Scrubbing (M1)** | **REAL** | `pd/rootserver/src/main.rs:430-480` | `tests/boot_smoke.py`, `evidence/m2/qemu_serial.log` | Intercepts #PF on 0xdead0000; decodes seL4_Fault_VMFault; suspends child-a, revokes caps, unmaps and scrubs RAM frame to 0 nonzero bytes; child-b continues unaffected (heartbeat 2). |
| **Capability Access Control & CapFault (M1)** | **REAL** | `pd/rootserver/src/main.rs:482-510` | `tests/boot_smoke.py`, `evidence/m2/qemu_serial.log` | Child C unauthorized syscall on unmapped cap slot triggers seL4_FailedLookup CapFault delivered to fault endpoint; proves no authority without capability. |
| **Untyped Memory Allocation Zeroing (M1)** | **REAL** | `pd/rootserver/src/main.rs:512-550` | `tests/boot_smoke.py`, `evidence/m2/qemu_serial.log` | Retyped untyped RAM frame is read back and verified to contain 0 nonzero bytes out of 4096. |
| **Zero Triple Fault / Reset** | **REAL** | `tests/boot_smoke.py:73-82` | `evidence/m2/qemu_debug.log` | QEMU `-d int,cpu_reset` log confirms zero triple faults or CPU resets. |
| **seL4-to-UEFI ACPI Pass-through** | **REAL** | `seL4-patches/0001-boot_sys-acpi-config-table.patch:1-35` | `evidence/m2/qemu_serial.log:125` | Reads ACPI 2.0 RSDP directly from Multiboot `config_table`. |
| **Contiguous Memory Map Coalescing** | **REAL** | `kash-os-uefi/src/loader.rs:530-555` | `evidence/m2/qemu_serial.log:33` | Coalesces contiguous EFI memory descriptors from 64 down to 24-26; eliminates seL4 untyped cap limit warning. |
| **Cryptographic Core (KashFS)** | **PARTIAL** | `kash-os-v0.3/kash-os/crates/kashfs/src/store.rs` | `cargo test -p kashfs` (57 passed) | Host unit tests verified; not yet running as protection domain on seL4. |
| **Mandatory Access Control (MAC)** | **PARTIAL** | `kash-os-v0.3/kash-os/crates/kash-policy/src/engine.rs` | `cargo test -p kash-policy` (60 passed) | Host unit tests verified; not yet running as protection domain on seL4. |
| **Lock Throttling & Tamper Counters** | **PARTIAL** | `kash-os-v0.3/kash-os/crates/kash-lock/src/lib.rs` | `cargo test -p kash-lock` (25 passed) | Host unit tests verified; not yet running as protection domain on seL4. |
| **Driver Supervisor & Fault Policy** | **PARTIAL** | `kash-os-v0.3/kash-os/crates/kash-driver/src/supervisor.rs` | `cargo test -p kash-driver` (36 passed) | Host unit tests verified; not yet running as protection domain on seL4. |
| **Desktop UI Compositor & Shell** | **PARTIAL** | `kash-ui (2)/kash-ui/crates/kash-ui/src/desktop.rs` | `cargo test -p kash-ui` (149 passed) | Host unit tests verified; software compositor not yet staged on seL4. |
| **VirtIO-Net / URL Policy** | **PARTIAL** | `kash-ui (2)/kash-ui/crates/kash-ui/src/web/net.rs:160-350` | `cargo test -p kash-ui` (4 passed) | URL policy and packet header synthesis host-tested; hardware driver not running on seL4. |
| **Multi-Platform Hardware Probing** | **PARTIAL** | `pd/storage/src/main.rs:330-580`, `kash-ui/src/apps/installer.rs:70-150` | `cargo test -p kash-ui` | CPUID detection verified; bare-metal storage PD not yet scheduled by root task. |
| **Sensor Kill Switches** | **PARTIAL** | `kash-ui (2)/kash-ui/crates/kash-ui/src/apps/secpanes.rs:624-684` | UI preference only (not enforced) | UI preference only; hardware capabilities not yet revoked in seL4. |
| **GPT Partitioning & Installer** | **PARTIAL** | `kash-ui (2)/kash-ui/crates/kash-ui/src/apps/installer.rs:258-450` | `cargo test -p kash-ui` (5 passed) | Real GPT/MBR synthesis host-tested; physical disk writes simulated until Phase 3. |
| **RAM Scrub on Wipe (`cellmgr`)** | **PARTIAL** | `kash-os-v0.3/kash-os/pd/cellmgr/src/main.rs:221-230` | Code inspection | Memory scrub routine implemented; cellmgr not yet scheduled by root task. |
| **Hardware Entropy Assembly (`storage`)**| **PARTIAL** | `kash-os-v0.3/kash-os/pd/storage/src/main.rs:70-110` | Code inspection | RDRAND/RDSEED assembly implemented; storage PD not yet scheduled by root task. |
| **ATA PIO Block I/O Driver (`storage`)** | **PARTIAL** | `kash-os-v0.3/kash-os/pd/storage/src/main.rs:520-580` | Code inspection | Port I/O sector read/write implemented; storage PD not yet scheduled by root task. |
| **Terminal Diagnostics (`terminal.rs`)** | **STUB** | `kash-ui (2)/kash-ui/crates/kash-ui/src/apps/terminal.rs:203` | Explicit output: `unavailable` | unavailable (hardcoded mocks removed; prints unavailable pending cellmgr IPC). |

---

## 2. Test Execution Summary

- **Host-Tested Library Tests:** **390 passed, 0 failed**
  - `kash-os-v0.3` crates: **241 passed, 0 failed**
  - `kash-ui` crates: **149 passed, 0 failed**
- **Automated QEMU seL4 Boot Smoke Test:** **1 passed, 0 failed** (`tests/boot_smoke.py`, 21 assertions verified)
- **Zero-Simulation Integrity Linter:** Scanned production files across workspace, **0 violations** (`tools/no_fake_check.py`)
