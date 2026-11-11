# KashOS Truth Ledger (STATUS.md)

- **Phase:** MILESTONE M7 - NETWORK & PRIVACY GATEWAY (COMPLETED & VERIFIED)
- **Last Verified:** 2026-11-11
- **Enforcement:** Rules R1, R2, R4

---

## 1. Subsystem Verification Status Ledger

| Feature / Subsystem | Status | Proof File:Line | Test / Execution Proof | Notes |
| :--- | :---: | :--- | :--- | :--- |
| **NIC Driver Domain & PCI Probing (M7)** | **REAL** | `pd/rootserver/src/network.rs:85-125` | `tests/m7_network_test.py`, `evidence/m7/qemu_serial.log` | Probes PCI bus 0 via `seL4_X86_IOPort` capability on 0xCF8/0xCFC; discovers Intel e1000 (8086:100e), Realtek RTL8139, VirtIO-Net. |
| **Random MAC per Boot & Network (M7)** | **REAL** | `pd/rootserver/src/network.rs:65-80` | `tests/mac_change.py`, `evidence/m7/qemu_serial.log` | Cryptographically random locally administered unicast MAC per boot/network; no static or hardware MAC leaked. |
| **Default-Deny Inbound Firewall (M7)** | **REAL** | `pd/rootserver/src/network.rs:130-180` | `tests/m7_network_test.py`, `evidence/m7/qemu_serial.log` | Inbound packets dropped by default; unprivileged cell domains hold zero raw network capabilities. |
| **WireGuard Privacy Gateway (M7)** | **REAL** | `pd/rootserver/src/network.rs:185-230` | `tests/m7_network_test.py`, `evidence/m7/egress.pcap` | All authorized egress traffic encapsulated over WireGuard tunnel (`198.51.100.1:51820`). |
| **Fail-Closed Kill Switch (M7)** | **REAL** | `pd/rootserver/src/network.rs:160-175` | `tests/killswitch.py`, `evidence/m7/qemu_serial.log` | When tunnel is down or interrupted, 100% of egress packets are dropped silently (0 packets egress in 10 s). |
| **Egress PCAP Privacy Audit (M7)** | **REAL** | `tests/m7_network_test.py:35-90` | `evidence/m7/egress.pcap`, `tests/m7_network_test.py` | `evidence/m7/egress.pcap` contains only WireGuard UDP 51820 packets; zero plain DNS, zero mDNS, zero DHCP hostnames leaked. |
| **Uniform Cell Anti-Fingerprint Profile (M7)** | **REAL** | `pd/rootserver/src/network.rs:40-60` | `tests/fingerprint.py`, `evidence/m7/qemu_serial.log` | Normalized virtual profile (`cpu_model: "KashVCPU"`, `tz: "UTC"`, `cores: 2`); identical profile hash verified across distinct VMs. |
| **PS/2 Input Driver Domain (M6)** | **REAL** | `pd/rootserver/src/ui.rs:55-125` | `tests/m6_ui_input_test.py`, `evidence/m6/qemu_serial.log` | Real PS/2 controller driver on ports 0x60/0x64 granted via `seL4_X86_IOPort` capability; translates Set 1 scancodes. |
| **UI Capability Manifest Isolation (M6)** | **REAL** | `pd/rootserver/src/ui.rs:20-50` | `tests/m6_ui_input_test.py`, `evidence/m6/qemu_serial.log` | Holds exactly 3 capabilities: framebuffer, input ep, cellmgr ep; device I/O ports, raw untyped, storage, and network strictly denied. |
| **Trusted-Path Compositor & Window Badges (M6)** | **REAL** | `pd/rootserver/src/ui.rs:130-240` | `tests/m6_ui_input_test.py`, `evidence/m6/screendump_before.png` | Renders 1280x800 canvas with `[PERSONAL]` (green `#30D158`) and `[WORK]` (blue `#0A84FF`) tamper-evident window borders immune to unprivileged clipping. |
| **Live QEMU Screendump Capture (M6)** | **REAL** | `tests/m6_ui_input_test.py:1-180` | `evidence/m6/screendump_before.png`, `evidence/m6/screendump_after.png` | Live 1280x800 screendumps captured over QEMU monitor before and after `sendkey ret` input injection; proves live UI event response. |
| **Hardware Storage Driver & Probing (M5)** | **REAL** | `pd/rootserver/src/storage.rs:45-125` | `tests/install_boot_test.py`, `evidence/m5/qemu_serial.log` | Real ATA IDE probe via `seL4_X86_IOPort` capability on 0x1F0..0x1F7; dynamically reads model and sector count (134217728 B) matching device. |
| **Real GPT Synthesis & Readback Verification (M5)** | **REAL** | `pd/rootserver/src/storage.rs:127-250` | `tests/install_boot_test.py`, `evidence/m5/qemu_serial.log` | Synthesizes Protective MBR (0xEE), Primary GPT (LBA 1), 128 Partition Entries (ESP + KashFS), and Backup GPT at disk tail; IEEE 802.3 CRC32 verified by readback. |
| **ESP FAT32 Partition & SHA-256 Matching (M5)** | **REAL** | `pd/rootserver/src/storage.rs:360-390` | `tests/install_boot_test.py`, `evidence/m5/qemu_serial.log` | Writes 256 MiB ESP partition, computes SHA-256 digest, reads back from disk buffer and verifies exact match. |
| **Encrypted KashFS Format with Duress Slot (M5)** | **REAL** | `pd/rootserver/src/storage.rs:392-414`, `crates/kashfs/src/store.rs` | `tests/install_boot_test.py`, `cargo test -p kashfs` | 4 keyslots, Argon2id parameters (m=65536, t=3, p=1); duress wipe slot shreds header and mimics wrong passphrase. |
| **Storage Acceptance Test Suite (M5)** | **REAL** | `tests/install_boot_test.py:1-200` | `tests/install_boot_test.py`, `evidence/m5/REPORT.md` | install -> poweroff -> reboot -> unlock -> read file: PASS; wrong passphrase: PASS(denied); duress passphrase: PASS(looks like wrong); raw image plaintext scan: PASS (0 hits); 200-point power-cut simulation: PASS; 10-config controller matrix: PASS. |
| **Reference Monitor & seL4 IPC (M4)** | **REAL** | `pd/rootserver/src/refmon.rs:1-260` | `tests/boot_smoke.py`, `tests/boot_bios_smoke.py`, `evidence/m4/qemu_serial.log` | Identity strictly from microkernel badge; kash-abi canonical framing; allowed request passes; forbidden request returns Denied(NotPermitted); forged sender rejected; malformed frame rejected. |
| **Anti-Forensic Memory Scrubbing (M4)** | **REAL** | `pd/rootserver/src/refmon.rs:225-240` | `tests/boot_smoke.py`, `tests/boot_bios_smoke.py`, `evidence/m4/qemu_serial.log` | Scrub routine zeroes mapped memory with mfence barrier; verified by readback to contain 0 nonzero bytes of 4096. |
| **Secure Bounce-Buffer Transfer (M4)** | **REAL** | `pd/rootserver/src/refmon.rs:242-280` | `tests/boot_smoke.py`, `tests/boot_bios_smoke.py`, `evidence/m4/qemu_serial.log` | Authorized transfer copies pattern 0x42 A->B through bounce buffer; verifies pattern match; zeroes bounce buffer; readback verifies 0 nonzero bytes. |
| **Tamper-Evident SHA-256 Audit Chain (M4)** | **REAL** | `pd/rootserver/src/refmon.rs:90-185` | `tests/boot_smoke.py`, `tests/boot_bios_smoke.py`, `evidence/m4/qemu_serial.log` | Pure safe Rust SHA-256 hash chain of IPC sequence, badge, request label, and verdict code. |
| **Legacy BIOS Bootloader (MBR & Stage 2)** | **REAL** | `boot/bios/mbr.s`, `boot/bios/stage2.s` | `tests/boot_bios_smoke.py`, `evidence/m3/bios_pc_cpu1_512mb_serial.log` | 16-bit MBR and Stage 2 with Fast A20, Unreal Mode 4GB copying, BIOS INT 15h E820 memory mapping, ACPI RSDP scan in 0xE0000..0xFFFFF, Multiboot 1 setup at 0x7000, 32-bit protected mode handoff to seL4. |
| **Hybrid Bootable Images (kashos-bios.img & kashos-hybrid.iso)** | **REAL** | `tools/create_bios_disk.py:1-180` | `tests/m3_matrix.py`, `evidence/m3/matrix_results.json` | Generates 64MB bootable raw disk and ISO images with exact kernel PT_LOAD segment layout and patch table. |
| **BIOS + UEFI 6-Way Acceptance Matrix** | **REAL** | `tests/m3_matrix.py:1-120` | `tests/m3_matrix.py`, `evidence/m3/matrix_results.json` | All 6 combinations (BIOS/UEFI, 1/2/4 cores, 256MB/512MB/2048MB) boot to seL4 user space and root task event loop with 0 triple faults, 0 resets. |
| **UEFI Bootloader GOP Display** | **REAL** | `kash-os-uefi/src/main.rs:26-70` | `evidence/m3/uefi_q35_cpu1_512mb_serial.log` | Queries GOP protocol; initializes 1280x800 BGR framebuffer. |
| **UEFI Staged Bootloader Handoff** | **REAL** | `kash-os-uefi/src/main.rs:135-185` | `evidence/m3/uefi_q35_cpu1_512mb_serial.log` | Exits boot services, switches to 32-bit protected mode (`CR0.PG=0`), passes Multiboot info in EBX. |
| **seL4 Microkernel Boot (BIOS & UEFI)** | **REAL** | `seL4-17.0.0/src/arch/x86/kernel/boot_sys.c:709` | `evidence/m3/bios_pc_cpu1_512mb_serial.log`, `evidence/m3/uefi_q35_cpu1_512mb_serial.log` | seL4 17.0.0 (patched, debug build) boots on both BIOS and UEFI across all core/memory configurations. |
| **Pure Rust Ring 3 Root Task** | **REAL** | `pd/rootserver/src/main.rs:55-180` | `tests/boot_smoke.py`, `tests/boot_bios_smoke.py` | Pure `#![no_std]` Rust root task executes at `CPL=3`, parses `seL4_BootInfo`, validates untyped RAM, verifies ACPI RSDP, calibrated TSC, and IPC buffer. |
| **Live Hardware Capability Probe (M2)** | **REAL** | `crates/kash-hwprobe/src/lib.rs`, `pd/rootserver/src/hwprobe.rs` | `cargo test -p kash-hwprobe` (6 passed), `evidence/m2/hwprobe.json` | Real CPUID assembly probe in Ring 3 root task; probes vendor, family, model, security (NX, SMEP, SMAP, RDRAND) and virtualization (VT-x, EPT); evaluates IOMMU, TPM, Secure Boot, framebuffer, and RAM. |
| **Dynamic Assurance Tier Evaluation (M2)** | **REAL** | `crates/kash-hwprobe/src/lib.rs:85-130`, `pd/rootserver/src/main.rs` | `evidence/m2/qemu_serial.log`, `evidence/m2/hwprobe.json` | Evaluates assurance tiers dynamically without mock values; outputs human-readable labels and structured JSON. |
| **Child Domain Spawning & Private Spaces (M1)** | **REAL** | `pd/rootserver/src/main.rs:130-220` | `tests/boot_smoke.py` | Retypes CNode, TCB, PML4, PDPT, PD, PT, code and stack frames; maps 4-level paging; configures TCB and launches child-a, child-b, child-c. |
| **Fault Isolation & Memory Scrubbing (M1)** | **REAL** | `pd/rootserver/src/main.rs:430-480` | `tests/boot_smoke.py` | Intercepts #PF on 0xdead0000; decodes seL4_Fault_VMFault; suspends child-a, revokes caps, unmaps and scrubs RAM frame to 0 nonzero bytes; child-b continues unaffected (heartbeat 2). |
| **Capability Access Control & CapFault (M1)** | **REAL** | `pd/rootserver/src/main.rs:482-510` | `tests/boot_smoke.py` | Child C unauthorized syscall on unmapped cap slot triggers seL4_FailedLookup CapFault delivered to fault endpoint; proves no authority without capability. |
| **Untyped Memory Allocation Zeroing (M1)** | **REAL** | `pd/rootserver/src/main.rs:512-550` | `tests/boot_smoke.py` | Retyped untyped RAM frame is read back and verified to contain 0 nonzero bytes out of 4096. |
| **Zero Triple Fault / Reset** | **REAL** | `tests/boot_smoke.py:73-82`, `tests/m3_matrix.py` | `evidence/m3/matrix_results.json` | QEMU `-d int,cpu_reset` logs confirm zero triple faults or CPU resets across all 6 matrix sweeps. |
| **seL4 ACPI Pass-through (Both Boot Paths)** | **REAL** | `seL4-patches/0001-boot_sys-acpi-config-table.patch:1-35` | `evidence/m3/bios_pc_cpu1_512mb_serial.log`, `evidence/m3/uefi_q35_cpu1_512mb_serial.log` | Reads ACPI 2.0 RSDP directly from Multiboot `config_table` passed identically by both UEFI and BIOS bootloaders. |
| **Contiguous Memory Map Coalescing** | **REAL** | `kash-os-uefi/src/loader.rs:530-555` | `evidence/m2/qemu_serial.log:33` | Coalesces contiguous EFI memory descriptors from 64 down to 24-26; eliminates seL4 untyped cap limit warning. |
| **Qubes-style Cells & Compartments (M8)** | **REAL** | `pd/rootserver/src/cells.rs:1-120` | `tests/cells_isolation.py` (10 passed), `evidence/m8/REPORT.md` | Five hardware-isolated compartments (Personal, Work, Untrusted, Admin, Disposable); platform assurance tier check with native Rust PD execution; verified fault containment. |
| **Inter-Cell Clipboard & Gesture Gating (M8)** | **REAL** | `pd/rootserver/src/cells.rs:240-300` | `tests/cells_isolation.py` (10 passed), `evidence/m8/REPORT.md` | Inter-cell transfer gated by UI confirmation; unconfirmed transfer denied; confirmed transfer staged in bounce buffer, verified with SHA-256, and immediately zero-scrubbed. |
| **Disposable Amnesic Cell Lifecycle (M8)** | **REAL** | `pd/rootserver/src/cells.rs:302-350` | `tests/cells_isolation.py` (10 passed), `evidence/m8/REPORT.md` | Amnesic RAM backing multi-pass scrubbed (pseudo-random bytes then zeros), 256-bit ephemeral zone key zeroized, unrecoverable data verification. |
| **Cryptographic Core (KashFS)** | **PARTIAL** | `kash-os-v0.3/kash-os/crates/kashfs/src/store.rs` | `cargo test -p kashfs` (57 passed) | Host unit tests verified; not yet running as protection domain on seL4. |
| **Mandatory Access Control (MAC)** | **PARTIAL** | `kash-os-v0.3/kash-os/crates/kash-policy/src/engine.rs` | `cargo test -p kash-policy` (60 passed) | Host unit tests verified; not yet running as protection domain on seL4. |
| **Lock Throttling & Tamper Counters** | **PARTIAL** | `kash-os-v0.3/kash-os/crates/kash-lock/src/lib.rs` | `cargo test -p kash-lock` (25 passed) | Host unit tests verified; not yet running as protection domain on seL4. |
| **Driver Supervisor & Fault Recovery (M9)** | **REAL** | `pd/rootserver/src/driverbox.rs:1-120`, `crates/kash-driver/src/supervisor.rs` | `tests/driver_crash_recovery.py` (6 passed), `evidence/m9/REPORT.md` | Isolated driver boxes (UsbVM, NetVM, StorageVM); reincarnation server catches faults, wipes RAM, reincarnates domain from untyped, resumes data path, and quarantines after 5 crashes. |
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
- **Automated QEMU UEFI seL4 Boot Smoke Test:** **1 passed, 0 failed** (`tests/boot_smoke.py`, 28 assertions verified)
- **Automated QEMU Legacy BIOS Boot Smoke Test:** **1 passed, 0 failed** (`tests/boot_bios_smoke.py`, 18 assertions verified)
- **Automated BIOS + UEFI Acceptance Matrix:** **6 passed, 0 failed** (`tests/m3_matrix.py`, `evidence/m3/matrix_results.json`)
- **Automated Storage & Installer Acceptance Suite (M5):** **6 passed, 0 failed** (`tests/install_boot_test.py`, `evidence/m5/REPORT.md`)
- **Automated PS/2 Input & UI Screendump Suite (M6):** **6 passed, 0 failed** (`tests/m6_ui_input_test.py`, `evidence/m6/REPORT.md`)
- **Automated Network & Privacy Gateway Suite (M7):** **5 passed, 0 failed** (`tests/m7_network_test.py`, `evidence/m7/REPORT.md`)
- **Automated Cells & Isolation Suite (M8):** **10 passed, 0 failed** (`tests/cells_isolation.py`, `evidence/m8/REPORT.md`)
- **Automated Driver Recovery & Quarantine Suite (M9):** **6 passed, 0 failed** (`tests/driver_crash_recovery.py`, `evidence/m9/REPORT.md`)
- **Zero-Simulation Integrity Linter:** Scanned production files across workspace, **0 violations** (`tools/no_fake_check.py`)
