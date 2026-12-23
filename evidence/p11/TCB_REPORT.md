# KashOS TCB (Trusted Computing Base) & Capability Footprint Report

**Generated:** Phase P11 Assurance Audit  
**Target Architecture:** x86_64 (`x86_64-unknown-none` on seL4 17.0.0)  
**Isolation Model:** seL4 Microkernel Capabilities, Zero Shared Memory (except audited IPC frames)

---

## 1. Domain Footprint Breakdown

| Protection Domain | Code Lines (SLOC) | Comments | Blanks | `unsafe` Blocks | Capabilities Held | Primary Role |
|---|---:|---:|---:|---:|---|---|
| **rootserver (Root Task Supervisor)** | 13,670 | 1,121 | 1,068 | 507 | Untyped Allocator, TCB, CNode, VSpace (PML4), ASID Pool, IOPort Control, Fault EP | TCB Core (Boots, partitions memory, spawns child PDs, supervisor restart) |
| **policy_pd (Formal Policy Engine)** | 1,977 | 335 | 178 | 7 | 1 IPC Endpoint (badge 1) | Compartmentalization & transfer policy enforcement |
| **refmon_pd (Reference Monitor)** | 334 | 23 | 19 | 12 | 1 Shared Frame (Bounce Buffer), 2 IPC Endpoints | Single-use gesture verification & transfer scrubbing |
| **storage_pd (Unprivileged ATA/AHCI Driver)** | 1,162 | 110 | 129 | 48 | IOPort Caps (0x1F0..=0x1F7, 0x3F6), Shared 4K Block Frame, 1 IPC Endpoint | Hardware disk I/O driver (PIO/DMA isolated from root task) |
| **kashfs_pd (Encrypted Filesystem Domain)** | 9,040 | 810 | 825 | 31 | Shared 4K Block Frame, Shared Passphrase Frame, 2 IPC Endpoints | Argon2id KDF, XChaCha20-Poly1305, metadata commit & wear-leveling |
| **net_pd (Unprivileged NIC Driver)** | 752 | 87 | 86 | 54 | Device Frames (e1000 BAR0), 256 KiB Pinned DMA, PCI Ports, 1 IPC Endpoint | e1000 Ethernet controller ring buffer management |
| **gateway_pd (WireGuard & Network Isolation)** | 1,891 | 50 | 162 | 21 | Shared TX/RX Frame, 2 IPC Endpoints | Noise_IKpsk2 WireGuard encryption, DHCP (no hostname), killswitch |
| **input_pd (PS/2 & Keyboard Isolation)** | 228 | 41 | 25 | 24 | IOPort Caps (0x60, 0x64), 1 IPC Endpoint | Raw scancode translation, key debounce, user gesture binding |
| **ui_pd (GOP Display & Compositor)** | 29,444 | 1,628 | 1,503 | 105 | GOP Framebuffer Device Frames (WC), Shared Passphrase Frame, 2 IPC Endpoints | Display rendering, Zeroizing passphrase prompt, window management |
| **cell_pd (Work / Personal / Untrusted Cells)** | 1,109 | 91 | 47 | 32 | Isolated VSpace (RAM untyped only), 1 IPC Endpoint (Badge 4..7) | User application sandboxes with zero peripheral capabilities |
| **installer_pd (Clean Install Orchestrator)** | 750 | 42 | 65 | 20 | Shared 4K Block Frame, 1 IPC Endpoint | Disk formatting, volume initialization, and reboot sealing |
| **TOTALS** | **60,357** | **4,338** | **4,107** | **861** | - | - |

---

## 2. Capability Least-Privilege Verification

- **0 Device Caps in Root Task after spawn**: Root task holds no raw device frames, no I/O ports, and no NIC registers after initial domain configuration.
- **IOPort Caps strictly partitioned**:
  - `storage_pd`: restricted to ATA command/status ports (`0x1F0..=0x1F7`, `0x3F6`).
  - `input_pd`: restricted to PS/2 controller data/status ports (`0x60`, `0x64`).
  - All other 9 domains hold **0 IOPort capabilities**.
- **Device Frame (MMIO) isolation**:
  - `ui_pd`: restricted exclusively to GOP Framebuffer frames (mapped with Write-Combining cache attributes).
  - `net_pd`: restricted exclusively to e1000 BAR0 MMIO frames (mapped Cache-Disabled).
  - `cell_pd` (application sandboxes): **0 MMIO frames, 0 IOPort caps, 0 hardware interrupts**.

## 3. `unsafe` Code Audit Justification

- Every `unsafe` block in the codebase is decorated with a mandatory `// SAFETY:` explanatory invariant and cross-referenced with `UNSAFE.md`.
- `kash-abi`, `kash-wg`, `kash-policy`: **`#![forbid(unsafe_code)]`** (0 unsafe blocks).
- `storage_pd`, `input_pd`, `net_pd`: `unsafe` is restricted strictly to hardware MMIO pointer reads/writes and volatile port I/O through seL4 capabilities.
