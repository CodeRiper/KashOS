# KashOS Hardware Compatibility Ledger: Non-Volatile Memory Express (NVMe) Status

## 1. Executive Summary & Status Classification
- **Controller Type:** NVM Express (NVMe) PCIe Solid-State Storage Controller (PCI Class 0x01, Subclass 0x08, Programming Interface 0x02)
- **Status:** `UNSUPPORTED (no driver: nvme)`
- **Affected Matrix Permutations:** Permutations 04 (`p12_04`), 06 (`p12_06`), and 15 (`p12_15`)
- **Fallback Mechanism:** System falls back to AHCI SATA (`ahci-sata`), VirtIO-Blk (`virtio-blk`), or ATA PIO (`ata-pio`) based on available PCI devices and capability allocations.

---

## 2. Technical Architecture & Implementation Analysis

The NVM Express specification defines a register-level interface for host communication across PCI Express:

```
+-------------------------------------------------------------------------+
|                              Host Memory                                |
|  +---------------------------+       +-------------------------------+  |
|  | Admin Submission Q (ASQ)  |       | Admin Completion Q (ACQ)      |  |
|  +---------------------------+       +-------------------------------+  |
|  +---------------------------+       +-------------------------------+  |
|  | I/O Submission Q (IOSQ)   |       | I/O Completion Q (IOCQ)       |  |
|  +---------------------------+       +-------------------------------+  |
|  +-------------------------------------------------------------------+  |
|  | PRP Lists (Physical Region Page) / SGL (Scatter Gather Lists)     |  |
|  +-------------------------------------------------------------------+  |
+-------------------------------------------------------------------------+
                                    |  ^
                DMA Memory Reads    |  | DMA Completions / Phase Bit
                                    v  |
+-------------------------------------------------------------------------+
|                          NVMe PCI Device                                |
|  +-------------------------------------------------------------------+  |
|  | BAR0 MMIO Registers:                                              |  |
|  |   CAP (Capabilities), VS (Version), CC (Configuration),           |  |
|  |   CSTS (Status), AQA (Admin Queue Attributes), ASQ, ACQ           |  |
|  |   Doorbell Registers (Offset 0x1000 + (2y + x) * (4 << DSTRD))     |  |
|  +-------------------------------------------------------------------+  |
+-------------------------------------------------------------------------+
```

### Architectural Requirements:
1. **Queue Pairs & Doorbells:**
   - Host must allocate circular ring buffers for ASQ/ACQ (minimum 64-byte command entries, 16-byte completion entries).
   - Write-only MMIO doorbell registers must be pulsed for every command posted.
2. **Scatter-Gather Architecture:**
   - Data buffers exceeding 4 KiB must be described using 64-bit Physical Region Page (PRP) lists or Scatter Gather Lists (SGL).
3. **Interrupt Routing:**
   - NVMe standard strictly requires Message Signaled Interrupts (MSI or MSI-X) with dynamic multi-vector allocation. Legacy pin-based INTx is typically disabled or unavailable in modern NVMe implementations.

---

## 3. Root Cause Analysis for UNSUPPORTED Status in KashOS

Under KashOS zero-simulation policy (G1, G2), the following design constraints prevent deploying a fake or partial NVMe driver:

1. **seL4 x86_64 Microkernel MSI-X Capability Limitations:**
   - In standard seL4 17.0.0, interrupts are retyped as `seL4_IRQHandler` capabilities derived from static IOAPIC pin numbers (GSI 0..23).
   - Dynamic PCIe MSI-X table programming and per-vector capability derivation are not supported in the standard unverified x86_64 kernel configuration without custom kernel extensions.
   - Polling the completion queue without interrupts would degrade CPU efficiency and mask missing kernel capability primitives.
2. **Memory Retyping & Page Splitting:**
   - PRP lists require nested pointer chains spanning multiple discontinuous 4 KiB frames. In contrast, AHCI and VirtIO-Blk leverage contiguous DMA memory pools retyped atomically by rootserver.
3. **Zero-Mock Policy Enforcement:**
   - Creating an empty stub that pretends to drive NVMe violates Global Rule G1. The matrix honestly marks NVMe as `UNSUPPORTED(no driver: nvme)`.

---

## 4. Hardware Compatibility & Real-World Mitigation

| Workstation / Server Topology | Detection | Active Driver | Status |
| :--- | :--- | :--- | :--- |
| SATA SSD / HDD (Intel / AMD AHCI) | PCI 01:06:01 | `storage_pd::ahci` | FULLY SUPPORTED |
| QEMU / KVM / Proxmox VirtIO | PCI 1AF4:1001 | `storage_pd::virtio` | FULLY SUPPORTED |
| Legacy IDE / ATA Compatibility | I/O 0x1F0..0x1F7 | `storage_pd::ata` | FULLY SUPPORTED |
| PCIe NVMe SSD (M.2 / U.2) | PCI 01:08:02 | None | UNSUPPORTED (Logged honestly) |
