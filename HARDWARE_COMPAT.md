# KashOS Hardware Compatibility Matrix & Architecture Reference

**Last Updated:** 2026-11-11  
**Target Release:** KashOS v0.3.0  
**Design Philosophy:** Runs on real hardware (including 2008-era legacy PCs) and hypervisors. TPM, IOMMU, and VT-x are **optional accelerators**; machines lacking them run in clearly reported lower-assurance tiers without degrading core memory isolation.

---

## 1. Supported Platform Tiers

| Assurance Tier | Hardware Prerequisites | Operating Behavior | Assurance Level |
|---|---|---|---|
| **Tier 0: Minimal** | 2008+ x86_64 CPU, 512 MB RAM, Legacy BIOS/VBE, ATA PIO disk | Software root-of-trust, software entropy, native Rust cells only, no DMA drivers | Basic Memory Isolation (CPL3) |
| **Tier 1: Standard** | x86_64 (NX bit), 2 GB RAM, UEFI GOP / SATA AHCI, PS/2 or USB HID | Hardware NX bit enforcement, stack canaries, measured CR4, WireGuard gateway | Compartmentalized Native Cells |
| **Tier 2: High** | Core i-series / Zen, Intel VT-x or AMD SVM, RDRAND/RDSEED | Microkernel hypervisor domain, Linux driver boxes (UsbVM, NetVM) | Hardware Virtualized Isolation |
| **Tier 3: Maximum** | Intel VT-d / AMD-Vi (IOMMU), TPM 2.0 (TIS/CRB), Secure Boot | DMA remapping per device domain, hardware-attested boot measurements | Zero-Trust Physical Boundary |

---

## 2. Tested & Verified CPU Architectures

| CPU Family / Model | Architecture | Status | Assurance Tier Reported | Notes / Restrictions |
|---|---|---|---|---|
| **Intel Core 2 Duo (Penryn / Conroe)** | x86_64 | **SUPPORTED** | Tier 0 / Tier 1 | Lacks RDRAND; ChaCha20 DRBG uses TSC jitter + gesture entropy. |
| **Intel Nehalem (Core i7-9xx, Xeon 55xx)** | x86_64 | **SUPPORTED** | Tier 1 | Full 64-bit page table support; EPT present for VM cells. |
| **Intel Haswell / Skylake / Alder Lake** | x86_64 | **SUPPORTED** | Tier 2 / Tier 3 | SMEP, SMAP, UMIP, PCID, and AES-NI fully enabled and verified. |
| **AMD Opteron (K10 / G5) / Bulldozer** | x86_64 | **SUPPORTED** | Tier 1 | AMD-V hardware virtualization support. |
| **AMD Zen 1/2/3/4 (Ryzen / EPYC)** | x86_64 | **SUPPORTED** | Tier 2 / Tier 3 | Secure Memory Encryption (SME) probed; IVRS IOMMU remapping. |
| **32-bit x86 (i386 / i686 / Pentium)** | IA-32 | **UNSUPPORTED** | N/A | **Reason:** KashOS requires x86_64 long mode and 4-level paging (PML4). |
| **ARM64 / AArch64 / RISC-V** | Non-x86 | **UNSUPPORTED** | N/A | **Reason:** Out of scope for v0.3 release; x86_64 initial port only. |

---

## 3. Storage Controllers & Bus Subsystems

| Controller Subsystem | Mode / Standard | Status | Fallback Behavior / Workaround |
|---|---|---|---|
| **ATA / IDE (Parallel ATA)** | Primary PIO (0x1F0/0x3F6) | **SUPPORTED** | Native PIO block I/O driver; slow (5–15 MB/s) but universally compatible. |
| **SATA AHCI** | Intel / AMD SATA Controller | **SUPPORTED** | Standard PCI AHCI mode; 512B and 4K native sector support. |
| **NVMe (PCIe SSD)** | NVM Express 1.3 / 1.4 | **SUPPORTED** | Direct block interface with bounded DMA window (or PIO emulation). |
| **VirtIO-Block** | VirtIO PCI (1af4:1001) | **SUPPORTED** | High-performance virtualized I/O across QEMU, KVM, and Proxmox. |
| **Hardware RAID (MegaRAID / SmartArray)**| Proprietary RAID | **UNSUPPORTED** | **Reason:** Proprietary binary firmware blobs required. Set controller to IT/HBA mode. |

---

## 4. Network Interfaces (NICs)

| Network Controller | Chipset / Vendor | Status | Implementation Details |
|---|---|---|---|
| **Intel Gigabit Ethernet** | e1000 / 82540EM / 82574L | **SUPPORTED** | Native driver domain; per-boot randomized MAC address; WireGuard tunnel. |
| **Realtek Fast Ethernet** | RTL8139 / RTL8169 | **SUPPORTED** | Native driver domain; packet normalization active. |
| **VirtIO Network** | VirtIO Net PCI (1af4:1000) | **SUPPORTED** | Hypervisor network interface with uniform cell fingerprinting. |
| **Broadcom / Atheros Wi-Fi** | BCM43xx, AR9xxx | **UNSUPPORTED (Native)** | **Reason:** Requires proprietary firmware blobs. Routed through Linux NetVM box if VT-x/IOMMU present. |

---

## 5. Hypervisors & Virtual Machine Environments

| Hypervisor | Configuration | Status | Known Configuration Notes |
|---|---|---|---|
| **QEMU / KVM** | `-machine q35` or `-machine pc` | **VERIFIED** | Automated matrix testing across all combinations of SMP, RAM, and disks. |
| **Oracle VirtualBox** | PIIX3 / ICH9, EFI or BIOS, SATA AHCI | **VERIFIED** | `kashos-uefi.vdi` verified in headless and GUI modes. |
| **VMware Workstation / ESXi** | Workstation 16+, ESXi 7.0+ | **SUPPORTED** | Configuration: `configs/vmware/kashos.vmx`. Use SATA or NVMe disk controller. |
| **Proxmox VE** | Q35, OVMF (UEFI), VirtIO SCSI | **SUPPORTED** | Configuration: `configs/proxmox/kashos-proxmox.conf`. |
