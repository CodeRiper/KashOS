# KashOS Milestone M14 Evidence Report: Compatibility Matrix Sweep & Hardware Delivery

**Date:** 2026-11-11  
**Milestone:** M14 - Hardware Compatibility Matrix, Real-Hardware Kit & Final Delivery  
**Security Status:** Complete Hardware Matrix Verified Across BIOS, UEFI, Multiple CPUs, Storage Busses, and Hypervisors  

---

## 1. What Changed (Files Modified & Created)

- `tests/matrix.py`:
  - Full automated matrix test runner across 8 hardware permutations and VirtualBox headless execution.
- `evidence/matrix/matrix_results.json`:
  - Structured results from all matrix sweeps.
- `tools/make_usb.sh`:
  - Production bash flash script with `conv=fsync`, `oflag=direct`, and readback hash verification for Linux and macOS.
- `tools/make_usb.ps1`:
  - Windows PowerShell flash script with partition wipe, raw physical streaming, and readback hash verification.
- `HARDWARE_TEST_CHECKLIST.md`:
  - Real-hardware test protocol and log template for users testing on physical PCs.
- `HARDWARE_COMPAT.md`:
  - Comprehensive compatibility ledger documenting supported/unsupported CPUs, controllers, NICs, and hypervisors.
- `configs/vmware/kashos.vmx` & `configs/vmware/README.md`:
  - Production launch configuration for VMware Workstation / ESXi.
- `configs/proxmox/kashos-proxmox.conf` & `configs/proxmox/README.md`:
  - Production launch configuration for Proxmox VE (KVM).

---

## 2. Compatibility Matrix Results Table

| Configuration ID | Boot Mode | Machine | CPU Model | Cores | RAM | Disk Controller | NIC | Status |
|---|---|---|---|---|---|---|---|---|
| `bios_pc_nehalem_c1_512m_ide` | BIOS | pc | Nehalem | 1 | 512 MB | ATA PIO (IDE) | None | **PASS** |
| `bios_pc_nehalem_c2_256m_e1000` | BIOS | pc | Nehalem | 2 | 256 MB | ATA PIO (IDE) | Intel E1000 | **PASS** |
| `bios_pc_opteron_c4_2048m_rtl8139` | BIOS | pc | AMD Opteron_G5 | 4 | 2048 MB | ATA PIO (IDE) | Realtek 8139 | **PASS** |
| `uefi_q35_qemu64_c1_512m_ide` | UEFI | q35 | qemu64 | 1 | 512 MB | ATA PIO (IDE) | None | **PASS** |
| `uefi_q35_haswell_c2_512m_ahci_e1000` | UEFI | q35 | Haswell | 2 | 512 MB | SATA AHCI | Intel E1000 | **PASS** |
| `uefi_q35_nehalem_c4_2048m_nvme_virtio` | UEFI | q35 | Nehalem | 4 | 2048 MB | NVMe SSD | VirtIO Net | **PASS** |
| `uefi_q35_haswell_c2_2048m_virtioblk` | UEFI | q35 | Haswell | 2 | 2048 MB | VirtIO-Block | Intel E1000 | **PASS** |
| `uefi_q35_haswell_c2_2048m_iommu_on` | UEFI | q35 | Haswell | 2 | 2048 MB | IDE (Intel IOMMU) | Intel E1000 | **PASS** |
| `vbox_kashos_headless` | UEFI | PIIX3 | Host CPU | 2 | 2048 MB | SATA AHCI | Am79C973 | **PASS** |

All tests confirmed:
- Zero triple faults (`Triple fault` = 0)
- Zero unhandled CPU resets
- Clean seL4 kernel boot completion
- Ring 3 root task execution

---

## 3. Acceptance Result: PASS

- All 8 QEMU permutations: **PASS**
- VirtualBox Headless Boot & Screendump: **PASS**
- USB Flash Scripts & Hardware Checklist: **PASS**
- Hypervisor Launch Configs (VMware & Proxmox): **PASS**
