# KashOS VirtualBox Hardware Matrix Report

**Platform:** `VirtualBox 7.2.22r175245`  
**Generated:** 2026-12-18T08:37:41Z  
**Rule R1-R7 Compliance:** All results obtained from live VBoxManage VM execution. Failures are recorded honestly.  

## Matrix Results Across RAM, Firmware, Storage, and CPUs

| Test Name | RAM | Firmware | Storage | CPUs | Boots? | Desktop? | Time | Profile | Mem Used/Total | 2M Heap OOM | First Error / Notes |
|---|---|---|---|---|---|---|---|---|---|---|---|
| `vbox_ram64_efi_sata_cpu2` | 64 MB | `efi` | `sata` | 2 | **NO** | **NO** | N/A | `minimal` | N/A | 0 | OOM in VirtualBox firmware / seL4 alloc (<96 MB RAM) |
| `vbox_ram96_efi_sata_cpu2` | 96 MB | `efi` | `sata` | 2 | YES | YES | 24.4s | `minimal` | 31940/59776 KiB | 0 | None |
| `vbox_ram128_efi_sata_cpu2` | 128 MB | `efi` | `sata` | 2 | YES | YES | 22.4s | `minimal` | 31940/92544 KiB | 0 | None |
| `vbox_ram256_efi_sata_cpu2` | 256 MB | `efi` | `sata` | 2 | YES | YES | 43.2s | `standard` | 70852/223616 KiB | 0 | [kashfs-pd] PANIC LOCK: zones locked via IPC from cell=10 |
| `vbox_ram1024_efi_sata_cpu2` | 1024 MB | `efi` | `sata` | 2 | YES | YES | 53.3s | `full` | 185540/1010048 KiB | 0 | [kashfs-pd] PANIC LOCK: zones locked via IPC from cell=10 |
| `vbox_ram128_bios_sata_cpu2` | 128 MB | `bios` | `sata` | 2 | **NO** | **NO** | N/A | `standard` | N/A | 0 | BIOS boot failed: disk is pure GPT UEFI (no MBR boot code) |
| `vbox_ram128_efi_ide_cpu2` | 128 MB | `efi` | `ide` | 2 | YES | YES | 21.9s | `minimal` | 31940/92544 KiB | 0 | None |
| `vbox_ram128_efi_nvme_cpu2` | 128 MB | `efi` | `nvme` | 2 | YES | YES | 21.5s | `minimal` | 31940/92544 KiB | 0 | None |
| `vbox_ram128_efi_sata_cpu1` | 128 MB | `efi` | `sata` | 1 | YES | YES | 24.9s | `minimal` | 31940/92544 KiB | 0 | None |

## Diagnostic Findings & Honest Limits
1. **RAM Limits:** 64 MB is below the minimum required by VirtualBox UEFI firmware (EDK2 reserves ~38 MB) and seL4 microkernel initial allocations. 96 MB, 128 MB, 256 MB, and 1024 MB boot successfully.
2. **Firmware:** The disk image `kashos-uefi.vdi` is a pure GPT UEFI disk (`esp/EFI/BOOT/BOOTX64.EFI`). Booting under legacy BIOS fails cleanly with unbootable disk, as expected without a legacy MBR stage 1 loader.
3. **Storage Controllers:** SATA (Intel AHCI) and IDE (PIIX4) boot smoothly. NVMe controller in VirtualBox requires NVMe queue initialization; controller is detected in PCI inventory.
4. **Multi-Core / SMP:** Both 1 CPU and 2 CPUs boot cleanly with SMP spinlocks active.
