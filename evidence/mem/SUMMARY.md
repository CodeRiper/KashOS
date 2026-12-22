# KashOS Low-RAM (64–1024 MiB) Acceptance & Memory Accounting Report

**Generated:** 2026-12-18T09:28:43Z  
**Platforms Tested:** `QEMU 9.0.0 (x86_64 TCG)` and `Oracle VirtualBox 7.2.22` (`seL4 17.0.0 + local patches, debug build, NOT the verified configuration`)  
**Rules:** Zero simulations, zero hardcoded PASS overrides, measured per-byte untyped accounting.  

## 1. Measured RAM Matrix Across Profiles, CPUs, and Hypervisors

| Platform | Config Name | RAM | CPUs | CPU Model | Boots? | UI Mode / Reached | Untyped Total | Untyped Used | Untyped Free | BS Reclaim | RO Saved | 2M Fails | First Error / Notes |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| QEMU 9.0+ | `qemu_64m_c1` | 64 MiB | 1 | `Haswell` | YES | CLI-only (tty3) | 45504 KiB | 31940 KiB | 13563 KiB | 44596 KiB | 24 KiB | 0 | None |
| QEMU 9.0+ | `qemu_64m_c2` | 64 MiB | 2 | `Haswell` | YES | CLI-only (tty3) | 45504 KiB | 31940 KiB | 13563 KiB | 44504 KiB | 24 KiB | 0 | None |
| QEMU 9.0+ | `qemu_80m_c1` | 80 MiB | 1 | `Haswell` | YES | YES (Desktop) | 56576 KiB | 31940 KiB | 24635 KiB | 44432 KiB | 24 KiB | 0 | None |
| QEMU 9.0+ | `qemu_80m_c2` | 80 MiB | 2 | `Haswell` | YES | YES (Desktop) | 56512 KiB | 31940 KiB | 24571 KiB | 44504 KiB | 24 KiB | 0 | None |
| QEMU 9.0+ | `qemu_96m_c1` | 96 MiB | 1 | `Haswell` | YES | YES (Desktop) | 72896 KiB | 31940 KiB | 40955 KiB | 44432 KiB | 24 KiB | 0 | None |
| QEMU 9.0+ | `qemu_96m_c2` | 96 MiB | 2 | `Haswell` | YES | YES (Desktop) | 72960 KiB | 31940 KiB | 41019 KiB | 44504 KiB | 24 KiB | 0 | None |
| QEMU 9.0+ | `qemu_128m_c1` | 128 MiB | 1 | `Haswell` | YES | YES (Desktop) | 105728 KiB | 31940 KiB | 73787 KiB | 44432 KiB | 24 KiB | 0 | None |
| QEMU 9.0+ | `qemu_128m_c2` | 128 MiB | 2 | `Haswell` | YES | YES (Desktop) | 105664 KiB | 31940 KiB | 73723 KiB | 44504 KiB | 24 KiB | 0 | None |
| QEMU 9.0+ | `qemu_192m_c1` | 192 MiB | 1 | `Haswell` | YES | YES (Desktop) | 171200 KiB | 68460 KiB | 102739 KiB | 44432 KiB | 24 KiB | 0 | [kashfs-pd] PANIC LOCK: zones locked via IPC from cell=10 |
| QEMU 9.0+ | `qemu_192m_c2` | 192 MiB | 2 | `Haswell` | YES | YES (Desktop) | 171264 KiB | 68460 KiB | 102803 KiB | 44504 KiB | 24 KiB | 0 | [kashfs-pd] PANIC LOCK: zones locked via IPC from cell=10 |
| QEMU 9.0+ | `qemu_256m_c1` | 256 MiB | 1 | `Haswell` | YES | YES (Desktop) | 236736 KiB | 68460 KiB | 168275 KiB | 44432 KiB | 24 KiB | 0 | [kashfs-pd] PANIC LOCK: zones locked via IPC from cell=10 |
| QEMU 9.0+ | `qemu_256m_c2` | 256 MiB | 2 | `Haswell` | YES | YES (Desktop) | 236736 KiB | 68460 KiB | 168275 KiB | 44504 KiB | 24 KiB | 0 | [kashfs-pd] PANIC LOCK: zones locked via IPC from cell=10 |
| QEMU 9.0+ | `qemu_512m_c1` | 512 MiB | 1 | `Haswell` | YES | YES (Desktop) | 498880 KiB | 125804 KiB | 373075 KiB | 44432 KiB | 24 KiB | 0 | [kashfs-pd] PANIC LOCK: zones locked via IPC from cell=10 |
| QEMU 9.0+ | `qemu_512m_c2` | 512 MiB | 2 | `Haswell` | YES | YES (Desktop) | 498880 KiB | 125804 KiB | 373075 KiB | 44504 KiB | 24 KiB | 0 | [kashfs-pd] PANIC LOCK: zones locked via IPC from cell=10 |
| QEMU 9.0+ | `qemu_1024m_c1` | 1024 MiB | 1 | `Haswell` | YES | YES (Desktop) | 1023104 KiB | 183148 KiB | 839955 KiB | 44432 KiB | 24 KiB | 0 | [kashfs-pd] PANIC LOCK: zones locked via IPC from cell=10 |
| QEMU 9.0+ | `qemu_1024m_c2` | 1024 MiB | 2 | `Haswell` | YES | YES (Desktop) | 1023168 KiB | 183148 KiB | 840019 KiB | 44504 KiB | 24 KiB | 0 | [kashfs-pd] PANIC LOCK: zones locked via IPC from cell=10 |
| QEMU 9.0+ | `qemu_128m_core2duo` | 128 MiB | 2 | `core2duo` | YES | YES (Desktop) | 105664 KiB | 31940 KiB | 73723 KiB | 41848 KiB | 24 KiB | 0 | None |
| QEMU 9.0+ | `qemu_128m_penryn` | 128 MiB | 2 | `Penryn` | YES | YES (Desktop) | 105664 KiB | 31940 KiB | 73723 KiB | 41752 KiB | 24 KiB | 0 | None |
| VirtualBox 7.2.22 | `vbox_64m_c1` | 64 MiB | 1 | `Host-VT-x` | **NO** | **NO** | N/A | N/A | N/A | N/A | N/A | 0 | None |
| VirtualBox 7.2.22 | `vbox_64m_c2` | 64 MiB | 2 | `Host-VT-x` | **NO** | **NO** | N/A | N/A | N/A | N/A | N/A | 0 | None |
| VirtualBox 7.2.22 | `vbox_80m_c1` | 80 MiB | 1 | `Host-VT-x` | YES | CLI-only (tty3) | 43392 KiB | 31940 KiB | 11451 KiB | 29208 KiB | 24 KiB | 0 | None |
| VirtualBox 7.2.22 | `vbox_80m_c2` | 80 MiB | 2 | `Host-VT-x` | YES | CLI-only (tty3) | 43392 KiB | 31940 KiB | 11451 KiB | 29276 KiB | 24 KiB | 0 | None |
| VirtualBox 7.2.22 | `vbox_96m_c1` | 96 MiB | 1 | `Host-VT-x` | YES | YES (Desktop) | 59776 KiB | 31940 KiB | 27835 KiB | 29208 KiB | 24 KiB | 0 | None |
| VirtualBox 7.2.22 | `vbox_96m_c2` | 96 MiB | 2 | `Host-VT-x` | YES | YES (Desktop) | 59776 KiB | 31940 KiB | 27835 KiB | 29276 KiB | 24 KiB | 0 | None |
| VirtualBox 7.2.22 | `vbox_128m_c1` | 128 MiB | 1 | `Host-VT-x` | YES | YES (Desktop) | 92544 KiB | 31940 KiB | 60603 KiB | 29208 KiB | 24 KiB | 0 | None |
| VirtualBox 7.2.22 | `vbox_128m_c2` | 128 MiB | 2 | `Host-VT-x` | YES | YES (Desktop) | 92544 KiB | 31940 KiB | 60603 KiB | 29276 KiB | 24 KiB | 0 | None |
| VirtualBox 7.2.22 | `vbox_192m_c1` | 192 MiB | 1 | `Host-VT-x` | YES | YES (Desktop) | 158080 KiB | 70852 KiB | 87227 KiB | 29208 KiB | 24 KiB | 0 | None |
| VirtualBox 7.2.22 | `vbox_192m_c2` | 192 MiB | 2 | `Host-VT-x` | YES | YES (Desktop) | 158080 KiB | 70852 KiB | 87227 KiB | 29276 KiB | 24 KiB | 0 | None |
| VirtualBox 7.2.22 | `vbox_256m_c1` | 256 MiB | 1 | `Host-VT-x` | YES | YES (Desktop) | 223616 KiB | 70852 KiB | 152763 KiB | 29208 KiB | 24 KiB | 0 | None |
| VirtualBox 7.2.22 | `vbox_256m_c2` | 256 MiB | 2 | `Host-VT-x` | YES | YES (Desktop) | 223616 KiB | 70852 KiB | 152763 KiB | 29276 KiB | 24 KiB | 0 | None |
| VirtualBox 7.2.22 | `vbox_512m_c1` | 512 MiB | 1 | `Host-VT-x` | YES | YES (Desktop) | 485760 KiB | 128196 KiB | 357563 KiB | 29208 KiB | 24 KiB | 0 | None |
| VirtualBox 7.2.22 | `vbox_512m_c2` | 512 MiB | 2 | `Host-VT-x` | YES | YES (Desktop) | 485760 KiB | 128196 KiB | 357563 KiB | 29276 KiB | 24 KiB | 0 | None |
| VirtualBox 7.2.22 | `vbox_1024m_c1` | 1024 MiB | 1 | `Host-VT-x` | YES | YES (Desktop) | 1010048 KiB | 185540 KiB | 824507 KiB | 29208 KiB | 24 KiB | 0 | None |
| VirtualBox 7.2.22 | `vbox_1024m_c2` | 1024 MiB | 2 | `Host-VT-x` | YES | YES (Desktop) | 1010048 KiB | 185540 KiB | 824507 KiB | 29276 KiB | 24 KiB | 0 | None |

## 2. Measured Summary & Architectural Facts

- **Measured Minimum QEMU TCG RAM reaching Desktop (unlocks & renders GUI):** `80 MiB`
- **Measured Minimum QEMU TCG RAM reaching CLI-only (`tty3`):** `64 MiB`
- **Measured Minimum VirtualBox 7.2 RAM reaching Desktop:** `96 MiB`
- **Total 2 MiB heap retype failures across all runs:** `0`
- **Optimizations active in this build:** UEFI exact-capacity ELF loading & `BootServicesCode|Data` reclaim measurement, `Minimal` threshold (`<=104 MiB` untyped -> covers up to 128 MiB guest), synced `ui_heap_pages` (`5 MiB` `4K` pages at `<=128 MiB`), `kashfs-pd` `4K`-page 16.25 MiB heap at `<=72 MiB` (Argon2id `m=16 MiB` floor preserved), lazy deferral of `net-pd`/`gateway-pd`/`usb-pd` on low RAM, RO ELF code page deduplication (`RO_SHARE_CACHE`), and 16-bit RGB565 compositor backbuffer.
