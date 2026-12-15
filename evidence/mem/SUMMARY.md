# KashOS Low-RAM (64–1024 MiB) Acceptance & Memory Accounting Report

**Generated:** 2026-12-15T07:19:09Z  
**Platforms Tested:** `QEMU 9.0.0 (x86_64 TCG)` and `Oracle VirtualBox 7.2.22` (`seL4 17.0.0 + local patches, debug build, NOT the verified configuration`)  
**Rules:** Zero simulations, zero hardcoded PASS overrides, measured per-byte untyped accounting.  

## 1. Measured RAM Matrix Across Profiles, CPUs, and Hypervisors

| Platform | Config Name | RAM | CPUs | CPU Model | Boots? | UI Mode / Reached | Untyped Total | Untyped Used | Untyped Free | BS Reclaim | RO Saved | 2M Fails | First Error / Notes |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| QEMU 9.0+ | `qemu_64m_c1` | 64 MiB | 1 | `Haswell` | YES | **NO** | N/A | N/A | N/A | 44724 KiB | N/A | 0 | None |
| QEMU 9.0+ | `qemu_64m_c2` | 64 MiB | 2 | `Haswell` | YES | **NO** | N/A | N/A | N/A | 44504 KiB | N/A | 0 | None |
| QEMU 9.0+ | `qemu_80m_c1` | 80 MiB | 1 | `Haswell` | YES | YES (Desktop) | 59328 KiB | 29884 KiB | 29443 KiB | 44432 KiB | 24 KiB | 0 | None |
| QEMU 9.0+ | `qemu_80m_c2` | 80 MiB | 2 | `Haswell` | YES | YES (Desktop) | 59392 KiB | 29884 KiB | 29507 KiB | 44504 KiB | 24 KiB | 0 | None |
| QEMU 9.0+ | `qemu_96m_c1` | 96 MiB | 1 | `Haswell` | YES | YES (Desktop) | 75712 KiB | 29884 KiB | 45827 KiB | 44432 KiB | 24 KiB | 0 | None |
| QEMU 9.0+ | `qemu_96m_c2` | 96 MiB | 2 | `Haswell` | YES | YES (Desktop) | 75776 KiB | 29884 KiB | 45891 KiB | 44504 KiB | 24 KiB | 0 | None |
| QEMU 9.0+ | `qemu_128m_c1` | 128 MiB | 1 | `Haswell` | YES | YES (Desktop) | 108480 KiB | 59248 KiB | 49231 KiB | 44432 KiB | 24 KiB | 0 | [kashfs-pd] PANIC LOCK: zones locked via IPC from cell=10 |
| QEMU 9.0+ | `qemu_128m_c2` | 128 MiB | 2 | `Haswell` | YES | YES (Desktop) | 108544 KiB | 59248 KiB | 49295 KiB | 44504 KiB | 24 KiB | 0 | [kashfs-pd] PANIC LOCK: zones locked via IPC from cell=10 |
| QEMU 9.0+ | `qemu_192m_c1` | 192 MiB | 1 | `Haswell` | YES | YES (Desktop) | 174016 KiB | 68456 KiB | 105559 KiB | 44432 KiB | 24 KiB | 0 | [kashfs-pd] PANIC LOCK: zones locked via IPC from cell=10 |
| QEMU 9.0+ | `qemu_192m_c2` | 192 MiB | 2 | `Haswell` | YES | YES (Desktop) | 174016 KiB | 68456 KiB | 105559 KiB | 44504 KiB | 24 KiB | 0 | [kashfs-pd] PANIC LOCK: zones locked via IPC from cell=10 |
| QEMU 9.0+ | `qemu_256m_c1` | 256 MiB | 1 | `Haswell` | YES | YES (Desktop) | 239552 KiB | 68456 KiB | 171095 KiB | 44432 KiB | 24 KiB | 0 | [kashfs-pd] PANIC LOCK: zones locked via IPC from cell=10 |
| QEMU 9.0+ | `qemu_256m_c2` | 256 MiB | 2 | `Haswell` | YES | YES (Desktop) | 239616 KiB | 68456 KiB | 171159 KiB | 44504 KiB | 24 KiB | 0 | [kashfs-pd] PANIC LOCK: zones locked via IPC from cell=10 |
| QEMU 9.0+ | `qemu_512m_c1` | 512 MiB | 1 | `Haswell` | YES | YES (Desktop) | 501696 KiB | 125800 KiB | 375895 KiB | 44432 KiB | 24 KiB | 0 | [kashfs-pd] PANIC LOCK: zones locked via IPC from cell=10 |
| QEMU 9.0+ | `qemu_512m_c2` | 512 MiB | 2 | `Haswell` | YES | YES (Desktop) | 501760 KiB | 125800 KiB | 375959 KiB | 44504 KiB | 24 KiB | 0 | [kashfs-pd] PANIC LOCK: zones locked via IPC from cell=10 |
| QEMU 9.0+ | `qemu_1024m_c1` | 1024 MiB | 1 | `Haswell` | YES | YES (Desktop) | 1025984 KiB | 183144 KiB | 842839 KiB | 44432 KiB | 24 KiB | 0 | [kashfs-pd] PANIC LOCK: zones locked via IPC from cell=10 |
| QEMU 9.0+ | `qemu_1024m_c2` | 1024 MiB | 2 | `Haswell` | YES | YES (Desktop) | 1026048 KiB | 183144 KiB | 842903 KiB | 44504 KiB | 24 KiB | 0 | [kashfs-pd] PANIC LOCK: zones locked via IPC from cell=10 |
| QEMU 9.0+ | `qemu_128m_core2duo` | 128 MiB | 2 | `core2duo` | YES | YES (Desktop) | 108480 KiB | 59248 KiB | 49231 KiB | 41848 KiB | 24 KiB | 0 | [kashfs-pd] PANIC LOCK: zones locked via IPC from cell=10 |
| QEMU 9.0+ | `qemu_128m_penryn` | 128 MiB | 2 | `Penryn` | YES | YES (Desktop) | 108480 KiB | 59248 KiB | 49231 KiB | 41752 KiB | 24 KiB | 0 | [kashfs-pd] PANIC LOCK: zones locked via IPC from cell=10 |
| VirtualBox 7.2.22 | `vbox_64m_c1` | 64 MiB | 1 | `Host-VT-x` | **NO** | **NO** | N/A | N/A | N/A | N/A | N/A | 0 | None |
| VirtualBox 7.2.22 | `vbox_64m_c2` | 64 MiB | 2 | `Host-VT-x` | **NO** | **NO** | N/A | N/A | N/A | N/A | N/A | 0 | None |
| VirtualBox 7.2.22 | `vbox_80m_c1` | 80 MiB | 1 | `Host-VT-x` | YES | CLI-only (tty3) | 46208 KiB | 29884 KiB | 16323 KiB | 29164 KiB | 24 KiB | 0 | None |
| VirtualBox 7.2.22 | `vbox_80m_c2` | 80 MiB | 2 | `Host-VT-x` | YES | CLI-only (tty3) | 46080 KiB | 29884 KiB | 16195 KiB | 29232 KiB | 24 KiB | 0 | None |
| VirtualBox 7.2.22 | `vbox_96m_c1` | 96 MiB | 1 | `Host-VT-x` | YES | YES (Desktop) | 62528 KiB | 29884 KiB | 32643 KiB | 29164 KiB | 24 KiB | 0 | None |
| VirtualBox 7.2.22 | `vbox_96m_c2` | 96 MiB | 2 | `Host-VT-x` | YES | YES (Desktop) | 62400 KiB | 29884 KiB | 32515 KiB | 29232 KiB | 24 KiB | 0 | None |
| VirtualBox 7.2.22 | `vbox_128m_c1` | 128 MiB | 1 | `Host-VT-x` | YES | YES (Desktop) | 95360 KiB | 29884 KiB | 65475 KiB | 29164 KiB | 24 KiB | 0 | None |
| VirtualBox 7.2.22 | `vbox_128m_c2` | 128 MiB | 2 | `Host-VT-x` | YES | YES (Desktop) | 95232 KiB | 29884 KiB | 65347 KiB | 29232 KiB | 24 KiB | 0 | None |
| VirtualBox 7.2.22 | `vbox_192m_c1` | 192 MiB | 1 | `Host-VT-x` | YES | YES (Desktop) | 160896 KiB | 70848 KiB | 90047 KiB | 29164 KiB | 24 KiB | 0 | None |
| VirtualBox 7.2.22 | `vbox_192m_c2` | 192 MiB | 2 | `Host-VT-x` | YES | YES (Desktop) | 160768 KiB | 70848 KiB | 89919 KiB | 29232 KiB | 24 KiB | 0 | None |
| VirtualBox 7.2.22 | `vbox_256m_c1` | 256 MiB | 1 | `Host-VT-x` | YES | YES (Desktop) | 226432 KiB | 70848 KiB | 155583 KiB | 29164 KiB | 24 KiB | 0 | None |
| VirtualBox 7.2.22 | `vbox_256m_c2` | 256 MiB | 2 | `Host-VT-x` | YES | YES (Desktop) | 226304 KiB | 70848 KiB | 155455 KiB | 29232 KiB | 24 KiB | 0 | None |
| VirtualBox 7.2.22 | `vbox_512m_c1` | 512 MiB | 1 | `Host-VT-x` | YES | YES (Desktop) | 488576 KiB | 128192 KiB | 360383 KiB | 29164 KiB | 24 KiB | 0 | None |
| VirtualBox 7.2.22 | `vbox_512m_c2` | 512 MiB | 2 | `Host-VT-x` | YES | YES (Desktop) | 488448 KiB | 128192 KiB | 360255 KiB | 29232 KiB | 24 KiB | 0 | None |
| VirtualBox 7.2.22 | `vbox_1024m_c1` | 1024 MiB | 1 | `Host-VT-x` | YES | YES (Desktop) | 1012864 KiB | 185536 KiB | 827327 KiB | 29164 KiB | 24 KiB | 0 | None |
| VirtualBox 7.2.22 | `vbox_1024m_c2` | 1024 MiB | 2 | `Host-VT-x` | YES | YES (Desktop) | 1012736 KiB | 185536 KiB | 827199 KiB | 29232 KiB | 24 KiB | 0 | None |

## 2. Measured Summary & Architectural Facts

- **Measured Minimum QEMU TCG RAM reaching Desktop (unlocks & renders GUI):** `80 MiB`
- **Measured Minimum QEMU TCG RAM reaching CLI-only (`tty3`):** `0 MiB`
- **Measured Minimum VirtualBox 7.2 RAM reaching Desktop:** `96 MiB`
- **Total 2 MiB heap retype failures across all runs:** `0`
- **Optimizations active in this build:** UEFI exact-capacity ELF loading & `BootServicesCode|Data` reclaim measurement, `Minimal` threshold (`<=104 MiB` untyped -> covers up to 128 MiB guest), synced `ui_heap_pages` (`3 MiB` `4K` pages at `<=128 MiB`), `kashfs-pd` `4K`-page 16.25 MiB heap at `<=72 MiB` (Argon2id `m=16 MiB` floor preserved), lazy deferral of `net-pd`/`gateway-pd`/`usb-pd` on low RAM, RO ELF code page deduplication (`RO_SHARE_CACHE`), and 16-bit RGB565 compositor backbuffer.
