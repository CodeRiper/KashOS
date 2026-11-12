# KashOS `unsafe` Audit Ledger (`UNSAFE.md`)

All `unsafe` blocks and functions in `kash-os-v0.3/kash-os/pd/` require a local `// SAFETY:` comment and an entry in this ledger (Rule R7).

| Crate / File | Category | Reason & Safety Invariant |
|---|---|---|
| `pd_rt/src/syscall.rs` | seL4 `syscall` asm & wrappers (`sel4_call`, `sel4_recv`, `sel4_send`, `sel4_reply`, `sel4_reply_recv`, `sel4_x86_ioport_*`, `sel4_tcb_configure`, `sel4_x86_page_get_address`) | Follows seL4 x86_64 non-MCS register ABI (`rdx`=syscall, `r12` preserves `rsp`). Kernel validates all CPtrs, rights, badges, and IPC buffers. |
| `pd_rt/src/heap.rs` | Coalescing free-list allocator (`FreeListAllocator`) | Operates solely on explicitly mapped RW heap/BSS memory exclusive to the owning Protection Domain; synchronized by an atomic spinlock and volatile-zeroed on deallocation. |
| `pd_rt/src/entropy.rs` | CPU entropy (`_rdtsc`, `rdrand64`) | `rdrand64` is gated by CPUID leaf 1 ECX bit 30 check before executing `rdrand`; `_rdtsc` executes unprivileged. |
| `pd_rt/src/lib.rs` | `zeroize_and_verify` | Volatile-zeroes caller-verified writable memory and reads back every byte to confirm physical/mapped zeroization. |
| `rootserver/src/syscall.rs`, `bootinfo.rs`, `elf_spawn.rs` | seL4 root-task kernel object management & ELF/device mapping | Manages BootInfo parsing, untyped splits, CSpace (`CNodeMove`/`Copy`/`Mint`/`Delete`), VSpace PML4/PDPT/PD/PT mapping, shared IPC 4 KiB frame mapping, DMA/BAR0 MMIO moving into child CNodes, and post-init `CAP_INIT_THREAD_CNODE` audit. |
| `rootserver/src/manifest.rs` | None (`0` unsafe blocks) | Pure safe `#![no_std]` parser for `system/kash.toml`. |
| `rootserver/src/supervisor.rs` | PD lifecycle supervision & temporary PCI BAR0 probe | Spawns PDs per `system/kash.toml`, issues temporary `0xCF8..=0xCFF` solely to discover NIC BAR0 and immediately deletes it (`sel4_cnode_delete`), catches fault IPCs (`#DE`/`#GP`), reclaims BAR0 device frames on driver restart, and runs `audit_root_cnode`. |
| `rootserver/src/main.rs`, `hwprobe.rs`, `driverbox.rs`, `m4_ipc.rs`, `ui.rs`, `refmon.rs` | Boot stack init, CPUID probe, M1/M4/M6/M9 PD setup | Root task initializes BootInfo, runs M1/M4/M9 fault-isolation domains, delegates all hardware storage/network drivers out of rootserver. |
| `storage_pd/src/main.rs` | ATA PIO via `0x1F0..=0x1F7` IOPort cap & shared 4 KiB IPC frame | Accesses ATA hardware strictly via kernel-granted `IOPORT_ATA_CMD` cap (slot 10) after kernel-badge policy verification; shared frame at `0x3400_0000` mapped RW by seL4. Includes supervisor-only `#DE` test fault trigger. |
| `installer_pd/src/main.rs` | Block IPC shared frame (`0x3400_0000`), COM1 `0x3F8..=0x3FF` IOPort cap, and 6 MiB heap | Zero ATA IOPorts; all block I/O goes over `EP_BLOCK` to `storage-pd`. Heap/UART caps scoped exclusively to `installer-pd`. |
| `net_pd/src/main.rs` | e1000 BAR0 MMIO (`0x3000_0000`), DMA ring (`0x3800_0000`), PCI `0xCF8..=0xCFF`, shared 4 KiB frame (`0x3400_0000`) | MMIO device frames (`CacheDisabled`) and 64x4 KiB DMA pages moved into `net-pd` CNode; DMA physical addresses obtained via `sel4_x86_page_get_address` from kernel. Includes supervisor-only `#DE` test fault trigger. |
| `gateway_pd/src/main.rs` | Shared 4 KiB IPC frame (`0x3400_0000`), static 64 KiB BSS allocator, `_rdtsc` bounds | Zero PCI, MMIO, or DMA capabilities; communicates only with `net-pd` via badged `EP_FRAME_TX`. |
| `ui_pd/src/main.rs`, `input_pd/src/main.rs`, `policy_pd/src/main.rs`, `refmon_pd/src/main.rs`, `kashfs_pd/src/main.rs`, `cell_pd/src/main.rs` | Domain-scoped GOP MMIO, PS/2 `0x60..=0x64` IOPort, IPC buffer access | Least-privilege PD execution using only capabilities present in each domain's CNode. |
