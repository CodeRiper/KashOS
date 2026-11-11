# KashOS Unsafe Code Inventory and Safety Rationales

- **Enforcement:** Rule R7
- **Policy:** Rust `#![forbid(unsafe_code)]` is enforced in pure algorithmic crates (`kash-abi`, `kash-policy`, `kash-lock`, `kash-perm`, `kash-sandbox`). Low-level systems components (`kash-os-uefi`, `pd/rootserver`, `pd/cellmgr`, `pd/storage`) require `unsafe` strictly for hardware register I/O, UEFI firmware handoff, CPU control registers, and raw memory copying.

---

## 1. Bootloader (`kash-os-uefi`)

| File & Line | Operation | Safety Rationale |
| :--- | :--- | :--- |
| `src/loader.rs:28` | `out dx, al` (COM1 serial) | Hardware port I/O to legacy UART `0x3F8`. Safe when port exists or runs in virtualized QEMU. |
| `src/loader.rs:275` | `core::ptr::read_unaligned` | Reading ELF64 header from verified in-memory byte slice. Bounds pre-checked against slice length. |
| `src/loader.rs:386` | Global page table configuration | Static array modification of `BOOT_PML4` before `ExitBootServices` while running single-threaded. |
| `src/loader.rs:464` | `core::ptr::copy_nonoverlapping` | Copying ELF loadable segments to destination physical addresses. Bounds pre-validated by ELF parser. |
| `src/loader.rs:501` | Modifying `BOOT_MODULES` / `BOOT_MMAP` | Writing Multiboot 1 boot structures in static memory prior to kernel jump. |
| `src/main.rs:130` | Setting GDTR base | Configuring 32-bit flat GDT descriptor before UEFI exit. Pointer to static `GDT32` is valid and immutable. |
| `src/main.rs:135` | `exit_boot_services` | Calling standard UEFI Boot Services function to relinquish firmware ownership of memory map. |
| `src/main.rs:140` | Inline assembly far return (`retfq`) | 64-bit to 32-bit compatibility mode transition, clearing `CR0.PG` and `EFER.LME`, jumping to seL4 entry point. |

---

## 2. seL4 Ring 3 Rust Root Task (`pd/rootserver`)

| File & Line | Operation | Safety Rationale |
| :--- | :--- | :--- |
| `src/console.rs:16` | seL4 Debug Syscall (`syscall`) | Inline x86_64 `syscall` instruction invoking `seL4_SysDebugPutChar` (-9). Register `rsp` is preserved in `CONSOLE_SAVED_RSP` via RIP-relative memory addressing across the trap; scratch registers declared. |
| `src/syscall.rs:65` | seL4 Syscall Invocations (`syscall`) | Inline x86_64 `syscall` invoking `seL4_SysCall` (-1) for capability operations (`seL4_Untyped_Retype`). Preserves `rsp` in `SYSCALL_SAVED_RSP`; passes MRs in `r10`, `r8`, `r9`, `r15`. |
| `src/main.rs:32` | Entry stack initialization (`global_asm!`) | `_start` sets `rsp` to the top of 16 KiB static stack `ROOT_STACK` before calling `rust_rootserver_main`. Preserves `RDI`. |
| `src/main.rs:69` | `&*(bi_addr as *const BootInfo)` | `bi_addr` is passed in `RDI` by the seL4 microkernel and verified non-null and page-aligned. Points to the 4 KiB mapped `seL4_BootInfo` frame. |
| `src/main.rs:125` | `walk_extra_headers` pointer arithmetic | Iterates over extra bootinfo headers appended by the kernel. Offsets and lengths are strictly bounded within `bi.extra_len`. |
| `src/main.rs:160` | `&mut *bi.ipc_buffer` readback test | Verifies read/write access to the thread's IPC buffer mapped at `bi.ipc_buffer` by seL4. |
| `src/syscall.rs:126` | `sel4_tcb_set_priority` | Invokes `seL4_TCB_SetPriority` with authority capability (`CAP_INIT_THREAD_TCB`) to configure child thread priority. |
| `src/syscall.rs:151` | `sel4_cnode_copy` | Invokes `seL4_CNode_Copy` with 64-bit source root depth and 8-bit child CNode radix to delegate endpoints and memory frames. |
| `src/syscall.rs:182` | `sel4_tcb_suspend` / `resume` | Invokes `seL4_TCB_Suspend` and `seL4_TCB_Resume` to supervise child thread execution lifecycle. |

---

## 3. Root Supervisor Protection Domain (`pd/cellmgr`)

| File & Line | Operation | Safety Rationale |
| :--- | :--- | :--- |
| `src/main.rs:162` | `core::ptr::copy_nonoverlapping` | Cross-domain bounce buffer copy. Bounds verified by `src_len` and target buffer capacity. |
| `src/main.rs:224` | `core::ptr::write_bytes` | Physical memory zero-wiping of decommissioned guest RAM region followed by `mfence`. Buffer range validated by `guest_ram_region`. |

---

## 4. Block I/O Driver Protection Domain (`pd/storage`)

| File & Line | Operation | Safety Rationale |
| :--- | :--- | :--- |
| `src/main.rs:87` | Hardware TRNG assembly (`rdrand`, `rdseed`) | Inline x86 CPU instructions. Target register and carry flag checked for hardware entropy availability. |
| `src/main.rs:293-317` | Hardware port I/O (`inb`, `outb`, `inw`, `outw`) | Direct x86 port I/O to legacy ATA controller registers (`0x1F0`..`0x1F7`, `0x3F6`). Validated command sequences. |
| `src/main.rs:549` | Reading ATA PIO data register | Transferring 256 16-bit words per sector directly into authenticated disk cache buffer. |
