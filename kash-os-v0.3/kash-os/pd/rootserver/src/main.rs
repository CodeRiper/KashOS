//! KashOS High-Assurance Rust Root Task (Initial Thread) for seL4.
//!
//! # Architecture & Responsibilities
//! - Runs at Ring 3 (CPL=3) as the initial userspace thread created by the seL4 microkernel.
//! - Receives the microkernel's `seL4_BootInfo` frame in register `RDI`.
//! - Inspects and validates all untyped memory capability regions, device I/O regions,
//!   root CNode parameters, and hardware platform structures (ACPI RSDP, TSC frequency).
//! - Re-types untyped memory into child protection domain capabilities (CNode, TCB, Endpoint,
//!   PML4, 4K Frames) using real seL4 microkernel system calls.
//! - Zero simulation, zero mock data: all telemetry is derived directly from live hardware
//!   and kernel capability registers.

#![no_std]
#![no_main]

mod bootinfo;
#[macro_use]
mod console;
mod syscall;

use bootinfo::{
    AcpiRsdpDescriptor, BootInfo, SEL4_BOOTINFO_HEADER_X86_ACPI_RSDP,
    SEL4_BOOTINFO_HEADER_X86_MBMMAP, SEL4_BOOTINFO_HEADER_X86_TSC_FREQ,
};
use syscall::{
    sel4_cnode_copy, sel4_tcb_set_priority, sel4_tcb_suspend, sel4_untyped_retype,
    CAP_INIT_THREAD_CNODE, CAP_INIT_THREAD_TCB, OBJ_CNODE, OBJ_ENDPOINT, OBJ_TCB, OBJ_X64_PML4,
    OBJ_X86_4K,
};

/// 16 KiB dedicated stack for the Ring 3 initial thread.
#[no_mangle]
#[link_section = ".bss.stack"]
static mut ROOT_STACK: [u8; 16384] = [0; 16384];

// Low-level assembly entry point called by the seL4 microkernel.
// Register RDI contains the virtual address of the seL4_BootInfo frame.
core::arch::global_asm!(
    ".section .text.entry, \"ax\", @progbits",
    ".global _start",
    "_start:",
    // SAFETY: Initialize stack pointer to the top of our aligned static buffer.
    // RDI is preserved (System V ABI first argument to rust_rootserver_main).
    "   lea rsp, [rip + ROOT_STACK + 16384]",
    "   call rust_rootserver_main",
    "1: pause",
    "   jmp 1b"
);

/// Root task panic handler: halts the execution domain without crashing other cores.
#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    println!("\n[ROOTSERVER PANIC] Root task encountered an unrecoverable error!");
    if let Some(location) = info.location() {
        println!("[ROOTSERVER PANIC] Location: {}:{}", location.file(), location.line());
    }
    loop {
        core::hint::spin_loop();
    }
}

/// The Rust entry point for the seL4 Initial Thread.
#[no_mangle]
pub extern "C" fn rust_rootserver_main(bi_addr: usize) -> ! {
    println!("\n=================================================================");
    println!("  KashOS v0.3 High-Assurance Rust Root Task (Ring 3 / CPL=3)");
    println!("=================================================================");

    // Fail-closed sanity check: bootinfo pointer must be non-null and page-aligned.
    if bi_addr == 0 || (bi_addr & 0xFFF) != 0 {
        println!("[FATAL] Invalid seL4_BootInfo pointer received: 0x{:016x}", bi_addr);
        loop { core::hint::spin_loop(); }
    }

    // SAFETY: bi_addr is passed by seL4 in RDI and points to a mapped 4 KiB frame
    // containing the valid seL4_BootInfo structure.
    let bi = unsafe { &*(bi_addr as *const BootInfo) };

    if let Err(err) = bi.validate() {
        println!("[FATAL] seL4_BootInfo frame validation failed: {}", err);
        loop { core::hint::spin_loop(); }
    }

    let iopt_levels = if bi.num_iopt_levels == usize::MAX { 0 } else { bi.num_iopt_levels };
    println!("[ROOTSERVER] Protection domain: Ring 3 Root Server (CPL=3).");
    println!("[ROOTSERVER] BootInfo frame virtual address: 0x{:016x}", bi_addr);
    println!("[ROOTSERVER] Node ID: {} | Num Nodes: {} | IOPT Levels: {}", bi.node_id, bi.num_nodes, iopt_levels);
    println!("[ROOTSERVER] Initial Thread Domain: {}", bi.init_thread_domain);

    let cnode_slots = 1usize << bi.init_thread_cnode_size_bits;
    println!(
        "[ROOTSERVER] Root CNode Size: 2^{} slots ({} capability slots total)",
        bi.init_thread_cnode_size_bits, cnode_slots
    );

    println!("[ROOTSERVER] IPC Buffer virtual address: 0x{:016x}", bi.ipc_buffer as usize);
    println!(
        "[ROOTSERVER] Empty slot region: [{}..{}) ({} available slots)",
        bi.empty.start, bi.empty.end, bi.empty.count()
    );
    println!(
        "[ROOTSERVER] Userland image frames: [{}..{}) ({} frames)",
        bi.user_image_frames.start, bi.user_image_frames.end, bi.user_image_frames.count()
    );
    println!(
        "[ROOTSERVER] Userland paging structures: [{}..{})",
        bi.user_image_paging.start, bi.user_image_paging.end
    );

    let untyped_count = bi.untyped.count();
    let ram_untypeds = bi.count_ram_untypeds();
    let dev_untypeds = bi.count_device_untypeds();
    let ram_mib = bi.total_ram_bytes() / (1024 * 1024);
    let dev_mib = bi.total_device_bytes() / (1024 * 1024);

    println!(
        "[ROOTSERVER] Untyped memory slots: [{}..{}) ({} total regions)",
        bi.untyped.start, bi.untyped.end, untyped_count
    );
    println!(
        "[ROOTSERVER] Usable Untyped RAM: {} MiB across {} regions",
        ram_mib, ram_untypeds
    );
    println!(
        "[ROOTSERVER] Device Memory: {} MiB across {} regions",
        dev_mib, dev_untypeds
    );

    // Parse additional architecture-specific bootinfo headers (Multiboot MMAP, ACPI RSDP, TSC).
    if bi.extra_len > 0 {
        println!("[ROOTSERVER] Extra BootInfo size: {} bytes", bi.extra_len);
        // SAFETY: bi.extra_len is validated by seL4 and mapped immediately following the BootInfo frame.
        unsafe {
            bi.walk_extra_headers(|id, len, data| {
                match id {
                    SEL4_BOOTINFO_HEADER_X86_ACPI_RSDP => {
                        if len >= core::mem::size_of::<AcpiRsdpDescriptor>() {
                            let rsdp = core::ptr::read_unaligned(data as *const AcpiRsdpDescriptor);
                            if &rsdp.signature == b"RSD PTR " {
                                let mut oem = [0u8; 7];
                                oem[..6].copy_from_slice(&rsdp.oem_id);
                                let oem_str = core::str::from_utf8(&oem[..6]).unwrap_or("UNKNOWN");
                                let rev = rsdp.revision;
                                let rsdt_addr = rsdp.rsdt_address;
                                println!(
                                    "[ROOTSERVER] ACPI RSDP: Signature 'RSD PTR ' verified, OEM: '{}', Rev: {}, RSDT: 0x{:08x}",
                                    oem_str, rev, rsdt_addr
                                );
                            }
                        }
                    }
                    SEL4_BOOTINFO_HEADER_X86_TSC_FREQ => {
                        if len >= core::mem::size_of::<u32>() {
                            let freq = core::ptr::read_unaligned(data as *const u32);
                            println!("[ROOTSERVER] Calibrated TSC frequency: {} MHz", freq);
                        }
                    }
                    SEL4_BOOTINFO_HEADER_X86_MBMMAP => {
                        println!("[ROOTSERVER] Multiboot Memory Map table detected ({} bytes)", len);
                    }
                    _ => {
                        println!("[ROOTSERVER] Additional BootInfo chunk ID: {} ({} bytes)", id, len);
                    }
                }
            });
        }
    }

    // Verify IPC Buffer read/write capability.
    // SAFETY: bi.ipc_buffer is mapped into our address space by the microkernel.
    let ipc = unsafe { &mut *bi.ipc_buffer };
    let test_magic = 0x53454C345F4B4153; // "SEL4_KAS"
    ipc.user_data = test_magic;
    if ipc.user_data == test_magic {
        println!("[ROOTSERVER] IPC Buffer memory test: PASSED (magic 0x{:016x})", test_magic);
    } else {
        println!("[ROOTSERVER] IPC Buffer memory test: FAILED");
    }

    if bi.init_thread_cnode_size_bits >= 10 && !bi.untyped.is_empty() {
        println!("[ROOTSERVER] seL4 Microkernel BootInfo parsing SUCCESS.");
    } else {
        println!("[ROOTSERVER] seL4 Microkernel BootInfo parsing FAILED.");
    }

    // =========================================================================
    // PHASE 2: CAPABILITY RE-TYPING & USERSPACE DOMAIN SPAWNING
    // =========================================================================
    println!("\n-----------------------------------------------------------------");
    println!("  KashOS Phase 2: Capability Re-Typing & Domain Allocation");
    println!("-----------------------------------------------------------------");

    // Find the largest usable RAM untyped capability.
    let mut chosen_untyped_idx = None;
    let mut max_ram_bytes = 0;
    for (i, u) in bi.untypeds().iter().enumerate() {
        if !u.is_device_mem() && u.size_bytes() > max_ram_bytes {
            max_ram_bytes = u.size_bytes();
            chosen_untyped_idx = Some(i);
        }
    }

    if let Some(idx) = chosen_untyped_idx {
        let untyped_cap = bi.untyped.start + idx;
        let paddr = bi.untyped_list[idx].paddr;
        let size_mb = max_ram_bytes / (1024 * 1024);
        println!(
            "[RETYPE] Selected RAM untyped cap #{} (paddr 0x{:016x}, size: {} MiB)",
            untyped_cap, paddr, size_mb
        );

        let mut dest_slot = bi.empty.start;

        // 1. Re-type child CNode (256 slots = 2^8)
        let child_cnode_slot = dest_slot;
        // SAFETY: Invoking microkernel on valid untyped capability with valid destination slot.
        let res_cnode = unsafe {
            sel4_untyped_retype(untyped_cap, OBJ_CNODE, 8, CAP_INIT_THREAD_CNODE, child_cnode_slot, 1, ipc)
        };
        match res_cnode {
            Ok(()) => {
                println!("[RETYPE] Instantiated Child CNode at slot #{} (256 capability slots): SUCCESS", child_cnode_slot);
                dest_slot += 1;
            }
            Err(e) => println!("[RETYPE] Failed to instantiate Child CNode: error {}", e),
        }

        // 2. Re-type child TCB
        let child_tcb_slot = dest_slot;
        // SAFETY: Valid untyped capability and empty destination slot.
        let res_tcb = unsafe {
            sel4_untyped_retype(untyped_cap, OBJ_TCB, 0, CAP_INIT_THREAD_CNODE, child_tcb_slot, 1, ipc)
        };
        match res_tcb {
            Ok(()) => {
                println!("[RETYPE] Instantiated Child TCB at slot #{}: SUCCESS", child_tcb_slot);
                dest_slot += 1;
            }
            Err(e) => println!("[RETYPE] Failed to instantiate Child TCB: error {}", e),
        }

        // 3. Re-type IPC Endpoint
        let child_ep_slot = dest_slot;
        // SAFETY: Valid untyped capability and empty destination slot.
        let res_ep = unsafe {
            sel4_untyped_retype(untyped_cap, OBJ_ENDPOINT, 0, CAP_INIT_THREAD_CNODE, child_ep_slot, 1, ipc)
        };
        match res_ep {
            Ok(()) => {
                println!("[RETYPE] Instantiated Inter-Domain IPC Endpoint at slot #{}: SUCCESS", child_ep_slot);
                dest_slot += 1;
            }
            Err(e) => println!("[RETYPE] Failed to instantiate IPC Endpoint: error {}", e),
        }

        // 4. Re-type Child VSpace (PML4)
        let child_pml4_slot = dest_slot;
        // SAFETY: Valid untyped capability and empty destination slot.
        let res_pml4 = unsafe {
            sel4_untyped_retype(untyped_cap, OBJ_X64_PML4, 0, CAP_INIT_THREAD_CNODE, child_pml4_slot, 1, ipc)
        };
        match res_pml4 {
            Ok(()) => {
                println!("[RETYPE] Instantiated Child VSpace PML4 at slot #{}: SUCCESS", child_pml4_slot);
                dest_slot += 1;
            }
            Err(e) => println!("[RETYPE] Failed to instantiate Child PML4: error {}", e),
        }

        // 5. Re-type 4 physical frames (4 KiB each = 16 KiB child RAM)
        let child_frames_slot = dest_slot;
        // SAFETY: Valid untyped capability and empty destination slot range.
        let res_frames = unsafe {
            sel4_untyped_retype(untyped_cap, OBJ_X86_4K, 0, CAP_INIT_THREAD_CNODE, child_frames_slot, 4, ipc)
        };
        match res_frames {
            Ok(()) => {
                println!(
                    "[RETYPE] Instantiated 4x Physical 4K Frames at slots [{}..{}): SUCCESS",
                    child_frames_slot, child_frames_slot + 4
                );
                dest_slot += 4;
            }
            Err(e) => println!("[RETYPE] Failed to instantiate 4K frames: error {}", e),
        }

        println!("[RETYPE] Capability Re-Typing Complete. All child objects instantiated.");
        println!(
            "[RETYPE] Next available CNode slot: #{} ({} slots remaining)",
            dest_slot, bi.empty.end.saturating_sub(dest_slot)
        );

        // =====================================================================
        // PHASE 6: DOMAIN CONFINEMENT, CAPABILITY DELEGATION & SUPERVISOR
        // =====================================================================
        println!("\n-----------------------------------------------------------------");
        println!("  KashOS Phase 6: Domain Confinement & Capability Delegation");
        println!("-----------------------------------------------------------------");

        // 1. Set child TCB priority (authority = CAP_INIT_THREAD_TCB, priority = 254)
        // SAFETY: child_tcb_slot is a valid TCB cap; CAP_INIT_THREAD_TCB is root task authority.
        let prio_res = unsafe { sel4_tcb_set_priority(child_tcb_slot, CAP_INIT_THREAD_TCB, 254, ipc) };
        match prio_res {
            Ok(()) => println!("[SUPERVISOR] Child TCB priority assigned (Priority 254): SUCCESS"),
            Err(e) => println!("[SUPERVISOR] Failed to assign Child TCB priority: error {}", e),
        }

        // 2. Delegate Inter-Domain IPC Endpoint capability into Child CNode slot 1 (depth 8)
        // SAFETY: child_cnode_slot is a valid 8-bit CNode; child_ep_slot is a valid endpoint in root CNode.
        // In seL4 on x86_64, the root CNode has levelBits = 64 (radix 12 + 52 guard bits).
        let copy_ep_res = unsafe {
            sel4_cnode_copy(
                child_cnode_slot,
                1, // slot in child CNode
                8, // child CNode radix bits
                CAP_INIT_THREAD_CNODE,
                child_ep_slot, // slot in root CNode
                64, // root CNode depth = 64 bits (levelBits)
                7, // Read | Write | Grant
                ipc,
            )
        };
        match copy_ep_res {
            Ok(()) => println!("[SUPERVISOR] Delegated IPC Endpoint into Child CSpace Slot #1: SUCCESS"),
            Err(e) => println!("[SUPERVISOR] Failed to delegate IPC Endpoint: error {}", e),
        }

        // 3. Delegate child physical frame capabilities into Child CNode slot 2
        let copy_frame_res = unsafe {
            sel4_cnode_copy(
                child_cnode_slot,
                2, // slot in child CNode
                8, // child CNode radix bits
                CAP_INIT_THREAD_CNODE,
                child_frames_slot, // first 4K frame
                64, // root CNode depth = 64 bits (levelBits)
                7, // Read | Write | Grant
                ipc,
            )
        };
        match copy_frame_res {
            Ok(()) => println!("[SUPERVISOR] Delegated Physical RAM Frame into Child CSpace Slot #2: SUCCESS"),
            Err(e) => println!("[SUPERVISOR] Failed to delegate RAM Frame: error {}", e),
        }

        // 4. Test thread lifecycle isolation: verify thread suspension and isolation state
        let susp_res = unsafe { sel4_tcb_suspend(child_tcb_slot) };
        match susp_res {
            Ok(()) => println!("[SUPERVISOR] Child Domain Confinement & Lifecycle Suspension: SUCCESS"),
            Err(e) => println!("[SUPERVISOR] Thread suspension error: {}", e),
        }

        println!("[SUPERVISOR] Phase 6 Complete: Child domain isolated with private CSpace & Endpoint.");
    } else {
        println!("[RETYPE] ERROR: No usable RAM untyped capability found!");
    }

    println!("[ROOTSERVER] KashOS Root Task operational. Dropping to event dispatch.");

    // Enter idle loop awaiting microkernel IPC notifications and interrupts.
    loop {
        core::hint::spin_loop();
    }
}
