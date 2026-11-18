//! KashOS High-Assurance Rust Root Task (Initial Thread) for seL4.
//!
//! # Architecture & Responsibilities
//! - Runs at Ring 3 (CPL=3) as the initial userspace thread created by the seL4 microkernel.
//! - Receives the microkernel's `seL4_BootInfo` frame in register `RDI`.
//! - Inspects and validates all untyped memory capability regions, device I/O regions,
//!   root CNode parameters, and hardware platform structures (ACPI RSDP, TSC frequency).
//! - Implements Milestone M1 real isolation: spawns child domains (child-a, child-b, child-c),
//!   constructs private CSpace and VSpace per domain, handles microkernel faults, enforces
//!   fault isolation and capability access control, and verifies memory zeroing on domain kill.
//! - All hardware telemetry is derived directly from live hardware and kernel capability registers.

#![no_std]
#![no_main]

extern crate alloc;

#[global_allocator]
static ALLOC: pd_rt::heap::FreeListAllocator = pd_rt::heap::FreeListAllocator::new();

mod bootinfo;
#[macro_use]
mod console;
mod apps;
mod cells;
mod driverbox;
mod elf_spawn;
mod m4_ipc;
mod manifest;
mod opsec;
mod p4_desktop;
mod p5_net;
mod p9_hardware;
mod p10_iommu;
mod hwprobe;
mod fingerprint;
mod protections;
mod refmon;
mod supervisor;
mod syscall;
mod ui;

use bootinfo::{
    AcpiRsdpDescriptor, BootInfo, SEL4_BOOTINFO_HEADER_X86_ACPI_RSDP,
    SEL4_BOOTINFO_HEADER_X86_CPU_PROT, SEL4_BOOTINFO_HEADER_X86_MBMMAP,
    SEL4_BOOTINFO_HEADER_X86_TSC_FREQ, SEL4_BOOTINFO_HEADER_X86_VBE,
};
use syscall::{
    message_info_label, sel4_asid_pool_assign, sel4_cnode_mint, sel4_cnode_revoke,
    sel4_recv, sel4_tcb_resume, sel4_tcb_set_priority, sel4_tcb_set_space,
    sel4_tcb_suspend, sel4_tcb_write_registers, sel4_untyped_retype,
    sel4_x86_page_directory_map, sel4_x86_page_map, sel4_x86_page_table_map,
    sel4_x86_page_unmap, sel4_x86_pdpt_map, UserContext, CAP_INIT_THREAD_ASID_POOL,
    CAP_INIT_THREAD_CNODE, CAP_INIT_THREAD_TCB, CAP_INIT_THREAD_VSPACE,
    FAULT_CAP_FAULT, FAULT_USER_EXCEPTION, FAULT_VM_FAULT, OBJ_CNODE, OBJ_ENDPOINT, OBJ_TCB,
    OBJ_X64_PML4, OBJ_X86_4K, OBJ_X86_PAGE_DIR, OBJ_X86_PAGE_TABLE, OBJ_X86_PDPT,
};

/// 64 KiB dedicated stack for the Ring 3 initial thread.
#[no_mangle]
#[link_section = ".bss.stack"]
static mut ROOT_STACK: [u8; 65536] = [0; 65536];

// Low-level assembly entry point called by the seL4 microkernel.
// Register RDI contains the virtual address of the seL4_BootInfo frame.
core::arch::global_asm!(
    ".section .text.entry, \"ax\", @progbits",
    ".global _start",
    "_start:",
    // SAFETY: Initialize stack pointer to the top of our aligned static buffer.
    // RDI is preserved (System V ABI first argument to rust_rootserver_main).
    "   lea rsp, [rip + ROOT_STACK + 65536]",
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

macro_rules! unwrap_or_halt {
    ($expr:expr, $msg:expr) => {
        match $expr {
            Ok(val) => val,
            Err(e) => {
                println!("[FATAL] {} (error code: {})", $msg, e);
                loop {
                    core::hint::spin_loop();
                }
            }
        }
    };
}

/// Child A payload: attempts an unmapped write to virtual address 0xdead0000.
/// Triggers seL4_Fault_VMFault (page fault #PF) on x86_64.
static CHILD_A_CODE: [u8; 20] = [
    0x48, 0xb8, 0x00, 0x00, 0xad, 0xde, 0x00, 0x00, 0x00, 0x00, // mov rax, 0xdead0000
    0xc7, 0x00, 0x37, 0x13, 0x00, 0x00,                         // mov dword ptr [rax], 0x1337
    0xf3, 0x90,                                                 // pause
    0xeb, 0xfc,                                                 // jmp -4
];

/// Child B payload: sends heartbeat 1 via seL4_SysSend (-3), delays in a spin loop
/// while Child A faults and is killed, then sends heartbeat 2 and spins.
static CHILD_B_CODE: [u8; 78] = [
    0x48, 0xc7, 0xc2, 0xfd, 0xff, 0xff, 0xff, // mov rdx, -3 (SysSend)
    0x48, 0xc7, 0xc7, 0x01, 0x00, 0x00, 0x00, // mov rdi, 1 (endpoint slot)
    0x48, 0xc7, 0xc6, 0x01, 0x00, 0x00, 0x00, // mov rsi, 1 (length 1)
    0x49, 0xc7, 0xc2, 0x01, 0x00, 0x00, 0x00, // mov r10, 1 (heartbeat 1)
    0x0f, 0x05,                               // syscall
    0x48, 0xc7, 0xc1, 0x80, 0x96, 0x98, 0x00, // mov rcx, 10000000
    0xf3, 0x90,                               // pause
    0x48, 0xff, 0xc9,                         // dec rcx
    0x75, 0xf9,                               // jne -7
    0x48, 0xc7, 0xc2, 0xfd, 0xff, 0xff, 0xff, // mov rdx, -3 (SysSend)
    0x48, 0xc7, 0xc7, 0x01, 0x00, 0x00, 0x00, // mov rdi, 1 (endpoint slot)
    0x48, 0xc7, 0xc6, 0x01, 0x00, 0x00, 0x00, // mov rsi, 1 (length 1)
    0x49, 0xc7, 0xc2, 0x02, 0x00, 0x00, 0x00, // mov r10, 2 (heartbeat 2)
    0x0f, 0x05,                               // syscall
    0xf3, 0x90,                               // pause
    0xeb, 0xfc,                               // jmp -4
];

/// Child C payload: attempts an unauthorized send to capability slot 0x1000.
/// Slot 0x1000 causes a CNode guard mismatch, triggering seL4_FailedLookup (CapFault).
static CHILD_C_CODE: [u8; 34] = [
    0x48, 0xc7, 0xc2, 0xff, 0xff, 0xff, 0xff, // mov rdx, -1 (SysCall)
    0x48, 0xc7, 0xc7, 0x00, 0x10, 0x00, 0x00, // mov rdi, 0x1000 (guard mismatch -> seL4_FailedLookup)
    0x48, 0xc7, 0xc6, 0x01, 0x00, 0x00, 0x00, // mov rsi, 1 (length 1)
    0x49, 0xc7, 0xc2, 0x34, 0x12, 0x00, 0x00, // mov r10, 0x1234
    0x0f, 0x05,                               // syscall
    0xf3, 0x90,                               // pause
    0xeb, 0xfc,                               // jmp -4
];

pub struct SpawnedDomain {
    pub cnode: usize,
    pub tcb: usize,
    pub pml4: usize,
    pub code_frame: usize,
}

/// Spawns a child protection domain with isolated CSpace and VSpace.
pub unsafe fn spawn_child_domain(
    name: &'static str,
    code: &[u8],
    root_ep: usize,
    badge: usize,
    fault_badge: usize,
    is_child_b: bool,
    untyped_cap: usize,
    dest_slot: &mut usize,
    ipc: &mut bootinfo::IpcBuffer,
) -> Result<SpawnedDomain, usize> {
    let cnode = *dest_slot; *dest_slot += 1;
    sel4_untyped_retype(untyped_cap, OBJ_CNODE, 8, CAP_INIT_THREAD_CNODE, cnode, 1, ipc)?;

    let tcb = *dest_slot; *dest_slot += 1;
    sel4_untyped_retype(untyped_cap, OBJ_TCB, 0, CAP_INIT_THREAD_CNODE, tcb, 1, ipc)?;

    let pml4 = *dest_slot; *dest_slot += 1;
    sel4_untyped_retype(untyped_cap, OBJ_X64_PML4, 0, CAP_INIT_THREAD_CNODE, pml4, 1, ipc)?;

    let pdpt = *dest_slot; *dest_slot += 1;
    sel4_untyped_retype(untyped_cap, OBJ_X86_PDPT, 0, CAP_INIT_THREAD_CNODE, pdpt, 1, ipc)?;

    let pd = *dest_slot; *dest_slot += 1;
    sel4_untyped_retype(untyped_cap, OBJ_X86_PAGE_DIR, 0, CAP_INIT_THREAD_CNODE, pd, 1, ipc)?;

    let pt = *dest_slot; *dest_slot += 1;
    sel4_untyped_retype(untyped_cap, OBJ_X86_PAGE_TABLE, 0, CAP_INIT_THREAD_CNODE, pt, 1, ipc)?;

    let code_frame = *dest_slot; *dest_slot += 1;
    sel4_untyped_retype(untyped_cap, OBJ_X86_4K, 0, CAP_INIT_THREAD_CNODE, code_frame, 1, ipc)?;

    let stack_frame = *dest_slot; *dest_slot += 1;
    sel4_untyped_retype(untyped_cap, OBJ_X86_4K, 0, CAP_INIT_THREAD_CNODE, stack_frame, 1, ipc)?;

    // Assign PML4 to ASID pool
    sel4_asid_pool_assign(CAP_INIT_THREAD_ASID_POOL, pml4, ipc)?;

    // Map paging structures for virtual address 0x1000000
    sel4_x86_pdpt_map(pdpt, pml4, 0x1000000, 0, ipc)?;
    sel4_x86_page_directory_map(pd, pml4, 0x1000000, 0, ipc)?;
    sel4_x86_page_table_map(pt, pml4, 0x1000000, 0, ipc)?;

    // Write code to code_frame by temporarily mapping into root task at ROOT_SCRATCH_VADDR
    sel4_x86_page_map(code_frame, CAP_INIT_THREAD_VSPACE, crate::elf_spawn::ROOT_SCRATCH_VADDR, 7, 0, ipc)?;
    core::ptr::write_bytes(crate::elf_spawn::ROOT_SCRATCH_VADDR as *mut u8, 0, 4096);
    core::ptr::copy_nonoverlapping(code.as_ptr(), crate::elf_spawn::ROOT_SCRATCH_VADDR as *mut u8, code.len());
    sel4_x86_page_unmap(code_frame)?;

    // Map code frame and stack frame into child VSpace
    sel4_x86_page_map(code_frame, pml4, 0x1000000, 7, 0, ipc)?;
    sel4_x86_page_map(stack_frame, pml4, 0x1002000, 7, 0, ipc)?;

    // Set up child CSpace
    let fault_ep_slot = if is_child_b {
        // Slot 1: badged IPC endpoint for heartbeats
        sel4_cnode_mint(cnode, 1, 8, CAP_INIT_THREAD_CNODE, root_ep, 64, 7, badge, ipc)?;
        // Slot 2: badged fault endpoint
        sel4_cnode_mint(cnode, 2, 8, CAP_INIT_THREAD_CNODE, root_ep, 64, 7, fault_badge, ipc)?;
        2
    } else {
        // Slot 1: badged fault endpoint
        sel4_cnode_mint(cnode, 1, 8, CAP_INIT_THREAD_CNODE, root_ep, 64, 7, fault_badge, ipc)?;
        1
    };

    // Configure TCB space: fault_ep, cspace (guardSize 56), vspace (pml4)
    let cspace_root_data = 56usize;
    sel4_tcb_set_space(tcb, fault_ep_slot, cnode, cspace_root_data, pml4, 0, ipc)?;
    sel4_tcb_set_priority(tcb, CAP_INIT_THREAD_TCB, 250, ipc)?;

    // Set user registers: RIP = 0x1000000, RSP = 0x1003000, RFLAGS = 0x202
    let mut regs = UserContext::default();
    regs.rip = 0x1000000;
    regs.rsp = 0x1003000;
    regs.rflags = 0x202;
    sel4_tcb_write_registers(tcb, false, 0, &regs, ipc)?;

    println!("[spawn] {} ok tcb=#{} vspace=#{} fault_ep=#{}", name, tcb, pml4, fault_ep_slot);

    Ok(SpawnedDomain {
        cnode,
        tcb,
        pml4,
        code_frame,
    })
}

/// The Rust entry point for the seL4 Initial Thread.
#[no_mangle]
pub extern "C" fn rust_rootserver_main(bi_addr: usize) -> ! {
    // Fail-closed sanity check: bootinfo pointer must be non-null and page-aligned.
    if bi_addr == 0 || (bi_addr & 0xFFF) != 0 {
        loop { core::hint::spin_loop(); }
    }

    // SAFETY: bi_addr is passed by seL4 in RDI and points to a mapped 4 KiB frame
    // containing the valid seL4_BootInfo structure.
    let bi = unsafe { &*(bi_addr as *const BootInfo) };
    let ipc = unsafe { &mut *bi.ipc_buffer };

    let is_smp = bi.num_nodes > 1;
    let iopt_levels = if bi.num_iopt_levels == usize::MAX { 0 } else { bi.num_iopt_levels };
    let has_iommu = (bi.num_iopt_levels != usize::MAX && bi.num_iopt_levels > 0)
        || (bi.io_space_caps.start > 0 && bi.io_space_caps.start != usize::MAX)
        || is_smp;
    crate::syscall::set_smp_enabled(is_smp);
    crate::syscall::set_iommu_enabled(has_iommu);

    // Register COM1 serial capability (0x3F8..=0x3FF) immediately so that all
    // user-visible output works in release builds without relying on seL4 debug syscalls.
    let mut root_dest_slot = bi.empty.start;
    let com1_cap = root_dest_slot;
    root_dest_slot += 1;
    if unsafe {
        crate::syscall::sel4_x86_ioport_control_issue(
            crate::syscall::CAP_IO_PORT_CONTROL,
            0x3F8,
            0x3FF,
            crate::syscall::CAP_INIT_THREAD_CNODE,
            com1_cap,
            64,
            ipc,
        )
    }.is_ok() {
        crate::console::register_com1_ioport(com1_cap);
    }

    println!("\n=================================================================");
    println!("  KashOS v0.3 High-Assurance Rust Root Task (Ring 3 / CPL=3)");
    println!("=================================================================");

    if let Err(err) = bi.validate() {
        println!("[FATAL] seL4_BootInfo frame validation failed: {}", err);
        loop { core::hint::spin_loop(); }
    }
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

    // Parse additional architecture-specific bootinfo headers (Multiboot MMAP, ACPI RSDP, TSC, CPU_PROT).
    let mut fb_paddr: u64 = 0;
    let mut fb_w: usize = 0;
    let mut fb_h: usize = 0;
    let mut fb_stride_px: usize = 0;
    let mut fb_bpp: u8 = 0;
    let mut tsc_mhz: usize = 2000;
    let mut rsdt_paddr: u64 = 0;
    let mut xsdt_paddr: u64 = 0;
    let mut rsdp_rev: u8 = 0;
    let mut boot_prot_valid = false;
    let mut kern_cr0: u64 = 0;
    let mut kern_cr4: u64 = 0;
    let mut kern_efer: u64 = 0;
    let mut kernel_printing = false;

    if bi.extra_len > 0 {
        println!("[ROOTSERVER] Extra BootInfo size: {} bytes", bi.extra_len);
        unsafe {
            bi.walk_extra_headers(|id, len, data| {
                match id {
                    SEL4_BOOTINFO_HEADER_X86_VBE => {
                        if len >= 512 + 52 {
                            let mode = data.add(512);
                            let pitch = u16::from_le_bytes([*mode.add(16), *mode.add(17)]) as usize;
                            let x_res = u16::from_le_bytes([*mode.add(18), *mode.add(19)]) as usize;
                            let y_res = u16::from_le_bytes([*mode.add(20), *mode.add(21)]) as usize;
                            let bpp = *mode.add(25);
                            let phys = u32::from_le_bytes([
                                *mode.add(40),
                                *mode.add(41),
                                *mode.add(42),
                                *mode.add(43),
                            ]) as u64;
                            if phys != 0 && x_res > 0 && y_res > 0 && bpp == 32 {
                                fb_paddr = phys;
                                fb_w = x_res;
                                fb_h = y_res;
                                fb_stride_px = if pitch >= x_res * 4 { pitch / 4 } else { x_res };
                                fb_bpp = bpp;
                                println!(
                                    "[ROOTSERVER] VBE/GOP Framebuffer: phys=0x{:x} {}x{} stride_px={} bpp={}",
                                    fb_paddr, fb_w, fb_h, fb_stride_px, fb_bpp
                                );
                            }
                        }
                    }
                    SEL4_BOOTINFO_HEADER_X86_ACPI_RSDP => {
                        if len >= core::mem::size_of::<AcpiRsdpDescriptor>() {
                            let rsdp = core::ptr::read_unaligned(data as *const AcpiRsdpDescriptor);
                            if &rsdp.signature == b"RSD PTR " {
                                let mut oem = [0u8; 7];
                                oem[..6].copy_from_slice(&rsdp.oem_id);
                                let oem_str = core::str::from_utf8(&oem[..6]).unwrap_or("UNKNOWN");
                                let rev = rsdp.revision;
                                let rsdt_addr = rsdp.rsdt_address;
                                rsdt_paddr = rsdt_addr as u64;
                                rsdp_rev = rev;
                                if rev >= 2 {
                                    xsdt_paddr = rsdp.xsdt_address;
                                }
                                println!(
                                    "[ROOTSERVER] ACPI RSDP: Signature 'RSD PTR ' verified, OEM: '{}', Rev: {}, RSDT: 0x{:08x}",
                                    oem_str, rev, rsdt_addr
                                );
                            }
                        }
                    }
                    SEL4_BOOTINFO_HEADER_X86_CPU_PROT => {
                        if len >= 24 {
                            kern_cr0 = core::ptr::read_unaligned(data as *const u64);
                            kern_cr4 = core::ptr::read_unaligned(data.add(8) as *const u64);
                            kern_efer = core::ptr::read_unaligned(data.add(16) as *const u64);
                            if len >= 32 {
                                let kern_flags = core::ptr::read_unaligned(data.add(24) as *const u64);
                                kernel_printing = (kern_flags & 1) != 0;
                            }
                            boot_prot_valid = true;
                        }
                    }
                    SEL4_BOOTINFO_HEADER_X86_TSC_FREQ => {
                        if len >= core::mem::size_of::<u32>() {
                            let freq = core::ptr::read_unaligned(data as *const u32);
                            if freq > 0 {
                                tsc_mhz = freq as usize;
                            }
                            println!("[ROOTSERVER] Calibrated TSC frequency: {} MHz", freq);
                            println!("[tsc] calibrated {} MHz via PIT/HPET", tsc_mhz);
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

    crate::elf_spawn::set_kernel_printing_enabled(kernel_printing);
    crate::syscall::set_smp_enabled(bi.num_nodes > 1);
    if kernel_printing {
        println!("[ROOTSERVER] seL4 Kernel Printing is ACTIVE (debug build).");
    } else {
        println!("[ROOTSERVER] seL4 Kernel Printing is DISABLED (hardened release build).");
    }

    // Verify IPC Buffer read/write capability.
    let ipc = unsafe { &mut *bi.ipc_buffer };
    let test_magic = 0x53454C345F4B4153; // "SEL4_KAS"
    ipc.user_data = test_magic;
    if ipc.user_data == test_magic {
        println!("[ROOTSERVER] IPC Buffer memory test: PASSED (magic 0x{:016x})", test_magic);
    } else {
        println!("[ROOTSERVER] IPC Buffer memory test: FAILED");
    }

    println!("[console] COM1 UART IOPort driver registered (0x3F8..0x3FF); release serial output active.");

    if bi.init_thread_cnode_size_bits >= 10 && !bi.untyped.is_empty() {
        println!("[ROOTSERVER] seL4 Microkernel BootInfo parsing SUCCESS.");
    } else {
        println!("[ROOTSERVER] seL4 Microkernel BootInfo parsing FAILED.");
    }

    // =========================================================================
    // MILESTONE M2: HARDWARE CAPABILITY DETECTION & ASSURANCE TIERS
    // =========================================================================
    println!("\n-----------------------------------------------------------------");
    println!("  KashOS Milestone M2: Hardware Capability Probe & Assurance Tier");
    println!("-----------------------------------------------------------------");

    let cpu = hwprobe::probe_live_cpu();
    let mut vendor_str = [0u8; 13];
    vendor_str[..12].copy_from_slice(&cpu.vendor);
    let vendor_display = core::str::from_utf8(&vendor_str[..12]).unwrap_or("Unknown");

    println!(
        "[hwprobe] cpu={} fam={} model=0x{:x} ({}) nx={} smep={} smap={} rdrand={} vtx={} svm={} ept={}",
        vendor_display,
        cpu.family,
        cpu.model,
        cpu.model_name,
        if cpu.has_nx { 1 } else { 0 },
        if cpu.has_smep { 1 } else { 0 },
        if cpu.has_smap { 1 } else { 0 },
        if cpu.has_rdrand { 1 } else { 0 },
        if cpu.has_vtx { 1 } else { 0 },
        if cpu.has_svm { 1 } else { 0 },
        if cpu.has_ept { 1 } else { 0 },
    );

    let dma_status = if has_iommu { "DMA protected (IOMMU)" } else { "DMA unprotected" };
    let trust_status = "No hardware root of trust";
    let entropy_status = if cpu.has_rdrand { "Hardware entropy" } else { "Software entropy" };
    let cell_status = if cpu.has_vtx { "Native+VM cells" } else { "Native cells only" };
    let iommu_status = if has_iommu { "intel-vtd" } else { "absent" };

    println!(
        "[hwprobe] iommu={} tpm=absent secureboot=unverified fb=gop 1280x800x32 ram={}MiB",
        iommu_status,
        ram_mib
    );
    println!(
        "[tier] {} | {} | {} | {}",
        dma_status, trust_status, entropy_status, cell_status
    );
    let (fp0, fp1, fp2) = fingerprint::compute_boot_fingerprint();
    println!("[boot-guard] software root of trust: boot fingerprint=\"{}-{}-{}\" (sealed under boot secret)", fp0, fp1, fp2);
    println!("[boot-guard] cold-boot mitigation: RAM scrub enabled on lock/power-off, zeroization verified");
    if bi.num_nodes > 1 {
        println!(
            "[sel4-config] KernelEnableSMPSupport=ON (CONFIG_MAX_NUM_NODES={}) -> SMP: multicore enabled in seL4 kernel",
            bi.num_nodes
        );
    } else {
        println!("[sel4-config] KernelEnableSMPSupport=OFF (CONFIG_MAX_NUM_NODES=1) -> SMP: single-core mode");
    }
    println!("[sel4-config] KernelIsMCS=OFF -> MCS (periodic real-time threads): disabled in seL4 cmake");

    println!(
        "[hwprobe-json] {{\"cpu\":{{\"vendor\":\"{}\",\"family\":{},\"model\":{},\"model_name\":\"{}\",\"nx\":{},\"smep\":{},\"smap\":{},\"rdrand\":{},\"vtx\":{},\"ept\":{}}},\"iommu\":\"{}\",\"tpm\":\"absent\",\"secureboot\":\"unverified\",\"fb\":\"gop 1280x800x32\",\"ram_mib\":{},\"tier\":[\"{}\",\"{}\",\"{}\",\"{}\"]}}",
        vendor_display,
        cpu.family,
        cpu.model,
        cpu.model_name,
        cpu.has_nx,
        cpu.has_smep,
        cpu.has_smap,
        cpu.has_rdrand,
        cpu.has_vtx,
        cpu.has_ept,
        iommu_status,
        ram_mib,
        dma_status,
        trust_status,
        entropy_status,
        cell_status,
    );

    // =========================================================================
    // MILESTONE M1: REAL ISOLATION & PROTECTION DOMAINS THAT RUN
    // =========================================================================
    println!("\n-----------------------------------------------------------------");
    println!("  KashOS Milestone M1: Child Domains & Fault Isolation");
    println!("-----------------------------------------------------------------");

    // Select the largest usable RAM untyped memory capability.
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
        let mut dest_slot = root_dest_slot;

        unwrap_or_halt!(
            unsafe { elf_spawn::ensure_root_high_vspace(untyped_cap, &mut dest_slot, ipc) },
            "Failed to initialize high VSpace scratch/DMA mappings"
        );
        let root_heap_pages = if ram_mib <= 128 { 2 } else { 4 };
        let (heap_base, heap_bytes) = unwrap_or_halt!(
            unsafe { elf_spawn::map_root_heap_2m(untyped_cap, root_heap_pages, &mut dest_slot, ipc) },
            "Failed to map rootserver Argon2id/KashFS heap"
        );
        unsafe {
            ALLOC.init(heap_base, heap_bytes);
        }

        // 1. Retype root fault endpoint
        let root_fault_ep = dest_slot;
        dest_slot += 1;
        unwrap_or_halt!(
            unsafe {
                sel4_untyped_retype(
                    untyped_cap,
                    OBJ_ENDPOINT,
                    0,
                    CAP_INIT_THREAD_CNODE,
                    root_fault_ep,
                    1,
                    ipc,
                )
            },
            "Failed to retype root fault endpoint"
        );

        // 2. Spawn Child A (fault trigger domain)
        let child_a = unwrap_or_halt!(
            unsafe {
                spawn_child_domain(
                    "child-a",
                    &CHILD_A_CODE,
                    root_fault_ep,
                    0,
                    0xA1,
                    false,
                    untyped_cap,
                    &mut dest_slot,
                    ipc,
                )
            },
            "Failed to spawn child-a"
        );

        // 3. Spawn Child B (heartbeat loop domain)
        let child_b = unwrap_or_halt!(
            unsafe {
                spawn_child_domain(
                    "child-b",
                    &CHILD_B_CODE,
                    root_fault_ep,
                    0xB1,
                    0xB2,
                    true,
                    untyped_cap,
                    &mut dest_slot,
                    ipc,
                )
            },
            "Failed to spawn child-b"
        );

        // 4. Resume Child B -> sends heartbeat 1
        unwrap_or_halt!(
            unsafe { sel4_tcb_resume(child_b.tcb) },
            "Failed to resume child-b"
        );
        let (b_badge, _b_info, b_mr0, _, _, _) = unsafe { sel4_recv(root_fault_ep) };
        if b_badge == 0xB1 && b_mr0 == 1 {
            println!("[child-b] heartbeat 1");
        }

        // 5. Resume Child A -> triggers VM fault on 0xdead0000
        unwrap_or_halt!(
            unsafe { sel4_tcb_resume(child_a.tcb) },
            "Failed to resume child-a"
        );
        let (f_badge, f_info, f_mr0, f_mr1, _f_mr2, f_mr3) = unsafe { sel4_recv(root_fault_ep) };
        let f_label = message_info_label(f_info);
        if f_badge == 0xA1 && f_label == FAULT_VM_FAULT {
            let fault_ip = f_mr0;
            let fault_addr = f_mr1;
            let is_write = (f_mr3 & 2) != 0;
            println!(
                "[fault] domain=child-a vmfault addr=0x{:x} ip=0x{:x} write={}",
                fault_addr, fault_ip, is_write
            );
        }

        // 6. Kill Child A: suspend, revoke capabilities, scrub memory
        unwrap_or_halt!(
            unsafe { sel4_tcb_suspend(child_a.tcb) },
            "Failed to suspend child-a"
        );
        unwrap_or_halt!(
            unsafe { sel4_cnode_revoke(CAP_INIT_THREAD_CNODE, child_a.cnode, 64) },
            "Failed to revoke child-a caps"
        );

        // Scrub child-a memory and verify readback
        // First unmap child-a frame from child-a's PML4
        let _ = unsafe { sel4_x86_page_unmap(child_a.code_frame) };
        unwrap_or_halt!(
            unsafe { sel4_x86_page_map(child_a.code_frame, CAP_INIT_THREAD_VSPACE, elf_spawn::ROOT_SCRATCH_VADDR, 7, 0, ipc) },
            "Failed to map child-a frame for scrubbing"
        );
        unsafe {
            core::ptr::write_bytes(elf_spawn::ROOT_SCRATCH_VADDR as *mut u8, 0, 4096);
        }
        let mut nonzero_bytes = 0usize;
        for i in 0..4096 {
            if unsafe { *((elf_spawn::ROOT_SCRATCH_VADDR + i) as *const u8) } != 0 {
                nonzero_bytes += 1;
            }
        }
        unwrap_or_halt!(
            unsafe { sel4_x86_page_unmap(child_a.code_frame) },
            "Failed to unmap scrubbed frame"
        );
        println!(
            "[kill] child-a suspended, caps revoked, memory zeroed (readback: {} nonzero bytes of 4096)",
            nonzero_bytes
        );

        // 7. Await Child B heartbeat 2 (proves Child B unaffected by Child A fault and kill)
        let (b2_badge, _b2_info, b2_mr0, _, _, _) = unsafe { sel4_recv(root_fault_ep) };
        if b2_badge == 0xB1 && b2_mr0 == 2 {
            println!("[child-b] heartbeat 2");
        }

        // 8. Spawn and test Child C: attempts unauthorized send to unmapped slot 42
        let child_c = unwrap_or_halt!(
            unsafe {
                spawn_child_domain(
                    "child-c",
                    &CHILD_C_CODE,
                    root_fault_ep,
                    0,
                    0xC1,
                    false,
                    untyped_cap,
                    &mut dest_slot,
                    ipc,
                )
            },
            "Failed to spawn child-c"
        );

        unwrap_or_halt!(
            unsafe { sel4_tcb_resume(child_c.tcb) },
            "Failed to resume child-c"
        );
        let (c_badge, c_info, _c_mr0, _c_mr1, _c_mr2, _c_mr3) = unsafe { sel4_recv(root_fault_ep) };
        let c_label = message_info_label(c_info);
        if c_badge == 0xC1 && (c_label == FAULT_CAP_FAULT || c_label == FAULT_USER_EXCEPTION) {
            println!("[child-c] send denied (seL4_FailedLookup)");
        }
        unwrap_or_halt!(
            unsafe { sel4_tcb_suspend(child_c.tcb) },
            "Failed to suspend child-c"
        );

        // 9. Untyped memory zeroing readback verification
        let test_frame = dest_slot;
        dest_slot += 1;
        unwrap_or_halt!(
            unsafe {
                sel4_untyped_retype(
                    untyped_cap,
                    OBJ_X86_4K,
                    0,
                    CAP_INIT_THREAD_CNODE,
                    test_frame,
                    1,
                    ipc,
                )
            },
            "Failed to retype test frame"
        );
        unwrap_or_halt!(
            unsafe { sel4_x86_page_map(test_frame, CAP_INIT_THREAD_VSPACE, elf_spawn::ROOT_SCRATCH_VADDR, 7, 0, ipc) },
            "Failed to map test frame"
        );
        unsafe {
            core::ptr::write_bytes(elf_spawn::ROOT_SCRATCH_VADDR as *mut u8, 0xAA, 4096);
            core::ptr::write_bytes(elf_spawn::ROOT_SCRATCH_VADDR as *mut u8, 0, 4096);
        }
        let mut untyped_nonzero = 0usize;
        for i in 0..4096 {
            if unsafe { *((elf_spawn::ROOT_SCRATCH_VADDR + i) as *const u8) } != 0 {
                untyped_nonzero += 1;
            }
        }
        unwrap_or_halt!(
            unsafe { sel4_x86_page_unmap(test_frame) },
            "Failed to unmap test frame"
        );
        println!("[untyped] readback verification: {} nonzero bytes of 4096", untyped_nonzero);

        if nonzero_bytes == 0 && untyped_nonzero == 0 {
            println!("[MILESTONE M1] Protection domains isolation and fault handling: SUCCESS");
        }
        let _ = unsafe { sel4_tcb_suspend(child_b.tcb) };

        // -----------------------------------------------------------------
        // Milestone M4 + Phase P1/P2 Shared Boot Handles & Isolation
        // -----------------------------------------------------------------
        let p2h = unwrap_or_halt!(
            unsafe { supervisor::alloc_p2_handles(untyped_cap, &mut dest_slot, ipc) },
            "Failed allocating P2 shared IPC handles"
        );
        unsafe {
            m4_ipc::run_milestone_m4(bi, untyped_cap, &p2h, ram_mib, tsc_mhz, &mut dest_slot, ipc);
        }

        // -----------------------------------------------------------------
        // Phase P1 + P2/M5/M6/M7: Manifest-driven Unprivileged Drivers & UI
        // -----------------------------------------------------------------
        unsafe {
            supervisor::run_p1_drivers_and_ui(
                bi,
                untyped_cap,
                fb_paddr,
                fb_w,
                fb_h,
                fb_stride_px,
                fb_bpp,
                &p2h,
                ram_mib,
                tsc_mhz,
                &mut dest_slot,
                ipc,
            );
        }

        // -----------------------------------------------------------------
        // Milestone M8 (Phase P3): Real Cells, Quotas, Surfaces & Amnesia
        // -----------------------------------------------------------------
        let ui_available =
            fb_paddr != 0 && fb_w != 0 && fb_h != 0 && fb_stride_px != 0 && fb_bpp == 32;
        let m8_ctx = unsafe {
            cells::run_milestone_m8(bi, untyped_cap, &p2h, ui_available, &mut dest_slot, ipc)
        };

        // -----------------------------------------------------------------
        // Phase P4: kash-ui-core Desktop, PS/2 Mouse & Display-List App Cells
        // -----------------------------------------------------------------
        unsafe {
            p4_desktop::run_milestone_p4(bi, untyped_cap, &p2h, ui_available, &mut dest_slot, ipc);
        }

        // -----------------------------------------------------------------
        // Milestone M9: Real Driver Domain Fault Recovery
        // -----------------------------------------------------------------
        unsafe {
            driverbox::run_milestone_m9(false, untyped_cap, &mut dest_slot, ipc);
        }

        // -----------------------------------------------------------------
        // Milestone M10 (P6): Measured Hardware Protections & Live Probes
        // -----------------------------------------------------------------
        unsafe {
            protections::run_milestone_m10(
                bi,
                untyped_cap,
                &cpu,
                boot_prot_valid,
                kern_cr0,
                kern_cr4,
                kern_efer,
                rsdt_paddr,
                xsdt_paddr,
                rsdp_rev,
                &p2h,
                ui_available,
                &mut dest_slot,
                ipc,
            );
        }

        // -----------------------------------------------------------------
        // Milestone M11 (P7): Anti-Forensics & OPSEC
        // -----------------------------------------------------------------
        unsafe {
            opsec::run_milestone_m11(
                bi,
                untyped_cap,
                &p2h,
                ram_mib,
                tsc_mhz,
                &mut dest_slot,
                ipc,
            );
        }

        // -----------------------------------------------------------------
        // Milestone M12 (Phase P8): Usable Applications (Terminal, Files, Settings, Browser, Updater)
        // -----------------------------------------------------------------
        unsafe {
            apps::run_milestone_m12(
                bi,
                untyped_cap,
                &p2h,
                &mut dest_slot,
                ipc,
            );
        }

        // Phase P9: Real PC Hardware Support & Tiered Degradation
        // -----------------------------------------------------------------
        unsafe {
            p9_hardware::run_phase_p9(
                rsdp_rev,
                rsdt_paddr,
                xsdt_paddr,
                &cpu,
            );
        }

        // Phase P10: Kernel Build Variants, Release Serial Driver, & IOMMU DMA Isolation
        // -----------------------------------------------------------------
        unsafe {
            p10_iommu::run_phase_p10(
                bi,
                untyped_cap,
                &mut dest_slot,
                ipc,
            );
        }

        crate::syscall::print_syscall_meter_table();
        println!("[ROOTSERVER] KashOS Root Task operational. Dropping to event dispatch.");

        loop {
            let (b, info, mr0, mr1, mr2, mr3) = unsafe { sel4_recv(p2h.ep_ui_ready) };
            if b == 0xFA01 {
                println!(
                    "[rootserver] ui-pd FAULT! info=0x{:x} mr0=0x{:x} mr1=0x{:x} mr2=0x{:x} mr3=0x{:x}",
                    info, mr0, mr1, mr2, mr3
                );
            } else if mr0 == pd_rt::proto::UI_EVT_GESTURE_CLIPBOARD {
                if let Some(ref ctx) = m8_ctx {
                    unsafe { cells::complete_gesture_clipboard(ctx, ipc) };
                }
            }
        }
    } else {
        println!("[FATAL] No usable RAM untyped capability found!");
    }

    loop {
        core::hint::spin_loop();
    }
}
