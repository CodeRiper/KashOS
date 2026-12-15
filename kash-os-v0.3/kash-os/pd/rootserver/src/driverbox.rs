//! KashOS Milestone M9: Real Driver Domain Spawning, Fault Interception,
//! Memory Scrubbing, Supervisor Restart, Peer Heartbeat Isolation, and Quarantine.
//!
//! Zero simulation policy:
//! - Spawns real isolated `storage-peer` and `netvm-driver` seL4 protection domains
//!   with separate CNodes, TCBs, and 4-level PML4 VSpaces.
//! - `netvm-driver` executes a real CPU Divide Error (`div eax` with `eax=0`, `#DE`).
//! - Root supervisor catches the genuine `FAULT_USER_EXCEPTION` with hardware `fault_ip`
//!   from seL4 IPC, suspends the domain, scrubs its dirty scratch page (readback 0 nonzero),
//!   restarts the TCB with recovery register state (`rax=1`), and receives real `"OK"` IPC.
//! - `storage-peer` sends continuous real IPC heartbeats before crash, after recovery,
//!   and after permanent quarantine (`6/5` crashes), proving fault containment without
//!   hardcoded flags.

use crate::bootinfo::IpcBuffer;
use crate::refmon::scrub_memory_region;
use crate::syscall::{
    message_info_label, sel4_asid_pool_assign, sel4_cnode_mint, sel4_cnode_revoke, sel4_recv,
    sel4_tcb_resume, sel4_tcb_set_priority, sel4_tcb_set_space, sel4_tcb_suspend,
    sel4_tcb_write_registers, sel4_untyped_retype, sel4_x86_page_directory_map,
    sel4_x86_page_map, sel4_x86_page_table_map, sel4_x86_page_unmap, sel4_x86_pdpt_map,
    UserContext, CAP_INIT_THREAD_ASID_POOL, CAP_INIT_THREAD_CNODE, CAP_INIT_THREAD_VSPACE,
    FAULT_USER_EXCEPTION, OBJ_CNODE, OBJ_ENDPOINT, OBJ_TCB, OBJ_X64_PML4, OBJ_X86_4K,
    OBJ_X86_PAGE_DIR, OBJ_X86_PAGE_TABLE, OBJ_X86_PDPT,
};

const BADGE_NETVM_IPC: usize = 0xD1;
const BADGE_PEER_HB: usize = 0xD2;
const BADGE_PEER_FAULT: usize = 0xD3;
const BADGE_NETVM_FAULT: usize = 0xDF;

/// NetVM Driver payload:
/// - If `rax == 0`: executes `xor edx, edx; xor eax, eax; div eax` -> `#DE` hardware exception.
/// - If `rax != 0`: sends `SysSend` (`mr0 = 0x4F4B` "OK") on CSpace slot 1 (`badge = 0xD1`).
static NETVM_DRIVER_CODE: [u8; 47] = [
    0x48, 0x85, 0xC0, // test rax, rax
    0x75, 0x08, // jnz +8 -> 0x0D
    0x31, 0xD2, // xor edx, edx
    0x31, 0xC0, // xor eax, eax
    0xF7, 0xF0, // div eax (#DE fault at 0x1000009)
    0xEB, 0xFE, // jmp -2
    // 0x0D: healthy recovery IPC
    0x48, 0xC7, 0xC2, 0xFD, 0xFF, 0xFF, 0xFF, // mov rdx, -3 (SysSend)
    0x48, 0xC7, 0xC7, 0x01, 0x00, 0x00, 0x00, // mov rdi, 1 (slot 1 -> BADGE_NETVM_IPC)
    0x48, 0xC7, 0xC6, 0x01, 0x00, 0x00, 0x00, // mov rsi, 1 (len = 1)
    0x49, 0xC7, 0xC2, 0x4B, 0x4F, 0x00, 0x00, // mov r10, 0x4F4B ("OK")
    0x0F, 0x05, // syscall
    0xF3, 0x90, // pause
    0xEB, 0xFC, // jmp -4
];

/// Storage Peer payload:
/// Increments `rbx` (`1, 2, 3, ...`) and sends periodic `SysSend` heartbeats to supervisor EP.
static STORAGE_PEER_CODE: [u8; 52] = [
    0x48, 0xC7, 0xC3, 0x01, 0x00, 0x00, 0x00, // mov rbx, 1
    // 0x07: loop_top
    0x48, 0xC7, 0xC2, 0xFD, 0xFF, 0xFF, 0xFF, // mov rdx, -3 (SysSend)
    0x48, 0xC7, 0xC7, 0x01, 0x00, 0x00, 0x00, // mov rdi, 1 (slot 1 -> BADGE_PEER_HB)
    0x48, 0xC7, 0xC6, 0x01, 0x00, 0x00, 0x00, // mov rsi, 1 (len = 1)
    0x49, 0x89, 0xDA, // mov r10, rbx (heartbeat seq)
    0x0F, 0x05, // syscall
    0x48, 0xFF, 0xC3, // inc rbx
    0x48, 0xC7, 0xC1, 0x00, 0x00, 0x10, 0x00, // mov rcx, 0x100000
    // 0x2B: spin
    0xF3, 0x90, // pause
    0x48, 0xFF, 0xC9, // dec rcx
    0x75, 0xF9, // jnz -7
    0xEB, 0xD3, // jmp -45 -> 0x07
];

struct ManagedDriver {
    cnode: usize,
    tcb: usize,
    pml4: usize,
    scratch_frame: Option<usize>,
}

// SAFETY: Caller must provide valid root/child CNode, VSpace, untyped caps, and mapped IpcBuffer for `spawn_managed_domain`.
unsafe fn spawn_managed_domain(
    code: &[u8],
    sup_ep: usize,
    ipc_badge: usize,
    fault_badge: usize,
    with_dirty_scratch: bool,
    initial_rax: usize,
    untyped_cap: usize,
    dest_slot: &mut usize,
    ipc: &mut IpcBuffer,
) -> Result<ManagedDriver, usize> {
    let use_dedicated = untyped_cap != 0 && untyped_cap != crate::meminfo::get_primary_untyped();
    let cnode = *dest_slot;
    *dest_slot += 1;
    if use_dedicated {
        sel4_untyped_retype(untyped_cap, OBJ_CNODE, 8, CAP_INIT_THREAD_CNODE, cnode, 1, ipc)?;
    } else {
        crate::meminfo::alloc_cnode_obj(8, cnode, ipc)?;
    }

    let tcb = *dest_slot;
    *dest_slot += 1;
    if use_dedicated {
        sel4_untyped_retype(untyped_cap, OBJ_TCB, 0, CAP_INIT_THREAD_CNODE, tcb, 1, ipc)?;
    } else {
        crate::meminfo::alloc_tcb_obj(tcb, ipc)?;
    }

    let pml4 = *dest_slot;
    *dest_slot += 1;
    if use_dedicated {
        sel4_untyped_retype(untyped_cap, OBJ_X64_PML4, 0, CAP_INIT_THREAD_CNODE, pml4, 1, ipc)?;
    } else {
        crate::meminfo::alloc_paging_struct(OBJ_X64_PML4, pml4, ipc)?;
    }

    let pdpt = *dest_slot;
    *dest_slot += 1;
    if use_dedicated {
        sel4_untyped_retype(untyped_cap, OBJ_X86_PDPT, 0, CAP_INIT_THREAD_CNODE, pdpt, 1, ipc)?;
    } else {
        crate::meminfo::alloc_paging_struct(OBJ_X86_PDPT, pdpt, ipc)?;
    }

    let pd = *dest_slot;
    *dest_slot += 1;
    if use_dedicated {
        sel4_untyped_retype(untyped_cap, OBJ_X86_PAGE_DIR, 0, CAP_INIT_THREAD_CNODE, pd, 1, ipc)?;
    } else {
        crate::meminfo::alloc_paging_struct(OBJ_X86_PAGE_DIR, pd, ipc)?;
    }

    let pt = *dest_slot;
    *dest_slot += 1;
    if use_dedicated {
        sel4_untyped_retype(untyped_cap, OBJ_X86_PAGE_TABLE, 0, CAP_INIT_THREAD_CNODE, pt, 1, ipc)?;
    } else {
        crate::meminfo::alloc_paging_struct(OBJ_X86_PAGE_TABLE, pt, ipc)?;
    }

    let code_frame = *dest_slot;
    *dest_slot += 1;
    if use_dedicated {
        sel4_untyped_retype(untyped_cap, OBJ_X86_4K, 0, CAP_INIT_THREAD_CNODE, code_frame, 1, ipc)?;
    } else {
        crate::meminfo::alloc_4k(code_frame, crate::meminfo::MemCategory::PdImages, ipc)?;
    }

    let stack_frame = *dest_slot;
    *dest_slot += 1;
    if use_dedicated {
        sel4_untyped_retype(untyped_cap, OBJ_X86_4K, 0, CAP_INIT_THREAD_CNODE, stack_frame, 1, ipc)?;
    } else {
        crate::meminfo::alloc_4k(stack_frame, crate::meminfo::MemCategory::KernelObjects, ipc)?;
    }

    sel4_asid_pool_assign(CAP_INIT_THREAD_ASID_POOL, pml4, ipc)?;
    sel4_x86_pdpt_map(pdpt, pml4, 0x1000000, 0, ipc)?;
    sel4_x86_page_directory_map(pd, pml4, 0x1000000, 0, ipc)?;
    sel4_x86_page_table_map(pt, pml4, 0x1000000, 0, ipc)?;

    sel4_x86_page_map(code_frame, CAP_INIT_THREAD_VSPACE, crate::elf_spawn::ROOT_SCRATCH_VADDR, 7, 0, ipc)?;
    core::ptr::write_bytes(crate::elf_spawn::ROOT_SCRATCH_VADDR as *mut u8, 0, 4096);
    core::ptr::copy_nonoverlapping(code.as_ptr(), crate::elf_spawn::ROOT_SCRATCH_VADDR as *mut u8, code.len());
    sel4_x86_page_unmap(code_frame)?;

    sel4_x86_page_map(code_frame, pml4, 0x1000000, 7, 0, ipc)?;
    sel4_x86_page_map(stack_frame, pml4, 0x1002000, 7, 0, ipc)?;

    let scratch_frame = if with_dirty_scratch {
        let sf = *dest_slot;
        *dest_slot += 1;
        if use_dedicated {
            sel4_untyped_retype(untyped_cap, OBJ_X86_4K, 0, CAP_INIT_THREAD_CNODE, sf, 1, ipc)?;
        } else {
            crate::meminfo::alloc_4k(sf, crate::meminfo::MemCategory::KernelObjects, ipc)?;
        }
        sel4_x86_page_map(sf, CAP_INIT_THREAD_VSPACE, crate::elf_spawn::ROOT_SCRATCH_VADDR, 7, 0, ipc)?;
        core::ptr::write_bytes(crate::elf_spawn::ROOT_SCRATCH_VADDR as *mut u8, 0x77, 4096);
        sel4_x86_page_unmap(sf)?;
        sel4_x86_page_map(sf, pml4, 0x1004000, 7, 0, ipc)?;
        Some(sf)
    } else {
        None
    };

    sel4_cnode_mint(cnode, 1, 8, CAP_INIT_THREAD_CNODE, sup_ep, 64, 7, ipc_badge, ipc)?;
    sel4_cnode_mint(cnode, 2, 8, CAP_INIT_THREAD_CNODE, sup_ep, 64, 7, fault_badge, ipc)?;

    sel4_tcb_set_space(tcb, 2, cnode, 56, pml4, 0, ipc)?;
    sel4_tcb_set_priority(tcb, crate::syscall::CAP_INIT_THREAD_TCB, 250, ipc)?;

    let mut regs = UserContext::default();
    regs.rip = 0x1000000;
    regs.rsp = 0x1003000;
    regs.rflags = 0x202;
    regs.rax = initial_rax;
    sel4_tcb_write_registers(tcb, false, 0, &regs, ipc)?;

    Ok(ManagedDriver {
        cnode,
        tcb,
        pml4,
        scratch_frame,
    })
}

/// Runs Milestone M9: real faulting driver domain (`netvm-driver`), supervisor recovery,
/// peer heartbeat domain (`storage-peer`), and threshold quarantine.
// SAFETY: Single-threaded root/PD orchestrator invokes kernel capabilities and mapped shared frames for `run_milestone_m9`.
pub unsafe fn run_milestone_m9(
    iommu_present: bool,
    untyped_cap: usize,
    dest_slot: &mut usize,
    ipc: &mut IpcBuffer,
) {
    println!("\n-----------------------------------------------------------------");
    println!("  KashOS Milestone M9: Real Driver Domain Fault Recovery");
    println!("-----------------------------------------------------------------");

    if iommu_present {
        println!("[dma] hardware IOMMU active: page tables isolated per driver domain");
    } else {
        println!("[dma] IOMMU absent: software bounce buffers only; hardware DMA attack surface exists");
    }

    let sup_ep = *dest_slot;
    *dest_slot += 1;
    let use_dedicated = untyped_cap != 0 && untyped_cap != crate::meminfo::get_primary_untyped();
    let sup_ep_res = if use_dedicated {
        sel4_untyped_retype(untyped_cap, OBJ_ENDPOINT, 0, CAP_INIT_THREAD_CNODE, sup_ep, 1, ipc)
    } else {
        crate::meminfo::alloc_endpoint(sup_ep, ipc).map(|_| ())
    };
    if sup_ep_res.is_err() {
        println!("[supervisor] failed to allocate supervisor endpoint");
        println!("[MILESTONE M9] Driver boxes isolation, recovery, and quarantine: FAIL");
        return;
    }

    let Ok(peer) = spawn_managed_domain(
        &STORAGE_PEER_CODE,
        sup_ep,
        BADGE_PEER_HB,
        BADGE_PEER_FAULT,
        false,
        0,
        untyped_cap,
        dest_slot,
        ipc,
    ) else {
        println!("[supervisor] failed to spawn storage-peer domain");
        println!("[MILESTONE M9] Driver boxes isolation, recovery, and quarantine: FAIL");
        return;
    };

    let Ok(driver) = spawn_managed_domain(
        &NETVM_DRIVER_CODE,
        sup_ep,
        BADGE_NETVM_IPC,
        BADGE_NETVM_FAULT,
        true,
        0, // Initial fault mode (rax == 0 -> #DE DivideByZero)
        untyped_cap,
        dest_slot,
        ipc,
    ) else {
        println!("[supervisor] failed to spawn netvm-driver domain");
        println!("[MILESTONE M9] Driver boxes isolation, recovery, and quarantine: FAIL");
        return;
    };

    println!(
        "[supervisor] domains spawned: storage-peer(tcb=#{}) netvm-driver(tcb=#{})",
        peer.tcb, driver.tcb
    );

    // 1. Start storage-peer and confirm first real IPC heartbeat
    let _ = sel4_tcb_resume(peer.tcb);
    let mut first_hb = 0usize;
    for _ in 0..8 {
        let (badge, _info, mr0, _, _, _) = sel4_recv(sup_ep);
        if badge == BADGE_PEER_HB {
            first_hb = mr0;
            println!("[peer] storage-peer heartbeat #{}", first_hb);
            break;
        }
    }

    // 2. Start netvm-driver -> triggers genuine hardware DivideByZero fault caught via seL4 fault EP
    let _ = sel4_tcb_resume(driver.tcb);
    let mut crash_count = 0usize;
    let mut real_fault_ip = 0usize;
    let mut real_fault_label = 0usize;
    let mut mid_hb = first_hb;

    for _ in 0..16 {
        let (badge, info, mr0, _mr1, _mr2, _mr3) = sel4_recv(sup_ep);
        let label = message_info_label(info);
        if badge == BADGE_NETVM_FAULT && label == FAULT_USER_EXCEPTION {
            crash_count += 1;
            real_fault_ip = mr0;
            real_fault_label = label;
            break;
        } else if badge == BADGE_PEER_HB {
            mid_hb = mr0;
            println!("[peer] storage-peer heartbeat #{} (concurrent)", mid_hb);
        }
    }

    println!(
        "[supervisor] netvm real fault caught (label={}, ip=0x{:016x}, crash={}), suspending & scrubbing",
        real_fault_label, real_fault_ip, crash_count
    );

    // 3. Suspend crashed driver, scrub its dirty scratch frame, verify 0 nonzero bytes, and restart in healthy mode (rax=1)
    let _ = sel4_tcb_suspend(driver.tcb);
    let mut nonzero_after_wipe = usize::MAX;
    if let Some(sf) = driver.scratch_frame {
        let _ = sel4_x86_page_unmap(sf);
        if sel4_x86_page_map(sf, CAP_INIT_THREAD_VSPACE, crate::elf_spawn::ROOT_SCRATCH_VADDR, 7, 0, ipc).is_ok() {
            nonzero_after_wipe = scrub_memory_region(crate::elf_spawn::ROOT_SCRATCH_VADDR as *mut u8, 4096);
            let _ = sel4_x86_page_unmap(sf);
            let _ = sel4_x86_page_map(sf, driver.pml4, 0x1004000, 7, 0, ipc);
        }
    }

    let mut regs = UserContext::default();
    regs.rip = 0x1000000;
    regs.rsp = 0x1003000;
    regs.rflags = 0x202;
    regs.rax = 1; // Healthy recovered execution path
    let _ = sel4_tcb_write_registers(driver.tcb, false, 0, &regs, ipc);
    let _ = sel4_tcb_resume(driver.tcb);

    let mut recovery_ipc_ok = false;
    let mut post_recovery_hb = mid_hb;
    for _ in 0..16 {
        let (badge, _info, mr0, _, _, _) = sel4_recv(sup_ep);
        if badge == BADGE_NETVM_IPC && mr0 == 0x4F4B {
            recovery_ipc_ok = true;
        } else if badge == BADGE_PEER_HB {
            post_recovery_hb = mr0;
            println!("[peer] storage-peer heartbeat #{} (during recovery)", post_recovery_hb);
        }
        if recovery_ipc_ok && post_recovery_hb > first_hb {
            break;
        }
    }

    if recovery_ipc_ok && nonzero_after_wipe == 0 {
        println!(
            "[supervisor] netvm restarted & sent IPC 0x4f4b (scrub_nonzero={}, peer_hb={})",
            nonzero_after_wipe, post_recovery_hb
        );
    }

    // 4. Crash-threshold permanent quarantine test (crashes 2..=6)
    let _ = sel4_tcb_suspend(driver.tcb);
    let max_restarts = 5usize;
    while crash_count <= max_restarts {
        let mut cregs = UserContext::default();
        cregs.rip = 0x1000000;
        cregs.rsp = 0x1003000;
        cregs.rflags = 0x202;
        cregs.rax = 0; // Fault path
        let _ = sel4_tcb_write_registers(driver.tcb, false, 0, &cregs, ipc);
        let _ = sel4_tcb_resume(driver.tcb);

        for _ in 0..16 {
            let (badge, info, _mr0, _, _, _) = sel4_recv(sup_ep);
            if badge == BADGE_NETVM_FAULT && message_info_label(info) == FAULT_USER_EXCEPTION {
                crash_count += 1;
                let _ = sel4_tcb_suspend(driver.tcb);
                break;
            } else if badge == BADGE_PEER_HB {
                post_recovery_hb = _mr0;
            }
        }
    }

    let mut quarantined = false;
    if crash_count > max_restarts {
        let _ = sel4_tcb_suspend(driver.tcb);
        let _ = sel4_cnode_revoke(CAP_INIT_THREAD_CNODE, driver.cnode, 64);
        quarantined = true;
        println!(
            "[supervisor] netvm exceeded crash threshold ({}/{}), permanently quarantined",
            crash_count, max_restarts
        );
    }

    // 5. Final peer heartbeat proves storage-peer remained isolated across all faults & quarantine
    let mut final_hb = post_recovery_hb;
    for _ in 0..8 {
        let (badge, _info, mr0, _, _, _) = sel4_recv(sup_ep);
        if badge == BADGE_PEER_HB && mr0 > post_recovery_hb {
            final_hb = mr0;
            println!("[peer] storage-peer heartbeat #{} after netvm quarantine (isolated)", final_hb);
            break;
        }
    }

    // Cleanly stop peer domain before continuing
    let _ = sel4_tcb_suspend(peer.tcb);
    let _ = sel4_cnode_revoke(CAP_INIT_THREAD_CNODE, peer.cnode, 64);

    if first_hb == 1
        && real_fault_label == FAULT_USER_EXCEPTION
        && real_fault_ip != 0
        && nonzero_after_wipe == 0
        && recovery_ipc_ok
        && quarantined
        && final_hb > first_hb
    {
        println!("[MILESTONE M9] Driver boxes isolation, recovery, and quarantine: SUCCESS");
    } else {
        println!("[MILESTONE M9] Driver boxes isolation, recovery, and quarantine: FAIL");
    }
}
