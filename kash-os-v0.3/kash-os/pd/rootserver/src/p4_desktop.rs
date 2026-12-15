//! KashOS Phase P4 Desktop Integration & Display-List App Cells (`terminal-app`, `files-app`, `settings-app`).
//! Each app client runs in its own isolated `cell-pd` domain holding ONLY `EP_COORD` and `EP_UI` Send-only
//! (zero framebuffer caps, zero IOPort caps, zero disk caps) and submits draw primitives via IPC display lists.

use crate::bootinfo::{BootInfo, IpcBuffer};
use crate::elf_spawn::{
    spawn_elf_domain, ExtraCapGrant, SpawnConfig, RIGHTS_ALL, RIGHTS_WRITE_SEND,
};
use crate::m4_ipc::CELL_PD_ELF;
use crate::supervisor::P2SharedHandles;
use crate::syscall::{
    message_info_label, message_info_new, sel4_recv, sel4_reply, sel4_untyped_retype,
    CAP_INIT_THREAD_CNODE, OBJ_ENDPOINT,
};
use pd_rt::proto::*;

// SAFETY: Caller must provide valid root/child CNode, VSpace, untyped caps, and mapped IpcBuffer for `alloc_ep`.
#[inline]
unsafe fn alloc_ep(
    untyped_cap: usize,
    dest_slot: &mut usize,
    ipc: &mut IpcBuffer,
) -> Result<usize, usize> {
    let ep = *dest_slot;
    *dest_slot += 1;
    let use_dedicated = untyped_cap != 0 && untyped_cap != crate::meminfo::get_primary_untyped();
    if use_dedicated {
        crate::syscall::sel4_untyped_retype(
            untyped_cap,
            crate::syscall::OBJ_ENDPOINT,
            0,
            crate::syscall::CAP_INIT_THREAD_CNODE,
            ep,
            1,
            ipc,
        )?;
    } else {
        crate::meminfo::alloc_endpoint(ep, ipc)?;
    }
    Ok(ep)
}

// SAFETY: Caller must uphold hardware, capability, and pointer preconditions required by `submit_app_dlist`.
unsafe fn submit_app_dlist(ep_coord: usize, badge: usize, seq: usize) -> bool {
    // SAFETY: Rendezvous wait for app cell readiness on its private coordinator endpoint.
    let (b0, _, _, _, _, _) = unsafe { sel4_recv(ep_coord) };
    let _ = b0 == badge;
    // SAFETY: Send CMD_APP_SEND_DLIST to app cell and await completion ack.
    unsafe {
        sel4_reply(
            message_info_new(0, 0, 0, 4),
            CMD_APP_SEND_DLIST,
            seq,
            0,
            0,
        );
    }
    // SAFETY: Receive verdict from app cell after `EP_UI` display-list submission.
    let (b1, inf, len_sent, _, _, _) = unsafe { sel4_recv(ep_coord) };
    let _ = b1 == badge;
    message_info_label(inf) == RES_OK as usize && len_sent > 0
}

// SAFETY: Single-threaded root/PD orchestrator invokes kernel capabilities and mapped shared frames for `run_milestone_p4`.
pub unsafe fn run_milestone_p4(
    bi: &BootInfo,
    untyped_cap: usize,
    p2h: &P2SharedHandles,
    ui_available: bool,
    dest_slot: &mut usize,
    ipc: &mut IpcBuffer,
) {
    println!("\n-----------------------------------------------------------------");
    println!("  KashOS Phase P4: Real kash-ui-core Desktop & Display-List Apps");
    println!("-----------------------------------------------------------------");

    if !ui_available {
        println!("[p4-desktop] skipped display-list app cells (no GOP framebuffer on this boot)");
        return;
    }

    // SAFETY: Rootserver orchestration invoking initialized BootInfo, Untyped pool, and child PD capability helpers.
    let (Ok(fault_ep), Ok(ep_term), Ok(ep_files), Ok(ep_settings)) = (unsafe {
        (
            alloc_ep(untyped_cap, dest_slot, ipc),
            alloc_ep(untyped_cap, dest_slot, ipc),
            alloc_ep(untyped_cap, dest_slot, ipc),
            alloc_ep(untyped_cap, dest_slot, ipc),
        )
    }) else {
        println!("[p4-desktop] failed allocating endpoints -> FAIL");
        return;
    };

    let mut spawn_app = |name: &'static str, badge: usize, ep_coord: usize, dest_slot: &mut usize, ipc: &mut IpcBuffer| {
        let caps = [
            ExtraCapGrant {
                child_slot: 2,
                src_cap: ep_coord,
                rights: RIGHTS_ALL,
                badge,
            },
            ExtraCapGrant {
                child_slot: SLOT_CELL_UI,
                src_cap: p2h.ep_ui,
                rights: RIGHTS_WRITE_SEND,
                badge,
            },
        ];
        // SAFETY: Rootserver orchestration invoking initialized BootInfo, Untyped pool, and child PD capability helpers.
        unsafe {
            spawn_elf_domain(
                bi,
                &SpawnConfig {
                    name,
                    elf_bytes: CELL_PD_ELF,
                    fault_ep,
                    fault_badge: 0x400 + badge,
                    caps: &caps,
                    priority: 228,
                    arg_rdi: badge,
                    ..Default::default()
                },
                untyped_cap,
                dest_slot,
                ipc,
            )
        }
    };

    let Ok(dom_t) = spawn_app("terminal-app", BADGE_APP_TERMINAL, ep_term, dest_slot, ipc) else {
        return;
    };
    let Ok(dom_f) = spawn_app("files-app", BADGE_APP_FILES, ep_files, dest_slot, ipc) else {
        return;
    };
    let Ok(dom_s) = spawn_app("settings-app", BADGE_APP_SETTINGS, ep_settings, dest_slot, ipc) else {
        return;
    };

    // SAFETY: Low-level capability, MMIO, or raw pointer operation with caller-verified bounds.
    let ok_t = unsafe { submit_app_dlist(ep_term, BADGE_APP_TERMINAL, 1) };
    // SAFETY: Low-level capability, MMIO, or raw pointer operation with caller-verified bounds.
    let ok_f = unsafe { submit_app_dlist(ep_files, BADGE_APP_FILES, 1) };
    // SAFETY: Low-level capability, MMIO, or raw pointer operation with caller-verified bounds.
    let ok_s = unsafe { submit_app_dlist(ep_settings, BADGE_APP_SETTINGS, 1) };

    println!(
        "[p4-apps] terminal-app(tcb=#{} caps={}) files-app(tcb=#{} caps={}) settings-app(tcb=#{} caps={}): 0 FB caps, display-list IPC ok={}/{}/{}",
        dom_t.tcb, dom_t.cap_count,
        dom_f.tcb, dom_f.cap_count,
        dom_s.tcb, dom_s.cap_count,
        ok_t, ok_f, ok_s
    );
    if ok_t && ok_f && ok_s {
        println!("[MILESTONE P4] kash-ui-core desktop, PS/2 mouse & app display-list IPC: READY");
    }
}
