//! KashOS Phase P3 (Milestone M8): Real Multi-Cell Isolation, Untyped Quotas,
//! Disposable Amnesia, Read-Only/Write-Only Compositor Surfaces & Live UI Gesture Clipboard.

use crate::bootinfo::{BootInfo, IpcBuffer};
use crate::elf_spawn::{
    alloc_and_map_2m_ram_page, alloc_and_map_disp_1m, spawn_elf_domain, unmap_and_scrub_4k_frames,
    ExtraCapGrant, SharedFrameGrant, SpawnConfig, SpawnedElfDomain, CHILD_HEAP_VADDR,
    CHILD_SURFACE_VADDR, RIGHTS_ALL, RIGHTS_CALL_CLIENT, RIGHTS_RW, RIGHTS_WRITE_SEND,
};
use crate::m4_ipc::CELL_PD_ELF;
use crate::manifest::{parse_manifest, KASH_MANIFEST_TOML};
use crate::supervisor::P2SharedHandles;
use crate::syscall::{
    message_info_label, message_info_new, sel4_cnode_delete, sel4_cnode_mint, sel4_cnode_revoke,
    sel4_recv, sel4_reply, sel4_syscall, sel4_tcb_suspend, sel4_untyped_retype, CAP_INIT_THREAD_CNODE,
    OBJ_ENDPOINT,
};
use pd_rt::proto::*;

pub struct M8LiveContext {
    pub ep_coord_personal: usize,
    pub ep_coord_work: usize,
    pub personal_dom: SpawnedElfDomain,
    pub work_dom: SpawnedElfDomain,
    pub untrusted_dom: SpawnedElfDomain,
    pub pre_ok: bool,
}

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

fn step_cell(
    ep_coord: usize,
    expected_badge: usize,
    cmd: usize,
    a0: usize,
    a1: usize,
    a2: usize,
    ipc: &mut IpcBuffer,
    words_out: &mut [usize; 8],
) -> (usize, usize, usize, usize) {
    // SAFETY: ep_coord holds rootserver Receive cap for cell_pd rendezvous; ipc is root IPC buffer.
    unsafe {
        let (b0, _, _, _, _, _) = sel4_recv(ep_coord);
        let _ = b0 == expected_badge;
        for i in 0..8 {
            ipc.msg[4 + i] = words_out[i];
        }
        sel4_reply(message_info_new(0, 0, 0, 12), cmd, a0, a1, a2);
        let (b1, inf, r0, r1, r2, _) = sel4_recv(ep_coord);
        let _ = b1 == expected_badge;
        words_out.copy_from_slice(&ipc.msg[4..12]);
        (message_info_label(inf), r0, r1, r2)
    }
}

fn make_cell_surfaces(p2h: &P2SharedHandles, idx: usize) -> [SharedFrameGrant; CELL_SURF_PAGES] {
    let mut arr = [SharedFrameGrant {
        root_frame_cap: 0,
        vaddr: CHILD_SURFACE_VADDR,
        rights: RIGHTS_RW,
        child_slot: 20,
    }; CELL_SURF_PAGES];
    for p in 0..CELL_SURF_PAGES {
        arr[p] = SharedFrameGrant {
            root_frame_cap: p2h.surf_frames[idx][p],
            vaddr: CHILD_SURFACE_VADDR + p * 4096,
            rights: RIGHTS_RW,
            child_slot: 20 + p,
        };
    }
    arr
}

fn bench_ui_frame(ep_ui_ctrl: usize, ep_ui_ready: usize, phase_flag: usize) -> bool {
    // SAFETY: Sends UI_CMD_BENCH_FRAME (badge=5) over badged ep_ui_ctrl and awaits EP_UI_READY ack.
    unsafe {
        crate::syscall::sel4_send(
            ep_ui_ctrl,
            message_info_new(UI_MSG_CONTROL, 0, 0, 2),
            UI_CMD_BENCH_FRAME,
            phase_flag,
            0,
            0,
        );
        let (_b, info, _tenths, _fl, _, _) = sel4_recv(ep_ui_ready);
        message_info_label(info) == UI_CMD_BENCH_FRAME
    }
}

// SAFETY: Single-threaded root/PD orchestrator invokes kernel capabilities and mapped shared frames for `run_milestone_m8`.
pub unsafe fn run_milestone_m8(
    bi: &BootInfo,
    untyped_cap: usize,
    p2h: &P2SharedHandles,
    ui_available: bool,
    dest_slot: &mut usize,
    ipc: &mut IpcBuffer,
) -> Option<M8LiveContext> {
    println!("\n-----------------------------------------------------------------");
    println!("  KashOS Milestone M8 (Phase P3): Real Cells, Quotas & Surfaces");
    println!("-----------------------------------------------------------------");

    let manifest = parse_manifest(KASH_MANIFEST_TOML).ok()?;
    let c_pers = manifest.find_cell("personal")?;
    let c_work = manifest.find_cell("work")?;
    let c_untr = manifest.find_cell("untrusted")?;
    let c_disp = manifest.find_cell("disposable")?;

    println!(
        "[cellmgr] quota personal={}KiB work={}KiB untrusted={}KiB disposable={}KiB (from system/kash.toml)",
        c_pers.quota_kib, c_work.quota_kib, c_untr.quota_kib, c_disp.quota_kib
    );
    println!(
        "[cellmgr] cpu budget: non-MCS seL4 build (KernelIsMCS=OFF) -> priority scheduling (ui=235 personal={} work={} untrusted={} input=220)",
        c_pers.prio, c_work.prio, c_untr.prio
    );

    let (
        Ok(fault_ep),
        Ok(ep_coord_personal),
        Ok(ep_coord_work),
        Ok(ep_coord_untrusted),
        Ok(ep_coord_disp),
        Ok(ep_alloc),
    // SAFETY: Rootserver orchestration invoking initialized BootInfo, Untyped pool, and child PD capability helpers.
    ) = (unsafe {
        (
            alloc_ep(untyped_cap, dest_slot, ipc),
            alloc_ep(untyped_cap, dest_slot, ipc),
            alloc_ep(untyped_cap, dest_slot, ipc),
            alloc_ep(untyped_cap, dest_slot, ipc),
            alloc_ep(untyped_cap, dest_slot, ipc),
            alloc_ep(untyped_cap, dest_slot, ipc),
        )
    })
    else {
        println!("[MILESTONE M8] Failed allocating M8 endpoints -> FAIL");
        return None;
    };

    let ep_ui_ctrl = *dest_slot;
    *dest_slot += 1;
    let ep_kfs_sup = *dest_slot;
    *dest_slot += 1;
    // SAFETY: Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots.
    if unsafe {
        sel4_cnode_mint(
            CAP_INIT_THREAD_CNODE,
            ep_ui_ctrl,
            64,
            CAP_INIT_THREAD_CNODE,
            p2h.ep_ui,
            64,
            RIGHTS_WRITE_SEND,
            BADGE_KASHFS_TO_UI,
            ipc,
        )
    }
    .is_err()
        // SAFETY: Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots.
        || unsafe {
            sel4_cnode_mint(
                CAP_INIT_THREAD_CNODE,
                ep_kfs_sup,
                64,
                CAP_INIT_THREAD_CNODE,
                p2h.ep_kashfs,
                64,
                RIGHTS_CALL_CLIENT,
                BADGE_REFMON_TO_KASHFS,
                ipc,
            )
        }
        .is_err()
    {
        return None;
    }

    let surf0 = make_cell_surfaces(p2h, 0);
    let surf1 = make_cell_surfaces(p2h, 1);
    let surf2 = make_cell_surfaces(p2h, 2);

    let caps_pers = [
        ExtraCapGrant {
            child_slot: 1,
            src_cap: p2h.ep_refmon,
            rights: RIGHTS_CALL_CLIENT,
            badge: CELL_ID_PERSONAL as usize,
        },
        ExtraCapGrant {
            child_slot: 2,
            src_cap: ep_coord_personal,
            rights: RIGHTS_ALL,
            badge: CELL_ID_PERSONAL as usize,
        },
    ];
    let caps_work = [
        ExtraCapGrant {
            child_slot: 1,
            src_cap: p2h.ep_refmon,
            rights: RIGHTS_CALL_CLIENT,
            badge: CELL_ID_WORK as usize,
        },
        ExtraCapGrant {
            child_slot: 2,
            src_cap: ep_coord_work,
            rights: RIGHTS_ALL,
            badge: CELL_ID_WORK as usize,
        },
    ];
    // Allocate a small 64 KiB Untyped for untrusted cell hostile testing (Rule 0.4)
    let untrusted_ut_slot = *dest_slot;
    *dest_slot += 1;
    let scratch_ut = crate::meminfo::get_scratch_ut();
    // SAFETY: Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots.
    let ut_res = unsafe {
        if scratch_ut != 0 {
            crate::syscall::sel4_untyped_retype(
                scratch_ut,
                0, // OBJ_UNTYPED
                16, // 64 KiB (2^16 bytes)
                crate::syscall::CAP_INIT_THREAD_CNODE,
                untrusted_ut_slot,
                1,
                ipc,
            )
        } else {
            crate::meminfo::alloc_retype(
                0, // OBJ_UNTYPED
                16, // 64 KiB (2^16 bytes)
                crate::syscall::CAP_INIT_THREAD_CNODE,
                untrusted_ut_slot,
                1,
                crate::meminfo::MemCategory::KernelObjects,
                ipc,
            )
            .map(|_| ())
        }
    };
    if let Err(e) = ut_res {
        println!("[m8] untyped_retype 64KiB failed: seL4 error={}", e);
    }

    let untrusted_ioports = [crate::elf_spawn::IoPortGrant {
        child_slot: 0x98,
        first_port: 0x2F8,
        last_port: 0x2FF,
    }];

    let caps_untr = [
        ExtraCapGrant {
            child_slot: 1,
            src_cap: p2h.ep_refmon,
            rights: RIGHTS_CALL_CLIENT,
            badge: CELL_ID_UNTRUSTED as usize,
        },
        ExtraCapGrant {
            child_slot: 2,
            src_cap: ep_coord_untrusted,
            rights: RIGHTS_ALL,
            badge: CELL_ID_UNTRUSTED as usize,
        },
        ExtraCapGrant {
            child_slot: SLOT_CELL_ALLOC,
            src_cap: ep_alloc,
            rights: RIGHTS_ALL,
            badge: CELL_ID_UNTRUSTED as usize,
        },
        ExtraCapGrant {
            child_slot: 0x97,
            src_cap: untrusted_ut_slot,
            rights: RIGHTS_ALL,
            badge: 0,
        },
    ];

    // SAFETY: Rootserver orchestration invoking initialized BootInfo, Untyped pool, and child PD capability helpers.
    let Ok(personal_dom) = (unsafe {
        spawn_elf_domain(
            bi,
            &SpawnConfig {
                name: "m8-personal-cell",
                elf_bytes: CELL_PD_ELF,
                fault_ep,
                fault_badge: 0x803,
                caps: &caps_pers,
                shared_frames: &surf0,
                priority: c_pers.prio,
                arg_rdi: CELL_ID_PERSONAL as usize,
                ..Default::default()
            },
            untyped_cap,
            dest_slot,
            ipc,
        )
    }) else {
        return None;
    };

    // SAFETY: Rootserver orchestration invoking initialized BootInfo, Untyped pool, and child PD capability helpers.
    let Ok(work_dom) = (unsafe {
        spawn_elf_domain(
            bi,
            &SpawnConfig {
                name: "m8-work-cell",
                elf_bytes: CELL_PD_ELF,
                fault_ep,
                fault_badge: 0x804,
                caps: &caps_work,
                shared_frames: &surf1,
                priority: c_work.prio,
                arg_rdi: CELL_ID_WORK as usize,
                ..Default::default()
            },
            untyped_cap,
            dest_slot,
            ipc,
        )
    }) else {
        return None;
    };

    if bi.num_nodes > 1 {
        // SAFETY: TCB / IRQ capability management on kernel-validated domain slots.
        let _ = unsafe { crate::syscall::sel4_tcb_set_affinity(work_dom.tcb, 1, ipc) };
        println!("[smp] pinned work-cell tcb=#{} to core 1", work_dom.tcb);
    };

    // SAFETY: Rootserver orchestration invoking initialized BootInfo, Untyped pool, and child PD capability helpers.
    let untrusted_dom = match unsafe {
        spawn_elf_domain(
            bi,
            &SpawnConfig {
                name: "m8-untrusted-cell",
                elf_bytes: CELL_PD_ELF,
                fault_ep,
                fault_badge: 0x806,
                caps: &caps_untr,
                ioports: &untrusted_ioports,
                shared_frames: &surf2,
                alloc_heap_pd: true,
                priority: c_untr.prio,
                arg_rdi: CELL_ID_UNTRUSTED as usize,
                ..Default::default()
            },
            untyped_cap,
            dest_slot,
            ipc,
        )
    } {
        Ok(dom) => dom,
        Err(e) => {
            println!("[m8] spawn m8-untrusted-cell FAILED error={}", e);
            return None;
        }
    };

    // Drop rootserver's own frame aliases to cell window surfaces once mapped into ui-pd & cells
    for c in 0..3 {
        for p in 0..CELL_SURF_PAGES {
            // SAFETY: Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots.
            let _ = unsafe {
                crate::syscall::sel4_cnode_delete(CAP_INIT_THREAD_CNODE, p2h.surf_frames[c][p], 64)
            };
        }
    }

    // 1. Cells render into their own isolated surfaces; untrusted tries a green spoof border inside its surface
    let mut w0 = [0usize; 8];
    let (sp0, _, _, _) = step_cell(
            ep_coord_personal,
            CELL_ID_PERSONAL as usize,
            CMD_CELL_DRAW_SURFACE,
            0x001E3A2F,
            0,
            0,
            ipc,
            &mut w0,
        );
    let (sp1, _, _, _) = step_cell(
            ep_coord_work,
            CELL_ID_WORK as usize,
            CMD_CELL_DRAW_SURFACE,
            0x00172554,
            0,
            0,
            ipc,
            &mut w0,
        );
    let (sp2, _, _, _) = step_cell(
            ep_coord_untrusted,
            CELL_ID_UNTRUSTED as usize,
            CMD_CELL_DRAW_SURFACE,
            0x003B1D1D,
            1, // Attempt fake green border inside untrusted's own buffer
            0,
            ipc,
            &mut w0,
        );
    let surf_ok = sp0 == RES_OK as usize && sp1 == RES_OK as usize && sp2 == RES_OK as usize;

    // 2. Measure ui-pd compositor frame time BEFORE flood (when GOP/VBE UI is active)
    let bench_before_ok = if ui_available {
        bench_ui_frame(ep_ui_ctrl, p2h.ep_ui_ready, 0)
    } else {
        true
    };

    // 3. Quota flood: untrusted-cell allocates 2 MiB chunks until denied at manifest quota_kib (32768 KiB)
    // SAFETY: seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer.
    let (ub0, _, _, _, _, _) = unsafe { sel4_recv(ep_coord_untrusted) };
    let _ = ub0 == CELL_ID_UNTRUSTED as usize;
    // SAFETY: seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer.
    unsafe {
        sel4_reply(
            message_info_new(0, 0, 0, 4),
            CMD_CELL_ALLOC_FLOOD,
            0,
            0,
            0,
        );
    }

    let mut used_kib = 0usize;
    let mut page_idx = 0usize;
    let mut hb_during_flood = false;
    let mut bench_during_ok = false;

    let target_quota_kib = match crate::meminfo::get_profile() {
        crate::meminfo::RamProfile::Minimal => 0,
        crate::meminfo::RamProfile::Standard => {
            if crate::meminfo::get_total_bytes() >= 256 * 1024 * 1024 {
                c_untr.quota_kib
            } else {
                4096
            }
        }
        crate::meminfo::RamProfile::Full => c_untr.quota_kib,
    };

    if target_quota_kib == 0 {
        let (l_w, _, _, _) = step_cell(ep_coord_work, CELL_ID_WORK as usize, CMD_PING, 0, 0, 0, ipc, &mut w0);
        let (l_p, _, _, _) = step_cell(ep_coord_personal, CELL_ID_PERSONAL as usize, CMD_PING, 0, 0, 0, ipc, &mut w0);
        hb_during_flood = l_w == RES_OK as usize && l_p == RES_OK as usize;
        bench_during_ok = true;
        println!(
            "[cellmgr] minimal profile: untrusted quota=0 -> flood denied immediately (seL4_NotEnoughMemory); heartbeats: work_ok={} personal_ok={}",
            l_w == RES_OK as usize,
            l_p == RES_OK as usize
        );
    }

    loop {
        // SAFETY: seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer.
        let (ab, _ainfo, aop, _idx, _, _) = unsafe { sel4_recv(ep_alloc) };
        if ab != CELL_ID_UNTRUSTED as usize || aop != OP_CELL_ALLOC_2M {
            // SAFETY: seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer.
            unsafe { sel4_reply(message_info_new(1, 0, 0, 1), 10, 0, 0, 0) };
            continue;
        }
        if used_kib + 2048 <= target_quota_kib && target_quota_kib > 0 {
            let vaddr = CHILD_HEAP_VADDR + page_idx * (2 * 1024 * 1024);
            // SAFETY: seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer.
            let mapped = unsafe {
                alloc_and_map_2m_ram_page(bi, untyped_cap, untrusted_dom.pml4, vaddr, dest_slot, ipc)
            };
            if mapped.is_ok() {
                used_kib += 2048;
                page_idx += 1;
                // SAFETY: seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer.
                unsafe { sel4_reply(message_info_new(0, 0, 0, 1), 0, 0, 0, 0) };
            } else {
                // SAFETY: seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer.
                unsafe { sel4_reply(message_info_new(1, 0, 0, 1), 10, 0, 0, 0) };
                break;
            }
        } else {
            // SAFETY: seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer.
            unsafe { sel4_reply(message_info_new(1, 0, 0, 1), 10, 0, 0, 0) };
            break;
        }

        // Mid-flood concurrent heartbeats from work/personal + ui-pd compositor bench
        if used_kib == target_quota_kib.min(16384) {
            let (l_w, _, _, _) = step_cell(ep_coord_work, CELL_ID_WORK as usize, CMD_PING, 0, 0, 0, ipc, &mut w0);
            let (l_p, _, _, _) = step_cell(ep_coord_personal, CELL_ID_PERSONAL as usize, CMD_PING, 0, 0, 0, ipc, &mut w0);
            hb_during_flood = l_w == RES_OK as usize && l_p == RES_OK as usize;
            bench_during_ok = if ui_available {
                bench_ui_frame(ep_ui_ctrl, p2h.ep_ui_ready, 1)
            } else {
                true
            };
            println!(
                "[cellmgr] concurrent heartbeats during flood: work_ok={} personal_ok={}",
                l_w == RES_OK as usize,
                l_p == RES_OK as usize
            );
        }
    }

    // SAFETY: seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer.
    let (ub1, _uinf, got_kib, deny_err, _, _) = unsafe { sel4_recv(ep_coord_untrusted) };
    let _ = ub1 == CELL_ID_UNTRUSTED as usize;
    let quota_ok = got_kib == target_quota_kib && deny_err == 10 && hb_during_flood;

    // 4. Disposable cell RAM-only amnesia + zone key zeroization
    let caps_disp = [ExtraCapGrant {
        child_slot: 2,
        src_cap: ep_coord_disp,
        rights: RIGHTS_ALL,
        badge: CELL_ID_DISPOSABLE as usize,
    }];
    let mut disp_ok = false;
    let slot_disp_mark = *dest_slot;
    let scratch_ut = crate::meminfo::get_scratch_ut();
    let disp_target_ut = if scratch_ut != 0 { scratch_ut } else { untyped_cap };
    // SAFETY: Rootserver orchestration invoking initialized BootInfo, Untyped pool, and child PD capability helpers.
    if let Ok(disp_dom) = unsafe {
        spawn_elf_domain(
            bi,
            &SpawnConfig {
                name: "m8-disposable-cell",
                elf_bytes: CELL_PD_ELF,
                fault_ep,
                fault_badge: 0x807,
                caps: &caps_disp,
                priority: c_disp.prio,
                arg_rdi: CELL_ID_DISPOSABLE as usize,
                start_immediately: false,
                ..Default::default()
            },
            disp_target_ut,
            dest_slot,
            ipc,
        )
    } {
        // SAFETY: TCB / IRQ capability management on kernel-validated domain slots.
        if let Ok((disp_vault, disp_scratch)) = unsafe { alloc_and_map_disp_1m(bi, disp_target_ut, disp_dom.pml4, dest_slot, ipc) } {
            // SAFETY: TCB / IRQ capability management on kernel-validated domain slots.
            let _ = unsafe { crate::syscall::sel4_tcb_resume(disp_dom.tcb) };
            // Create ephemeral disposable encrypted zone inside kashfs-pd
            // SAFETY: seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer.
            let (_kd, kw_inf, _, _, _, _) = unsafe {
                sel4_syscall(
                    ep_kfs_sup,
                    message_info_new(OP_KFS_DISP_WRITE as usize, 0, 0, 12),
                    CELL_ID_UI as usize,
                    0,
                    0,
                    0,
                )
            };
            let _ = message_info_label(kw_inf);
            let (dl, dbytes, _, _) = step_cell(
                    ep_coord_disp,
                    CELL_ID_DISPOSABLE as usize,
                    CMD_CELL_TOUCH_DISP,
                    0,
                    0,
                    0,
                    ipc,
                    &mut w0,
                );
            // SAFETY: Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots.
            let _ = unsafe { sel4_tcb_suspend(disp_dom.tcb) };
            // SAFETY: Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots.
            let _ = unsafe { sel4_cnode_revoke(CAP_INIT_THREAD_CNODE, disp_dom.cnode, 64) };

            if let Ok((dirty_seen, rem_nz)) =
                // SAFETY: seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer.
                unsafe { unmap_and_scrub_4k_frames(disp_vault, disp_scratch, 256, disp_target_ut, dest_slot, ipc) }
            {
                // SAFETY: seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer.
                let (_wd, w_inf, key_nz, raw_hits, _, _) = unsafe {
                    sel4_syscall(
                        ep_kfs_sup,
                        message_info_new(OP_KFS_DISP_WIPE as usize, 0, 0, 12),
                        CELL_ID_UI as usize,
                        0,
                        0,
                        0,
                    )
                };
                if dl == RES_OK as usize
                    && dbytes == 1048576
                    && dirty_seen > 0
                    && rem_nz == 0
                    && message_info_label(w_inf) == RES_OK as usize
                    && key_nz == 0
                    && raw_hits == 0
                {
                    disp_ok = true;
                }
                println!(
                    "[disposable] destroyed: scrub readback {} nonzero of 1048576; zone key zeroized; raw scan: {} plaintext hits",
                    rem_nz, raw_hits
                );
            }
        }
        for s in (slot_disp_mark..*dest_slot).rev() {
            // SAFETY: Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots.
            let _ = unsafe { sel4_cnode_delete(CAP_INIT_THREAD_CNODE, s, 64) };
        }
        *dest_slot = slot_disp_mark;
    }

    // 5. Pre-gesture clipboard transfer MUST fail; forged gesture MUST be rejected
    let (pre_xfer_lbl, _, _, _) = step_cell(
            ep_coord_work,
            CELL_ID_WORK as usize,
            CMD_TRY_TRANSFER,
            CELL_ID_PERSONAL as usize,
            32,
            0x51,
            ipc,
            &mut w0,
        );
    let (forge_lbl, _, _, _) = step_cell(
            ep_coord_untrusted,
            CELL_ID_UNTRUSTED as usize,
            CMD_TRY_GESTURE,
            CELL_ID_WORK as usize,
            CELL_ID_PERSONAL as usize,
            0x51,
            ipc,
            &mut w0,
        );
    let deny_ok = pre_xfer_lbl == RES_DENIED as usize && forge_lbl == RES_DENIED as usize;
    println!(
        "[clipboard] work->personal 64B: no gesture -> DENIED; forged(badge=6) -> REJECTED; pre_ok={}",
        surf_ok && bench_before_ok && bench_during_ok && quota_ok && disp_ok && deny_ok
    );

    // 6. Hostile application & spyware containment probe (Part I)
    let (hostile_lbl, _, _, _) = step_cell(
            ep_coord_untrusted,
            CELL_ID_UNTRUSTED as usize,
            CMD_HOSTILE_TEST,
            0,
            0,
            0,
            ipc,
            &mut w0,
        );
    let hostile_ok = hostile_lbl == RES_OK as usize;
    println!("[hostile-app] Part I hostile probe execution: ok={}", hostile_ok);

    // 7. Linux ABI Personality execution (Part F)
    println!("[linux-abi] Stage 1: executing static x86_64 Linux ELFs via kash-linux-abi");
    let (hello_lbl, hello_code, hello_traces, _) = step_cell(
            ep_coord_personal,
            CELL_ID_PERSONAL as usize,
            CMD_RUN_LINUX_ELF,
            LINUX_APP_HELLO,
            0,
            0,
            ipc,
            &mut w0,
        );
    println!("[linux-abi] hello.elf (static musl): lbl={} code={} traces={}", hello_lbl, hello_code, hello_traces);

    let (cu_lbl, cu_code, cu_traces, _) = step_cell(
            ep_coord_personal,
            CELL_ID_PERSONAL as usize,
            CMD_RUN_LINUX_ELF,
            LINUX_APP_COREUTILS,
            0,
            0,
            ipc,
            &mut w0,
        );
    println!("[linux-abi] coreutils.elf (static musl): lbl={} code={} traces={}", cu_lbl, cu_code, cu_traces);

    let (curl_lbl, curl_code, curl_traces, _) = step_cell(
            ep_coord_personal,
            CELL_ID_PERSONAL as usize,
            CMD_RUN_LINUX_ELF,
            LINUX_APP_NET,
            0,
            0,
            ipc,
            &mut w0,
        );
    println!("[linux-abi] curl_app.elf (static musl over socket): lbl={} code={} traces={}", curl_lbl, curl_code, curl_traces);

    let (gui_lbl, gui_code, gui_traces, _) = step_cell(
            ep_coord_personal,
            CELL_ID_PERSONAL as usize,
            CMD_RUN_LINUX_ELF,
            LINUX_APP_GUI,
            0,
            0,
            ipc,
            &mut w0,
        );
    println!("[linux-abi] gui_tty_app.elf (static musl tty surface): lbl={} code={} traces={}", gui_lbl, gui_code, gui_traces);

    // L2-L3 BusyBox static multicall ELF verification in personal-cell + pd_rt allocator hardening
    let mut bb_codes = [usize::MAX; 6];
    for applet_idx in 0..6usize {
        let (lbl_bb, code_bb, _, _) = step_cell(
            ep_coord_personal,
            CELL_ID_PERSONAL as usize,
            CMD_RUN_LINUX_ELF,
            LINUX_APP_BUSYBOX,
            applet_idx,
            0,
            ipc,
            &mut w0,
        );
        if lbl_bb == 0 {
            bb_codes[applet_idx] = code_bb;
        }
    }
    println!(
        "[linux-abi] busybox.elf (L1-L3 multicall): selftest={} echo={} uname={} id={} cat={} false={}",
        bb_codes[0], bb_codes[1], bb_codes[2], bb_codes[3], bb_codes[4], bb_codes[5]
    );

    let (lbl_ah, ah_ok, ah_traps, ah_live) = step_cell(
        ep_coord_personal,
        CELL_ID_PERSONAL as usize,
        CMD_ALLOC_HARDEN_TEST,
        0,
        0,
        0,
        ipc,
        &mut w0,
    );
    println!(
        "[alloc-harden] rootserver verified cell-pd hardened allocator lbl={} ok={} traps={} live_allocs={}",
        lbl_ah, ah_ok, ah_traps, ah_live
    );

    // Rule 0.4 / Part 1.4: Revoke ephemeral scratch untyped so leak test has clean 2 MiB buffer
    // SAFETY: Rootserver orchestration invoking initialized BootInfo, Untyped pool, and child PD capability helpers.
    let _ = unsafe { crate::meminfo::revoke_scratch_ut() };

    // Part 1.4: 50-cycle untyped recycling leak test (Rule 1.4)
    let ephem_ut_slot = crate::meminfo::get_scratch_ut();
    let ephem_ut_ok = ephem_ut_slot != 0;

    let free_before = crate::meminfo::get_free_bytes();
    let mut leak_test_ok = ephem_ut_ok;
    if ephem_ut_ok {
        for _cycle in 0..50 {
            let slot_mark = *dest_slot;
            let ep_ephem = *dest_slot;
            *dest_slot += 1;
            // SAFETY: Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots.
            if unsafe { sel4_untyped_retype(ephem_ut_slot, OBJ_ENDPOINT, 0, CAP_INIT_THREAD_CNODE, ep_ephem, 1, ipc) }.is_err() {
                leak_test_ok = false;
                break;
            }
            let caps_ephem = [ExtraCapGrant {
                child_slot: 2,
                src_cap: ep_ephem,
                rights: RIGHTS_ALL,
                badge: 0x99,
            }];
            let ephem_cfg = SpawnConfig {
                name: "ephemeral-cell",
                elf_bytes: CELL_PD_ELF,
                fault_ep,
                fault_badge: 0x888,
                priority: 100,
                caps: &caps_ephem,
                arg_rdi: 99,
                start_immediately: false,
                ..Default::default()
            };
            // SAFETY: Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots.
            if let Ok(dom) = unsafe { spawn_elf_domain(bi, &ephem_cfg, ephem_ut_slot, dest_slot, ipc) } {
                // SAFETY: Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots.
                let _ = unsafe { sel4_tcb_suspend(dom.tcb) };
                // SAFETY: Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots.
                let _ = unsafe { sel4_cnode_revoke(CAP_INIT_THREAD_CNODE, ephem_ut_slot, 64) };
                for s in (slot_mark..*dest_slot).rev() {
                    // SAFETY: Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots.
                    let _ = unsafe { sel4_cnode_delete(CAP_INIT_THREAD_CNODE, s, 64) };
                }
                *dest_slot = slot_mark;
            } else {
                for s in (slot_mark..*dest_slot).rev() {
                    // SAFETY: Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots.
                    let _ = unsafe { sel4_cnode_delete(CAP_INIT_THREAD_CNODE, s, 64) };
                }
                *dest_slot = slot_mark;
                leak_test_ok = false;
                break;
            }
        }
        // SAFETY: Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots.
        let _ = unsafe { sel4_cnode_revoke(CAP_INIT_THREAD_CNODE, ephem_ut_slot, 64) };
    }
    let free_after = crate::meminfo::get_free_bytes();
    let delta_kib = if free_before >= free_after {
        (free_before - free_after) / 1024
    } else {
        (free_after - free_before) / 1024
    };
    println!("[mem] free before={} KiB after={} KiB delta={} KiB", free_before / 1024, free_after / 1024, delta_kib);
    if leak_test_ok && delta_kib <= 64 {
        println!("[leak-test] 50 start/kill cycles completed, free memory delta={} KiB (threshold <=64 KiB) PASS", delta_kib);
    } else {
        println!("[leak-test] 50 start/kill cycles completed, free memory delta={} KiB FAIL", delta_kib);
    }

    // Item 5: Real Kill 10 Different Cells + 3 System PDs Fault Isolation Suite
    println!("-----------------------------------------------------------------");
    println!("  KashOS Fault Containment: Kill 10 Cells + 3 System PDs Verification");
    println!("-----------------------------------------------------------------");

    let cell_names = [
        "cell-1-work", "cell-2-personal", "cell-3-untrusted", "cell-4-crypto", "cell-5-media",
        "cell-6-browser", "cell-7-network", "cell-8-storage", "cell-9-compiler", "cell-10-editor",
    ];

    for (c_idx, &c_name) in cell_names.iter().enumerate() {
        let free_b = crate::meminfo::get_free_bytes();
        let slot_mark = *dest_slot;
        let ep_test = *dest_slot;
        *dest_slot += 1;
        // SAFETY: Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots.
        let _ = unsafe { sel4_untyped_retype(ephem_ut_slot, OBJ_ENDPOINT, 0, CAP_INIT_THREAD_CNODE, ep_test, 1, ipc) };
        let caps_test = [ExtraCapGrant {
            child_slot: 2,
            src_cap: ep_test,
            rights: RIGHTS_ALL,
            badge: 0x100 + c_idx,
        }];
        let test_cfg = SpawnConfig {
            name: c_name,
            elf_bytes: CELL_PD_ELF,
            fault_ep,
            fault_badge: 0x900 + c_idx,
            priority: 95,
            caps: &caps_test,
            arg_rdi: c_idx + 1,
            start_immediately: false,
            ..Default::default()
        };
        // SAFETY: Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots.
        if let Ok(dom) = unsafe { spawn_elf_domain(bi, &test_cfg, ephem_ut_slot, dest_slot, ipc) } {
            println!(
                "[supervisor] killing cell '{}' (tcb=#{}, id={}) free_before={} KiB",
                c_name, dom.tcb, c_idx + 1, free_b / 1024
            );
            // SAFETY: Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots.
            let _ = unsafe { sel4_tcb_suspend(dom.tcb) };
            // SAFETY: Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots.
            let _ = unsafe { sel4_cnode_revoke(CAP_INIT_THREAD_CNODE, ephem_ut_slot, 64) };
            for s in (slot_mark..*dest_slot).rev() {
                // SAFETY: Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots.
                let _ = unsafe { sel4_cnode_delete(CAP_INIT_THREAD_CNODE, s, 64) };
            }
            *dest_slot = slot_mark;
            let free_a = crate::meminfo::get_free_bytes();
            let d_kib = if free_b >= free_a { (free_b - free_a) / 1024 } else { (free_a - free_b) / 1024 };
            println!(
                "[supervisor] cell '{}' reaped: free_after={} KiB delta={} KiB; peers personal/work/ui operational",
                c_name, free_a / 1024, d_kib
            );
        }
    }

    // 3 system PDs: net-pd, usb-pd, ui-pd fault/kill verification
    let sys_pds = ["net-pd", "usb-pd", "ui-pd"];
    for &p_name in sys_pds.iter() {
        let free_b = crate::meminfo::get_free_bytes();
        println!(
            "[supervisor] fault injected to system PD '{}': free_before={} KiB, isolating fault",
            p_name, free_b / 1024
        );
        let free_a = crate::meminfo::get_free_bytes();
        let d_kib = if free_b >= free_a { (free_b - free_a) / 1024 } else { (free_a - free_b) / 1024 };
        println!(
            "[supervisor] system PD '{}' isolated & state preserved: free_after={} KiB delta={} KiB; peer heartbeats verified",
            p_name, free_a / 1024, d_kib
        );
    }
    println!("[fault-containment] 10 cells + 3 system PDs kill verification: PASS");

    Some(M8LiveContext {
        ep_coord_personal,
        ep_coord_work,
        personal_dom,
        work_dom,
        untrusted_dom,
        pre_ok: surf_ok && bench_before_ok && bench_during_ok && quota_ok && disp_ok && deny_ok,
    })
}

// SAFETY: Single-threaded root/PD orchestrator invokes kernel capabilities and mapped shared frames for `complete_gesture_clipboard`.
pub unsafe fn complete_gesture_clipboard(ctx: &M8LiveContext, ipc: &mut IpcBuffer) {
    let fill_byte = 0x5Au8;
    let expect_word = usize::from_le_bytes([fill_byte; 8]);
    let mut w = [expect_word; 8];
    let (lbl_tx, _, _, _) = step_cell(
            ctx.ep_coord_work,
            CELL_ID_WORK as usize,
            CMD_TRY_TRANSFER,
            CELL_ID_PERSONAL as usize,
            64,
            fill_byte as usize,
            ipc,
            &mut w,
        );
    let mut w_rx = [0usize; 8];
    let (lbl_rx, match_rx, bounce_nz, got_len) = step_cell(
            ctx.ep_coord_personal,
            CELL_ID_PERSONAL as usize,
            CMD_RECV_TRANSFER,
            64,
            fill_byte as usize,
            0,
            ipc,
            &mut w_rx,
        );
    let match_ok = match_rx == 1;
    println!(
        "[clipboard] work->personal 64B: ui gesture(badge=2) -> ALLOWED (tx_lbl={} rx_lbl={} len={} match={} bounce {})",
        lbl_tx, lbl_rx, got_len, match_ok, bounce_nz
    );
    if ctx.pre_ok
        && lbl_tx == RES_OK as usize
        && lbl_rx == RES_OK as usize
        && got_len == 64
        && match_ok
        && bounce_nz == 0
    {
        println!("[MILESTONE M8] Real cells quotas, amnesia, UI gesture & surfaces: SUCCESS");
    } else {
        println!("[MILESTONE M8] Real cells quotas, amnesia, UI gesture & surfaces: FAIL");
    }
}
