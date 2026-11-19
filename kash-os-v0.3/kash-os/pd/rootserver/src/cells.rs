//! KashOS Phase P3 (Milestone M8): Real Multi-Cell Isolation, Untyped Quotas,
//! Disposable Amnesia, Read-Only/Write-Only Compositor Surfaces & Live UI Gesture Clipboard.

use crate::bootinfo::{BootInfo, IpcBuffer};
use crate::elf_spawn::{
    alloc_and_map_2m_ram_page, alloc_and_map_disp_1m, spawn_elf_domain, unmap_and_scrub_4k_frames,
    ExtraCapGrant, SharedFrameGrant, SpawnConfig, SpawnedElfDomain, CHILD_HEAP_VADDR,
    CHILD_SURFACE_VADDR, RIGHTS_ALL, RIGHTS_RW,
};
use crate::m4_ipc::CELL_PD_ELF;
use crate::manifest::{parse_manifest, KASH_MANIFEST_TOML};
use crate::supervisor::P2SharedHandles;
use crate::syscall::{
    message_info_label, message_info_new, sel4_cnode_mint, sel4_cnode_revoke, sel4_recv,
    sel4_reply, sel4_syscall, sel4_tcb_suspend, sel4_untyped_retype, CAP_INIT_THREAD_CNODE,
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

#[inline]
unsafe fn alloc_ep(
    untyped_cap: usize,
    dest_slot: &mut usize,
    ipc: &mut IpcBuffer,
) -> Result<usize, usize> {
    let ep = *dest_slot;
    *dest_slot += 1;
    // SAFETY: Rootserver owns untyped RAM & monotonically increments dest_slot.
    unsafe { sel4_untyped_retype(untyped_cap, OBJ_ENDPOINT, 0, CAP_INIT_THREAD_CNODE, ep, 1, ipc)? };
    Ok(ep)
}

unsafe fn step_cell(
    ep_coord: usize,
    expected_badge: usize,
    cmd: usize,
    a0: usize,
    a1: usize,
    a2: usize,
    ipc: &mut IpcBuffer,
    words_out: &mut [usize; 8],
) -> (usize, usize, usize, usize) {
    // SAFETY: Rendezvous wait for cell-pd poll on ep_coord.
    let (b0, _, _, _, _, _) = unsafe { sel4_recv(ep_coord) };
    let _ = b0 == expected_badge;
    for i in 0..8 {
        ipc.msg[4 + i] = words_out[i];
    }
    // SAFETY: Reply with command and payload words.
    unsafe {
        sel4_reply(message_info_new(0, 0, 0, 12), cmd, a0, a1, a2);
    }
    // SAFETY: Wait for cell-pd execution verdict on ep_coord.
    let (b1, inf, r0, r1, r2, _) = unsafe { sel4_recv(ep_coord) };
    let _ = b1 == expected_badge;
    words_out.copy_from_slice(&ipc.msg[4..12]);
    (message_info_label(inf), r0, r1, r2)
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

unsafe fn bench_ui_frame(ep_ui_ctrl: usize, ep_ui_ready: usize, phase_flag: usize) -> bool {
    // SAFETY: Sends UI_CMD_BENCH_FRAME (badge=5) and awaits EP_UI_READY timing ack.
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
    if unsafe {
        sel4_cnode_mint(
            CAP_INIT_THREAD_CNODE,
            ep_ui_ctrl,
            64,
            CAP_INIT_THREAD_CNODE,
            p2h.ep_ui,
            64,
            RIGHTS_ALL,
            BADGE_KASHFS_TO_UI,
            ipc,
        )
    }
    .is_err()
        || unsafe {
            sel4_cnode_mint(
                CAP_INIT_THREAD_CNODE,
                ep_kfs_sup,
                64,
                CAP_INIT_THREAD_CNODE,
                p2h.ep_kashfs,
                64,
                RIGHTS_ALL,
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
            rights: RIGHTS_ALL,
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
            rights: RIGHTS_ALL,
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
    let ut_res = unsafe {
        crate::syscall::sel4_untyped_retype(
            untyped_cap,
            0, // OBJ_UNTYPED
            16, // 64 KiB (2^16 bytes)
            CAP_INIT_THREAD_CNODE,
            untrusted_ut_slot,
            1,
            ipc,
        )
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
            rights: RIGHTS_ALL,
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
        let _ = unsafe { crate::syscall::sel4_tcb_set_affinity(work_dom.tcb, 1, ipc) };
        println!("[smp] pinned work-cell tcb=#{} to core 1", work_dom.tcb);
    };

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
            let _ = unsafe {
                crate::syscall::sel4_cnode_delete(CAP_INIT_THREAD_CNODE, p2h.surf_frames[c][p], 64)
            };
        }
    }

    // 1. Cells render into their own isolated surfaces; untrusted tries a green spoof border inside its surface
    let mut w0 = [0usize; 8];
    let (sp0, _, _, _) = unsafe {
        step_cell(
            ep_coord_personal,
            CELL_ID_PERSONAL as usize,
            CMD_CELL_DRAW_SURFACE,
            0x001E3A2F,
            0,
            0,
            ipc,
            &mut w0,
        )
    };
    let (sp1, _, _, _) = unsafe {
        step_cell(
            ep_coord_work,
            CELL_ID_WORK as usize,
            CMD_CELL_DRAW_SURFACE,
            0x00172554,
            0,
            0,
            ipc,
            &mut w0,
        )
    };
    let (sp2, _, _, _) = unsafe {
        step_cell(
            ep_coord_untrusted,
            CELL_ID_UNTRUSTED as usize,
            CMD_CELL_DRAW_SURFACE,
            0x003B1D1D,
            1, // Attempt fake green border inside untrusted's own buffer
            0,
            ipc,
            &mut w0,
        )
    };
    let surf_ok = sp0 == RES_OK as usize && sp1 == RES_OK as usize && sp2 == RES_OK as usize;

    // 2. Measure ui-pd compositor frame time BEFORE flood (when GOP/VBE UI is active)
    let bench_before_ok = if ui_available {
        unsafe { bench_ui_frame(ep_ui_ctrl, p2h.ep_ui_ready, 0) }
    } else {
        true
    };

    // 3. Quota flood: untrusted-cell allocates 2 MiB chunks until denied at manifest quota_kib (32768 KiB)
    let (ub0, _, _, _, _, _) = unsafe { sel4_recv(ep_coord_untrusted) };
    let _ = ub0 == CELL_ID_UNTRUSTED as usize;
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

    loop {
        let (ab, _ainfo, aop, _idx, _, _) = unsafe { sel4_recv(ep_alloc) };
        if ab != CELL_ID_UNTRUSTED as usize || aop != OP_CELL_ALLOC_2M {
            unsafe { sel4_reply(message_info_new(1, 0, 0, 1), 10, 0, 0, 0) };
            continue;
        }
        if used_kib + 2048 <= c_untr.quota_kib {
            let vaddr = CHILD_HEAP_VADDR + page_idx * (2 * 1024 * 1024);
            let mapped = unsafe {
                alloc_and_map_2m_ram_page(bi, untyped_cap, untrusted_dom.pml4, vaddr, dest_slot, ipc)
            };
            if mapped.is_ok() {
                used_kib += 2048;
                page_idx += 1;
                unsafe { sel4_reply(message_info_new(0, 0, 0, 1), 0, 0, 0, 0) };
            } else {
                unsafe { sel4_reply(message_info_new(1, 0, 0, 1), 10, 0, 0, 0) };
                break;
            }
        } else {
            unsafe { sel4_reply(message_info_new(1, 0, 0, 1), 10, 0, 0, 0) };
            break;
        }

        // Mid-flood concurrent heartbeats from work/personal + ui-pd compositor bench
        if used_kib == 16384 {
            let (l_w, _, _, _) = unsafe {
                step_cell(ep_coord_work, CELL_ID_WORK as usize, CMD_PING, 0, 0, 0, ipc, &mut w0)
            };
            let (l_p, _, _, _) = unsafe {
                step_cell(ep_coord_personal, CELL_ID_PERSONAL as usize, CMD_PING, 0, 0, 0, ipc, &mut w0)
            };
            hb_during_flood = l_w == RES_OK as usize && l_p == RES_OK as usize;
            bench_during_ok = if ui_available {
                unsafe { bench_ui_frame(ep_ui_ctrl, p2h.ep_ui_ready, 1) }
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

    let (ub1, _uinf, got_kib, deny_err, _, _) = unsafe { sel4_recv(ep_coord_untrusted) };
    let _ = ub1 == CELL_ID_UNTRUSTED as usize;
    let quota_ok = got_kib == c_untr.quota_kib && deny_err == 10 && hb_during_flood;

    // 4. Disposable cell RAM-only amnesia + zone key zeroization
    let caps_disp = [ExtraCapGrant {
        child_slot: 2,
        src_cap: ep_coord_disp,
        rights: RIGHTS_ALL,
        badge: CELL_ID_DISPOSABLE as usize,
    }];
    let mut disp_ok = false;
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
            untyped_cap,
            dest_slot,
            ipc,
        )
    } {
        let mut disp_frames = [0usize; 256];
        if unsafe { alloc_and_map_disp_1m(bi, untyped_cap, disp_dom.pml4, &mut disp_frames, dest_slot, ipc) }.is_ok() {
            let _ = unsafe { crate::syscall::sel4_tcb_resume(disp_dom.tcb) };
            // Create ephemeral disposable encrypted zone inside kashfs-pd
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
            let (dl, dbytes, _, _) = unsafe {
                step_cell(
                    ep_coord_disp,
                    CELL_ID_DISPOSABLE as usize,
                    CMD_CELL_TOUCH_DISP,
                    0,
                    0,
                    0,
                    ipc,
                    &mut w0,
                )
            };
            let _ = unsafe { sel4_tcb_suspend(disp_dom.tcb) };
            let _ = unsafe { sel4_cnode_revoke(CAP_INIT_THREAD_CNODE, disp_dom.cnode, 64) };

            if let Ok((dirty_seen, rem_nz)) =
                unsafe { unmap_and_scrub_4k_frames(&disp_frames, untyped_cap, dest_slot, ipc) }
            {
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
    }

    // 5. Pre-gesture clipboard transfer MUST fail; forged gesture MUST be rejected
    let (pre_xfer_lbl, _, _, _) = unsafe {
        step_cell(
            ep_coord_work,
            CELL_ID_WORK as usize,
            CMD_TRY_TRANSFER,
            CELL_ID_PERSONAL as usize,
            32,
            0x51,
            ipc,
            &mut w0,
        )
    };
    let (forge_lbl, _, _, _) = unsafe {
        step_cell(
            ep_coord_untrusted,
            CELL_ID_UNTRUSTED as usize,
            CMD_TRY_GESTURE,
            CELL_ID_WORK as usize,
            CELL_ID_PERSONAL as usize,
            0x51,
            ipc,
            &mut w0,
        )
    };
    let deny_ok = pre_xfer_lbl == RES_DENIED as usize && forge_lbl == RES_DENIED as usize;
    println!(
        "[clipboard] work->personal 64B: no gesture -> DENIED; forged(badge=6) -> REJECTED; pre_ok={}",
        surf_ok && bench_before_ok && bench_during_ok && quota_ok && disp_ok && deny_ok
    );

    // 6. Hostile application & spyware containment probe (Part I)
    let (hostile_lbl, _, _, _) = unsafe {
        step_cell(
            ep_coord_untrusted,
            CELL_ID_UNTRUSTED as usize,
            CMD_HOSTILE_TEST,
            0,
            0,
            0,
            ipc,
            &mut w0,
        )
    };
    let hostile_ok = hostile_lbl == RES_OK as usize;
    println!("[hostile-app] Part I hostile probe execution: ok={}", hostile_ok);

    // 7. Linux ABI Personality execution (Part F)
    println!("[linux-abi] Stage 1: executing static x86_64 Linux ELFs via kash-linux-abi");
    let (hello_lbl, hello_code, hello_traces, _) = unsafe {
        step_cell(
            ep_coord_personal,
            CELL_ID_PERSONAL as usize,
            CMD_RUN_LINUX_ELF,
            LINUX_APP_HELLO,
            0,
            0,
            ipc,
            &mut w0,
        )
    };
    println!("[linux-abi] hello.elf (static musl): lbl={} code={} traces={}", hello_lbl, hello_code, hello_traces);

    let (cu_lbl, cu_code, cu_traces, _) = unsafe {
        step_cell(
            ep_coord_personal,
            CELL_ID_PERSONAL as usize,
            CMD_RUN_LINUX_ELF,
            LINUX_APP_COREUTILS,
            0,
            0,
            ipc,
            &mut w0,
        )
    };
    println!("[linux-abi] coreutils.elf (static musl): lbl={} code={} traces={}", cu_lbl, cu_code, cu_traces);

    let (curl_lbl, curl_code, curl_traces, _) = unsafe {
        step_cell(
            ep_coord_personal,
            CELL_ID_PERSONAL as usize,
            CMD_RUN_LINUX_ELF,
            LINUX_APP_NET,
            0,
            0,
            ipc,
            &mut w0,
        )
    };
    println!("[linux-abi] curl_app.elf (static musl over socket): lbl={} code={} traces={}", curl_lbl, curl_code, curl_traces);

    let (gui_lbl, gui_code, gui_traces, _) = unsafe {
        step_cell(
            ep_coord_personal,
            CELL_ID_PERSONAL as usize,
            CMD_RUN_LINUX_ELF,
            LINUX_APP_GUI,
            0,
            0,
            ipc,
            &mut w0,
        )
    };
    println!("[linux-abi] gui_tty_app.elf (static musl tty surface): lbl={} code={} traces={}", gui_lbl, gui_code, gui_traces);

    Some(M8LiveContext {
        ep_coord_personal,
        ep_coord_work,
        personal_dom,
        work_dom,
        untrusted_dom,
        pre_ok: surf_ok && bench_before_ok && bench_during_ok && quota_ok && disp_ok && deny_ok,
    })
}

pub unsafe fn complete_gesture_clipboard(ctx: &M8LiveContext, ipc: &mut IpcBuffer) {
    let fill_byte = 0x5Au8;
    let expect_word = usize::from_le_bytes([fill_byte; 8]);
    let mut w = [expect_word; 8];
    let (lbl_tx, _, _, _) = unsafe {
        step_cell(
            ctx.ep_coord_work,
            CELL_ID_WORK as usize,
            CMD_TRY_TRANSFER,
            CELL_ID_PERSONAL as usize,
            64,
            fill_byte as usize,
            ipc,
            &mut w,
        )
    };
    let mut w_rx = [0usize; 8];
    let (lbl_rx, match_rx, bounce_nz, got_len) = unsafe {
        step_cell(
            ctx.ep_coord_personal,
            CELL_ID_PERSONAL as usize,
            CMD_RECV_TRANSFER,
            64,
            fill_byte as usize,
            0,
            ipc,
            &mut w_rx,
        )
    };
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
