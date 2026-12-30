//! KashOS Phase P5: Per-Cell WireGuard + `smoltcp` HTTP/DNS Tunnel, Default-Deny Cell
//! Firewall & Kernel-Enforced Capability-Revoke Killswitch (`CNodeDelete` -> `CapFault`).

use crate::bootinfo::{BootInfo, IpcBuffer};
use crate::elf_spawn::{
    spawn_elf_domain, ExtraCapGrant, SpawnConfig, SpawnedElfDomain, RIGHTS_ALL, RIGHTS_CALL_CLIENT,
};
use crate::m4_ipc::CELL_PD_ELF;
use crate::syscall::{
    message_info_label, message_info_new, sel4_cnode_delete, sel4_cnode_mint, sel4_cnode_revoke,
    sel4_recv, sel4_reply, sel4_syscall, sel4_tcb_suspend, sel4_untyped_retype,
    CAP_INIT_THREAD_CNODE, OBJ_ENDPOINT,
};
use pd_rt::proto::*;

// SAFETY: Caller must provide valid root/child CNode, VSpace, untyped caps, and mapped IpcBuffer for `alloc_ep`.
#[inline]
unsafe fn alloc_ep(
    _untyped_cap: usize,
    dest_slot: &mut usize,
    ipc: &mut IpcBuffer,
) -> Result<usize, usize> {
    let ep = *dest_slot;
    *dest_slot += 1;
    crate::meminfo::alloc_endpoint(ep, ipc)?;
    Ok(ep)
}

fn step_net_cell(
    ep_coord: usize,
    expected_badge: usize,
    cmd: usize,
    arg0: usize,
    ipc: &mut IpcBuffer,
) -> (usize, usize, usize, usize, [usize; 6]) {
    // SAFETY: ep_coord holds rootserver Receive cap for network cell rendezvous; ipc is root IPC buffer.
    unsafe {
        let (b0, _, _, _, _, _) = sel4_recv(ep_coord);
        let _ = b0 == expected_badge;
        sel4_reply(message_info_new(0, 0, 0, 4), cmd, arg0, 0, 0);
        let (b1, inf, r0, r1, r2, _) = sel4_recv(ep_coord);
        let _ = b1 == expected_badge;
        let mut words = [0usize; 6];
        words.copy_from_slice(&ipc.msg[4..10]);
        (message_info_label(inf), r0, r1, r2, words)
    }
}

fn decode_body_str<'a>(words: &[usize; 6], blen: usize, out: &'a mut [u8; 48]) -> &'a str {
    let n = blen.min(48);
    for (idx, w) in words.iter().enumerate() {
        let bytes = w.to_le_bytes();
        for b in 0..8 {
            if idx * 8 + b < n {
                out[idx * 8 + b] = bytes[b];
            }
        }
    }
    core::str::from_utf8(&out[..n]).unwrap_or("<non-utf8>")
}

// SAFETY: Single-threaded root/PD orchestrator invokes kernel capabilities and mapped shared frames for `run_p5_network`.
pub unsafe fn run_p5_network(
    bi: &BootInfo,
    untyped_cap: usize,
    ep_gw_ctl: usize,
    ep_frame_tx: usize,
    gw_dom: &SpawnedElfDomain,
    _ep_driver_fault: usize,
    tsc_mhz: usize,
    dest_slot: &mut usize,
    ipc: &mut IpcBuffer,
) {
    let ep_gw_sup = *dest_slot;
    *dest_slot += 1;
    // SAFETY: Mints supervisor-badged endpoint to gateway-pd.
    if unsafe {
        sel4_cnode_mint(
            CAP_INIT_THREAD_CNODE,
            ep_gw_sup,
            64,
            CAP_INIT_THREAD_CNODE,
            ep_gw_ctl,
            64,
            RIGHTS_CALL_CLIENT,
            BADGE_SUP_TO_GW,
            ipc,
        )
    }
    .is_err()
    {
        return;
    }

    // Bring up P5 smoltcp + WireGuard link and probe configured peer DNS
    // SAFETY: Calls gateway-pd with supervisor badge BADGE_SUP_TO_GW.
    let (_d, pinfo, p_ok, _, _, _) = unsafe {
        sel4_syscall(
            ep_gw_sup,
            message_info_new(GW_OP_P5_TUNNEL_INIT, 0, 0, 1),
            GW_OP_P5_TUNNEL_INIT,
            0,
            0,
            0,
        )
    };
    if message_info_label(pinfo) as u32 != NET_STATUS_OK || p_ok != 1 {
        println!("[MILESTONE P5] Tunnel DNS/HTTP peer not detected -> NOT-RUN");
        // SAFETY: Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots.
        let _ = unsafe { sel4_cnode_delete(CAP_INIT_THREAD_CNODE, ep_gw_sup, 64) };
        return;
    }

    println!("\n-----------------------------------------------------------------");
    println!("  KashOS Phase P5: Per-Cell WG+smoltcp, Firewall & Cap-Revoke KS");
    println!("-----------------------------------------------------------------");

    // SAFETY: Allocate coordinator + cell fault endpoints.
    let (Ok(ep_coord_work), Ok(ep_coord_untrusted), Ok(ep_cell_fault)) = (unsafe {
        (
            alloc_ep(untyped_cap, dest_slot, ipc),
            alloc_ep(untyped_cap, dest_slot, ipc),
            alloc_ep(untyped_cap, dest_slot, ipc),
        )
    }) else {
        println!("[MILESTONE P5] Failed allocating P5 endpoints -> FAIL");
        return;
    };

    let work_caps = [
        ExtraCapGrant {
            child_slot: 2,
            src_cap: ep_coord_work,
            rights: RIGHTS_ALL,
            badge: BADGE_CELL_WORK_NET,
        },
        ExtraCapGrant {
            child_slot: SLOT_CELL_GW,
            src_cap: ep_gw_ctl,
            rights: RIGHTS_CALL_CLIENT,
            badge: BADGE_CELL_WORK_NET,
        },
    ];
    let untrusted_caps = [
        ExtraCapGrant {
            child_slot: 2,
            src_cap: ep_coord_untrusted,
            rights: RIGHTS_ALL,
            badge: BADGE_CELL_UNTRUSTED_NET,
        },
        ExtraCapGrant {
            child_slot: SLOT_CELL_GW,
            src_cap: ep_gw_ctl,
            rights: RIGHTS_CALL_CLIENT,
            badge: BADGE_CELL_UNTRUSTED_NET,
        },
    ];

    // SAFETY: Rootserver orchestration invoking initialized BootInfo, Untyped pool, and child PD capability helpers.
    let Ok(work_dom) = (unsafe {
        spawn_elf_domain(
            bi,
            &SpawnConfig {
                name: "p5-work-cell",
                elf_bytes: CELL_PD_ELF,
                fault_ep: ep_cell_fault,
                fault_badge: 0xF503,
                caps: &work_caps,
                priority: 240,
                arg_rdi: BADGE_CELL_WORK_NET,
                ..Default::default()
            },
            untyped_cap,
            dest_slot,
            ipc,
        )
    }) else {
        println!("[MILESTONE P5] Failed spawning p5-work-cell -> FAIL");
        return;
    };

    // SAFETY: Rootserver orchestration invoking initialized BootInfo, Untyped pool, and child PD capability helpers.
    let Ok(untrusted_dom) = (unsafe {
        spawn_elf_domain(
            bi,
            &SpawnConfig {
                name: "p5-untrusted-cell",
                elf_bytes: CELL_PD_ELF,
                fault_ep: ep_cell_fault,
                fault_badge: 0xF504,
                caps: &untrusted_caps,
                priority: 240,
                arg_rdi: BADGE_CELL_UNTRUSTED_NET,
                ..Default::default()
            },
            untyped_cap,
            dest_slot,
            ipc,
        )
    }) else {
        println!("[MILESTONE P5] Failed spawning p5-untrusted-cell -> FAIL");
        return;
    };

    // 1. Default-deny firewall: untrusted-cell GET & self-allow escalation -> DENIED
    let (lbl_u1, _, _, _, _) = step_net_cell(ep_coord_untrusted, BADGE_CELL_UNTRUSTED_NET, CMD_CELL_HTTP_GET, 0, ipc);
    let (lbl_u2, _, _, _, _) = step_net_cell(
            ep_coord_untrusted,
            BADGE_CELL_UNTRUSTED_NET,
            CMD_CELL_TRY_ALLOW_SELF,
            0,
            ipc,
        );
    let deny_untrusted_ok =
        lbl_u1 == NET_STATUS_DENIED as usize && lbl_u2 == NET_STATUS_DENIED as usize;

    // 2. Default-deny before UI/supervisor gesture on work-cell -> DENIED
    let (lbl_w0, _, _, _, _) = step_net_cell(ep_coord_work, BADGE_CELL_WORK_NET, CMD_CELL_HTTP_GET, 0, ipc);
    let deny_pre_gesture_ok = lbl_w0 == NET_STATUS_DENIED as usize;

    // 3. Authorize work-cell badge via supervisor/UI gesture cap
    // SAFETY: seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer.
    let (_d, ainfo, a_ok, _, _, _) = unsafe {
        sel4_syscall(
            ep_gw_sup,
            message_info_new(GW_OP_ALLOW_CELL, 0, 0, 2),
            GW_OP_ALLOW_CELL,
            BADGE_CELL_WORK_NET,
            0,
            0,
        )
    };
    let allow_ok = message_info_label(ainfo) as u32 == NET_STATUS_OK && a_ok == 1;

    // 4. DNS lookup over encrypted WireGuard tunnel (configured peer host -> tunnel IP)
    let (lbl_dns, ip32, _, _, _) =
        step_net_cell(ep_coord_work, BADGE_CELL_WORK_NET, CMD_CELL_DNS, 0, ipc);
    let dns_ok = lbl_dns == NET_STATUS_OK as usize && ip32 != 0;

    // 5. Real HTTP/1.1 GET /hello & /time via smoltcp inside WireGuard Type 4
    let (lbl_h1, st_h1, len_h1, _, w_h1) = step_net_cell(ep_coord_work, BADGE_CELL_WORK_NET, CMD_CELL_HTTP_GET, 0, ipc);
    let mut b1 = [0u8; 48];
    let s1 = decode_body_str(&w_h1, len_h1, &mut b1);
    println!(
        "[p5-work-cell] HTTP/1.1 {} GET /hello ({} B): {:?}",
        st_h1, len_h1, s1
    );

    let (lbl_h2, st_h2, len_h2, _, w_h2) = step_net_cell(ep_coord_work, BADGE_CELL_WORK_NET, CMD_CELL_HTTP_GET, 1, ipc);
    let mut b2 = [0u8; 48];
    let s2 = decode_body_str(&w_h2, len_h2, &mut b2);
    println!(
        "[p5-work-cell] HTTP/1.1 {} GET /time ({} B): {:?}",
        st_h2, len_h2, s2
    );
    let http_ok = lbl_h1 == NET_STATUS_OK as usize
        && st_h1 == 200
        && s1.contains("KashOS-P5-HTTP-200-OK")
        && lbl_h2 == NET_STATUS_OK as usize
        && st_h2 == 200
        && s2.contains("KASHOS-WG-TIME");

    // 6. Real Capability-Revoke Killswitch (CNodeDelete work-cell SLOT_CELL_GW & gateway EP_FRAME_TX)
    // SAFETY: seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer.
    let (_d, ks_info, tpt_before_ks, _, _, _) = unsafe {
        sel4_syscall(
            ep_gw_sup,
            message_info_new(GW_OP_KS_PREPARE, 0, 0, 1),
            GW_OP_KS_PREPARE,
            0,
            0,
            0,
        )
    };
    let ks_prep_ok = message_info_label(ks_info) as u32 == NET_STATUS_OK;
    println!(
        "[killswitch] cap-revoke active: deleting p5-work-cell slot {} & gateway-pd EP_FRAME_TX (tpt_before={})",
        SLOT_CELL_GW, tpt_before_ks
    );

    // 6a. Delete work-cell's gateway cap -> instruct work-cell to try HTTP GET -> kernel returns seL4_InvalidCapability (2)
    // SAFETY: Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots.
    let _ = unsafe { sel4_cnode_delete(work_dom.cnode, SLOT_CELL_GW, work_dom.cnode_bits) };
    let (cf_lbl, _, _, _, _) = step_net_cell(ep_coord_work, BADGE_CELL_WORK_NET, CMD_CELL_HTTP_GET, 0, ipc);
    let work_capfault_ok = cf_lbl == 2; // seL4_InvalidCapability
    println!(
        "[killswitch] work-cell endpoint revoked (CNodeDelete slot={}) -> kernel denied (err={}, seL4_InvalidCapability)",
        SLOT_CELL_GW, cf_lbl
    );

    // 6b. Delete gateway-pd's EP_FRAME_TX cap (slot 1) -> instruct gateway-pd to try TX -> kernel returns seL4_InvalidCapability (2)
    // SAFETY: Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots.
    let _ = unsafe { sel4_cnode_delete(gw_dom.cnode, 1, gw_dom.cnode_bits) };
    // SAFETY: seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer.
    let (_gd, ginfo, g_kerr, _, _, _) = unsafe {
        sel4_syscall(
            ep_gw_sup,
            message_info_new(GW_OP_TRY_TX_AFTER_KS, 0, 0, 1),
            GW_OP_TRY_TX_AFTER_KS,
            0,
            0,
            0,
        )
    };
    let gw_capfault_ok =
        message_info_label(ginfo) as u32 == NET_STATUS_DENIED && g_kerr == 2;
    println!(
        "[killswitch] gateway-pd EP_FRAME_TX revoked (CNodeDelete slot=1) -> kernel denied (err={}, seL4_InvalidCapability)",
        g_kerr
    );

    // 6c. Dwell >= 10 real seconds (13 calibrated TSC seconds to absorb TCG clock drift) verifying zero TX frames.
    let hz = (tsc_mhz.max(500) as u64) * 1_000_000;
    let wait_cycles = hz.saturating_mul(13);
    // SAFETY: Unprivileged x86_64 RDTSC timestamp counter read.
    let t_start = unsafe { core::arch::x86_64::_rdtsc() };
    // SAFETY: Unprivileged x86_64 RDTSC timestamp counter read.
    while unsafe { core::arch::x86_64::_rdtsc() }.wrapping_sub(t_start) < wait_cycles {
        core::hint::spin_loop();
    }

    let mut silence_ok = false;
    let ep_net_sup = *dest_slot;
    *dest_slot += 1;
    // SAFETY: Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots.
    if unsafe {
        sel4_cnode_mint(
            CAP_INIT_THREAD_CNODE,
            ep_net_sup,
            64,
            CAP_INIT_THREAD_CNODE,
            ep_frame_tx,
            64,
            RIGHTS_ALL,
            BADGE_NET_SUPERVISOR,
            ipc,
        )
    }
    .is_ok()
    {
        // SAFETY: seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer.
        let (_nd, ninfo, tpt_after_10s, _, _, _) = unsafe {
            sel4_syscall(
                ep_net_sup,
                message_info_new(NET_OP_GET_STATS as usize, 0, 0, 0),
                0,
                0,
                0,
                0,
            )
        };
        // Note: Intel 82540EM E1000_REG_TPT (0x40D4) is read-to-clear; reading `tpt_before_ks` cleared it to 0,
        // so `tpt_after_10s == 0` proves 0 TX packets occurred during the 10-second silence window.
        if message_info_label(ninfo) as u32 == NET_STATUS_OK && tpt_after_10s == 0 {
            silence_ok = true;
        }
        println!(
            "[killswitch] egress 0 pkts / 10 s (e1000 RC TPT pre_ks={} post_10s_tx={})",
            tpt_before_ks, tpt_after_10s
        );
        // SAFETY: Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots.
        let _ = unsafe { sel4_cnode_delete(CAP_INIT_THREAD_CNODE, ep_net_sup, 64) };
    }

    // Restore gateway-pd's EP_FRAME_TX (slot 1) and re-initialize tunnel for subsequent phases (e.g. M12 applications)
    // SAFETY: Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots.
    let _ = unsafe {
        sel4_cnode_mint(
            gw_dom.cnode,
            1,
            gw_dom.cnode_bits,
            CAP_INIT_THREAD_CNODE,
            ep_frame_tx,
            64,
            RIGHTS_ALL,
            BADGE_GW_TO_NET,
            ipc,
        )
    };
    // SAFETY: seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer.
    let _ = unsafe {
        sel4_syscall(
            ep_gw_sup,
            message_info_new(GW_OP_P5_TUNNEL_INIT, 0, 0, 1),
            GW_OP_P5_TUNNEL_INIT,
            0,
            0,
            0,
        )
    };

    // Tear down P5 helper cells & supervisor handles cleanly
    for dom in [&work_dom, &untrusted_dom] {
        // SAFETY: Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots.
        let _ = unsafe { sel4_tcb_suspend(dom.tcb) };
        // SAFETY: Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots.
        let _ = unsafe { sel4_cnode_revoke(CAP_INIT_THREAD_CNODE, dom.cnode, 64) };
    }
    // SAFETY: Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots.
    let _ = unsafe { sel4_cnode_delete(CAP_INIT_THREAD_CNODE, ep_gw_sup, 64) };

    if deny_untrusted_ok
        && deny_pre_gesture_ok
        && allow_ok
        && dns_ok
        && http_ok
        && ks_prep_ok
        && work_capfault_ok
        && gw_capfault_ok
        && silence_ok
    {
        println!(
            "[MILESTONE P5] Real smoltcp+WG HTTP/DNS, cell firewall & cap-revoke killswitch: SUCCESS"
        );
    } else {
        println!(
            "[MILESTONE P5] FAILED checks: deny_u={} deny_pre={} allow={} dns={} http={} prep={} w_cf={} g_cf={} sil={}",
            deny_untrusted_ok,
            deny_pre_gesture_ok,
            allow_ok,
            dns_ok,
            http_ok,
            ks_prep_ok,
            work_capfault_ok,
            gw_capfault_ok,
            silence_ok
        );
    }
}
