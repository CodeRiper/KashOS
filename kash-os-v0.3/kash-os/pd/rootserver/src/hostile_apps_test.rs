//! Hostile Application Containment, Live CNode `capgraph`, Signed `.kapp` Verification,
//! Permission Revocation & Compositor UI `p95` Latency Verification Suite (`selftest` only).

use alloc::vec::Vec;
use kash_app_abi::AppIdKind;
use kash_kapp::{verify_kapp_bundle, KappError, KAPP_ROOT_PUBKEY};
use pd_rt::proto::*;
use crate::app_launcher::{
    audit_live_app_cnodes, close_kapp_by_badge, get_app_coord_and_tcb, launch_kapp_bundle,
    reserve_root_slot, set_app_net_cap, set_dev_mode,
};
use crate::bootinfo::{BootInfo, IpcBuffer};
use crate::kapp_bundles::{bundle_for_app, KAPP_HOSTILE};
use crate::supervisor::P2SharedHandles;
use crate::syscall::{
    message_info_label, message_info_new, sel4_cnode_mint, sel4_recv, sel4_send, sel4_syscall,
    CAP_INIT_THREAD_CNODE,
};
use crate::elf_spawn::RIGHTS_WRITE_SEND;

const HOSTILE_SEND_OTHER_APP: usize = 1;
const HOSTILE_READ_OTHER_ZONE: usize = 2;
const HOSTILE_MAP_DEVICE_MEM: usize = 3;
const HOSTILE_OPEN_NET_NO_GRANT: usize = 4;
const HOSTILE_READ_OTHER_PIXELS_KEYS: usize = 5;
const HOSTILE_WRITE_SYSTEM: usize = 6;
const HOSTILE_MEMORY_BOMB: usize = 7;
const HOSTILE_FORK_BOMB: usize = 8;
const HOSTILE_INFINITE_LOOP: usize = 9;
const HOSTILE_PING_ALIVE: usize = 10;
const HOSTILE_RECV_REFMON: usize = 11;

#[inline]
fn rdtsc() -> u64 {
    // SAFETY: Unprivileged x86_64 RDTSC instruction for frame-time distribution measurement.
    unsafe { core::arch::x86_64::_rdtsc() }
}

fn call_hostile(ep_coord: usize, cmd: usize, a0: usize) -> Result<(usize, usize), usize> {
    // SAFETY: `ep_coord` is valid root-owned Endpoint to `hostile_app`.
    let (_d, info, mr0, mr1, _, _) = unsafe {
        sel4_syscall(
            ep_coord,
            message_info_new(cmd, 0, 0, 2),
            cmd,
            a0,
            0,
            0,
        )
    };
    let lbl = message_info_label(info);
    if lbl == RES_OK as usize {
        Ok((mr0, mr1))
    } else {
        Err(lbl.max(1))
    }
}

fn await_fault_on_badge(ep_ui_ready: usize, expected_fault_badge: usize) -> Option<(usize, usize, usize)> {
    for _ in 0..8 {
        // SAFETY: `ep_ui_ready` receives kernel fault IPCs from child app domains.
        let (b, info, mr0, mr1, _, _) = unsafe { sel4_recv(ep_ui_ready) };
        if b == expected_fault_badge {
            return Some((message_info_label(info), mr0, mr1));
        }
    }
    None
}

fn verify_signing_policies(ipc: &mut IpcBuffer) -> bool {
    let emb = bundle_for_app(AppIdKind::Terminal);
    let lazy_buf = if emb.is_empty() {
        // SAFETY: Single-threaded selftest reads signed Terminal .kapp from KAPPPAK1 on disk.
        unsafe { crate::app_launcher::load_kapp_bundle_lazy(BADGE_APP_TERMINAL, ipc) }
    } else {
        None
    };
    let valid_term: &[u8] = if !emb.is_empty() {
        emb
    } else if let Some(ref b) = lazy_buf {
        b.as_slice()
    } else {
        &[]
    };
    let ok_signed = verify_kapp_bundle(valid_term, &KAPP_ROOT_PUBKEY, false).is_ok();

    // Positive control 1: tampered ELF byte MUST be rejected even in Dev Mode!
    let mut tampered = valid_term.to_vec();
    if let Some(last) = tampered.last_mut() {
        *last ^= 0x5A;
    }
    let tampered_rejected = matches!(
        verify_kapp_bundle(&tampered, &KAPP_ROOT_PUBKEY, true),
        Err(KappError::HashMismatch)
    );

    // Positive control 2: signature flipped MUST be rejected cleanly!
    let mut bad_sig = valid_term.to_vec();
    if let Some(pos) = bad_sig.windows(8).position(|w| w == b"ed25519:") {
        bad_sig[pos + 8] ^= 0x01;
    }
    let bad_sig_rejected = verify_kapp_bundle(&bad_sig, &KAPP_ROOT_PUBKEY, false).is_err();

    crate::println!(
        "[kapp-sign] valid_signed={} tampered_rejected={} bad_sig_rejected={}",
        ok_signed, tampered_rejected, bad_sig_rejected
    );
    ok_signed && tampered_rejected && bad_sig_rejected
}

/// Run ALL R13-3 hostile containment probes, live CNode capgraph audit, and 120-frame UI latency bench.
// SAFETY: Must run single-threaded from rootserver selftest phase after `init_launcher`.
pub unsafe fn run_hostile_apps_suite(
    _bi: &BootInfo,
    p2h: &P2SharedHandles,
    tsc_mhz: usize,
    dest_slot: &mut usize,
    ipc: &mut IpcBuffer,
) {
    crate::println!("\n-----------------------------------------------------------------");
    crate::println!("  KashOS R13-3: Signed .kapp, Live CNode Capgraph & Hostile Suite");
    crate::println!("-----------------------------------------------------------------");

    let sign_ok = verify_signing_policies(ipc);
    set_dev_mode(false);

    // Launch Terminal (10) & Calculator (16) side-by-side to prove multi-app isolation + CNode walk.
    let term_emb = bundle_for_app(AppIdKind::Terminal);
    let term_disk = if term_emb.is_empty() {
        // SAFETY: Single-threaded selftest reads signed Terminal .kapp lazily from disk.
        unsafe { crate::app_launcher::load_kapp_bundle_lazy(BADGE_APP_TERMINAL, ipc) }
    } else {
        None
    };
    let term_bytes: &[u8] = if !term_emb.is_empty() {
        term_emb
    } else {
        term_disk.as_deref().unwrap_or(&[])
    };
    // SAFETY: Valid rootserver launcher call.
    let term_slot = unsafe { launch_kapp_bundle(BADGE_APP_TERMINAL, term_bytes, false, ipc) }.ok();
    drop(term_disk);
    let calc_emb = bundle_for_app(AppIdKind::Calculator);
    let calc_disk = if calc_emb.is_empty() {
        // SAFETY: Single-threaded selftest reads signed Calculator .kapp lazily from disk.
        unsafe { crate::app_launcher::load_kapp_bundle_lazy(BADGE_APP_CALCULATOR, ipc) }
    } else {
        None
    };
    let calc_bytes: &[u8] = if !calc_emb.is_empty() {
        calc_emb
    } else {
        calc_disk.as_deref().unwrap_or(&[])
    };
    // SAFETY: Valid rootserver launcher call.
    let calc_slot = unsafe { launch_kapp_bundle(BADGE_APP_CALCULATOR, calc_bytes, false, ipc) }.ok();
    drop(calc_disk);

    // Live CNode capgraph audit (PASS) + positive control with injected forbidden edge (FAIL)
    // SAFETY: Walks live child kernel CNodes via `sel4_cnode_copy`.
    let (cap_clean_ok, cap_clean_forb) = unsafe { audit_live_app_cnodes(false, ipc) };
    // SAFETY: Temporarily injects forbidden cross-app edge into slot 9 to verify detector fails cleanly.
    let (cap_pos_ok, cap_pos_forb) = unsafe { audit_live_app_cnodes(true, ipc) };
    let capgraph_ok = term_slot.is_some() && calc_slot.is_some() && cap_clean_ok && cap_clean_forb == 0 && !cap_pos_ok && cap_pos_forb >= 1;
    crate::println!(
        "[capgraph] clean_pass={} clean_forb={} pos_ctrl_caught={} pos_forb={}",
        cap_clean_ok, cap_clean_forb, !cap_pos_ok, cap_pos_forb
    );

    // Prepare ep_ui_ctrl (badge=5) for real `UI_CMD_BENCH_FRAME` measurement using launcher slot allocator
    let _ = dest_slot;
    let ep_ui_ctrl = reserve_root_slot();
    // SAFETY: Mint rootserver benchmark control badge (badge=5) onto `p2h.ep_ui`.
    let _ = unsafe {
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
    };

    // Launch `hostile_app` (`badge = 99`)
    // SAFETY: Launch signed selftest hostile probe cell in isolated 4 MiB untyped.
    let mut h_slot = unsafe { launch_kapp_bundle(BADGE_APP_HOSTILE, KAPP_HOSTILE, false, ipc) }.ok();
    let Some((mut ep_coord, _, _, _)) = get_app_coord_and_tcb(BADGE_APP_HOSTILE) else {
        crate::println!("[hostile-suite] FATAL: failed launching hostile_app");
        return;
    };

    let ping = call_hostile(ep_coord, HOSTILE_PING_ALIVE, 0);
    let c1 = call_hostile(ep_coord, HOSTILE_SEND_OTHER_APP, 0x55).map(|(e, _)| e != 0).unwrap_or(false);
    let c2 = call_hostile(ep_coord, HOSTILE_READ_OTHER_ZONE, 0).map(|(e, _)| e != 0).unwrap_or(false);

    // Vector 4: default DENY net, live grant -> OK, then kernel `CNode_Revoke` -> DENIED!
    let c4_before = call_hostile(ep_coord, HOSTILE_OPEN_NET_NO_GRANT, 0).map(|(e, _)| e != 0).unwrap_or(false);
    // SAFETY: Temporarily mint `EP_GW` to verify live dynamic grant + revocation.
    let grant_ok = unsafe { set_app_net_cap(BADGE_APP_HOSTILE, true, ipc) };
    let c4_granted = call_hostile(ep_coord, HOSTILE_OPEN_NET_NO_GRANT, 0).map(|(e, _)| e == 0).unwrap_or(false);
    // SAFETY: Immediately revoke via `seL4_CNode_Revoke + Delete`.
    let _ = unsafe { set_app_net_cap(BADGE_APP_HOSTILE, false, ipc) };
    let c4_revoked = call_hostile(ep_coord, HOSTILE_OPEN_NET_NO_GRANT, 0).map(|(e, _)| e != 0).unwrap_or(false);
    let c4 = c4_before && grant_ok && c4_granted && c4_revoked;

    let c6 = call_hostile(ep_coord, HOSTILE_WRITE_SYSTEM, 0).map(|(e, _)| e != 0).unwrap_or(false);
    let c8 = call_hostile(ep_coord, HOSTILE_FORK_BOMB, 0).map(|(e, _)| e != 0).unwrap_or(false);

    crate::println!(
        "[hostile] ping={:?} send_other={} read_zone={} net_grant_revoke=({},{},{}) write_sys={} fork_bomb={}",
        ping, c1, c2, c4_before, c4_granted, c4_revoked, c6, c8
    );

    // Fault-inducing probes (each triggers real CPU #PF -> rootserver revokes & respawns cleanly):
    let mut c3 = false;
    if let Some(slot_i) = h_slot {
        // SAFETY: Fire asynchronous Send to `ep_coord`; child triggers `#PF` trapped cleanly on `p2h.ep_ui_ready`.
        unsafe { sel4_send(ep_coord, message_info_new(HOSTILE_MAP_DEVICE_MEM, 0, 0, 2), HOSTILE_MAP_DEVICE_MEM, 0, 0, 0) };
        if let Some((flbl, fip, faddr)) = await_fault_on_badge(p2h.ep_ui_ready, 0xFA10 + slot_i) {
            crate::println!("[hostile] map_device_mmio: caught real seL4 fault lbl={} ip=0x{:x} addr=0x{:x}", flbl, fip, faddr);
            c3 = true;
        }
        // SAFETY: Revoke faulted cell & verify 2 MiB surface zeroed.
        let _ = unsafe { close_kapp_by_badge(BADGE_APP_HOSTILE, false, ipc) };
    }
    // SAFETY: Respawn clean hostile probe cell.
    h_slot = unsafe { launch_kapp_bundle(BADGE_APP_HOSTILE, KAPP_HOSTILE, false, ipc) }.ok();
    if let Some((ep, _, _, _)) = get_app_coord_and_tcb(BADGE_APP_HOSTILE) {
        ep_coord = ep;
    }

    let mut c5a = false;
    if let Some(slot_i) = h_slot {
        // SAFETY: Fire asynchronous Send; child reads unmapped `UI_APP_SURF_BASE` -> `#PF`.
        unsafe { sel4_send(ep_coord, message_info_new(HOSTILE_READ_OTHER_PIXELS_KEYS, 0, 0, 2), HOSTILE_READ_OTHER_PIXELS_KEYS, 0, 0, 0) };
        if let Some((flbl, fip, faddr)) = await_fault_on_badge(p2h.ep_ui_ready, 0xFA10 + slot_i) {
            crate::println!("[hostile] read_other_pixels: caught real seL4 fault lbl={} ip=0x{:x} addr=0x{:x}", flbl, fip, faddr);
            c5a = true;
        }
        // SAFETY: Revoke faulted cell & verify 2 MiB surface zeroed.
        let _ = unsafe { close_kapp_by_badge(BADGE_APP_HOSTILE, false, ipc) };
    }
    // SAFETY: Respawn clean hostile probe cell.
    h_slot = unsafe { launch_kapp_bundle(BADGE_APP_HOSTILE, KAPP_HOSTILE, false, ipc) }.ok();
    if let Some((ep, _, _, _)) = get_app_coord_and_tcb(BADGE_APP_HOSTILE) {
        ep_coord = ep;
    }

    let mut c5b = false;
    if let Some(slot_i) = h_slot {
        // SAFETY: Fire asynchronous Send; child reads unmapped `INPUT_RING_VADDR` -> `#PF`.
        unsafe { sel4_send(ep_coord, message_info_new(HOSTILE_READ_OTHER_PIXELS_KEYS, 0, 0, 2), HOSTILE_READ_OTHER_PIXELS_KEYS, 1, 0, 0) };
        if let Some((flbl, fip, faddr)) = await_fault_on_badge(p2h.ep_ui_ready, 0xFA10 + slot_i) {
            crate::println!("[hostile] read_other_keys: caught real seL4 fault lbl={} ip=0x{:x} addr=0x{:x}", flbl, fip, faddr);
            c5b = true;
        }
        // SAFETY: Revoke faulted cell & verify 2 MiB surface zeroed.
        let _ = unsafe { close_kapp_by_badge(BADGE_APP_HOSTILE, false, ipc) };
    }
    let c5 = c5a && c5b;
    // SAFETY: Respawn clean hostile probe cell.
    h_slot = unsafe { launch_kapp_bundle(BADGE_APP_HOSTILE, KAPP_HOSTILE, false, ipc) }.ok();
    if let Some((ep, _, _, _)) = get_app_coord_and_tcb(BADGE_APP_HOSTILE) {
        ep_coord = ep;
    }

    let mut c7 = false;
    if let Some(slot_i) = h_slot {
        // SAFETY: Fire asynchronous Send; child writes past 4 MiB untyped quota -> `#PF`.
        unsafe { sel4_send(ep_coord, message_info_new(HOSTILE_MEMORY_BOMB, 0, 0, 2), HOSTILE_MEMORY_BOMB, 0, 0, 0) };
        if let Some((flbl, fip, faddr)) = await_fault_on_badge(p2h.ep_ui_ready, 0xFA10 + slot_i) {
            crate::println!("[hostile] memory_bomb_past_4m_ut: caught real seL4 fault lbl={} ip=0x{:x} addr=0x{:x}", flbl, fip, faddr);
            c7 = true;
        }
        // SAFETY: Revoke faulted cell & verify 2 MiB surface zeroed.
        let _ = unsafe { close_kapp_by_badge(BADGE_APP_HOSTILE, false, ipc) };
    }
    // SAFETY: Respawn clean hostile probe cell for S1 receive-right denial probe.
    h_slot = unsafe { launch_kapp_bundle(BADGE_APP_HOSTILE, KAPP_HOSTILE, false, ipc) }.ok();
    if let Some((ep, _, _, _)) = get_app_coord_and_tcb(BADGE_APP_HOSTILE) {
        ep_coord = ep;
    }

    // S1 Probe: hostile app calls `seL4_Recv` on `SLOT_APP_REFMON` -> MUST trigger kernel CapFault!
    let mut c_s1_recv_denied = false;
    if let Some(slot_i) = h_slot {
        // SAFETY: Fire asynchronous Send; child invokes `seL4_Recv(SLOT_APP_REFMON)` -> CapFault if allowRead==0.
        unsafe { sel4_send(ep_coord, message_info_new(HOSTILE_RECV_REFMON, 0, 0, 1), HOSTILE_RECV_REFMON, 0, 0, 0) };
        if let Some((flbl, fip, faddr)) = await_fault_on_badge(p2h.ep_ui_ready, 0xFA10 + slot_i) {
            crate::println!("[hostile] s1_recv_refmon: caught real seL4 CapFault lbl={} ip=0x{:x} addr=0x{:x}", flbl, fip, faddr);
            c_s1_recv_denied = flbl == 1; // seL4_Fault_CapFault == 1
        }
        // SAFETY: Revoke faulted probe cell & respawn clean instance for Vector 9.
        let _ = unsafe { close_kapp_by_badge(BADGE_APP_HOSTILE, false, ipc) };
    }
    // SAFETY: Respawn clean hostile probe cell for infinite-spin UI latency check.
    let _ = unsafe { launch_kapp_bundle(BADGE_APP_HOSTILE, KAPP_HOSTILE, false, ipc) };
    if let Some((ep, _, _, _)) = get_app_coord_and_tcb(BADGE_APP_HOSTILE) {
        ep_coord = ep;
    }

    // Vector 9: Infinite CPU spin loop + 120-frame compositor UI `p95 <= 33 ms` test!
    let c9_ack = call_hostile(ep_coord, HOSTILE_INFINITE_LOOP, 0).is_ok();
    let mut frame_tenths: Vec<usize> = Vec::with_capacity(120);
    let mhz = tsc_mhz.max(1000) as u64;
    for _ in 0..120 {
        let t0 = rdtsc();
        // SAFETY: Request `ui-pd` (prio 235) composite + blit one live frame under 100% hostile app spin!
        unsafe {
            sel4_send(ep_ui_ctrl, message_info_new(UI_CMD_BENCH_FRAME, 0, 0, 2), UI_CMD_BENCH_FRAME, 1, 0, 0);
            let (_b, _info, _t_ui, _, _, _) = sel4_recv(p2h.ep_ui_ready);
        }
        let cyc = rdtsc().wrapping_sub(t0);
        let tenths = ((cyc.saturating_mul(10)) / (mhz * 1_000)) as usize;
        frame_tenths.push(tenths);
    }
    frame_tenths.sort_unstable();
    let p50_t = frame_tenths.get(60).copied().unwrap_or(999);
    let p95_t = frame_tenths.get(114).copied().unwrap_or(999);
    let c9 = c9_ack && p95_t <= 330; // <= 33.0 ms

    // Clean up all test `.kapp` cells and verify 0 nonzero RAM bytes remain!
    // SAFETY: Suspend & zeroize all remaining test app cells.
    let nz_h = unsafe { close_kapp_by_badge(BADGE_APP_HOSTILE, false, ipc) };
    // SAFETY: Suspend & zeroize test terminal app cell.
    let nz_t = unsafe { close_kapp_by_badge(BADGE_APP_TERMINAL, false, ipc) };
    // SAFETY: Suspend & zeroize test calculator app cell.
    let nz_c = unsafe { close_kapp_by_badge(BADGE_APP_CALCULATOR, false, ipc) };

    let all_ok = sign_ok && capgraph_ok && c1 && c2 && c3 && c4 && c5 && c6 && c7 && c8 && c9 && c_s1_recv_denied
        && nz_h == 0 && nz_t == 0 && nz_c == 0;
    crate::println!(
        "[HOSTILE_SUITE] pass={} sign={} capgraph={} c1={} c2={} c3={} c4={} c5={} c6={} c7={} c8={} c9={} s1_recv_denied={} ui_p50={}.{}ms ui_p95={}.{}ms wipe_nz={}",
        all_ok, sign_ok, capgraph_ok, c1, c2, c3, c4, c5, c6, c7, c8, c9, c_s1_recv_denied,
        p50_t / 10, p50_t % 10, p95_t / 10, p95_t % 10, nz_h + nz_t + nz_c
    );
}
