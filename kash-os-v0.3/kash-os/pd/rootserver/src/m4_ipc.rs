//! KashOS Milestone M4 (Part C): Separate Policy, Reference Monitor, KashFS, and Cell PDs.
//!
//! Spawns real isolated seL4 Protection Domains talking solely over native seL4 IPC:
//! - `policy-pd`: owns `kash_policy::Engine` (`EP_POLICY`, accepts only `refmon-pd` badge 0xAA01)
//! - `kashfs-pd`: owns `kashfs::zone::Kash` + Argon2id + XChaCha20-Poly1305 (`EP_KASHFS`, badge 0xAA02)
//! - `refmon-pd`: mediates `kash-abi`, inspects kernel badges, manages bounce buffer & audit chain (`EP_REFMON`)
//! - `personal-cell` (badge=3), `work-cell` (badge=4), `untrusted-cell` (badge=6), `ui-control` (badge=2)

use crate::bootinfo::{BootInfo, IpcBuffer};
use crate::elf_spawn::{
    spawn_elf_domain, ExtraCapGrant, SharedFrameGrant, SpawnConfig, CHILD_PASS_VADDR,
    CHILD_SHARED_VADDR, RIGHTS_ALL, RIGHTS_CALL_CLIENT, RIGHTS_READ_RECV, RIGHTS_RW, RIGHTS_WRITE_SEND,
};
use crate::supervisor::P2SharedHandles;
use crate::syscall::{
    message_info_label, message_info_new, sel4_cnode_revoke, sel4_recv, sel4_reply, sel4_tcb_suspend,
    sel4_untyped_retype, CAP_INIT_THREAD_CNODE, OBJ_ENDPOINT,
};
use pd_rt::proto::*;

pub static POLICY_PD_ELF: &[u8] =
    include_bytes!("../../target/x86_64-unknown-none/release/policy_pd.stripped");
pub static KASHFS_PD_ELF: &[u8] =
    include_bytes!("../../target/x86_64-unknown-none/release/kashfs_pd.stripped");
pub static REFMON_PD_ELF: &[u8] =
    include_bytes!("../../target/x86_64-unknown-none/release/refmon_pd.stripped");
pub static CELL_PD_ELF: &[u8] =
    include_bytes!("../../target/x86_64-unknown-none/release/cell_pd.stripped");

// SAFETY: Caller must provide valid root/child CNode, VSpace, untyped caps, and mapped IpcBuffer for `alloc_ep`.
#[inline]
unsafe fn alloc_ep(_untyped_cap: usize, dest_slot: &mut usize, ipc: &mut IpcBuffer) -> Result<usize, usize> {
    let ep = *dest_slot;
    *dest_slot += 1;
    crate::meminfo::alloc_endpoint(ep, ipc)?;
    Ok(ep)
}

// SAFETY: Caller must guarantee single-threaded PD state and valid mapped capability/IPC slots for `step_cell`.
unsafe fn step_cell(
    coord_ep: usize,
    expected_badge: usize,
    info_label: usize,
    cmd: usize,
    a0: usize,
    a1: usize,
    a2: usize,
) -> (usize, usize, usize, usize) {
    let (badge, _ini, _, _, _, _) = sel4_recv(coord_ep);
    if badge != expected_badge {
        println!(
            "[m4-ipc] WARNING unexpected coordinator badge={} expected={}",
            badge, expected_badge
        );
    }
    sel4_reply(message_info_new(info_label, 0, 0, 4), cmd, a0, a1, a2);
    let (b2, res_info, r0, r1, r2, _) = sel4_recv(coord_ep);
    let _ = b2;
    (message_info_label(res_info), r0, r1, r2)
}

// SAFETY: Single-threaded root/PD orchestrator invokes kernel capabilities and mapped shared frames for `run_milestone_m4`.
#[cfg(feature = "selftest")]
static mut KASHFS_TCB: usize = 0;
#[cfg(feature = "selftest")]
static mut REFMON_TCB: usize = 0;

/// Returns the live `kashfs-pd` TCB CPtr recorded during M4 spawn (selftest-only).
#[cfg(feature = "selftest")]
pub fn get_kashfs_tcb() -> usize {
    // SAFETY: Single-threaded rootserver init writes `KASHFS_TCB` once before event loop.
    unsafe { core::ptr::read_volatile(core::ptr::addr_of!(KASHFS_TCB)) }
}

/// Returns the live `refmon-pd` TCB CPtr recorded during M4 spawn (selftest-only).
#[cfg(feature = "selftest")]
pub fn get_refmon_tcb() -> usize {
    // SAFETY: Single-threaded rootserver init writes `REFMON_TCB` once before event loop.
    unsafe { core::ptr::read_volatile(core::ptr::addr_of!(REFMON_TCB)) }
}

pub unsafe fn run_milestone_m4(
    bi: &BootInfo,
    untyped_cap: usize,
    p2h: &P2SharedHandles,
    ram_mib: usize,
    tsc_mhz: usize,
    dest_slot: &mut usize,
    ipc: &mut IpcBuffer,
) {
    println!("\n-----------------------------------------------------------------");
    println!("  KashOS Milestone M4: Multi-Domain Policy, RefMon & KashFS IPC");
    println!("-----------------------------------------------------------------");

    let Ok(fault_ep) = alloc_ep(untyped_cap, dest_slot, ipc) else {
        println!("[m4-ipc] endpoint alloc failed");
        return;
    };
    let Ok(ep_policy) = alloc_ep(untyped_cap, dest_slot, ipc) else { return; };
    let ep_kashfs = p2h.ep_kashfs;
    let ep_refmon = p2h.ep_refmon;
    let Ok(ep_coord_personal) = alloc_ep(untyped_cap, dest_slot, ipc) else { return; };
    let Ok(ep_coord_work) = alloc_ep(untyped_cap, dest_slot, ipc) else { return; };
    let Ok(ep_coord_untrusted) = alloc_ep(untyped_cap, dest_slot, ipc) else { return; };
    let Ok(ep_coord_ui) = alloc_ep(untyped_cap, dest_slot, ipc) else { return; };

    let policy_caps = [ExtraCapGrant {
        child_slot: 1,
        src_cap: ep_policy,
        rights: RIGHTS_READ_RECV,
        badge: 0,
    }];
    let kashfs_caps = [
        ExtraCapGrant {
            child_slot: 1,
            src_cap: ep_kashfs,
            rights: RIGHTS_READ_RECV,
            badge: 0,
        },
        ExtraCapGrant {
            child_slot: 2,
            src_cap: p2h.ep_block,
            rights: RIGHTS_CALL_CLIENT,
            badge: BADGE_STORAGE_KASHFS,
        },
        ExtraCapGrant {
            child_slot: 3,
            src_cap: p2h.ep_ui,
            rights: RIGHTS_WRITE_SEND,
            badge: BADGE_KASHFS_TO_UI,
        },
    ];
    let kashfs_shm = [
        SharedFrameGrant {
            root_frame_cap: p2h.shm_blk,
            vaddr: CHILD_SHARED_VADDR,
            rights: RIGHTS_RW,
            child_slot: 20,
        },
        SharedFrameGrant {
            root_frame_cap: p2h.shm_pass,
            vaddr: CHILD_PASS_VADDR,
            rights: RIGHTS_RW,
            child_slot: 21,
        },
    ];
    let refmon_caps = [
        ExtraCapGrant { child_slot: 1, src_cap: ep_refmon, rights: RIGHTS_READ_RECV, badge: 0 },
        ExtraCapGrant { child_slot: 2, src_cap: ep_policy, rights: RIGHTS_CALL_CLIENT, badge: BADGE_REFMON_TO_POLICY },
        ExtraCapGrant { child_slot: 3, src_cap: ep_kashfs, rights: RIGHTS_CALL_CLIENT, badge: BADGE_REFMON_TO_KASHFS },
    ];

    let _pol_pd = match spawn_elf_domain(
        bi,
        &SpawnConfig {
            name: "policy-pd",
            elf_bytes: POLICY_PD_ELF,
            fault_ep,
            fault_badge: 0xF1,
            caps: &policy_caps,
            priority: 250,
            ..Default::default()
        },
        untyped_cap,
        dest_slot,
        ipc,
    ) {
        Ok(d) => d,
        Err(e) => {
            println!("[m4-ipc] failed spawning policy-pd err={}", e);
            println!("[MILESTONE M4] Services reference monitor and verified isolation: FAIL");
            return;
        }
    };

    let (kdf_heap_2m, kdf_heap_4k) = match crate::meminfo::get_profile() {
        crate::meminfo::RamProfile::Minimal => (8usize, 64usize), // 16 MiB + 256 KiB = 16.25 MiB for 16 MiB Argon2id
        crate::meminfo::RamProfile::Standard => (18usize, 0usize), // 36 MiB for 32 MiB Argon2id
        crate::meminfo::RamProfile::Full => (36usize, 0usize), // 72 MiB for 64 MiB Argon2id
    };
    let kfs_boot_word = pack_boot_info_word(ram_mib, tsc_mhz, ram_mib < 440, false, false);
    let kfs_heap_bytes = kdf_heap_2m * 2 * 1024 * 1024 + kdf_heap_4k * 4096;

    let Ok(_kfs_pd) = spawn_elf_domain(
        bi,
        &SpawnConfig {
            name: "kashfs-pd",
            elf_bytes: KASHFS_PD_ELF,
            fault_ep,
            fault_badge: 0xF2,
            caps: &kashfs_caps,
            shared_frames: &kashfs_shm,
            heap_2m_pages: kdf_heap_2m,
            heap_4k_pages: kdf_heap_4k,
            priority: 250,
            arg_rdi: kfs_boot_word,
            arg_rsi: kfs_heap_bytes,
            ..Default::default()
        },
        untyped_cap,
        dest_slot,
        ipc,
    ) else {
        println!("[m4-ipc] failed spawning kashfs-pd");
        println!("[MILESTONE M4] Services reference monitor and verified isolation: FAIL");
        return;
    };
    // S3: Bind non-dropping lock/wipe notification directly to kashfs-pd's TCB.
    // SAFETY: `p2h.ntfn_kfs_lock` is a valid root-owned Notification cap with Read rights.
    if let Err(e) = crate::syscall::sel4_tcb_bind_notification(_kfs_pd.tcb, p2h.ntfn_kfs_lock, ipc) {
        println!("[m4-ipc] WARN: TCB_BindNotification for kashfs-pd failed err={}", e);
    } else {
        println!("[m4-ipc] bound non-dropping lock/wipe notification #{} to kashfs-pd tcb=#{}", p2h.ntfn_kfs_lock, _kfs_pd.tcb);
    }
    #[cfg(feature = "selftest")]
    // SAFETY: Single-threaded rootserver init records `kashfs-pd` TCB handle.
    unsafe {
        core::ptr::write_volatile(core::ptr::addr_of_mut!(KASHFS_TCB), _kfs_pd.tcb);
    }

    let Ok(_ref_pd) = spawn_elf_domain(
        bi,
        &SpawnConfig {
            name: "refmon-pd",
            elf_bytes: REFMON_PD_ELF,
            fault_ep,
            fault_badge: 0xF3,
            caps: &refmon_caps,
            priority: 250,
            ..Default::default()
        },
        untyped_cap,
        dest_slot,
        ipc,
    ) else {
        println!("[m4-ipc] failed spawning refmon-pd");
        println!("[MILESTONE M4] Services reference monitor and verified isolation: FAIL");
        return;
    };
    #[cfg(feature = "selftest")]
    // SAFETY: Single-threaded rootserver init records `refmon-pd` TCB handle.
    unsafe {
        core::ptr::write_volatile(core::ptr::addr_of_mut!(REFMON_TCB), _ref_pd.tcb);
    }

    #[cfg(feature = "selftest")]
    {
    let slot_start_clients = *dest_slot;
    let scratch_ut = crate::meminfo::get_scratch_ut();

    let spawn_cell = |name: &'static str,
                      badge: usize,
                      coord_ep: usize,
                      dest_slot: &mut usize,
                      ipc: &mut IpcBuffer| {
        let caps = [
            ExtraCapGrant { child_slot: 1, src_cap: ep_refmon, rights: RIGHTS_CALL_CLIENT, badge },
            ExtraCapGrant { child_slot: 2, src_cap: coord_ep, rights: RIGHTS_ALL, badge },
        ];
        spawn_elf_domain(
            bi,
            &SpawnConfig {
                name,
                elf_bytes: CELL_PD_ELF,
                fault_ep,
                fault_badge: 0x100 + badge,
                caps: &caps,
                priority: 250,
                arg_rdi: badge,
                ..Default::default()
            },
            scratch_ut,
            dest_slot,
            ipc,
        )
    };

    let Ok(c_personal) = spawn_cell("personal-cell", CELL_ID_PERSONAL as usize, ep_coord_personal, dest_slot, ipc) else { return; };
    let Ok(c_work) = spawn_cell("work-cell", CELL_ID_WORK as usize, ep_coord_work, dest_slot, ipc) else { return; };
    let Ok(c_untrusted) = spawn_cell("untrusted-cell", CELL_ID_UNTRUSTED as usize, ep_coord_untrusted, dest_slot, ipc) else { return; };
    let Ok(c_ui) = spawn_cell("ui-control", CELL_ID_UI as usize, ep_coord_ui, dest_slot, ipc) else { return; };

    // 1. Personal cell Ping -> ALLOWED
    let (lbl1, _, _, _) = step_cell(ep_coord_personal, CELL_ID_PERSONAL as usize, 0, CMD_PING, 0, 0, 0);
    let ok1 = lbl1 == RES_OK as usize;
    println!("[refmon-ipc] personal-cell (badge=3) ping -> {}", if ok1 { "ALLOWED" } else { "FAILED" });

    // 2. Untrusted cell Lifecycle Stop(Personal) -> DENIED (NotPermitted = 1)
    let (lbl2, deny2, _, _) = step_cell(
        ep_coord_untrusted,
        CELL_ID_UNTRUSTED as usize,
        0,
        CMD_TRY_LIFECYCLE_STOP,
        CELL_ID_PERSONAL as usize,
        0,
        0,
    );
    let ok2 = lbl2 == RES_DENIED as usize && deny2 == 1;
    println!(
        "[refmon-ipc] untrusted-cell (badge=6) lifecycle stop -> DENIED (label={}, code={})",
        lbl2, deny2
    );

    // 3. Work cell forging TrustedUI Gesture -> DENIED (WrongChannel = 7)
    let (lbl3, deny3, _, _) = step_cell(
        ep_coord_work,
        CELL_ID_WORK as usize,
        0,
        CMD_TRY_GESTURE,
        CELL_ID_PERSONAL as usize,
        CELL_ID_WORK as usize,
        0x1111,
    );
    let ok3 = lbl3 == RES_DENIED as usize && deny3 == 7;
    println!(
        "[refmon-ipc] work-cell (badge=4) forged UI Gesture -> DENIED (label={}, code={})",
        lbl3, deny3
    );

    // 4. Malformed canonical framing (unknown label 0xFFFF & Ping with non-zero word)
    let (lbl4a, deny4a, _, _) = step_cell(ep_coord_untrusted, CELL_ID_UNTRUSTED as usize, 0, CMD_SEND_MALFORMED, 0xFFFF, 0, 0);
    let (lbl4b, deny4b, _, _) = step_cell(ep_coord_untrusted, CELL_ID_UNTRUSTED as usize, 0, CMD_SEND_MALFORMED, OP_PING as usize, 1, 0xDEAD);
    let ok4 = lbl4a == RES_DENIED as usize && deny4a == 9 && lbl4b == RES_DENIED as usize && deny4b == 9;
    println!(
        "[refmon-ipc] malformed frames (0xFFFF & dirty-ping) -> REJECTED (codes={}, {})",
        deny4a, deny4b
    );

    // 5. Transfer without UI gesture -> DENIED (NoUserGesture = 3)
    let (lbl5, deny5, _, _) = step_cell(
        ep_coord_personal,
        CELL_ID_PERSONAL as usize,
        0,
        CMD_TRY_TRANSFER,
        CELL_ID_WORK as usize,
        64,
        0x42,
    );
    let ok5 = lbl5 == RES_DENIED as usize && deny5 == 3;
    println!(
        "[refmon-ipc] personal->work transfer without UI gesture -> DENIED (code={})",
        deny5
    );

    // 6. UI-control registers Gesture -> ALLOWED, then personal->work transfer -> ALLOWED + work verifies 0x42 + bounce cleared
    let (lbl6a, _, _, _) = step_cell(
        ep_coord_ui,
        CELL_ID_UI as usize,
        0,
        CMD_TRY_GESTURE,
        CELL_ID_PERSONAL as usize,
        CELL_ID_WORK as usize,
        0x4242,
    );
    let (lbl6b, _, _, _) = step_cell(
        ep_coord_personal,
        CELL_ID_PERSONAL as usize,
        0,
        CMD_TRY_TRANSFER,
        CELL_ID_WORK as usize,
        64,
        0x42,
    );
    let (lbl6c, match6c, bounce_nz, got_len) = step_cell(
        ep_coord_work,
        CELL_ID_WORK as usize,
        0,
        CMD_RECV_TRANSFER,
        64,
        0x42,
        0,
    );
    let ok6 = lbl6a == RES_OK as usize && lbl6b == RES_OK as usize && lbl6c == RES_OK as usize && match6c == 1 && bounce_nz == 0 && got_len == 64;
    println!(
        "[refmon-ipc] gesture+transfer personal->work ({} B match={}, bounce_nonzero={})",
        got_len, match6c, bounce_nz
    );

    // 7. KashFS-PD zoned encryption over IPC: derive runtime key words from HW entropy (zero static password)
    let mut kfs_pass_raw = [0u8; 24];
    pd_rt::entropy::fill_hw_entropy(&mut kfs_pass_raw, b"m4-kfs-session");
    for b in &mut kfs_pass_raw {
        *b = b'a' + (*b % 26);
    }
    let pw0 = usize::from_le_bytes(kfs_pass_raw[0..8].try_into().unwrap_or([0; 8]));
    let pw1 = usize::from_le_bytes(kfs_pass_raw[8..16].try_into().unwrap_or([0; 8]));
    let pw2 = usize::from_le_bytes(kfs_pass_raw[16..24].try_into().unwrap_or([0; 8]));

    let (lbl7a, _, _, _) = step_cell(ep_coord_ui, CELL_ID_UI as usize, 24, CMD_KFS_SETUP, pw0, pw1, pw2);
    let sec0 = usize::from_le_bytes(*b"KashOS-M");
    let sec1 = usize::from_le_bytes(*b"4-Secret");
    let sec2 = usize::from_le_bytes(*b"-IPC-Val");
    let (lbl7b, _, _, _) = step_cell(ep_coord_personal, CELL_ID_PERSONAL as usize, 24, CMD_KFS_PUT, sec0, sec1, sec2);
    let (lbl7c, deny7c, _, _) = step_cell(ep_coord_work, CELL_ID_WORK as usize, 0, CMD_KFS_GET, 0, 0, 0);
    let (lbl7d, dec_len, dec0, dec1) = step_cell(ep_coord_personal, CELL_ID_PERSONAL as usize, 0, CMD_KFS_GET, 0, 0, 0);
    let (lbl7e, hits, _, _) = step_cell(ep_coord_ui, CELL_ID_UI as usize, 0, CMD_KFS_SCAN_RAW, 0, 0, 0);

    let ok7 = lbl7a == RES_OK as usize
        && lbl7b == RES_OK as usize
        && lbl7c == RES_DENIED as usize && deny7c == 1
        && lbl7d == RES_OK as usize && dec_len == 24 && dec0 == sec0 && dec1 == sec1
        && lbl7e == RES_OK as usize && hits == 0;
    println!(
        "[kashfs-ipc] setup={} put={} work_get_denied=(lbl={},code={}) personal_read=(len={},match={}) raw_plaintext_hits={}",
        lbl7a, lbl7b, lbl7c, deny7c, dec_len, dec0 == sec0 && dec1 == sec1, hits
    );

    // 8. Query Audit Hash Chain
    let (lbl8, audit_seq, audit_head_lo, _) = step_cell(ep_coord_ui, CELL_ID_UI as usize, 0, CMD_QUERY_AUDIT, 0, 0, 0);
    let ok8 = lbl8 == RES_OK as usize && audit_seq >= 10 && audit_head_lo != 0;
    println!(
        "[audit-ipc] refmon-pd SHA-256 chain (events={}, head=0x{:016x}...)",
        audit_seq, audit_head_lo
    );

    // Cleanly stop client and service PDs
    for &(ep, b) in &[
        (ep_coord_personal, CELL_ID_PERSONAL as usize),
        (ep_coord_work, CELL_ID_WORK as usize),
        (ep_coord_untrusted, CELL_ID_UNTRUSTED as usize),
        (ep_coord_ui, CELL_ID_UI as usize),
    ] {
        let (bd, _, _, _, _, _) = sel4_recv(ep);
        let _ = bd == b;
        sel4_reply(message_info_new(0, 0, 0, 4), CMD_DONE, 0, 0, 0);
    }

    // Reclaim ephemeral test clients (c_personal, c_work, c_untrusted, c_ui) and restore untyped memory.
    // Real cell domains are managed in M8/P3. Keep `pol_pd`, `ref_pd`, and `kfs_pd` running.
    for dom in [&c_personal, &c_work, &c_untrusted, &c_ui] {
        let _ = sel4_tcb_suspend(dom.tcb);
        let _ = sel4_cnode_revoke(CAP_INIT_THREAD_CNODE, dom.cnode, 64);
    }
    for s in (slot_start_clients..*dest_slot).rev() {
        // SAFETY: Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots.
        let _ = unsafe { crate::syscall::sel4_cnode_delete(CAP_INIT_THREAD_CNODE, s, 64) };
    }
    *dest_slot = slot_start_clients;
    // SAFETY: Rootserver orchestration invoking initialized BootInfo, Untyped pool, and child PD capability helpers.
    unsafe {
        crate::meminfo::revoke_scratch_ut();
    }

    if ok1 && ok2 && ok3 && ok4 && ok5 && ok6 && ok7 && ok8 {
        println!("[MILESTONE M4] Services reference monitor and verified isolation: SUCCESS");
    } else {
        println!(
            "[MILESTONE M4] FAILED checks: ok1={} ok2={} ok3={} ok4={} ok5={} ok6={} ok7={} ok8={}",
            ok1, ok2, ok3, ok4, ok5, ok6, ok7, ok8
        );
        println!("[MILESTONE M4] Services reference monitor and verified isolation: FAIL");
    }
    }
}
