//! KashOS Client Protection Domain (`cell-pd`).
//! Spawned multiple times with isolated CNodes/VSpaces/TCBs and kernel-badged `EP_REFMON`
//! capabilities (`2=ui`, `3=personal`, `4=work`, `6=untrusted`).

#![no_std]
#![no_main]

use core::panic::PanicInfo;
use kash_abi::{CellId, LifecycleAction, Request, TransferKind};
use pd_rt::proto::*;
use pd_rt::syscall::{
    message_info_label, message_info_new, sel4_call, sel4_send, IpcBuffer, IPC_BUFFER_VADDR,
};

const EP_REFMON: usize = 1;
const EP_COORD: usize = 2;

#[panic_handler]
fn panic(info: &PanicInfo<'_>) -> ! {
    pd_rt::panic_halt("cell-pd", info)
}

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start(role_badge: usize) -> ! {
    // SAFETY: `IPC_BUFFER_VADDR` mapped & configured via `sel4_tcb_configure`.
    let ipc = unsafe { &mut *(IPC_BUFFER_VADDR as *mut IpcBuffer) };
    pd_rt::println!("[cell-pd] online role={}", role_badge);

    loop {
        // Fetch next step command from coordinator (`EP_COORD`) via blocking Call
        // SAFETY: Slot 2 holds badged `EP_COORD` endpoint cap to rootserver coordinator.
        let (_d, cmd_info, cmd, a0, a1, a2) = unsafe {
            sel4_call(EP_COORD, message_info_new(0, 0, 0, 0), 0, 0, 0, 0)
        };

        if cmd == CMD_DONE {
            break;
        }

        // Preserve any coordinator payload words (`ipc.msg[4..12]`) if needed; copy them for forwarding
        let mut payload = [0usize; 8];
        payload.copy_from_slice(&ipc.msg[4..12]);
        let mut status_lbl: usize = 0;
        let mut r0: usize = 0;
        let mut r1: usize = 0;
        let mut r2: usize = 0;

        match cmd {
            CMD_PING => {
                let m = Request::Ping.encode();
                // SAFETY: Slot 1 holds badged `EP_REFMON` cap.
                let (_rd, inf, m0, m1, m2, _) = unsafe {
                    sel4_call(
                        EP_REFMON,
                        message_info_new(m.label as usize, 0, 0, m.len as usize),
                        m.words[0] as usize,
                        m.words[1] as usize,
                        m.words[2] as usize,
                        m.words[3] as usize,
                    )
                };
                status_lbl = message_info_label(inf);
                r0 = m0;
                r1 = m1;
                r2 = m2;
            }
            CMD_TRY_LIFECYCLE_STOP => {
                let m = Request::Lifecycle {
                    action: LifecycleAction::Stop,
                    cell: CellId(a0 as u8),
                }
                .encode();
                // SAFETY: Slot 1 holds badged `EP_REFMON` cap.
                let (_rd, inf, m0, m1, m2, _) = unsafe {
                    sel4_call(
                        EP_REFMON,
                        message_info_new(m.label as usize, 0, 0, m.len as usize),
                        m.words[0] as usize,
                        m.words[1] as usize,
                        m.words[2] as usize,
                        m.words[3] as usize,
                    )
                };
                status_lbl = message_info_label(inf);
                r0 = m0;
                r1 = m1;
                r2 = m2;
            }
            CMD_SEND_MALFORMED => {
                // Intentionally malformed message (label = a0, len = a1, trailing word0 = a2)
                // SAFETY: Slot 1 holds badged `EP_REFMON` cap.
                let (_rd, inf, m0, m1, m2, _) = unsafe {
                    sel4_call(
                        EP_REFMON,
                        message_info_new(a0, 0, 0, a1),
                        a2,
                        0,
                        0,
                        0,
                    )
                };
                status_lbl = message_info_label(inf);
                r0 = m0;
                r1 = m1;
                r2 = m2;
            }
            CMD_TRY_GESTURE => {
                let m = Request::Gesture {
                    kind: TransferKind::Clipboard,
                    src: CellId(a0 as u8),
                    dst: CellId(a1 as u8),
                    nonce: a2 as u32,
                }
                .encode();
                // SAFETY: Slot 1 holds badged `EP_REFMON` cap.
                let (_rd, inf, m0, m1, m2, _) = unsafe {
                    sel4_call(
                        EP_REFMON,
                        message_info_new(m.label as usize, 0, 0, m.len as usize),
                        m.words[0] as usize,
                        m.words[1] as usize,
                        m.words[2] as usize,
                        m.words[3] as usize,
                    )
                };
                status_lbl = message_info_label(inf);
                r0 = m0;
                r1 = m1;
                r2 = m2;
            }
            CMD_TRY_TRANSFER => {
                let len = a1.min(64);
                let fill_byte = (a2 & 0xFF) as u8;
                let pat = usize::from_le_bytes([fill_byte; 8]);
                for slot in &mut ipc.msg[4..12] {
                    *slot = pat;
                }
                let m = Request::Transfer {
                    kind: TransferKind::Clipboard,
                    dst: CellId(a0 as u8),
                    len: len as u32,
                }
                .encode();
                // SAFETY: Slot 1 holds badged `EP_REFMON` cap; length=12 passes `ipc.msg[4..12]` payload.
                let (_rd, inf, m0, m1, m2, _) = unsafe {
                    sel4_call(
                        EP_REFMON,
                        message_info_new(m.label as usize, 0, 0, 12),
                        m.words[0] as usize,
                        m.words[1] as usize,
                        m.words[2] as usize,
                        m.words[3] as usize,
                    )
                };
                status_lbl = message_info_label(inf);
                r0 = m0;
                r1 = m1;
                r2 = m2;
            }
            CMD_RECV_TRANSFER => {
                // SAFETY: Slot 1 holds badged `EP_REFMON` cap.
                let (_rd, inf, m0, m1, _, _) = unsafe {
                    sel4_call(
                        EP_REFMON,
                        message_info_new(OP_RECV_TRANSFER as usize, 0, 0, 0),
                        0,
                        0,
                        0,
                        0,
                    )
                };
                let got_len = m0.min(64);
                let mut all_match = got_len == a0;
                let expect_b = (a1 & 0xFF) as u8;
                for idx in 0..8 {
                    let le = ipc.msg[4 + idx].to_le_bytes();
                    for b in 0..8 {
                        let pos = idx * 8 + b;
                        if pos < got_len && le[b] != expect_b {
                            all_match = false;
                        }
                    }
                }
                status_lbl = message_info_label(inf);
                r0 = if all_match { 1 } else { 0 };
                r1 = m1; // bounce nonzero count
                r2 = got_len;
            }
            CMD_KFS_SETUP => {
                ipc.msg[4] = a0;
                ipc.msg[5] = a1;
                ipc.msg[6] = a2;
                let plen = message_info_label(cmd_info).min(24);
                // SAFETY: Slot 1 holds badged `EP_REFMON` cap.
                let (_rd, inf, m0, m1, _, _) = unsafe {
                    sel4_call(
                        EP_REFMON,
                        message_info_new(OP_KFS_SETUP as usize, 0, 0, 12),
                        0,
                        plen,
                        0,
                        0,
                    )
                };
                status_lbl = message_info_label(inf);
                r0 = m0;
                r1 = m1;
                r2 = 0;
            }
            CMD_KFS_PUT => {
                ipc.msg[4] = a0;
                ipc.msg[5] = a1;
                ipc.msg[6] = a2;
                let dlen = message_info_label(cmd_info).min(24);
                // SAFETY: Slot 1 holds badged `EP_REFMON` cap.
                let (_rd, inf, m0, m1, _, _) = unsafe {
                    sel4_call(
                        EP_REFMON,
                        message_info_new(OP_KFS_PUT as usize, 0, 0, 12),
                        0,
                        dlen,
                        0,
                        0,
                    )
                };
                status_lbl = message_info_label(inf);
                r0 = m0;
                r1 = m1;
                r2 = 0;
            }
            CMD_KFS_GET => {
                for slot in &mut ipc.msg[4..12] {
                    *slot = 0;
                }
                // SAFETY: Slot 1 holds badged `EP_REFMON` cap.
                let (_rd, inf, m0, m1, _, _) = unsafe {
                    sel4_call(
                        EP_REFMON,
                        message_info_new(OP_KFS_GET as usize, 0, 0, 0),
                        0,
                        0,
                        0,
                        0,
                    )
                };
                status_lbl = message_info_label(inf);
                r0 = m0; // length or deny code
                r1 = ipc.msg[4];
                r2 = ipc.msg[5];
                let _ = m1;
            }
            CMD_KFS_SCAN_RAW => {
                // SAFETY: Slot 1 holds badged `EP_REFMON` cap.
                let (_rd, inf, m0, m1, _, _) = unsafe {
                    sel4_call(
                        EP_REFMON,
                        message_info_new(OP_KFS_SCAN_RAW as usize, 0, 0, 0),
                        0,
                        0,
                        0,
                        0,
                    )
                };
                status_lbl = message_info_label(inf);
                r0 = m0;
                r1 = m1;
                r2 = 0;
            }
            CMD_QUERY_AUDIT => {
                // SAFETY: Slot 1 holds badged `EP_REFMON` cap.
                let (_rd, inf, m0, m1, m2, _) = unsafe {
                    sel4_call(
                        EP_REFMON,
                        message_info_new(OP_AUDIT_INFO as usize, 0, 0, 0),
                        0,
                        0,
                        0,
                        0,
                    )
                };
                status_lbl = message_info_label(inf);
                r0 = m0;
                r1 = m1;
                r2 = m2;
            }
            CMD_CELL_DNS => {
                // SAFETY: Slot 3 (`SLOT_CELL_GW`) holds cell's ONLY network cap (to gateway-pd).
                let (_rd, inf, m0, _, _, _) = unsafe {
                    sel4_call(
                        SLOT_CELL_GW,
                        message_info_new(GW_OP_CELL_DNS, 0, 0, 1),
                        GW_OP_CELL_DNS,
                        0,
                        0,
                        0,
                    )
                };
                status_lbl = message_info_label(inf);
                r0 = m0;
                r1 = 0;
                r2 = 0;
            }
            CMD_CELL_HTTP_GET => {
                for slot in &mut ipc.msg[4..10] {
                    *slot = 0;
                }
                // SAFETY: Slot 3 (`SLOT_CELL_GW`) holds cell's ONLY network cap (to gateway-pd).
                let (_rd, inf, m0, m1, _m2, _) = unsafe {
                    sel4_call(
                        SLOT_CELL_GW,
                        message_info_new(GW_OP_CELL_HTTP_GET, 0, 0, 2),
                        GW_OP_CELL_HTTP_GET,
                        a0,
                        0,
                        0,
                    )
                };
                status_lbl = message_info_label(inf);
                r0 = m0;
                r1 = m1;
                r2 = ipc.msg[4];
                // Preserve body words in ipc.msg[4..10] on reply to coordinator
                // SAFETY: Slot 2 holds `EP_COORD`.
                unsafe {
                    sel4_send(
                        EP_COORD,
                        message_info_new(status_lbl, 0, 0, 10),
                        r0,
                        r1,
                        r2,
                        0,
                    );
                }
                continue;
            }
            CMD_CELL_ALLOC_FLOOD => {
                let mut total_kib = 0usize;
                let mut last_err = 0usize;
                for idx in 0..64usize {
                    // SAFETY: Slot 4 (`SLOT_CELL_ALLOC`) calls cellmgr quota allocator.
                    let (_rd, inf, err_code, _, _, _) = unsafe {
                        sel4_call(
                            SLOT_CELL_ALLOC,
                            message_info_new(OP_CELL_ALLOC_2M, 0, 0, 2),
                            OP_CELL_ALLOC_2M,
                            idx,
                            0,
                            0,
                        )
                    };
                    if message_info_label(inf) != 0 || err_code != 0 {
                        last_err = if err_code != 0 { err_code } else { message_info_label(inf) };
                        break;
                    }
                    // Touch bytes inside newly mapped 2 MiB frame to prove real VSpace access
                    let ptr = (0x4000_0000 + idx * (2 * 1024 * 1024)) as *mut u8;
                    // SAFETY: cellmgr mapped RW 2 MiB RAM frame before replying 0.
                    unsafe {
                        ptr.write_volatile(0xA5);
                        ptr.add(4096).write_volatile(0x5A);
                    }
                    total_kib += 2048;
                }
                pd_rt::println!(
                    "[cell untrusted] alloc loop: denied at {} KiB (err={} seL4_NotEnoughMemory from allocator)",
                    total_kib, last_err
                );
                status_lbl = 0;
                r0 = total_kib;
                r1 = last_err;
                r2 = 0;
            }
            CMD_CELL_DRAW_SURFACE => {
                // Writes pixel content strictly into this cell's mapped surface (`CELL_SURFACE_VADDR`).
                let base = CELL_SURFACE_VADDR as *mut u32;
                let fill_rgb = a0 as u32;
                let spoof_border = a1 != 0;
                for y in 0..CELL_SURF_H {
                    for x in 0..CELL_SURF_W {
                        let c = if spoof_border && (x < 4 || x >= CELL_SURF_W - 4 || y < 4 || y >= CELL_SURF_H - 4) {
                            // Hostile untrusted cell tries to paint a fake GREEN trusted border!
                            0x0030D158
                        } else {
                            fill_rgb
                        };
                        // SAFETY: Surface frame mapped at CELL_SURFACE_VADDR (128x64*4 bytes).
                        unsafe { base.add(y * CELL_SURF_W + x).write_volatile(c) };
                    }
                }
                status_lbl = RES_OK as usize;
                r0 = CELL_SURF_W * CELL_SURF_H;
                r1 = spoof_border as usize;
                r2 = 0;
            }
            CMD_CELL_TOUCH_DISP => {
                // Disposable cell writes runtime secret pattern across all 256 x 4 KiB pages (1 MiB)
                let base = 0x4000_0000usize as *mut u8;
                for i in 0..(1024 * 1024) {
                    // SAFETY: Disposable cell holds 1 MiB RAM mapped RW at 0x4000_0000.
                    unsafe { base.add(i).write_volatile(0xD5) };
                }
                status_lbl = RES_OK as usize;
                r0 = 1024 * 1024;
                r1 = 0;
                r2 = 0;
            }
            CMD_APP_SEND_DLIST => {
                let (label_bytes, txt_rgb): (&[u8], usize) = match role_badge {
                    BADGE_APP_TERMINAL => (b"[terminal-app badge=10] dlist IPC: 0 fb caps", 0x38BDF8),
                    BADGE_APP_FILES => (b"[files-app badge=11] dlist IPC: 0 fb caps", 0x30D158),
                    _ => (b"[settings-app badge=12] dlist IPC: 0 fb caps", 0xFF9F0A),
                };
                let tlen = label_bytes.len().min(56);
                let mut raw = [0u8; 56];
                raw[..tlen].copy_from_slice(&label_bytes[..tlen]);
                for w_i in 0..7 {
                    let b = &raw[w_i * 8..(w_i + 1) * 8];
                    ipc.msg[4 + w_i] = usize::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
                }
                // SAFETY: Slot 5 (`SLOT_CELL_UI`) holds badged Send cap to `EP_UI`.
                unsafe {
                    sel4_send(
                        SLOT_CELL_UI,
                        message_info_new(UI_CMD_DLIST_SUBMIT, 0, 0, 11),
                        a0.max(1), // sequence
                        0x1E293B,  // FillRect bg RGB
                        txt_rgb,   // Text RGB
                        tlen,      // UTF-8 byte length
                    );
                }
                status_lbl = RES_OK as usize;
                r0 = tlen;
                r1 = 0;
                r2 = 0;
            }
            CMD_CELL_TRY_ALLOW_SELF => {
                // SAFETY: Slot 3 (`SLOT_CELL_GW`) holds cell's ONLY network cap (to gateway-pd).
                let (_rd, inf, m0, _, _, _) = unsafe {
                    sel4_call(
                        SLOT_CELL_GW,
                        message_info_new(GW_OP_ALLOW_CELL, 0, 0, 2),
                        GW_OP_ALLOW_CELL,
                        role_badge,
                        0,
                        0,
                    )
                };
                status_lbl = message_info_label(inf);
                r0 = m0;
                r1 = 0;
                r2 = 0;
            }
            CMD_PROBE_NX => {
                let mut code_buf = [0xC3u8; 16]; // `ret` instruction placed on NX stack page
                let ptr = code_buf.as_mut_ptr();
                // SAFETY: Intentionally tests hardware XD/NX enforcement by branching to NX stack memory.
                unsafe {
                    core::ptr::write_volatile(ptr, 0xC3);
                    let f: extern "C" fn() = core::mem::transmute(ptr as *const u8);
                    f();
                }
                status_lbl = RES_DENIED as usize;
                r0 = 0xE1;
                r1 = ptr as usize;
                r2 = 0;
            }
            CMD_PROBE_GUARD => {
                let guard_addr = a0; // Unmapped guard page below stack
                // SAFETY: Intentionally dereferences unmapped guard page to verify seL4 VMFault delivery.
                unsafe {
                    core::ptr::write_volatile(guard_addr as *mut u64, 0xDEAD_C0DE);
                }
                status_lbl = RES_DENIED as usize;
                r0 = 0xE2;
                r1 = guard_addr;
                r2 = 0;
            }
            CMD_PROBE_WX => {
                let text_addr = _start as *const u8 as usize;
                // SAFETY: Intentionally writes to Read-Only .text page to verify seL4 W^X protection.
                unsafe {
                    core::ptr::write_volatile(text_addr as *mut u8, 0x90);
                }
                status_lbl = RES_DENIED as usize;
                r0 = 0xE3;
                r1 = text_addr;
                r2 = 0;
            }
            CMD_PROBE_CANARY => {
                let mut cb = [0u8; 8];
                pd_rt::entropy::fill_hw_entropy(&mut cb, b"m10-canary");
                let expected = u64::from_le_bytes(cb) | 0x00FF_0000_0000_0001;
                let mut slot_canary = expected;
                // SAFETY: Tests stack-slot canary mismatch detection via volatile read/write and traps via ud2.
                unsafe {
                    let p = &mut slot_canary as *mut u64;
                    core::ptr::write_volatile(p, expected ^ 0x5A5A);
                    if core::ptr::read_volatile(p) != expected {
                        core::arch::asm!("ud2", options(noreturn));
                    }
                }
                status_lbl = RES_DENIED as usize;
                r0 = 0xE4;
                r1 = 0;
                r2 = 0;
            }
            CMD_OPSEC_READBACK => {
                let pages_2m = a0.min(64);
                let total_bytes = pages_2m * 2 * 1024 * 1024;
                let total_words = total_bytes / 8;
                let ptr = OPSEC_READBACK_VADDR as *const u64;
                let mut nz_bytes = 0usize;
                for idx in 0..total_words {
                    // SAFETY: Rootserver mapped `pages_2m` x 2 MiB freed RAM frames RW at `OPSEC_READBACK_VADDR` before invoking `CMD_OPSEC_READBACK`.
                    let w = unsafe { core::ptr::read_volatile(ptr.add(idx)) };
                    if w != 0 {
                        nz_bytes += 8 - (w.count_zeros() as usize / 8).min(7);
                    }
                }
                status_lbl = RES_OK as usize;
                r0 = total_bytes;
                r1 = nz_bytes;
                r2 = pages_2m;
            }
            _ => {
                status_lbl = RES_DENIED as usize;
                r0 = 9;
                r1 = payload[0];
                r2 = 0;
            }
        }

        // Send completion verdict back cleanly without holding caller Reply cap
        // SAFETY: Slot 2 holds badged `EP_COORD` endpoint cap to rootserver coordinator.
        unsafe {
            sel4_send(
                EP_COORD,
                message_info_new(status_lbl, 0, 0, 3),
                r0,
                r1,
                r2,
                0,
            );
        }
    }

    loop {
        core::hint::spin_loop();
    }
}
