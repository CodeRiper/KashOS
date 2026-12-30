//! KashOS Isolated Reference Monitor Protection Domain (`refmon-pd`).
//! Mediates all IPC from client cells, validates `kash-abi` canonical framing,
//! reads caller identity strictly from seL4 kernel badges, consults `policy-pd`,
//! delegates encrypted file operations to `kashfs-pd`, and scrubs bounce buffers.

#![no_std]
#![no_main]

use core::panic::PanicInfo;
use kash_abi::{DenyCode, Message, Request, Response};
use pd_rt::entropy::Sha256;
use pd_rt::println;
use pd_rt::proto::*;
use pd_rt::syscall::{
    message_info_label, message_info_length, message_info_new, sel4_call, sel4_recv,
    sel4_reply_recv, IpcBuffer, IPC_BUFFER_VADDR,
};

const EP_REFMON: usize = 1;
const EP_POLICY: usize = 2;
const EP_KASHFS: usize = 3;

static mut BOUNCE_BUFFER: [u8; 4096] = [0u8; 4096];

#[global_allocator]
static ALLOC: pd_rt::heap::FreeListAllocator = pd_rt::heap::FreeListAllocator::new();

#[panic_handler]
fn panic(info: &PanicInfo<'_>) -> ! {
    pd_rt::panic_halt("refmon-pd", info)
}

struct AuditChain {
    head: [u8; 32],
    sequence: u64,
}

impl AuditChain {
    const fn new() -> Self {
        Self {
            head: [0u8; 32],
            sequence: 0,
        }
    }

    fn append(&mut self, badge: usize, label: u32, verdict: usize) {
        let mut h = Sha256::new();
        h.update(&self.head);
        h.update(&self.sequence.to_le_bytes());
        h.update(&(badge as u64).to_le_bytes());
        h.update(&label.to_le_bytes());
        h.update(&(verdict as u64).to_le_bytes());
        self.head = h.finalize();
        self.sequence += 1;
    }
}

#[inline]
fn encode_denied(code: DenyCode) -> (usize, usize, usize, usize, usize) {
    let m: Message = Response::Denied(code).encode();
    (
        message_info_new(m.label as usize, 0, 0, m.len as usize),
        m.words[0] as usize,
        m.words[1] as usize,
        m.words[2] as usize,
        m.words[3] as usize,
    )
}

#[inline]
fn map_badge_to_actor(badge: usize) -> Option<usize> {
    match badge as u8 {
        CELL_ID_UI => Some(ACTOR_TRUSTED_UI),
        CELL_ID_PERSONAL | CELL_ID_WORK | CELL_ID_UNTRUSTED => Some(badge),
        _ if (10..=19).contains(&badge) || badge == BADGE_APP_HOSTILE => Some(badge),
        _ => None,
    }
}

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start() -> ! {
    // SAFETY: `IPC_BUFFER_VADDR` mapped RW and configured via `sel4_tcb_configure`.
    let ipc = unsafe { &mut *(IPC_BUFFER_VADDR as *mut IpcBuffer) };

    // Initialize cell states in policy-pd (`Personal`, `Work`, `Untrusted` -> Running)
    ipc.msg[4] = ACTOR_TRUSTED_UI;
    ipc.msg[5] = 100;
    // SAFETY: Slot 2 holds badged Call cap to `policy-pd`.
    let (_d, p_info, p_mr0, _, _, _) = unsafe {
        sel4_call(
            EP_POLICY,
            message_info_new(OP_POLICY_BOOT_CELLS as usize, 0, 0, 0),
            0,
            0,
            0,
            0,
        )
    };
    println!(
        "[refmon-pd] online (policy-pd boot ack label={} mr0={})",
        message_info_label(p_info),
        p_mr0
    );

    let mut audit = AuditChain::new();
    let mut now_ms: usize = 200;
    let mut work_mailbox = [0u8; 64];
    let mut work_mailbox_len: usize = 0;
    let mut work_mailbox_dst: u8 = CELL_ID_WORK;
    let mut last_bounce_nonzero: usize = usize::MAX;

    // SAFETY: Slot 1 holds Receive cap for `EP_REFMON`.
    let (mut badge, mut info, mut mr0, mut mr1, mut mr2, mut mr3) = unsafe { sel4_recv(EP_REFMON) };

    loop {
        now_ms += 10;
        let label = message_info_label(info) as u32;
        let msg_len = message_info_length(info) as u8;

        let (r_info, r_mr0, r_mr1, r_mr2, r_mr3) = match map_badge_to_actor(badge) {
            None => {
                println!("[refmon-pd] DENIED unknown kernel badge={}", badge);
                audit.append(badge, label, DenyCode::WrongChannel as usize);
                encode_denied(DenyCode::WrongChannel)
            }
            Some(actor) => match label {
                OP_PING | OP_STATUS | OP_LIFECYCLE | OP_TRANSFER | OP_GESTURE => {
                    let abi_len = if label == OP_TRANSFER { 3 } else { msg_len };
                    // Mask un-transmitted register slots (`i >= msg_len`): seL4 leaves prior
                    // registers untouched when `msg_len == 0` (e.g., OP_PING after OP_AUDIT_INFO).
                    let words = if label == OP_TRANSFER {
                        [mr0 as u64, mr1 as u64, mr2 as u64, 0]
                    } else {
                        [
                            if msg_len > 0 { mr0 as u64 } else { 0 },
                            if msg_len > 1 { mr1 as u64 } else { 0 },
                            if msg_len > 2 { mr2 as u64 } else { 0 },
                            if msg_len > 3 { mr3 as u64 } else { 0 },
                        ]
                    };
                    let abi_msg = Message {
                        label,
                        len: abi_len,
                        words,
                    };
                    if let Err(_) = Request::decode(&abi_msg) {
                        println!("[refmon-pd] REJECTED non-canonical frame label=0x{:x} from badge={}", label, badge);
                        audit.append(badge, label, DenyCode::Malformed as usize);
                        encode_denied(DenyCode::Malformed)
                    } else if label == OP_GESTURE && actor != ACTOR_TRUSTED_UI {
                        println!("[refmon-pd] REJECTED forged UI Gesture from non-UI cell badge={}", badge);
                        audit.append(badge, label, DenyCode::WrongChannel as usize);
                        encode_denied(DenyCode::WrongChannel)
                    } else {
                        // Save caller's transfer payload bytes before calling policy-pd
                        let mut tx_bytes = [0usize; 8];
                        if label == OP_TRANSFER {
                            tx_bytes.copy_from_slice(&ipc.msg[4..12]);
                        }
                        ipc.msg[4] = actor;
                        ipc.msg[5] = now_ms;
                        ipc.msg[6] = abi_len as usize;
                        // SAFETY: Call `policy-pd` with kernel-verified `actor` and length=7 so msg[4..7] transfer cleanly.
                        let (_pd, pol_info, pm0, pm1, pm2, pm3) = unsafe {
                            sel4_call(
                                EP_POLICY,
                                message_info_new(label as usize, 0, 0, 7),
                                words[0] as usize,
                                words[1] as usize,
                                words[2] as usize,
                                words[3] as usize,
                            )
                        };
                        let pol_lbl = message_info_label(pol_info);
                        audit.append(badge, label, if pol_lbl == RES_DENIED as usize { pm0 } else { 0 });

                        if label == OP_TRANSFER && pol_lbl == RES_OK as usize {
                            work_mailbox_dst = mr1 as u8;
                            let xfer_len = (mr2).min(64);
                            let bounce_ptr = core::ptr::addr_of_mut!(BOUNCE_BUFFER) as *mut u8;
                            // Stage payload into refmon bounce buffer
                            for idx in 0..8 {
                                let le = tx_bytes[idx].to_le_bytes();
                                for b in 0..8 {
                                    let pos = idx * 8 + b;
                                    if pos < xfer_len {
                                        // SAFETY: `pos < 64 <= 4096` in dedicated `BOUNCE_BUFFER`.
                                        unsafe {
                                            bounce_ptr.add(pos).write(le[b]);
                                        }
                                        work_mailbox[pos] = le[b];
                                    }
                                }
                            }
                            work_mailbox_len = xfer_len;
                            // Scrub bounce buffer and verify readback zero!
                            // SAFETY: `BOUNCE_BUFFER` is 4096 owned writable bytes.
                            last_bounce_nonzero = unsafe { pd_rt::zeroize_and_verify(bounce_ptr, 4096) };
                            println!(
                                "[refmon-pd] transfer staged -> work_mailbox ({} B), bounce scrubbed (nonzero={})",
                                work_mailbox_len, last_bounce_nonzero
                            );
                        }
                        (pol_info, pm0, pm1, pm2, pm3)
                    }
                }
                OP_RECV_TRANSFER => {
                    if badge as u8 != work_mailbox_dst {
                        audit.append(badge, label, DenyCode::WrongChannel as usize);
                        encode_denied(DenyCode::WrongChannel)
                    } else {
                        for idx in 0..8 {
                            let mut w = [0u8; 8];
                            for b in 0..8 {
                                let pos = idx * 8 + b;
                                if pos < work_mailbox_len {
                                    w[b] = work_mailbox[pos];
                                }
                            }
                            ipc.msg[4 + idx] = usize::from_le_bytes(w);
                        }
                        audit.append(badge, label, 0);
                        (
                            message_info_new(RES_OK as usize, 0, 0, 12),
                            work_mailbox_len,
                            last_bounce_nonzero,
                            0,
                            0,
                        )
                    }
                }
                OP_PANIC_LOCK => {
                    // S4: Only trusted UI may invoke OP_PANIC_LOCK (apps get DENIED).
                    if actor != ACTOR_TRUSTED_UI {
                        println!("[refmon-pd] REJECTED unauthorized OP_PANIC_LOCK from non-UI badge={}", badge);
                        audit.append(badge, label, DenyCode::WrongChannel as usize);
                        encode_denied(DenyCode::WrongChannel)
                    } else {
                        // SAFETY: Forward verified trusted UI panic lock over dedicated `EP_KASHFS` slot.
                        let (_kd, k_info, km0, km1, km2, km3) = unsafe {
                            sel4_call(
                                EP_KASHFS,
                                message_info_new(OP_PANIC_LOCK as usize, 0, 0, 4),
                                badge,
                                mr1,
                                mr2,
                                mr3,
                            )
                        };
                        let kl = message_info_label(k_info);
                        audit.append(badge, label, if kl == RES_DENIED as usize { km0 } else { 0 });
                        (k_info, km0, km1, km2, km3)
                    }
                }
                OP_KFS_SETUP | OP_KFS_PUT | OP_KFS_GET | OP_KFS_SCAN_RAW | OP_KFS_LIST | OP_KFS_DELETE | OP_TIMED_LOG_CTL | OP_KFS_USER_SELFTEST => {
                    // Forward to `kashfs-pd` with kernel badge injected as `mr0` (`payload` stays in `ipc.msg[4..68]`, up to 512 B)
                    let fwd_words = if label == OP_KFS_PUT { 68 } else { 12 };
                    // SAFETY: Call `kashfs-pd` over dedicated `EP_KASHFS` slot.
                    let (_kd, k_info, km0, km1, km2, km3) = unsafe {
                        sel4_call(
                            EP_KASHFS,
                            message_info_new(label as usize, 0, 0, fwd_words),
                            badge,
                            mr1,
                            mr2,
                            mr3,
                        )
                    };
                    let kl = message_info_label(k_info);
                    audit.append(badge, label, if kl == RES_DENIED as usize { km0 } else { 0 });
                    (k_info, km0, km1, km2, km3)
                }
                OP_TRANSFER_PICKER => {
                    if actor != ACTOR_TRUSTED_UI {
                        println!("[refmon-pd] REJECTED unauthorized picker copy from non-UI badge={}", badge);
                        audit.append(badge, label, DenyCode::WrongChannel as usize);
                        encode_denied(DenyCode::WrongChannel)
                    } else {
                        // SAFETY: Forward trusted UI share/picker transfer (`mr1=dst_badge, mr2=slot, mr3=src_badge`).
                        let (_kd, k_info, km0, km1, km2, km3) = unsafe {
                            sel4_call(
                                EP_KASHFS,
                                message_info_new(OP_TRANSFER_PICKER as usize, 0, 0, 12),
                                badge,
                                mr1,
                                mr2,
                                mr3,
                            )
                        };
                        let kl = message_info_label(k_info);
                        audit.append(badge, label, if kl == RES_DENIED as usize { km0 } else { 0 });
                        (k_info, km0, km1, km2, km3)
                    }
                }
                OP_AUDIT_INFO => {
                    let head_lo = u64::from_le_bytes([
                        audit.head[0], audit.head[1], audit.head[2], audit.head[3],
                        audit.head[4], audit.head[5], audit.head[6], audit.head[7],
                    ]) as usize;
                    (
                        message_info_new(RES_OK as usize, 0, 0, 3),
                        audit.sequence as usize,
                        head_lo,
                        last_bounce_nonzero,
                        0,
                    )
                }
                OP_POLICY_SET_PERM => {
                    if actor != ACTOR_TRUSTED_UI && badge != BADGE_APP_SETTINGS {
                        println!("[refmon-pd] REJECTED unauthorized set_perm from non-UI cell badge={}", badge);
                        audit.append(badge, label, DenyCode::WrongChannel as usize);
                        encode_denied(DenyCode::WrongChannel)
                    } else {
                        ipc.msg[4] = actor;
                        ipc.msg[5] = now_ms;
                        ipc.msg[6] = 3;
                        // SAFETY: seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer.
                        let (_pd, pol_info, pm0, pm1, pm2, pm3) = unsafe {
                            sel4_call(
                                EP_POLICY,
                                message_info_new(OP_POLICY_SET_PERM as usize, 0, 0, 3),
                                mr0,
                                mr1,
                                mr2,
                                0,
                            )
                        };
                        audit.append(badge, label, 0);
                        (pol_info, pm0, pm1, pm2, pm3)
                    }
                }
                OP_POLICY_CHECK_PERM => {
                    ipc.msg[4] = actor;
                    ipc.msg[5] = now_ms;
                    ipc.msg[6] = 2;
                    // SAFETY: seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer.
                    let (_pd, _pol_info, pm0, _pm1, _pm2, _pm3) = unsafe {
                        sel4_call(
                            EP_POLICY,
                            message_info_new(OP_POLICY_CHECK_PERM as usize, 0, 0, 2),
                            mr0,
                            mr1,
                            0,
                            0,
                        )
                    };
                    let grant_state = pm0;
                    if grant_state == PERM_STATE_DENY {
                        println!("[refmon-pd] app={} perm={} -> DENIED (NotPermitted)", mr0, mr1);
                        audit.append(badge, label, DenyCode::NotPermitted as usize);
                        encode_denied(DenyCode::NotPermitted)
                    } else if grant_state == PERM_STATE_ALLOW {
                        println!("[refmon-pd] app={} perm={} -> ALLOWED", mr0, mr1);
                        audit.append(badge, label, 0);
                        (message_info_new(RES_OK as usize, 0, 0, 1), 0, 0, 0, 0)
                    } else {
                        println!("[refmon-pd] app={} perm={} -> PROMPT_QUEUED (Ask)", mr0, mr1);
                        audit.append(badge, label, DenyCode::NoUserGesture as usize);
                        encode_denied(DenyCode::NoUserGesture)
                    }
                }
                OP_POLICY_SUDO_AUTH | OP_POLICY_SUDO_CHECK => {
                    if label == OP_POLICY_SUDO_AUTH && actor != ACTOR_TRUSTED_UI && badge != BADGE_APP_SETTINGS {
                        println!("[refmon-pd] REJECTED sudo auth from non-UI cell badge={}", badge);
                        audit.append(badge, label, DenyCode::WrongChannel as usize);
                        encode_denied(DenyCode::WrongChannel)
                    } else {
                        ipc.msg[4] = actor;
                        ipc.msg[5] = now_ms;
                        ipc.msg[6] = 3;
                        // SAFETY: seL4 IPC syscall using valid endpoint CPtr and mapped thread IpcBuffer.
                        let (_pd, pol_info, pm0, pm1, pm2, pm3) = unsafe {
                            sel4_call(
                                EP_POLICY,
                                message_info_new(label as usize, 0, 0, 3),
                                mr0,
                                mr1,
                                mr2,
                                0,
                            )
                        };
                        let pol_lbl = message_info_label(pol_info) as u32;
                        audit.append(badge, label, if pol_lbl == RES_OK { 0 } else { DenyCode::NotPermitted as usize });
                        (pol_info, pm0, pm1, pm2, pm3)
                    }
                }
                _ => {
                    println!("[refmon-pd] REJECTED unknown/malformed opcode 0x{:x} from badge={}", label, badge);
                    audit.append(badge, label, DenyCode::Malformed as usize);
                    encode_denied(DenyCode::Malformed)
                }
            },
        };

        // SAFETY: Reply to caller and receive next client IPC request on `EP_REFMON`.
        (badge, info, mr0, mr1, mr2, mr3) =
            unsafe { sel4_reply_recv(EP_REFMON, r_info, r_mr0, r_mr1, r_mr2, r_mr3) };
    }
}
