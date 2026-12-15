//! KashOS Isolated Policy Protection Domain (`policy-pd`).
//! Owns `kash_policy::Engine` and accepts IPC solely from `refmon-pd` (badge = 0xAA01).

#![no_std]
#![no_main]

use core::panic::PanicInfo;
use kash_abi::{CellId, DenyCode, LifecycleAction, Message, Request, Response};
use kash_policy::engine::{Engine, Requester};
use kash_policy::reference::{POLICY, PERSONAL, UNTRUSTED, WORK};
use pd_rt::println;
use pd_rt::proto::*;
use pd_rt::syscall::{
    message_info_label, message_info_new, sel4_recv, sel4_reply_recv, IpcBuffer, IPC_BUFFER_VADDR,
};

const EP_POLICY: usize = 1;
const SUDO_MAX_AGE_MS: u64 = 300_000;

static mut RUNTIME_PERMISSIONS: [[u8; 8]; 128] = [[PERM_STATE_DENY as u8; 8]; 128];
static mut SUDO_IS_ADMIN: [bool; 64] = [false; 64];
static mut SUDO_AUTH_OK: [bool; 64] = [false; 64];
static mut SUDO_AUTH_TS_MS: [u64; 64] = [0; 64];

#[global_allocator]
static ALLOC: pd_rt::heap::FreeListAllocator = pd_rt::heap::FreeListAllocator::new();

#[panic_handler]
fn panic(info: &PanicInfo<'_>) -> ! {
    pd_rt::panic_halt("policy-pd", info)
}

#[inline]
fn encode_response(resp: Response) -> (usize, usize, usize, usize, usize) {
    let m = resp.encode();
    let info = message_info_new(m.label as usize, 0, 0, m.len as usize);
    (
        info,
        m.words[0] as usize,
        m.words[1] as usize,
        m.words[2] as usize,
        m.words[3] as usize,
    )
}

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start() -> ! {
    let mut engine = match Engine::new(POLICY) {
        Ok(e) => e,
        Err(_) => {
            println!("[policy-pd] FATAL invalid policy table");
            loop {
                core::hint::spin_loop();
            }
        }
    };

    println!("[policy-pd] online (EP_POLICY slot={})", EP_POLICY);

    // SAFETY: `IPC_BUFFER_VADDR` is mapped RW and configured in this TCB via `sel4_tcb_configure`.
    let ipc = unsafe { &mut *(IPC_BUFFER_VADDR as *mut IpcBuffer) };

    // SAFETY: Slot 1 holds Receive capability on `EP_POLICY`.
    let (mut badge, mut info, mut mr0, mut mr1, mut mr2, mut mr3) = unsafe { sel4_recv(EP_POLICY) };

    loop {
        let (r_info, r_mr0, r_mr1, r_mr2, r_mr3) = if badge != BADGE_REFMON_TO_POLICY {
            println!("[policy-pd] REJECTED unauthorized caller badge=0x{:x}", badge);
            encode_response(Response::Denied(DenyCode::WrongChannel))
        } else {
            let label = message_info_label(info) as u32;
            let orig_len = (ipc.msg[6] & 0x7F) as u8;
            let actor_word = ipc.msg[4];
            let now_ms = ipc.msg[5] as u64;

            if label == OP_POLICY_BOOT_CELLS {
                let mut ok = true;
                for &cell in &[PERSONAL, WORK, UNTRUSTED] {
                    if engine
                        .lifecycle(Requester::TrustedUi, LifecycleAction::Start, cell, now_ms)
                        .is_err()
                        || engine.running(cell).is_err()
                    {
                        ok = false;
                    }
                }
                if ok {
                    println!("[policy-pd] cells initialized in Engine: Personal, Work, Untrusted -> Running");
                    encode_response(Response::Ok)
                } else {
                    encode_response(Response::Denied(DenyCode::BadState))
                }
            } else if label == OP_AUDIT_INFO {
                let total = engine.audit().total() as usize;
                (message_info_new(RES_OK as usize, 0, 0, 1), total, 0, 0, 0)
            } else if label == OP_POLICY_SET_PERM {
                let app_idx = (mr0).min(127);
                let perm_idx = (mr1).min(7);
                let grant = (mr2 as u8).min(2);
                // SAFETY: Single-threaded PD static state synchronized by sequential domain event loop.
                unsafe {
                    RUNTIME_PERMISSIONS[app_idx][perm_idx] = grant;
                }
                let grant_str = match grant as usize {
                    PERM_STATE_ALLOW => "Allow",
                    PERM_STATE_ASK => "Ask",
                    _ => "Deny",
                };
                println!("[policy-pd] permission set: app={} perm={} grant={}", app_idx, perm_idx, grant_str);
                (message_info_new(RES_OK as usize, 0, 0, 1), 0, 0, 0, 0)
            } else if label == OP_POLICY_CHECK_PERM {
                let app_idx = (mr0).min(127);
                let perm_idx = (mr1).min(7);
                // SAFETY: Single-threaded PD static state synchronized by sequential domain event loop.
                let grant = unsafe { RUNTIME_PERMISSIONS[app_idx][perm_idx] } as usize;
                let state_str = match grant {
                    PERM_STATE_ALLOW => "ALLOW",
                    PERM_STATE_ASK => "ASK",
                    _ => "DENY",
                };
                println!("[policy-pd] permission check: app={} perm={} -> {}", app_idx, perm_idx, state_str);
                (message_info_new(RES_OK as usize, 0, 0, 1), grant, 0, 0, 0)
            } else if label == OP_POLICY_SUDO_AUTH {
                let uid = mr0.min(63);
                let is_admin = mr1 != 0;
                let auth_ok = mr2 != 0;
                // SAFETY: Single-threaded PD static state synchronized by sequential domain event loop.
                unsafe {
                    SUDO_IS_ADMIN[uid] = is_admin;
                    if is_admin && auth_ok {
                        SUDO_AUTH_OK[uid] = true;
                        SUDO_AUTH_TS_MS[uid] = now_ms;
                    } else {
                        SUDO_AUTH_OK[uid] = false;
                    }
                }
                if is_admin && auth_ok {
                    println!("[policy-pd] sudo auth granted uid={} ttl_ms={}", uid, SUDO_MAX_AGE_MS);
                    encode_response(Response::Ok)
                } else {
                    println!("[policy-pd] sudo auth DENIED uid={} admin={} ok={}", uid, is_admin, auth_ok);
                    encode_response(Response::Denied(DenyCode::NotPermitted))
                }
            } else if label == OP_POLICY_SUDO_CHECK {
                let uid = mr0.min(63);
                // SAFETY: Single-threaded PD static state synchronized by sequential domain event loop.
                let (is_admin, auth_ok, last_ms) = unsafe {
                    (SUDO_IS_ADMIN[uid], SUDO_AUTH_OK[uid], SUDO_AUTH_TS_MS[uid])
                };
                let age_ms = now_ms.saturating_sub(last_ms);
                let valid = is_admin && auth_ok && age_ms <= SUDO_MAX_AGE_MS;
                if valid {
                    (message_info_new(RES_OK as usize, 0, 0, 2), 1, age_ms as usize, 0, 0)
                } else {
                    encode_response(Response::Denied(DenyCode::NotPermitted))
                }
            } else {
                let requester = if actor_word == ACTOR_TRUSTED_UI {
                    Some(Requester::TrustedUi)
                } else if actor_word <= 255 {
                    Some(Requester::Cell(CellId(actor_word as u8)))
                } else {
                    None
                };

                let wire = Message {
                    label,
                    len: orig_len,
                    words: [mr0 as u64, mr1 as u64, mr2 as u64, mr3 as u64],
                };
                let resp = match (requester, Request::decode(&wire)) {
                    (None, _) => Response::Denied(DenyCode::NoSuchCell),
                    (Some(_), Err(_)) => Response::Denied(DenyCode::Malformed),
                    (Some(who), Ok(req)) => match req {
                        Request::Ping => match who {
                            Requester::TrustedUi => Response::Ok,
                            Requester::Cell(c) => {
                                if engine.state(c).is_some() {
                                    Response::Ok
                                } else {
                                    Response::Denied(DenyCode::NoSuchCell)
                                }
                            }
                        },
                        Request::Status => match who {
                            Requester::TrustedUi => {
                                Response::Status { state: kash_abi::CellState::Running }
                            }
                            Requester::Cell(c) => match engine.state(c) {
                                Some(st) => Response::Status { state: st },
                                None => Response::Denied(DenyCode::NoSuchCell),
                            },
                        },
                        Request::Lifecycle { action, cell } => {
                            match engine.lifecycle(who, action, cell, now_ms) {
                                Ok(_) => {
                                    println!("[policy-pd] lifecycle {:?} target={} -> ALLOWED", action, cell.0);
                                    Response::Ok
                                }
                                Err(code) => {
                                    println!("[policy-pd] lifecycle {:?} target={} actor={:?} -> DENIED ({:?})", action, cell.0, who, code);
                                    Response::Denied(code)
                                }
                            }
                        }
                        Request::Gesture { kind, src, dst, nonce } => match who {
                            Requester::TrustedUi => {
                                match engine.register_gesture(kind, src, dst, nonce, now_ms) {
                                    Ok(()) => {
                                        println!("[policy-pd] gesture registered {}->{} nonce=0x{:x}", src.0, dst.0, nonce);
                                        Response::Ok
                                    }
                                    Err(code) => {
                                        println!("[policy-pd] gesture {}->{} DENIED ({:?})", src.0, dst.0, code);
                                        Response::Denied(code)
                                    }
                                }
                            }
                            Requester::Cell(_) => {
                                println!("[policy-pd] cell tried Gesture registration -> DENIED (WrongChannel)");
                                Response::Denied(DenyCode::WrongChannel)
                            }
                        },
                        Request::Transfer { kind, dst, len: sz } => match who {
                            Requester::Cell(src) => {
                                match engine.authorize_transfer(src, dst, kind, sz, now_ms) {
                                    Ok(()) => {
                                        println!("[policy-pd] transfer {}->{} ({} B) -> ALLOWED", src.0, dst.0, sz);
                                        Response::Ok
                                    }
                                    Err(code) => {
                                        println!("[policy-pd] transfer {}->{} ({} B) -> DENIED ({:?})", src.0, dst.0, sz, code);
                                        Response::Denied(code)
                                    }
                                }
                            }
                            Requester::TrustedUi => Response::Denied(DenyCode::WrongChannel),
                        },
                    },
                };
                encode_response(resp)
            }
        };

        // SAFETY: Reply to caller and block waiting for next request on `EP_POLICY`.
        (badge, info, mr0, mr1, mr2, mr3) =
            unsafe { sel4_reply_recv(EP_POLICY, r_info, r_mr0, r_mr1, r_mr2, r_mr3) };
    }
}
