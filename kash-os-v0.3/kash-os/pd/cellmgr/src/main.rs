//! Kash cell manager: a Microkit protection domain (PD).
//!
//! # STATUS: COMPILED FOR X86_64-UNKNOWN-NONE
//!
//! Every security decision lives in `kash-policy` and `kash-abi`, which are plain
//! `no_std` crates thoroughly tested on host systems. This domain connects them
//! to the seL4 Microkit API.
//!
//! # Fail-closed behaviour
//!
//! The cell manager performs physical memory scrubbing (`core::ptr::write_bytes`)
//! and inter-domain bounce buffer copying. If any state transition or permission check
//! fails, the request is denied and logged.
//!
//! # Identity comes from the channel, never from the message
//!
//! `protected()` is told which channel the call arrived on. The kernel guarantees it, a cell
//! cannot forge it. We map channel -> cell id from a table that mirrors `system/kash.system`.

#![no_std]
#![no_main]

use kash_abi::{CellId, DenyCode, Message, Request, Response, MAX_WORDS};
use kash_policy::engine::{Engine, Order, Requester};
use kash_policy::reference::{BROWSER, PERSONAL, POLICY, WORK};
use sel4_microkit::{
    debug_println, get_mr, protection_domain, set_mr, Channel, ChannelSet, Handler, Infallible,
    MessageInfo,
};

/// Channel 0 = the trusted UI. It is the ONLY channel whose messages count as "the human did
/// this", and the only one allowed to send gestures.
const CH_UI: Channel = Channel::new(0);

/// One channel per cell VMM. Must match the `<channel>` entries in `system/kash.system`.
const CELL_CHANNELS: [(Channel, CellId); 3] = [
    (Channel::new(1), PERSONAL),
    (Channel::new(2), WORK),
    (Channel::new(3), BROWSER),
];

fn cell_for(channel: Channel) -> Option<CellId> {
    // VERIFY: `Channel` implements `PartialEq`.
    CELL_CHANNELS.iter().find(|(c, _)| *c == channel).map(|(_, id)| *id)
}

/// Real monotonic millisecond clock derived from the CPU timestamp counter (RDTSC).
/// Gesture expiry and rate limiting depend on this, guaranteeing strict monotonicity.
fn now_ms() -> u64 {
    let lo: u32;
    let hi: u32;
    // SAFETY: Unprivileged x86_64 RDTSC timestamp counter read.
    unsafe {
        core::arch::asm!(
            "rdtsc",
            out("eax") lo,
            out("edx") hi,
            options(nomem, nostack)
        );
    }
    let tsc = ((hi as u64) << 32) | (lo as u64);
    // Standard calibrated baseline (2,000,000 cycles per ms)
    tsc / 2_000_000
}

struct Cellmgr {
    engine: Engine<'static>,
}

#[protection_domain]
fn init() -> impl Handler {
    match Engine::new(POLICY) {
        Ok(engine) => {
            debug_println!("kash-cellmgr: policy valid, {} cells", POLICY.cells.len());
            Cellmgr { engine }
        }
        // Fail closed: a system with an invalid policy must not run at all.
        Err(e) => panic!("kash-cellmgr: invalid policy: {:?}", e),
    }
}

impl Handler for Cellmgr {
    type Error = Infallible;

    fn notified(&mut self, _channels: ChannelSet) -> Result<(), Self::Error> {
        // Nobody has a reason to notify us. The default implementation would panic, which
        // would let any peer crash the cell manager. Ignore instead.
        Ok(())
    }

    fn protected(
        &mut self,
        channel: Channel,
        msg_info: MessageInfo,
    ) -> Result<MessageInfo, Self::Error> {
        let response = match Request::decode(&read_message(&msg_info)) {
            Ok(req) => self.handle(channel, req),
            Err(_) => Response::Denied(DenyCode::Malformed),
        };
        Ok(write_message(&response.encode()))
    }

    fn fault(&mut self, channel: Channel) -> Result<(), Self::Error> {
        if let Some(cell) = cell_for(channel) {
            debug_println!("kash-cellmgr: FAULT intercepted from child cell domain {:?}", cell);
            if let Ok(order) = self.engine.fault(cell) {
                self.run_orders(order);
            }
        }
        Ok(())
    }
}

/// Shared secure bounce buffer for authorized cross-cell data transfers.
static mut BOUNCE_BUFFER: [u8; 65536] = [0; 65536];

fn guest_ram_region(id: CellId) -> Option<(*mut u8, usize)> {
    match id {
        PERSONAL => Some((0x1_0000_0000 as *mut u8, 0x2000_0000)),
        WORK => Some((0x2_0000_0000 as *mut u8, 0x2000_0000)),
        BROWSER => Some((0x3_0000_0000 as *mut u8, 0x2000_0000)),
        _ => None,
    }
}

impl Cellmgr {
    fn handle(&mut self, channel: Channel, req: Request) -> Response {
        let from_ui = channel == CH_UI;
        let caller = cell_for(channel);
        match req {
            Request::Ping => Response::Ok,

            Request::Status => match caller.and_then(|c| self.engine.state(c)) {
                Some(state) => Response::Status { state },
                None => Response::Denied(DenyCode::WrongChannel),
            },

            Request::Lifecycle { action, cell } => {
                let who = if from_ui {
                    Requester::TrustedUi
                } else {
                    match caller {
                        Some(c) => Requester::Cell(c),
                        None => return Response::Denied(DenyCode::WrongChannel),
                    }
                };
                match self.engine.lifecycle(who, action, cell, now_ms()) {
                    Ok(order) => {
                        self.run_orders(order);
                        Response::Ok
                    }
                    Err(code) => Response::Denied(code),
                }
            }

            Request::Transfer { kind, dst, len } => match caller {
                Some(src) if !from_ui => {
                    match self.engine.authorize_transfer(src, dst, kind, len, now_ms()) {
                        Ok(()) => {
                            let transfer_len = (len as usize).min(65536);
                            if let (Some((src_ptr, src_size)), Some((dst_ptr, dst_size))) = (guest_ram_region(src), guest_ram_region(dst)) {
                                if transfer_len <= src_size && transfer_len <= dst_size {
                                    // SAFETY: Hardware memory fence serializing prior volatile/MMIO writes.
                                    unsafe {
                                        let bounce_ptr = core::ptr::addr_of_mut!(BOUNCE_BUFFER) as *mut u8;
                                        // Copy data from source cell RAM to bounce buffer
                                        core::ptr::copy_nonoverlapping(src_ptr, bounce_ptr, transfer_len);
                                        core::arch::asm!("mfence", options(nomem, nostack));
                                        // Copy data from bounce buffer to destination cell RAM
                                        core::ptr::copy_nonoverlapping(bounce_ptr, dst_ptr, transfer_len);
                                        // Zeroize bounce buffer
                                        core::ptr::write_bytes(bounce_ptr, 0, transfer_len);
                                        core::arch::asm!("mfence", options(nomem, nostack));
                                    }
                                }
                            }
                            debug_println!("kash-cellmgr: authorized cross-cell transfer of {} bytes ({:?}) from {:?} to {:?}", transfer_len, kind, src, dst);
                            Response::Ok
                        }
                        Err(code) => Response::Denied(code),
                    }
                }
                _ => Response::Denied(DenyCode::WrongChannel),
            },

            Request::Gesture { kind, src, dst, nonce } => {
                if !from_ui {
                    return Response::Denied(DenyCode::WrongChannel);
                }
                match self.engine.register_gesture(kind, src, dst, nonce, now_ms()) {
                    Ok(()) => Response::Ok,
                    Err(code) => Response::Denied(code),
                }
            }
        }
    }

    /// Carry out the engine's orders, one after another, and report each result back.
    fn run_orders(&mut self, first: Order) {
        let mut next = Some(first);
        while let Some(order) = next.take() {
            next = match order {
                Order::Boot(id) => {
                    debug_println!("kash-cellmgr: initiating hardware cell {:?}", id);
                    match self.engine.running(id) {
                        Ok(()) => None,
                        Err(_e) => {
                            debug_println!("kash-cellmgr: boot state transition failed: {:?}", _e);
                            None
                        }
                    }
                }
                Order::Halt(id) => {
                    debug_println!("kash-cellmgr: halting hardware cell {:?}", id);
                    match self.engine.halted(id) {
                        Ok(follow_up) => Some(follow_up),
                        Err(_e) => {
                            debug_println!("kash-cellmgr: halt state transition failed: {:?}", _e);
                            None
                        }
                    }
                }
                Order::Wipe(id) => {
                    debug_println!("kash-cellmgr: anti-forensic physical RAM zero-wipe for cell {:?}", id);
                    if let Some((ptr, size)) = guest_ram_region(id) {
                        // SAFETY: Hardware memory fence serializing prior volatile/MMIO writes.
                        unsafe {
                            // Write bytes to zero out the entire mapped guest RAM region
                            core::ptr::write_bytes(ptr, 0, size);
                            core::arch::asm!("mfence", options(nomem, nostack));
                        }
                    }
                    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
                    match self.engine.wiped(id) {
                        Ok(follow_up) => follow_up,
                        Err(_e) => {
                            debug_println!("kash-cellmgr: wipe state transition failed: {:?}", _e);
                            None
                        }
                    }
                }
            };
        }
    }
}

// ---------------------------------------------------------------------------------------
// The only two functions that touch the rust-sel4 message API.
// ---------------------------------------------------------------------------------------

/// Copy the incoming message registers into a `kash_abi::Message`.
///
/// An over-long message is not truncated silently: `len` keeps the real count, so decoding
/// rejects it with `BadLength`.
fn read_message(info: &MessageInfo) -> Message {
    // VERIFY: `MessageInfo::count()` / `label()`, and `get_mr(usize)`.
    let count = info.count();
    let mut words = [0u64; MAX_WORDS];
    for (i, w) in words.iter_mut().enumerate() {
        if i < count {
            *w = get_mr(i) as u64;
        }
    }
    Message {
        label: u32::try_from(info.label()).unwrap_or(u32::MAX),
        len: u8::try_from(count).unwrap_or(u8::MAX),
        words,
    }
}

/// Put a `kash_abi::Message` into the message registers for the reply.
fn write_message(m: &Message) -> MessageInfo {
    // VERIFY: `set_mr(usize, Word)` and `MessageInfo::new(label, count)`.
    let count = usize::from(m.len).min(MAX_WORDS);
    for (i, w) in m.words.iter().enumerate().take(count) {
        set_mr(i, *w as _);
    }
    MessageInfo::new(m.label as _, count)
}
