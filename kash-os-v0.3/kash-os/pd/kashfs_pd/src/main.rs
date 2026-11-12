//! KashOS Isolated Storage Protection Domain (`kashfs-pd`).
//! Owns `kashfs::zone::Kash` encrypted zones and accepts IPC solely from `refmon-pd` (badge = 0xAA02).

#![no_std]
#![no_main]

extern crate alloc;

use alloc::rc::Rc;
use core::cell::RefCell;
use core::panic::PanicInfo;
use kash_abi::{DenyCode, Message, Response};
use kashfs::blockdev::{BlockDev, MemDev};
use kashfs::crypto::{KdfParams, Rng};
use kashfs::fs::Fs;
use kashfs::store::Options;
use kashfs::zone::{Kash, Zone};
use kashfs::{Error as KfsError, Result as KfsResult, BLOCK};
use pd_rt::entropy::fill_hw_entropy;
use pd_rt::heap::FreeListAllocator;
use pd_rt::println;
use pd_rt::proto::*;
use pd_rt::syscall::{
    message_info_label, message_info_new, sel4_recv, sel4_reply_recv, IpcBuffer, IPC_BUFFER_VADDR,
};

const EP_KASHFS: usize = 1;
const KASHFS_HEAP_VADDR: usize = 0x2000_0000;
const KASHFS_HEAP_SIZE: usize = 8 * 1024 * 1024;
const KASHFS_DEV_BLOCKS: u64 = 128; // 512 KiB RAM-backed KashFS device

#[global_allocator]
static ALLOC: FreeListAllocator = FreeListAllocator::new();

#[panic_handler]
fn panic(info: &PanicInfo<'_>) -> ! {
    pd_rt::panic_halt("kashfs-pd", info)
}

#[derive(Clone)]
struct SharedMemDev(Rc<RefCell<MemDev>>);

impl SharedMemDev {
    fn new(blocks: u64) -> Self {
        Self(Rc::new(RefCell::new(MemDev::new(blocks))))
    }

    fn count_needle(&self, needle: &[u8]) -> usize {
        if needle.is_empty() {
            return 0;
        }
        let dev = self.0.borrow();
        let raw = dev.raw();
        if raw.len() < needle.len() {
            return 0;
        }
        raw.windows(needle.len()).filter(|w| *w == needle).count()
    }
}

impl BlockDev for SharedMemDev {
    fn num_blocks(&self) -> u64 {
        self.0.borrow().num_blocks()
    }
    fn read_block(&mut self, lba: u64, buf: &mut [u8; BLOCK]) -> KfsResult<()> {
        self.0.borrow_mut().read_block(lba, buf)
    }
    fn write_block(&mut self, lba: u64, buf: &[u8; BLOCK]) -> KfsResult<()> {
        self.0.borrow_mut().write_block(lba, buf)
    }
    fn flush(&mut self) -> KfsResult<()> {
        self.0.borrow_mut().flush()
    }
}

#[derive(Clone, Copy)]
struct CpuEntropyRng;

impl Rng for CpuEntropyRng {
    fn fill(&mut self, dst: &mut [u8]) -> KfsResult<()> {
        fill_hw_entropy(dst, b"kashfs-pd-rng");
        Ok(())
    }
}

#[inline]
fn pack_response(resp: Response) -> (usize, usize, usize, usize, usize) {
    let m: Message = resp.encode();
    (
        message_info_new(m.label as usize, 0, 0, m.len as usize),
        m.words[0] as usize,
        m.words[1] as usize,
        m.words[2] as usize,
        m.words[3] as usize,
    )
}

fn read_bytes_from_ipc(ipc: &IpcBuffer, byte_len: usize, out: &mut [u8; 64]) -> usize {
    let n = byte_len.min(64);
    for idx in 0..8 {
        let w = ipc.msg[4 + idx].to_le_bytes();
        for b in 0..8 {
            let pos = idx * 8 + b;
            if pos < n {
                out[pos] = w[b];
            }
        }
    }
    n
}

fn write_bytes_to_ipc(ipc: &mut IpcBuffer, data: &[u8]) -> usize {
    let n = data.len().min(64);
    for idx in 0..8 {
        let mut w = [0u8; 8];
        for b in 0..8 {
            let pos = idx * 8 + b;
            if pos < n {
                w[b] = data[pos];
            }
        }
        ipc.msg[4 + idx] = usize::from_le_bytes(w);
    }
    n
}

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start() -> ! {
    // SAFETY: `elf_spawn` mapped 8 MiB RW RAM at `KASHFS_HEAP_VADDR` exclusively for this PD.
    unsafe {
        ALLOC.init(KASHFS_HEAP_VADDR, KASHFS_HEAP_SIZE);
    }
    println!("[kashfs-pd] online (heap=8MiB Argon2id/XChaCha20 ready)");

    // SAFETY: `IPC_BUFFER_VADDR` mapped & configured for this PD.
    let ipc = unsafe { &mut *(IPC_BUFFER_VADDR as *mut IpcBuffer) };
    // SAFETY: Slot 1 holds Receive cap for `EP_KASHFS`.
    let (mut badge, mut info, mut mr0, mut mr1, mut _mr2, mut _mr3) = unsafe { sel4_recv(EP_KASHFS) };

    let mut kash: Kash<SharedMemDev, CpuEntropyRng> = Kash::new();
    let mut backing_dev: Option<SharedMemDev> = None;
    let mut last_secret = [0u8; 64];
    let mut last_secret_len = 0usize;
    let kdf = KdfParams {
        mem_kib: 512,
        iters: 1,
        lanes: 1,
    };

    loop {
        let (r_info, r_mr0, r_mr1, r_mr2, r_mr3) = if badge != BADGE_REFMON_TO_KASHFS {
            println!("[kashfs-pd] REJECTED unauthorized caller badge=0x{:x}", badge);
            pack_response(Response::Denied(DenyCode::WrongChannel))
        } else {
            let label = message_info_label(info) as u32;
            match label {
                OP_KFS_SETUP => {
                    let caller = mr0 as u8;
                    if caller != CELL_ID_UI {
                        pack_response(Response::Denied(DenyCode::WrongChannel))
                    } else {
                        let mut pass_buf = [0u8; 64];
                        let plen = read_bytes_from_ipc(ipc, mr1, &mut pass_buf);
                        if plen == 0 {
                            pack_response(Response::Denied(DenyCode::Malformed))
                        } else {
                            let dev = SharedMemDev::new(KASHFS_DEV_BLOCKS);
                            match kash.create_zone(
                                Zone::Personal,
                                dev.clone(),
                                CpuEntropyRng,
                                &pass_buf[..plen],
                                kdf,
                                false,
                                Options::new(),
                            ) {
                                Ok(()) => {
                                    // Prove wrong passphrase fails Argon2id+XChaCha20 unlock cleanly
                                    let mut wrong = pass_buf[..plen].to_vec();
                                    wrong[0] ^= 0x55;
                                    let wrong_err = Fs::mount(
                                        dev.clone(),
                                        CpuEntropyRng,
                                        &wrong,
                                        kdf,
                                        Options::new(),
                                        true,
                                    )
                                    .err();
                                    let ro_err = kash.write_file("/system/blocked.txt", b"denied").err();
                                    println!(
                                        "[kashfs-pd] Zone::Personal formatted (Argon2id 512KiB+XChaCha20+AES-CTR); wrong-pass={:?}, ro-zone={:?}",
                                        wrong_err, ro_err
                                    );
                                    backing_dev = Some(dev);
                                    if matches!(wrong_err, Some(KfsError::Auth)) {
                                        pack_response(Response::Ok)
                                    } else {
                                        pack_response(Response::Denied(DenyCode::BadState))
                                    }
                                }
                                Err(e) => {
                                    println!("[kashfs-pd] create_zone FAILED err={:?} plen={}", e, plen);
                                    pack_response(Response::Denied(DenyCode::BadState))
                                }
                            }
                        }
                    }
                }
                OP_KFS_PUT => {
                    let caller = mr0 as u8;
                    if caller != CELL_ID_PERSONAL {
                        println!("[kashfs-pd] DENIED zone write to /personal from cell={}", caller);
                        pack_response(Response::Denied(DenyCode::NotPermitted))
                    } else {
                        let mut data_buf = [0u8; 64];
                        let dlen = read_bytes_from_ipc(ipc, mr1, &mut data_buf);
                        match kash.write_file("/personal/vault.bin", &data_buf[..dlen]) {
                            Ok(()) => {
                                last_secret[..dlen].copy_from_slice(&data_buf[..dlen]);
                                last_secret_len = dlen;
                                println!(
                                    "[kashfs-pd] encrypted write /personal/vault.bin ({} B) by cell=Personal",
                                    dlen
                                );
                                pack_response(Response::Ok)
                            }
                            Err(_) => pack_response(Response::Denied(DenyCode::BadState)),
                        }
                    }
                }
                OP_KFS_GET => {
                    let caller = mr0 as u8;
                    if caller != CELL_ID_PERSONAL {
                        println!("[kashfs-pd] DENIED zone read of /personal from cell={}", caller);
                        pack_response(Response::Denied(DenyCode::NotPermitted))
                    } else {
                        match kash.read_file("/personal/vault.bin") {
                            Ok(bytes) => {
                                let written = write_bytes_to_ipc(ipc, &bytes);
                                println!(
                                    "[kashfs-pd] decrypted read /personal/vault.bin ({} B) for cell=Personal",
                                    written
                                );
                                (message_info_new(RES_OK as usize, 0, 0, 12), written, 0, 0, 0)
                            }
                            Err(_) => pack_response(Response::Denied(DenyCode::BadState)),
                        }
                    }
                }
                OP_KFS_SCAN_RAW => {
                    if mr0 as u8 != CELL_ID_UI {
                        pack_response(Response::Denied(DenyCode::WrongChannel))
                    } else if let Some(ref dev) = backing_dev {
                        let needle = &last_secret[..last_secret_len.min(16)];
                        let hits = dev.count_needle(needle);
                        println!(
                            "[kashfs-pd] raw backing blocks scan (512 KiB ciphertext): {} plaintext hits",
                            hits
                        );
                        (message_info_new(RES_OK as usize, 0, 0, 1), hits, 0, 0, 0)
                    } else {
                        pack_response(Response::Denied(DenyCode::BadState))
                    }
                }
                _ => pack_response(Response::Denied(DenyCode::Malformed)),
            }
        };

        // SAFETY: Reply to `refmon-pd` and wait for next IPC request on `EP_KASHFS`.
        (badge, info, mr0, mr1, _mr2, _mr3) =
            unsafe { sel4_reply_recv(EP_KASHFS, r_info, r_mr0, r_mr1, r_mr2, r_mr3) };
    }
}
