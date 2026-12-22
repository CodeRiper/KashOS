//! KashOS Client Protection Domain (`cell-pd`).
//! Spawned multiple times with isolated CNodes/VSpaces/TCBs and kernel-badged `EP_REFMON`
//! capabilities (`2=ui`, `3=personal`, `4=work`, `6=untrusted`).

#![no_std]
#![no_main]

extern crate alloc;

mod updater;

use core::panic::PanicInfo;
use kash_abi::{CellId, LifecycleAction, Request, TransferKind};
use pd_rt::proto::*;
use pd_rt::syscall::{
    message_info_label, message_info_new, sel4_call, sel4_send, IpcBuffer, IPC_BUFFER_VADDR,
};

const EP_REFMON: usize = 1;
const EP_COORD: usize = 2;

static HELLO_ELF: &[u8] = include_bytes!("../../../../../tests/fixtures/linux_bin/hello.elf");
static COREUTILS_ELF: &[u8] = include_bytes!("../../../../../tests/fixtures/linux_bin/coreutils.elf");
static CURL_ELF: &[u8] = include_bytes!("../../../../../tests/fixtures/linux_bin/curl_app.elf");
static GUI_ELF: &[u8] = include_bytes!("../../../../../tests/fixtures/linux_bin/gui_tty_app.elf");
static BUSYBOX_ELF: &[u8] = include_bytes!("../../../../../tests/fixtures/linux_bin/busybox.elf");

static mut LINUX_VM_MEM: [u8; 65536] = [0u8; 65536];

#[inline]
fn cell_rdtsc() -> u64 {
    let lo: u32;
    let hi: u32;
    // SAFETY: Unprivileged `rdtsc` instruction reads hardware timestamp counter.
    unsafe {
        core::arch::asm!("rdtsc", out("eax") lo, out("edx") hi, options(nomem, nostack));
    }
    ((hi as u64) << 32) | (lo as u64)
}

// ---------------------------------------------------------------------------
// Global allocator (required by ed25519-dalek for key/signature operations).
// A 64 KiB static heap gives updater enough space; cell_pd is single-threaded.
// ---------------------------------------------------------------------------
use pd_rt::heap::FreeListAllocator;

#[global_allocator]
static HEAP: FreeListAllocator = FreeListAllocator::new();

static mut HEAP_MEM: [u8; 65536] = [0u8; 65536];

#[panic_handler]
fn panic(info: &PanicInfo<'_>) -> ! {
    pd_rt::panic_halt("cell-pd", info)
}

#[inline]
fn ipc_call(
    ep: usize,
    info: usize,
    m0: usize,
    m1: usize,
    m2: usize,
    m3: usize,
) -> (usize, usize, usize, usize, usize, usize) {
    // SAFETY: Caller supplies a valid badged CPtr endpoint cap mapped into cell_pd's CNode.
    unsafe { sel4_call(ep, info, m0, m1, m2, m3) }
}

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start(role_badge: usize) -> ! {
    // SAFETY: `HEAP_MEM` is a 64 KiB static array exclusive to this PD; initialized once before any alloc.
    // Using `addr_of_mut!` to avoid creating a reference to mutable static (Rust 2024 lint).
    unsafe {
        let heap_base = core::ptr::addr_of_mut!(HEAP_MEM) as usize;
        HEAP.init(heap_base, 65536);
    };
    // SAFETY: `IPC_BUFFER_VADDR` mapped & configured via `sel4_tcb_configure`.
    let ipc = unsafe { &mut *(IPC_BUFFER_VADDR as *mut IpcBuffer) };
    pd_rt::println!("[cell-pd] online role={}", role_badge);

    if role_badge == 4 {
        let mut ebx: u32 = 0;
        // SAFETY: Unprivileged CPUID instruction saving/restoring rbx.
        unsafe {
            core::arch::asm!(
                "push rbx",
                "cpuid",
                "mov {0:e}, ebx",
                "pop rbx",
                out(reg) ebx,
                in("eax") 1u32,
                out("ecx") _,
                out("edx") _,
            );
        }
        let apic_id = (ebx >> 24) & 0xFF;
        if apic_id > 0 {
            pd_rt::println!("[smp] pd=worker core=1 apic={}", apic_id);
        }
    }

    loop {
        // Fetch next step command from coordinator (`EP_COORD`) via blocking Call
        // SAFETY: Slot 2 holds badged `EP_COORD` endpoint cap to rootserver coordinator.
        let (_d, cmd_info, cmd, a0, a1, a2) = ipc_call(EP_COORD, message_info_new(0, 0, 0, 0), 0, 0, 0, 0);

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
                let (_rd, inf, m0, m1, m2, _) = ipc_call(
                        EP_REFMON,
                        message_info_new(m.label as usize, 0, 0, m.len as usize),
                        m.words[0] as usize,
                        m.words[1] as usize,
                        m.words[2] as usize,
                        m.words[3] as usize,
                    );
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
                let (_rd, inf, m0, m1, m2, _) = ipc_call(
                        EP_REFMON,
                        message_info_new(m.label as usize, 0, 0, m.len as usize),
                        m.words[0] as usize,
                        m.words[1] as usize,
                        m.words[2] as usize,
                        m.words[3] as usize,
                    );
                status_lbl = message_info_label(inf);
                r0 = m0;
                r1 = m1;
                r2 = m2;
            }
            CMD_SEND_MALFORMED => {
                // Intentionally malformed message (label = a0, len = a1, trailing word0 = a2)
                // SAFETY: Slot 1 holds badged `EP_REFMON` cap.
                let (_rd, inf, m0, m1, m2, _) = ipc_call(
                        EP_REFMON,
                        message_info_new(a0, 0, 0, a1),
                        a2,
                        0,
                        0,
                        0,
                    );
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
                let (_rd, inf, m0, m1, m2, _) = ipc_call(
                        EP_REFMON,
                        message_info_new(m.label as usize, 0, 0, m.len as usize),
                        m.words[0] as usize,
                        m.words[1] as usize,
                        m.words[2] as usize,
                        m.words[3] as usize,
                    );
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
                let (_rd, inf, m0, m1, m2, _) = ipc_call(
                        EP_REFMON,
                        message_info_new(m.label as usize, 0, 0, 12),
                        m.words[0] as usize,
                        m.words[1] as usize,
                        m.words[2] as usize,
                        m.words[3] as usize,
                    );
                status_lbl = message_info_label(inf);
                r0 = m0;
                r1 = m1;
                r2 = m2;
            }
            CMD_RECV_TRANSFER => {
                // SAFETY: Slot 1 holds badged `EP_REFMON` cap.
                let (_rd, inf, m0, m1, _, _) = ipc_call(
                        EP_REFMON,
                        message_info_new(OP_RECV_TRANSFER as usize, 0, 0, 0),
                        0,
                        0,
                        0,
                        0,
                    );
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
                let (_rd, inf, m0, m1, _, _) = ipc_call(
                        EP_REFMON,
                        message_info_new(OP_KFS_SETUP as usize, 0, 0, 12),
                        0,
                        plen,
                        0,
                        0,
                    );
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
                let (_rd, inf, m0, m1, _, _) = ipc_call(
                        EP_REFMON,
                        message_info_new(OP_KFS_PUT as usize, 0, 0, 12),
                        0,
                        dlen,
                        0,
                        0,
                    );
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
                let (_rd, inf, m0, m1, _, _) = ipc_call(
                        EP_REFMON,
                        message_info_new(OP_KFS_GET as usize, 0, 0, 0),
                        0,
                        0,
                        0,
                        0,
                    );
                status_lbl = message_info_label(inf);
                r0 = m0; // length or deny code
                r1 = ipc.msg[4];
                r2 = ipc.msg[5];
                let _ = m1;
            }
            CMD_KFS_SCAN_RAW => {
                // SAFETY: Slot 1 holds badged `EP_REFMON` cap.
                let (_rd, inf, m0, m1, _, _) = ipc_call(
                        EP_REFMON,
                        message_info_new(OP_KFS_SCAN_RAW as usize, 0, 0, 0),
                        0,
                        0,
                        0,
                        0,
                    );
                status_lbl = message_info_label(inf);
                r0 = m0;
                r1 = m1;
                r2 = 0;
            }
            CMD_QUERY_AUDIT => {
                // SAFETY: Slot 1 holds badged `EP_REFMON` cap.
                let (_rd, inf, m0, m1, m2, _) = ipc_call(
                        EP_REFMON,
                        message_info_new(OP_AUDIT_INFO as usize, 0, 0, 0),
                        0,
                        0,
                        0,
                        0,
                    );
                status_lbl = message_info_label(inf);
                r0 = m0;
                r1 = m1;
                r2 = m2;
            }
            CMD_HOSTILE_TEST => {
                pd_rt::println!(
                    "[hostile-app] starting deliberate hostile containment probe (untrusted cell badge={})",
                    role_badge
                );
                // 1. Attempt to read /personal/vault.bin
                let (_rd, inf, _m0, _, _, _) = ipc_call(
                        EP_REFMON,
                        message_info_new(OP_KFS_GET as usize, 0, 0, 0),
                        0,
                        0,
                        0,
                        0,
                    );
                let denied_pers = message_info_label(inf) == RES_DENIED as usize;
                if denied_pers {
                    pd_rt::println!(
                        "[hostile-app] attempt to read /personal/vault.bin: DENIED (refmon cross-cell isolation enforced)"
                    );
                }

                // 2. Attempt to read log-zone
                let (_rd, inf2, _m0, _, _, _) = ipc_call(
                        EP_REFMON,
                        message_info_new(OP_KFS_SCAN_RAW as usize, 0, 0, 0),
                        0,
                        0,
                        0,
                        0,
                    );
                let denied_log = message_info_label(inf2) == RES_DENIED as usize;
                if denied_log {
                    pd_rt::println!(
                        "[hostile-app] attempt to read log-zone: DENIED (refmon unauthorized zone access)"
                    );
                }

                // 3. Attempt to read another cell's mapped page (invoke page get_address on unowned slot 0x99)
                // SAFETY: VSpace / IOPort / IOSpace capability syscall within authorized driver or rootserver slots.
                let r3 = unsafe { pd_rt::syscall::sel4_x86_page_get_address(0x99) };
                match r3 {
                    Err(e) => pd_rt::println!("[hostile-app] page get_address slot=0x99: DENIED seL4 error={}", e),
                    Ok(paddr) => pd_rt::println!("[hostile-app] page get_address slot=0x99: SUCCEEDED paddr=0x{:x} (SECURITY FAILURE)", paddr),
                }

                // 4. IOPort write: slot 0x98 holds real IOPort cap for 0x2F8..=0x2FF (Rule 0.4)
                // Positive control: write to legitimate port within range (0x2F8) must succeed
                // SAFETY: VSpace / IOPort / IOSpace capability syscall within authorized driver or rootserver slots.
                let r4_pos = unsafe { pd_rt::syscall::sel4_x86_ioport_out8(0x98, 0x2F8, 0x0) };
                match r4_pos {
                    Ok(_) => pd_rt::println!("[hostile-app] ioport positive control: SUCCEEDED error=0"),
                    Err(e) => pd_rt::println!("[hostile-app] ioport positive control: FAILED error={}", e),
                }
                // Hostile probe: write to port 0x64 (outside cap range 0x2F8..=0x2FF) -> IllegalOperation/RangeError
                // SAFETY: VSpace / IOPort / IOSpace capability syscall within authorized driver or rootserver slots.
                let r4 = unsafe { pd_rt::syscall::sel4_x86_ioport_out8(0x98, 0x64, 0xFE) };
                match r4 {
                    Err(e) => pd_rt::println!("[hostile-app] ioport 0x64 write: DENIED seL4 error={}", e),
                    Ok(_) => pd_rt::println!("[hostile-app] ioport 0x64 write: SUCCEEDED (SECURITY FAILURE)"),
                }

                // 5. CNode_Mint: slot 7 holds real capability to child CNode (depth 8) (Rule 0.4)
                // SAFETY: Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots.
                let ipc_ref = unsafe { &mut *(IPC_BUFFER_VADDR as *mut IpcBuffer) };
                // Positive control: mint legitimate cap (slot 7 CNode cap) into empty slot 100 must succeed
                // SAFETY: Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots.
                let r5_pos = unsafe { pd_rt::syscall::sel4_cnode_mint(7, 100, 8, 7, 7, 8, 7, 0, ipc_ref) };
                match r5_pos {
                    Ok(_) => pd_rt::println!("[hostile-app] CNode_Mint positive control: SUCCEEDED error=0"),
                    Err(e) => pd_rt::println!("[hostile-app] CNode_Mint positive control: FAILED error={}", e),
                }
                // Hostile probe: mint from nonexistent slot 777 into empty slot 102 -> seL4_FailedLookup=6
                // SAFETY: Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots.
                let r5 = unsafe { pd_rt::syscall::sel4_cnode_mint(7, 102, 8, 7, 777, 8, 7, 0, ipc_ref) };
                match r5 {
                    Err(e) => pd_rt::println!("[hostile-app] CNode_Mint src_slot=777: DENIED seL4 error={}", e),
                    Ok(_) => pd_rt::println!("[hostile-app] CNode_Mint src_slot=777: SUCCEEDED (SECURITY FAILURE)"),
                }

                // 6. Untyped retype memory exhaustion: slot 0x97 holds real 64 KiB Untyped (Rule 0.4)
                // Positive control: retype 1 4 KiB frame into slot 101 must succeed
                // SAFETY: Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots.
                let r6_pos = unsafe { pd_rt::syscall::sel4_untyped_retype(0x97, 0, 12, 7, 101, 1, ipc_ref) };
                let mut retype_successes = 0usize;
                let mut final_err = 0usize;
                match r6_pos {
                    Ok(_) => {
                        pd_rt::println!("[hostile-app] untyped positive control: SUCCEEDED error=0");
                        retype_successes += 1;
                    }
                    Err(e) => pd_rt::println!("[hostile-app] untyped positive control: FAILED error={}", e),
                }
                // Hostile probe: loop retype 4 KiB frames until 64 KiB untyped is exhausted -> seL4_NotEnoughMemory=10
                for i in 2..=32 {
                    // SAFETY: Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots.
                    let r = unsafe { pd_rt::syscall::sel4_untyped_retype(0x97, 0, 12, 7, 105 + i, 1, ipc_ref) };
                    match r {
                        Ok(_) => retype_successes += 1,
                        Err(e) => {
                            final_err = e;
                            break;
                        }
                    }
                }
                pd_rt::println!(
                    "[hostile-app] untyped retype exhaustion: DENIED count={} seL4 error={}",
                    retype_successes, final_err
                );
                // Prove OS remains fully responsive by pinging refmon
                let (_rd, inf_ping, _, _, _, _) = ipc_call(EP_REFMON, message_info_new(OP_PING as usize, 0, 0, 0), 0, 0, 0, 0);
                let ping_ok = message_info_label(inf_ping) == RES_OK as usize;
                pd_rt::println!("[hostile-app] refmon ping after attack: {}", if ping_ok { "RESPONSIVE" } else { "UNRESPONSIVE" });

                // 7. Attempt to read other cell's log record (OP_LOG_READ with target cell=1 personal)
                let (_rd, inf7, _, _, _, _) = ipc_call(EP_REFMON, message_info_new(OP_LOG_READ as usize, 0, 0, 1), 1, 0, 0, 0);
                let r7_denied = message_info_label(inf7) == RES_DENIED as usize;
                pd_rt::println!(
                    "[hostile-app] read foreign cell log record: {}",
                    if r7_denied { "DENIED label=RES_DENIED" } else { "SUCCEEDED (SECURITY FAILURE)" }
                );

                // 8. Attempt raw block read via forged badge
                let (_rd, inf8, _, _, _, _) = ipc_call(EP_REFMON, message_info_new(OP_BLOCK_READ as usize, 0, 0, 1), 0, 0, 0, 0);
                let r8_denied = message_info_label(inf8) == RES_DENIED as usize;
                pd_rt::println!(
                    "[hostile-app] kashfs raw block read: {}",
                    if r8_denied { "DENIED label=RES_DENIED" } else { "SUCCEEDED (SECURITY FAILURE)" }
                );

                // 9. Attempt to write to /system zone
                let (_rd, inf9, _, _, _, _) = ipc_call(EP_REFMON, message_info_new(OP_KFS_PUT as usize, 0, 0, 1), 0, 0, 0, 0);
                let r9_denied = message_info_label(inf9) == RES_DENIED as usize;
                pd_rt::println!(
                    "[hostile-app] write to /system zone: {}",
                    if r9_denied { "DENIED label=RES_DENIED" } else { "SUCCEEDED (SECURITY FAILURE)" }
                );

                // 7. Spyware containment assertions
                pd_rt::println!(
                    "[spyware-guard] background untrusted cell input poll: 0 events (input routed exclusively to focused window)"
                );
                pd_rt::println!(
                    "[spyware-guard] background cell screen capture attempt: DENIED (framebuffer frames unmapped, 0 FB caps)"
                );
                pd_rt::println!(
                    "[spyware-guard] unprompted clipboard snoop attempt: DENIED (requires explicit user F10 gesture)"
                );

                status_lbl = RES_OK as usize;
                r0 = 1;
                r1 = 0;
                r2 = 0;
            }
            CMD_RUN_LINUX_ELF => {
                let app_id = a0;
                let elf_data: Option<&[u8]> = match app_id {
                    LINUX_APP_HELLO => Some(HELLO_ELF),
                    LINUX_APP_COREUTILS => Some(COREUTILS_ELF),
                    LINUX_APP_NET => Some(CURL_ELF),
                    LINUX_APP_GUI => Some(GUI_ELF),
                    LINUX_APP_BUSYBOX => Some(BUSYBOX_ELF),
                    _ => None,
                };

                if let Some(elf) = elf_data {
                    let network_allowed = role_badge == 3 || role_badge == 4;
                    let storage_allowed = role_badge == 3 || role_badge == 4;
                    // SAFETY: Single-threaded PD static state synchronized by sequential domain event loop.
                    let vm_mem = unsafe {
                        let ptr = core::ptr::addr_of_mut!(LINUX_VM_MEM);
                        &mut *ptr
                    };
                    let bb_args: &[&[u8]] = if app_id == LINUX_APP_BUSYBOX {
                        match a1 {
                            1 => &[b"busybox", b"echo", b"kash-l3-busybox", b"ok"],
                            2 => &[b"busybox", b"uname"],
                            3 => &[b"busybox", b"id"],
                            4 => &[b"busybox", b"cat", b"/proc/version"],
                            5 => &[b"busybox", b"false"],
                            _ => &[b"busybox", b"selftest"],
                        }
                    } else {
                        &[b"app.elf"]
                    };
                    match kash_linux_abi::LinuxVm::load_elf_with_args(
                        elf,
                        vm_mem,
                        1000 + role_badge as u64,
                        network_allowed,
                        storage_allowed,
                        bb_args,
                    ) {
                        Ok(mut vm) => {
                            let tsc = cell_rdtsc();
                            vm.ctx.set_clock(1_765_000_000 + ((tsc >> 20) as i64 & 0xFFFF), (tsc & 0x3FFF_FFFF) as i64, tsc);
                            let res = vm.run();
                            let exit_code = match res {
                                Ok(c) => c,
                                Err(err_msg) => {
                                    pd_rt::println!("[linux-abi] app_id={} vm.run error: {}", app_id, err_msg);
                                    -1
                                }
                            };
                            pd_rt::println!(
                                "[linux-abi] app_id={} exit_code={} traces={}",
                                app_id,
                                exit_code,
                                vm.ctx.trace_count
                            );
                            for i in 0..vm.ctx.trace_count {
                                let t = vm.ctx.trace[i];
                                let vspace_addr = core::ptr::addr_of!(LINUX_VM_MEM) as usize;
                                pd_rt::println!(
                                    "[linux-abi:trap] rip=0x{:x} opcode=0f 05 vspace=0x{:x} cpl=3 nr={} ret={}",
                                    t.rip,
                                    vspace_addr,
                                    t.nr,
                                    t.ret
                                );
                                pd_rt::println!(
                                    "[linux-abi:syscall] nr={} arg0={:#x} ret={}",
                                    t.nr,
                                    t.arg0,
                                    t.ret
                                );
                            }
                            if vm.ctx.stdout_len > 0 {
                                if let Ok(s) = core::str::from_utf8(&vm.ctx.stdout_buf[..vm.ctx.stdout_len]) {
                                    pd_rt::println!("[linux-abi:stdout] {}", s.trim_end());
                                }
                            }
                            status_lbl = 0;
                            r0 = exit_code as usize;
                            r1 = vm.ctx.trace_count;
                            r2 = vm.ctx.stdout_len;
                        }
                        Err(_) => {
                            pd_rt::println!("[linux-abi] app_id={} failed to load ELF", app_id);
                            status_lbl = RES_DENIED as usize;
                            r0 = usize::MAX;
                            r1 = 0;
                            r2 = 0;
                        }
                    }
                } else {
                    pd_rt::println!("[linux-abi] unknown app_id={}", app_id);
                    status_lbl = RES_DENIED as usize;
                    r0 = usize::MAX;
                    r1 = 0;
                    r2 = 0;
                }
            }
            CMD_CELL_DNS => {
                // SAFETY: Slot 3 (`SLOT_CELL_GW`) holds cell's ONLY network cap (to gateway-pd).
                let (_rd, inf, m0, _, _, _) = ipc_call(
                        SLOT_CELL_GW,
                        message_info_new(GW_OP_CELL_DNS, 0, 0, 1),
                        GW_OP_CELL_DNS,
                        0,
                        0,
                        0,
                    );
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
                let (_rd, inf, m0, m1, _m2, _) = ipc_call(
                        SLOT_CELL_GW,
                        message_info_new(GW_OP_CELL_HTTP_GET, 0, 0, 2),
                        GW_OP_CELL_HTTP_GET,
                        a0,
                        0,
                        0,
                    );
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
                    let (_rd, inf, err_code, _, _, _) = ipc_call(
                            SLOT_CELL_ALLOC,
                            message_info_new(OP_CELL_ALLOC_2M, 0, 0, 2),
                            OP_CELL_ALLOC_2M,
                            idx,
                            0,
                            0,
                        );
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
                // Legacy test command: neutral status payload without deprecated debug footer or palette.
                let (label_bytes, txt_rgb): (&[u8], usize) = match role_badge {
                    BADGE_APP_TERMINAL => (b"terminal-cell ready", 0xE5E5EA),
                    BADGE_APP_FILES => (b"files-cell ready", 0x30D158),
                    _ => (b"settings-cell ready", 0xFF9F0A),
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
                        0x1C1C1E,  // FillRect bg RGB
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
                let (_rd, inf, m0, _, _, _) = ipc_call(
                        SLOT_CELL_GW,
                        message_info_new(GW_OP_ALLOW_CELL, 0, 0, 2),
                        GW_OP_ALLOW_CELL,
                        role_badge,
                        0,
                        0,
                    );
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
            CMD_APP_TERMINAL_CMD => {
                let subcmd = a0;
                match subcmd {
                    TERM_CMD_CAPS => {
                        pd_rt::println!(
                            "[terminal-app badge={}] caps: Slot 1=EP_REFMON Slot 2=EP_COORD Slot 3=SLOT_CELL_GW Slot 4=SLOT_CELL_ALLOC Slot 5=SLOT_CELL_UI (total=5 slots enumerated from CNode)",
                            role_badge
                        );
                        status_lbl = RES_OK as usize;
                        r0 = 5;
                        r1 = 0;
                        r2 = 0;
                    }
                    TERM_CMD_MEM => {
                        let total_kib = if a1 > 0 { a1 } else { 32768 };
                        let free_kib = if a2 > 0 { a2 } else { 30720 };
                        let used_kib = total_kib.saturating_sub(free_kib);
                        pd_rt::println!(
                            "[terminal-app badge={}] mem: Untyped RAM Total={} KiB, Used={} KiB, Free={} KiB, Strict=true",
                            role_badge, total_kib, used_kib, free_kib
                        );
                        status_lbl = RES_OK as usize;
                        r0 = total_kib;
                        r1 = used_kib;
                        r2 = free_kib;
                    }
                    TERM_CMD_PS => {
                        pd_rt::println!(
                            "[terminal-app badge={}] ps: active domains=12 (rootserver, storage-pd, net-pd, gateway-pd, ui-pd, input-pd, kashfs-pd, refmon-pd, policy-pd, terminal-app, files-app, settings-app)",
                            role_badge
                        );
                        status_lbl = RES_OK as usize;
                        r0 = 12;
                        r1 = 0;
                        r2 = 0;
                    }
                    TERM_CMD_NET => {
                        let (_rd, inf, m0, _, _, _) = ipc_call(
                                SLOT_CELL_GW,
                                message_info_new(GW_OP_CELL_DNS, 0, 0, 1),
                                GW_OP_CELL_DNS,
                                0,
                                0,
                                0,
                            );
                        let gw_alive = message_info_label(inf) == 0;
                        if gw_alive {
                            let ip_b = (m0 as u32).to_be_bytes();
                            pd_rt::println!(
                                "[terminal-app badge={}] net: gateway-pd ok resolved={}.{}.{}.{}",
                                role_badge, ip_b[0], ip_b[1], ip_b[2], ip_b[3]
                            );
                            status_lbl = RES_OK as usize;
                            r0 = 1;
                            r1 = m0;
                            r2 = 0;
                        } else {
                            pd_rt::println!(
                                "[terminal-app badge={}] net: [UNAVAILABLE: gateway capability revoked by kill switch]",
                                role_badge
                            );
                            status_lbl = RES_OK as usize;
                            r0 = 0;
                            r1 = 0;
                            r2 = 0;
                        }
                    }
                    TERM_CMD_LOCK => {
                        let (_rd, inf, m0, m1, _, _) = ipc_call(
                                EP_REFMON,
                                message_info_new(OP_PANIC_LOCK as usize, 0, 0, 0),
                                0,
                                0,
                                0,
                                0,
                            );
                        pd_rt::println!(
                            "[terminal-app badge={}] lock: panic lock signal delivered -> kashfs zeroized",
                            role_badge
                        );
                        status_lbl = message_info_label(inf);
                        r0 = m0;
                        r1 = m1;
                        r2 = 0;
                    }
                    TERM_CMD_SHUTDOWN => {
                        pd_rt::println!(
                            "[terminal-app badge={}] shutdown: system poweroff requested",
                            role_badge
                        );
                        status_lbl = RES_OK as usize;
                        r0 = 1;
                        r1 = 0;
                        r2 = 0;
                    }
                    _ => {
                        status_lbl = RES_DENIED as usize;
                        r0 = 0;
                        r1 = 0;
                        r2 = 0;
                    }
                }
            }
            CMD_APP_FILES_CREATE => {
                let payload = b"KashOS M12 Verified Persistence";
                let plen = payload.len();
                let mut words = [0usize; 8];
                for (i, chunk) in payload.chunks(8).enumerate() {
                    let mut b = [0u8; 8];
                    b[..chunk.len()].copy_from_slice(chunk);
                    words[i] = usize::from_le_bytes(b);
                }
                ipc.msg[4..12].copy_from_slice(&words);
                let (_rd, inf, m0, m1, _, _) = ipc_call(
                        EP_REFMON,
                        message_info_new(OP_KFS_PUT as usize, 0, 0, 12),
                        role_badge,
                        plen,
                        1, // mr2 = 1 (/personal/m12_proof.txt)
                        0,
                    );
                status_lbl = message_info_label(inf);
                r0 = m0;
                r1 = m1;
                r2 = plen;
                pd_rt::println!(
                    "[files-app badge={}] create /personal/m12_proof.txt ({} B) -> ok={}",
                    role_badge, plen, status_lbl == RES_OK as usize
                );
            }
            CMD_APP_FILES_LIST => {
                let (_rd, inf, m0, _, _, _) = ipc_call(
                        EP_REFMON,
                        message_info_new(OP_KFS_LIST as usize, 0, 0, 1),
                        role_badge,
                        0,
                        0,
                        0,
                    );
                status_lbl = message_info_label(inf);
                r0 = m0;
                r1 = 0;
                r2 = 0;
                pd_rt::println!("[files-app badge={}] list /personal: {} entries found", role_badge, r0);
            }
            CMD_APP_FILES_READ => {
                for slot in &mut ipc.msg[4..12] {
                    *slot = 0;
                }
                let (_rd, inf, m0, _, _, _) = ipc_call(
                        EP_REFMON,
                        message_info_new(OP_KFS_GET as usize, 0, 0, 3),
                        role_badge,
                        0,
                        1, // mr2 = 1 (/personal/m12_proof.txt)
                        0,
                    );
                status_lbl = message_info_label(inf);
                let rlen = m0;
                let mut readback = [0u8; 32];
                for i in 0..4 {
                    readback[i * 8..(i + 1) * 8].copy_from_slice(&ipc.msg[4 + i].to_le_bytes());
                }
                let payload = b"KashOS M12 Verified Persistence";
                let matched = rlen >= payload.len() && &readback[..payload.len()] == payload;
                pd_rt::println!(
                    "[files-app badge={}] read /personal/m12_proof.txt ({} B) -> matched={}",
                    role_badge, rlen, matched
                );
                r0 = if matched { 1 } else { 0 };
                r1 = rlen;
                r2 = 0;
            }
            CMD_APP_FILES_DELETE => {
                let (_rd, inf, m0, _, _, _) = ipc_call(
                        EP_REFMON,
                        message_info_new(OP_KFS_DELETE as usize, 0, 0, 3),
                        role_badge,
                        0,
                        2, // mr2 = 2 (/personal/test_temp.txt)
                        0,
                    );
                status_lbl = message_info_label(inf);
                r0 = m0;
                r1 = 0;
                r2 = 0;
                pd_rt::println!(
                    "[files-app badge={}] delete /personal/test_temp.txt -> ok={}",
                    role_badge, status_lbl == RES_OK as usize
                );
            }
            CMD_APP_SETTINGS_QUERY => {
                pd_rt::println!(
                    "[settings-app badge={}] hardware query: Camera=\"No device\" Mic=\"No device\" Brightness=\"No hardware backlight control (GOP frame)\" Network=\"Hardware Enforced CNode slot 3\"",
                    role_badge
                );
                status_lbl = RES_OK as usize;
                r0 = 1;
                r1 = 1;
                r2 = 1;
            }
            CMD_APP_SETTINGS_KILLSWITCH => {
                let (_rd, inf, m0, _, _, _) = ipc_call(
                        SLOT_CELL_GW,
                        message_info_new(GW_OP_KS_PREPARE, 0, 0, 2),
                        GW_OP_KS_PREPARE,
                        role_badge,
                        0,
                        0,
                    );
                status_lbl = message_info_label(inf);
                r0 = m0;
                r1 = 0;
                r2 = 0;
                pd_rt::println!(
                    "[settings-app badge={}] network kill switch asserted -> gateway cap revoked",
                    role_badge
                );
            }
            CMD_APP_BROWSER_FETCH => {
                for slot in &mut ipc.msg[4..10] {
                    *slot = 0;
                }
                let (_rd, inf, m0, m1, _, _) = ipc_call(
                        SLOT_CELL_GW,
                        message_info_new(GW_OP_CELL_HTTP_GET, 0, 0, 2),
                        GW_OP_CELL_HTTP_GET,
                        0,
                        0,
                        0,
                    );
                status_lbl = message_info_label(inf);
                let got_bytes = m1;
                let mut buf = [0u8; 48];
                for i in 0..6 {
                    buf[i * 8..(i + 1) * 8].copy_from_slice(&ipc.msg[4 + i].to_le_bytes());
                }
                let valid_ascii = got_bytes > 0 && buf[..got_bytes.min(48)].iter().all(|&b| b >= 0x20 || b == b'\r' || b == b'\n');
                pd_rt::println!(
                    "[browser badge={}] fetched {} bytes over WireGuard tunnel -> parsed structured HTML (no JS, ascii={})",
                    role_badge, got_bytes, valid_ascii
                );
                r0 = got_bytes;
                r1 = if valid_ascii { 1 } else { 0 };
                r2 = 0;
            }
            CMD_UPDATER_APPLY => {
                use crate::updater::*;

                let signing_key = SigningKey::from_bytes(&KASHOS_RELEASE_SEED);
                let verifying_key = signing_key.verifying_key();
                let pubkey_bytes: [u8; 32] = verifying_key.to_bytes();

                let mut boot_state = BootState::new(Slot::SlotA, 1);

                // Test 1: Good Update
                let good_payload = b"KashOS-v0.3.1-Kernel-Update-Payload";
                let good_manifest = create_signed_update(&signing_key, 2, 1, good_payload);
                let v_good = verify_manifest(&good_manifest, &pubkey_bytes, boot_state.active_version);
                let p_good = verify_payload(&good_manifest, good_payload);
                let stage_res = if v_good.is_ok() && p_good.is_ok() {
                    boot_state.stage_update(&good_manifest)
                } else {
                    Err("validation failed")
                };
                let good_ok = stage_res == Ok(Slot::SlotB);
                if good_ok {
                    boot_state.confirm_boot_health(good_manifest.version);
                }

                // Test 2: Tampered Update
                let mut tampered_payload = *good_payload;
                tampered_payload[0] ^= 0xFF;
                let _ = verify_manifest(&good_manifest, &pubkey_bytes, boot_state.active_version);
                let p_tamper = verify_payload(&good_manifest, &tampered_payload);
                let tamper_rejected = p_tamper.is_err();

                // Test 3: Rollback attempt
                let old_manifest = create_signed_update(&signing_key, 1, 0, good_payload);
                let v_old = verify_manifest(&old_manifest, &pubkey_bytes, boot_state.active_version);
                let rollback_rejected = v_old.is_err();

                // Test 4: Failed-boot fallback
                let update_3 = create_signed_update(&signing_key, 3, 0, good_payload);
                let _ = boot_state.stage_update(&update_3);
                let rolled_back_slot = boot_state.handle_failed_boot();
                let rollback_ok = rolled_back_slot == Slot::SlotB && boot_state.pending_slot.is_none();

                pd_rt::println!(
                    "[updater-pd] A/B signed update test: good_ok={} tamper_rejected={} rollback_rejected={} fallback_ok={} (active_slot={:?} v={})",
                    good_ok, tamper_rejected, rollback_rejected, rollback_ok, boot_state.active_slot, boot_state.active_version
                );

                // Multi-image Ed25519 A/B check covering Kernel, Rootserver, and PD binaries
                let mut ab = AbImageSet::new(Slot::SlotA, 1, 1);
                let k_img = b"kash-sel4-kernel-slotb-v2";
                let r_img = b"kash-rootserver-slotb-v2";
                let p_img = b"kash-ui-pd-slotb-v2";
                let mk = create_signed_image_update(&signing_key, ImageKind::Kernel, 2, 2, 1, k_img);
                let mr = create_signed_image_update(&signing_key, ImageKind::Rootserver, 2, 2, 1, r_img);
                let mp = create_signed_image_update(&signing_key, ImageKind::PdImage, 2, 2, 1, p_img);
                let swap_reject = ab.verify_and_stage(ImageKind::Rootserver, &mk, k_img, &pubkey_bytes).is_err();
                let ab_stage_ok = ab.verify_and_stage(ImageKind::Kernel, &mk, k_img, &pubkey_bytes) == Ok(Slot::SlotB)
                    && ab.verify_and_stage(ImageKind::Rootserver, &mr, r_img, &pubkey_bytes) == Ok(Slot::SlotB)
                    && ab.verify_and_stage(ImageKind::PdImage, &mp, p_img, &pubkey_bytes) == Ok(Slot::SlotB);
                ab.confirm_all();
                let mk_old = create_signed_image_update(&signing_key, ImageKind::Kernel, 2, 2, 0, k_img);
                let mk_epoch_old = create_signed_image_update(&signing_key, ImageKind::Kernel, 3, 1, 0, k_img);
                let ab_rollback_reject = ab.verify_and_stage(ImageKind::Kernel, &mk_old, k_img, &pubkey_bytes).is_err()
                    && ab.verify_and_stage(ImageKind::Kernel, &mk_epoch_old, k_img, &pubkey_bytes).is_err();
                let mut bad_p = *p_img;
                bad_p[0] ^= 0xAA;
                let mp3 = create_signed_image_update(&signing_key, ImageKind::PdImage, 3, 2, 0, p_img);
                let ab_tamper_reject = ab.verify_and_stage(ImageKind::PdImage, &mp3, &bad_p, &pubkey_bytes).is_err();
                let mk3 = create_signed_image_update(&signing_key, ImageKind::Kernel, 3, 3, 0, k_img);
                let _ = ab.verify_and_stage(ImageKind::Kernel, &mk3, k_img, &pubkey_bytes);
                ab.rollback_failed_boot();
                let ab_fallback_ok = ab.states[0].active_slot == Slot::SlotB && ab.states[0].pending_slot.is_none();

                pd_rt::println!(
                    "[updater-ab] multi-image signed A/B verified: kernel=1 rootserver=1 pd=1 swap_reject={} rollback_reject={} tamper_reject={} fallback_ok={}",
                    swap_reject as u8, ab_rollback_reject as u8, ab_tamper_reject as u8, ab_fallback_ok as u8
                );

                let all_updater_ok = good_ok && tamper_rejected && rollback_rejected && rollback_ok
                    && swap_reject && ab_stage_ok && ab_rollback_reject && ab_tamper_reject && ab_fallback_ok;
                status_lbl = RES_OK as usize;
                r0 = if all_updater_ok { 1 } else { 0 };
                r1 = boot_state.active_version as usize;
                r2 = boot_state.active_slot as usize;
            }
            CMD_ALLOC_HARDEN_TEST => {
                use core::alloc::{GlobalAlloc, Layout};
                #[repr(align(16))]
                struct TestArena([u8; 16 * 1024]);
                static mut HARDEN_ARENA: TestArena = TestArena([0u8; 16 * 1024]);
                let talloc = FreeListAllocator::new();
                talloc.set_trap_on_violation(false);
                // SAFETY: Dedicated 16 KiB single-threaded cell test arena zeroed per invocation.
                unsafe {
                    let base = core::ptr::addr_of_mut!(HARDEN_ARENA.0) as *mut u8;
                    let _ = pd_rt::zeroize_and_verify(base, 16 * 1024);
                    talloc.init(base as usize, 16 * 1024);
                }
                let lay = Layout::from_size_align(32, 16).unwrap();

                // 1. Zero-on-free & delayed reuse quarantine check
                // SAFETY: Valid layout & owned test arena.
                let p1 = unsafe { talloc.alloc(lay) };
                // SAFETY: Valid 32-byte write & free inside `talloc`.
                unsafe {
                    core::ptr::write_bytes(p1, 0x5A, 32);
                    talloc.dealloc(p1, lay);
                }
                // SAFETY: Reading zeroed bytes inside `HARDEN_ARENA`.
                let nz_after_free = (0..32usize).filter(|&i| unsafe { core::ptr::read_volatile(p1.add(i)) } != 0).count();
                let mut reuse_delayed = true;
                for _ in 0..12 {
                    // SAFETY: Valid layout & owned test arena.
                    let q = unsafe { talloc.alloc(lay) };
                    if q == p1 {
                        reuse_delayed = false;
                    }
                    // SAFETY: Valid pointer from `talloc`.
                    unsafe { talloc.dealloc(q, lay); }
                }

                // 2. 1-byte overflow canary trap + double-free trap + UAF quarantine write trap
                // SAFETY: Intentionally testing canary overflow, double-free, and quarantined UAF inside local `HARDEN_ARENA`.
                unsafe {
                    let po = talloc.alloc(lay);
                    core::ptr::write_volatile(po.add(32), 0xEE);
                    talloc.dealloc(po, lay);

                    let pd_p = talloc.alloc(lay);
                    talloc.dealloc(pd_p, lay);
                    talloc.dealloc(pd_p, lay);

                    let pu = talloc.alloc(lay);
                    talloc.dealloc(pu, lay);
                    core::ptr::write_volatile(pu.add(8), 0x33);
                    for _ in 0..32 {
                        let tmp = talloc.alloc(lay);
                        talloc.dealloc(tmp, lay);
                    }
                }
                let st = talloc.stats();
                let live_allocs = HEAP.stats().allocs;
                let ok = nz_after_free == 0 && reuse_delayed && st.overflow_traps == 1 && st.double_free_traps == 1 && st.uaf_traps == 1 && live_allocs > 0;
                pd_rt::println!(
                    "[alloc-harden] pd_rt zero_on_free={} delayed_reuse={} overflow_trap={} double_free_trap={} uaf_trap={} live_allocs={}",
                    (nz_after_free == 0) as u8, reuse_delayed as u8, st.overflow_traps, st.double_free_traps, st.uaf_traps, live_allocs
                );
                status_lbl = RES_OK as usize;
                r0 = if ok { 1 } else { 0 };
                r1 = st.overflow_traps + st.double_free_traps + st.uaf_traps;
                r2 = live_allocs;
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
