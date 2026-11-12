//! KashOS Milestone M6 (Part B): Isolated Unprivileged UI (`ui-pd`) & PS/2 Input (`input-pd`) Domains.

use crate::bootinfo::{BootInfo, IpcBuffer};
use crate::elf_spawn::{
    spawn_elf_domain, ExtraCapGrant, IoPortGrant, SpawnConfig, RIGHTS_READ_RECV, RIGHTS_WRITE_SEND,
};
use crate::syscall::{sel4_recv, sel4_untyped_retype, CAP_INIT_THREAD_CNODE, OBJ_ENDPOINT};

static UI_PD_ELF: &[u8] =
    include_bytes!("../../target/x86_64-unknown-none/release/ui_pd.stripped");
static INPUT_PD_ELF: &[u8] =
    include_bytes!("../../target/x86_64-unknown-none/release/input_pd.stripped");

/// Execute Milestone M6: spawn isolated `ui-pd` (only GOP FB + EP_INPUT Recv) and
/// `input-pd` (only PS/2 0x60..=0x64 IOPort + EP_INPUT Send) over seL4 IPC.
pub unsafe fn run_milestone_m6(
    bi: &BootInfo,
    untyped_cap: usize,
    fb_paddr: u64,
    fb_w: usize,
    fb_h: usize,
    fb_stride_px: usize,
    fb_bpp: u8,
    dest_slot: &mut usize,
    ipc: &mut IpcBuffer,
) {
    println!("--- [MILESTONE M6] Isolated Display Compositor & PS/2 Input PDs ---");

    if fb_paddr == 0 || fb_w == 0 || fb_h == 0 || fb_stride_px == 0 || fb_bpp != 32 {
        println!(
            "[m6-ui] Invalid or missing GOP/VBE framebuffer in BootInfo (paddr=0x{:x} {}x{} stride={} bpp={})",
            fb_paddr, fb_w, fb_h, fb_stride_px, fb_bpp
        );
        println!("[MILESTONE M6] Unprivileged ui-pd & PS/2 input-pd: FAIL");
        return;
    }

    let fb_bytes = fb_stride_px.saturating_mul(fb_h).saturating_mul(4);
    println!(
        "[m6-ui] BootInfo GOP framebuffer: phys=0x{:x} {}x{} stride_px={} bpp={} bytes={}",
        fb_paddr, fb_w, fb_h, fb_stride_px, fb_bpp, fb_bytes
    );

    let ep_input = *dest_slot;
    *dest_slot += 1;
    if let Err(e) = sel4_untyped_retype(
        untyped_cap,
        OBJ_ENDPOINT,
        0,
        CAP_INIT_THREAD_CNODE,
        ep_input,
        1,
        ipc,
    ) {
        println!("[m6-ui] Failed to create EP_INPUT endpoint: {:?}", e);
        println!("[MILESTONE M6] Unprivileged ui-pd & PS/2 input-pd: FAIL");
        return;
    }

    let ep_ui_ready = *dest_slot;
    *dest_slot += 1;
    if let Err(e) = sel4_untyped_retype(
        untyped_cap,
        OBJ_ENDPOINT,
        0,
        CAP_INIT_THREAD_CNODE,
        ep_ui_ready,
        1,
        ipc,
    ) {
        println!("[m6-ui] Failed to create EP_UI_READY endpoint: {:?}", e);
        println!("[MILESTONE M6] Unprivileged ui-pd & PS/2 input-pd: FAIL");
        return;
    }

    let ui_caps = [
        ExtraCapGrant {
            child_slot: 1,
            src_cap: ep_input,
            rights: RIGHTS_READ_RECV,
            badge: 0,
        },
        ExtraCapGrant {
            child_slot: 2,
            src_cap: ep_ui_ready,
            rights: RIGHTS_WRITE_SEND,
            badge: 0,
        },
    ];

    let ui_cfg = SpawnConfig {
        name: "ui-pd",
        elf_bytes: UI_PD_ELF,
        fault_ep: 0,
        fault_badge: 0,
        caps: &ui_caps,
        ioports: &[],
        heap_2m_pages: 0,
        fb_paddr,
        fb_bytes,
        priority: 250,
        arg_rdi: fb_w,
        arg_rsi: fb_h,
        arg_rdx: fb_stride_px,
        arg_rcx: 0,
        start_immediately: true,
    };

    let ui_dom = match spawn_elf_domain(bi, &ui_cfg, untyped_cap, dest_slot, ipc) {
        Ok(d) => d,
        Err(e) => {
            println!("[m6-ui] Failed to spawn ui-pd: err={}", e);
            println!("[MILESTONE M6] Unprivileged ui-pd & PS/2 input-pd: FAIL");
            return;
        }
    };
    println!(
        "[m6-ui] spawned ui-pd tcb=#{} caps={} (FB 0x{:x} 2m={} 4k={} + ep_input Recv ONLY, 0 IOPorts)",
        ui_dom.tcb, ui_dom.cap_count, fb_paddr, ui_dom.mapped_2m_frames, ui_dom.mapped_4k_frames
    );

    // Block rootserver briefly until ui-pd finishes initial GOP screen draw & signals readiness
    let (_badge, _info, _w0, _w1, _w2, _w3) = sel4_recv(ep_ui_ready);

    let input_caps = [ExtraCapGrant {
        child_slot: 1,
        src_cap: ep_input,
        rights: RIGHTS_WRITE_SEND,
        badge: 0,
    }];
    let input_ioports = [IoPortGrant {
        child_slot: 2,
        first_port: 0x60,
        last_port: 0x64,
    }];

    let input_cfg = SpawnConfig {
        name: "input-pd",
        elf_bytes: INPUT_PD_ELF,
        fault_ep: 0,
        fault_badge: 0,
        caps: &input_caps,
        ioports: &input_ioports,
        heap_2m_pages: 0,
        fb_paddr: 0,
        fb_bytes: 0,
        priority: 248,
        arg_rdi: 0,
        arg_rsi: 0,
        arg_rdx: 0,
        arg_rcx: 0,
        start_immediately: true,
    };

    let input_dom = match spawn_elf_domain(bi, &input_cfg, untyped_cap, dest_slot, ipc) {
        Ok(d) => d,
        Err(e) => {
            println!("[m6-ui] Failed to spawn input-pd: err={}", e);
            println!("[MILESTONE M6] Unprivileged ui-pd & PS/2 input-pd: FAIL");
            return;
        }
    };
    println!(
        "[m6-ui] spawned input-pd tcb=#{} caps={} (IOPort 0x60..=0x64 + ep_input Send ONLY)",
        input_dom.tcb, input_dom.cap_count
    );
    println!(
        "[MILESTONE M6] Unprivileged ui-pd (GOP FB 0x{:x} {}x{}) & input-pd (PS/2 0x60..=0x64): SUCCESS",
        fb_paddr, fb_w, fb_h
    );
}
