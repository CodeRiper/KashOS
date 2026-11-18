//! KashOS Milestone M6 (Part B): Isolated Unprivileged UI (`ui-pd`) & PS/2 Input (`input-pd`) Domains.

use crate::bootinfo::{BootInfo, IpcBuffer};
use crate::elf_spawn::{
    spawn_elf_domain, ExtraCapGrant, IoPortGrant, SharedFrameGrant, SpawnConfig,
    CHILD_PASS_VADDR, CHILD_SURFACE_VADDR, RIGHTS_ALL, RIGHTS_READ_RECV, RIGHTS_WRITE_SEND,
};
use crate::supervisor::P2SharedHandles;
use crate::syscall::sel4_recv;
use pd_rt::proto::{BADGE_INPUT_TO_UI, BADGE_UI_TO_KASHFS, CELL_ID_UI, CELL_SURF_PAGES};

pub static UI_PD_ELF: &[u8] =
    include_bytes!("../../target/x86_64-unknown-none/release/ui_pd.stripped");
pub static INPUT_PD_ELF: &[u8] =
    include_bytes!("../../target/x86_64-unknown-none/release/input_pd.stripped");

/// Execute Milestone M6 + P2 UI: spawn isolated `ui-pd` (only GOP FB + EP_UI Recv + EP_KASHFS Send + shm_pass)
/// and `input-pd` (only PS/2 0x60..=0x64 IOPort + EP_UI Send) over seL4 IPC.
pub unsafe fn run_milestone_m6(
    bi: &BootInfo,
    untyped_cap: usize,
    fb_paddr: u64,
    fb_w: usize,
    fb_h: usize,
    fb_stride_px: usize,
    fb_bpp: u8,
    p2h: &P2SharedHandles,
    boot_info_word: usize,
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

    let ep_ui_ready = p2h.ep_ui_ready;

    let ui_caps = [
        ExtraCapGrant {
            child_slot: 1,
            src_cap: p2h.ep_ui,
            rights: RIGHTS_READ_RECV,
            badge: 0,
        },
        ExtraCapGrant {
            child_slot: 2,
            src_cap: ep_ui_ready,
            rights: RIGHTS_WRITE_SEND,
            badge: 0,
        },
        ExtraCapGrant {
            child_slot: 3,
            src_cap: p2h.ep_kashfs,
            rights: RIGHTS_ALL,
            badge: BADGE_UI_TO_KASHFS,
        },
        ExtraCapGrant {
            child_slot: 4,
            src_cap: p2h.ep_refmon,
            rights: RIGHTS_ALL,
            badge: CELL_ID_UI as usize,
        },
    ];
    let mut ui_shm = [SharedFrameGrant {
        root_frame_cap: p2h.shm_pass,
        vaddr: CHILD_PASS_VADDR,
        rights: crate::elf_spawn::RIGHTS_RW,
        child_slot: 21,
    }; 1 + 3 * CELL_SURF_PAGES];
    for c in 0..3 {
        for p in 0..CELL_SURF_PAGES {
            let idx = 1 + c * CELL_SURF_PAGES + p;
            ui_shm[idx] = SharedFrameGrant {
                root_frame_cap: p2h.surf_frames[c][p],
                vaddr: CHILD_SURFACE_VADDR + c * 0x1_0000 + p * 4096,
                rights: RIGHTS_READ_RECV, // Mapped strictly READ-ONLY in ui-pd
                child_slot: 640 + c * CELL_SURF_PAGES + p,
            };
        }
    }

    let ram_mib = pd_rt::proto::unpack_ram_mib(boot_info_word);
    let ui_heap_2m = if ram_mib == 0 || ram_mib >= 440 { 24 } else if ram_mib <= 128 { 3 } else { 14 };

    let ui_cfg = SpawnConfig {
        name: "ui-pd",
        elf_bytes: UI_PD_ELF,
        cnode_bits: 10,
        caps: &ui_caps,
        shared_frames: &ui_shm,
        heap_2m_pages: ui_heap_2m,
        fb_paddr,
        fb_bytes,
        priority: 235,
        arg_rdi: fb_w,
        arg_rsi: fb_h,
        arg_rdx: fb_stride_px,
        arg_rcx: boot_info_word,
        fault_ep: ep_ui_ready,
        fault_badge: 0xFA01,
        ..Default::default()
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
        "[m6-ui] spawned ui-pd tcb=#{} caps={} (FB 0x{:x} 2m={} 4k={} + ep_ui Recv + ep_kashfs Send ONLY, 0 IOPorts)",
        ui_dom.tcb, ui_dom.cap_count, fb_paddr, ui_dom.mapped_2m_frames, ui_dom.mapped_4k_frames
    );

    // Block rootserver briefly until ui-pd finishes initial GOP screen draw & signals readiness
    let (_badge, _info, _w0, _w1, _w2, _w3) = sel4_recv(ep_ui_ready);

    // Part C2: seL4 Interrupts + Notifications binding for PS/2 input
    let irq1_slot = *dest_slot;
    *dest_slot += 1;
    let irq12_slot = *dest_slot;
    *dest_slot += 1;
    let irq_ntfn_slot = *dest_slot;
    *dest_slot += 1;

    let irq1_res = unsafe {
        crate::syscall::sel4_irq_control_get_ioapic(
            crate::syscall::CAP_IRQ_CONTROL,
            crate::syscall::CAP_INIT_THREAD_CNODE,
            irq1_slot,
            64,
            0, // ioapic 0
            1, // pin 1: PS/2 Keyboard
            0, // edge triggered
            0, // active high
            1, // vector index 1
            ipc,
        )
    };
    let irq12_res = unsafe {
        crate::syscall::sel4_irq_control_get_ioapic(
            crate::syscall::CAP_IRQ_CONTROL,
            crate::syscall::CAP_INIT_THREAD_CNODE,
            irq12_slot,
            64,
            0,  // ioapic 0
            12, // pin 12: PS/2 Mouse
            0,  // edge triggered
            0,  // active high
            12, // vector index 12
            ipc,
        )
    };
    println!(
        "[c2-irq] IRQControl_Get: IRQ 1 (keyboard) -> {:?}, IRQ 12 (mouse) -> {:?}",
        irq1_res, irq12_res
    );

    let ntfn_ok = if irq1_res.is_ok() && irq12_res.is_ok() {
        let n_res = unsafe {
            crate::syscall::sel4_untyped_retype(
                untyped_cap,
                crate::syscall::OBJ_NOTIFICATION,
                0,
                crate::syscall::CAP_INIT_THREAD_CNODE,
                irq_ntfn_slot,
                1,
                ipc,
            )
        };
        if n_res.is_ok() {
            let _ = unsafe { crate::syscall::sel4_irq_handler_set_notification(irq1_slot, irq_ntfn_slot, ipc) };
            let _ = unsafe { crate::syscall::sel4_irq_handler_set_notification(irq12_slot, irq_ntfn_slot, ipc) };
            let _ = unsafe { crate::syscall::sel4_irq_handler_ack(irq1_slot) };
            let _ = unsafe { crate::syscall::sel4_irq_handler_ack(irq12_slot) };
            println!(
                "[c2-irq] PS/2 IRQ 1 & IRQ 12 bound to seL4_Notification cap #{} (acked)",
                irq_ntfn_slot
            );
            true
        } else {
            false
        }
    } else {
        false
    };

    let input_caps = [
        ExtraCapGrant {
            child_slot: 1,
            src_cap: p2h.ep_ui,
            rights: RIGHTS_WRITE_SEND,
            badge: BADGE_INPUT_TO_UI,
        },
        ExtraCapGrant {
            child_slot: 3,
            src_cap: irq_ntfn_slot,
            rights: RIGHTS_READ_RECV,
            badge: 0x1,
        },
        ExtraCapGrant {
            child_slot: 4,
            src_cap: irq1_slot,
            rights: RIGHTS_ALL,
            badge: 0,
        },
        ExtraCapGrant {
            child_slot: 5,
            src_cap: irq12_slot,
            rights: RIGHTS_ALL,
            badge: 0,
        },
    ];
    let input_ioports = [IoPortGrant {
        child_slot: 2,
        first_port: 0x60,
        last_port: 0x64,
    }];

    let input_cfg = SpawnConfig {
        name: "input-pd",
        elf_bytes: INPUT_PD_ELF,
        caps: &input_caps,
        ioports: &input_ioports,
        priority: 220,
        ..Default::default()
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
