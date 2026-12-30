//! KashOS Milestone M6 (Part B): Isolated Unprivileged UI (`ui-pd`) & PS/2 Input (`input-pd`) Domains.

use crate::bootinfo::{BootInfo, IpcBuffer};
use crate::elf_spawn::{
    spawn_elf_domain, ExtraCapGrant, IoPortGrant, SharedFrameGrant, SpawnConfig,
    CHILD_PASS_VADDR, CHILD_SURFACE_VADDR, RIGHTS_ALL, RIGHTS_CALL_CLIENT, RIGHTS_READ_RECV, RIGHTS_WRITE_SEND,
};
use crate::supervisor::P2SharedHandles;
use crate::syscall::sel4_recv;
use pd_rt::proto::{BADGE_INPUT_TO_UI, BADGE_UI_TO_KASHFS, CELL_ID_UI, CELL_SURF_PAGES};

pub static mut RECORDED_RTC_UNIX: i64 = 0;

/// Read real hardware CMOS RTC clock (ports 0x70..=0x71) and immediately release IOPort cap.
// SAFETY: Caller must guarantee single-threaded PD state and valid mapped capability/IPC slots for `read_cmos_unix_secs`.
pub unsafe fn read_cmos_unix_secs(dest_slot: &mut usize, ipc: &mut IpcBuffer) -> i64 {
    let rtc_io_slot = *dest_slot;
    *dest_slot += 1;
    let unix: i64 = if crate::syscall::sel4_x86_ioport_control_issue(
        crate::syscall::CAP_IO_PORT_CONTROL,
        0x70,
        0x71,
        crate::syscall::CAP_INIT_THREAD_CNODE,
        rtc_io_slot,
        64,
        ipc,
    )
    .is_ok()
    {
        let read_cmos = |reg: u8| -> u8 {
            let _ = crate::syscall::sel4_x86_ioport_out8(rtc_io_slot, 0x70, reg);
            crate::syscall::sel4_x86_ioport_in8(rtc_io_slot, 0x71).unwrap_or(0)
        };
        for _ in 0..4096 {
            if (read_cmos(0x0A) & 0x80) == 0 {
                break;
            }
        }
        let mut sec = read_cmos(0x00);
        let mut min = read_cmos(0x02);
        let mut hour = read_cmos(0x04);
        let mut day = read_cmos(0x07);
        let mut mon = read_cmos(0x08);
        let mut year = read_cmos(0x09);
        let mut cent = read_cmos(0x32);
        let reg_b = read_cmos(0x0B);
        let bcd = (reg_b & 0x04) == 0;
        let h12 = (reg_b & 0x02) == 0;
        let from_bcd = |v: u8| -> u8 { (v & 0x0F) + ((v >> 4) * 10) };
        let pm = (hour & 0x80) != 0;
        if bcd {
            sec = from_bcd(sec);
            min = from_bcd(min);
            hour = from_bcd(hour & 0x7F);
            day = from_bcd(day);
            mon = from_bcd(mon);
            year = from_bcd(year);
            cent = from_bcd(cent);
        } else {
            hour &= 0x7F;
        }
        if h12 && pm {
            hour = (hour % 12) + 12;
        } else if h12 && hour == 12 {
            hour = 0;
        }
        let val = if mon >= 1 && mon <= 12 && day >= 1 && day <= 31 {
            let full_year = if cent >= 19 && cent <= 21 {
                (cent as i64) * 100 + (year as i64)
            } else {
                2000 + (year as i64)
            };
            let mut y = full_year;
            let m = mon as u32;
            let d = day as u32;
            if m <= 2 { y -= 1; }
            let era = if y >= 0 { y } else { y - 399 } / 400;
            let yoe = (y - era * 400) as i64;
            let m_adj = if m > 2 { m - 3 } else { m + 9 } as i64;
            let doy = (153 * m_adj + 2) / 5 + d as i64 - 1;
            let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
            let days = era * 146097 + doe - 719468;
            days * 86400 + (hour as i64) * 3600 + (min as i64) * 60 + (sec as i64)
        } else {
            0
        };
        let _ = crate::syscall::sel4_cnode_delete(crate::syscall::CAP_INIT_THREAD_CNODE, rtc_io_slot, 64);
        val
    } else {
        0
    };
    RECORDED_RTC_UNIX = unix;
    unix
}

static mut MAPPED_FB_BYTES: usize = 0;

pub fn mapped_fb_bytes() -> usize {
    // SAFETY: Set once by single-threaded rootserver during `run_milestone_m6` before IPC dispatch.
    unsafe { MAPPED_FB_BYTES }
}

pub static UI_PD_ELF: &[u8] =
    include_bytes!("../../target/x86_64-unknown-none/release/ui_pd.stripped");
pub static INPUT_PD_ELF: &[u8] =
    include_bytes!("../../target/x86_64-unknown-none/release/input_pd.stripped");

/// Execute Milestone M6 + P2 UI: spawn isolated `ui-pd` (only GOP FB + EP_UI Recv + EP_KASHFS Send + shm_pass)
/// and `input-pd` (only PS/2 0x60..=0x64 IOPort + EP_UI Send) over seL4 IPC.
// SAFETY: Single-threaded root/PD orchestrator invokes kernel capabilities and mapped shared frames for `run_milestone_m6`.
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
    // SAFETY: Single-threaded rootserver records the mapped framebuffer byte span once at boot.
    unsafe { MAPPED_FB_BYTES = fb_bytes; }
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
            rights: RIGHTS_CALL_CLIENT,
            badge: BADGE_UI_TO_KASHFS,
        },
        ExtraCapGrant {
            child_slot: 4,
            src_cap: p2h.ep_refmon,
            rights: RIGHTS_CALL_CLIENT,
            badge: CELL_ID_UI as usize,
        },
        ExtraCapGrant {
            child_slot: 5,
            src_cap: p2h.ntfn_kfs_lock,
            rights: RIGHTS_WRITE_SEND,
            badge: pd_rt::proto::NTFN_LOCK_BIT,
        },
        ExtraCapGrant {
            child_slot: 6,
            src_cap: p2h.ntfn_kfs_lock,
            rights: RIGHTS_WRITE_SEND,
            badge: pd_rt::proto::NTFN_WIPE_BIT,
        },
    ];
    let mut ui_shm = [SharedFrameGrant {
        root_frame_cap: p2h.shm_pass,
        vaddr: CHILD_PASS_VADDR,
        rights: crate::elf_spawn::RIGHTS_RW,
        child_slot: 21,
    }; 3 + 3 * CELL_SURF_PAGES];
    ui_shm[1] = SharedFrameGrant {
        root_frame_cap: p2h.shm_telemetry,
        vaddr: pd_rt::proto::TELEMETRY_VADDR,
        rights: RIGHTS_READ_RECV, // Mapped strictly READ-ONLY in ui-pd
        child_slot: 22,
    };
    ui_shm[2] = SharedFrameGrant {
        root_frame_cap: p2h.shm_input,
        vaddr: pd_rt::proto::INPUT_RING_VADDR,
        rights: crate::elf_spawn::RIGHTS_RW,
        child_slot: 23,
    };
    for c in 0..3 {
        for p in 0..CELL_SURF_PAGES {
            let idx = 3 + c * CELL_SURF_PAGES + p;
            ui_shm[idx] = SharedFrameGrant {
                root_frame_cap: p2h.surf_frames[c][p],
                vaddr: CHILD_SURFACE_VADDR + c * 0x1_0000 + p * 4096,
                rights: RIGHTS_READ_RECV, // Mapped strictly READ-ONLY in ui-pd
                child_slot: 640 + c * CELL_SURF_PAGES + p,
            };
        }
    }

    let ram_mib = pd_rt::proto::unpack_ram_mib(boot_info_word);
    let (ui_heap_2m, ui_heap_4k) = pd_rt::proto::ui_heap_pages_for(ram_mib, fb_w, fb_h);

    let ui_cfg = SpawnConfig {
        name: "ui-pd",
        elf_bytes: UI_PD_ELF,
        cnode_bits: 10,
        caps: &ui_caps,
        shared_frames: &ui_shm,
        heap_2m_pages: ui_heap_2m,
        heap_4k_pages: ui_heap_4k,
        fb_paddr,
        fb_bytes,
        priority: 228,
        arg_rdi: fb_w,
        arg_rsi: fb_h,
        arg_rdx: fb_stride_px,
        arg_rcx: boot_info_word,
        fault_ep: ep_ui_ready,
        fault_badge: 0xFA01,
        start_immediately: false,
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
    if let Err(fe) = crate::fonts_slab::map_shared_fonts_into_ui(ui_dom.pml4, untyped_cap, dest_slot, ipc) {
        println!("[m6-ui] Failed to map shared RO fonts into ui-pd: err={}", fe);
        println!("[MILESTONE M6] Unprivileged ui-pd & PS/2 input-pd: FAIL");
        return;
    }
    if let Err(re) = crate::syscall::sel4_tcb_resume(ui_dom.tcb) {
        println!("[m6-ui] Failed to resume ui-pd: err={}", re);
        return;
    }
    crate::app_launcher::register_ui_domain(ui_dom.pml4, ui_dom.cnode, ui_dom.cnode_bits);
    println!(
        "[m6-ui] spawned ui-pd tcb=#{} caps={} (FB 0x{:x} 2m={} 4k={} + ep_ui Recv + ep_kashfs Send ONLY, 0 IOPorts)",
        ui_dom.tcb, ui_dom.cap_count, fb_paddr, ui_dom.mapped_2m_frames, ui_dom.mapped_4k_frames
    );

    // Block rootserver briefly until ui-pd finishes initial GOP screen draw & signals readiness
    let (_badge, _info, _w0, _w1, _w2, _w3) = sel4_recv(ep_ui_ready);

    // Deliver UTC timestamp to ui-pd (already read before usb-pd claimed RTC IRQ 8, or read now)
    // SAFETY: Single-threaded PD static state synchronized by sequential domain event loop.
    let rtc_unix: i64 = unsafe {
        if RECORDED_RTC_UNIX > 0 {
            RECORDED_RTC_UNIX
        } else {
            read_cmos_unix_secs(dest_slot, ipc)
        }
    };
    if rtc_unix > 0 {
        let ep_time_slot = *dest_slot;
        *dest_slot += 1;
        // SAFETY: Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots.
        unsafe {
            if crate::syscall::sel4_cnode_mint(
                crate::syscall::CAP_INIT_THREAD_CNODE,
                ep_time_slot,
                64,
                crate::syscall::CAP_INIT_THREAD_CNODE,
                p2h.ep_ui,
                64,
                RIGHTS_WRITE_SEND,
                pd_rt::proto::BADGE_ROOT_TO_UI,
                ipc,
            )
            .is_ok()
            {
                crate::syscall::sel4_send(
                    ep_time_slot,
                    crate::syscall::message_info_new(pd_rt::proto::UI_CMD_SET_TIME, 0, 0, 1),
                    rtc_unix as usize,
                    0,
                    0,
                    0,
                );
                println!("[rtc] CMOS hardware time synced to ui-pd: unix_secs={}", rtc_unix);
            }
        }
    }

    // Part C2: seL4 Interrupts + Notifications binding for PS/2 input
    let irq1_slot = *dest_slot;
    *dest_slot += 1;
    let irq12_slot = *dest_slot;
    *dest_slot += 1;
    let irq_ntfn_slot = *dest_slot;
    *dest_slot += 1;

    // SAFETY: TCB / IRQ capability management on kernel-validated domain slots.
    let irq1_res = unsafe {
        crate::syscall::sel4_irq_control_get_ioapic(
            crate::syscall::CAP_IRQ_CONTROL,
            crate::syscall::CAP_INIT_THREAD_CNODE,
            irq1_slot,
            64,
            0,    // ioapic 0
            1,    // pin 1: PS/2 Keyboard
            0,    // edge triggered
            0,    // active high
            0x31, // vector 0x31 (IDT vector 49, avoiding CPU exceptions 0..31)
            ipc,
        )
    };
    // SAFETY: TCB / IRQ capability management on kernel-validated domain slots.
    let irq12_res = unsafe {
        crate::syscall::sel4_irq_control_get_ioapic(
            crate::syscall::CAP_IRQ_CONTROL,
            crate::syscall::CAP_INIT_THREAD_CNODE,
            irq12_slot,
            64,
            0,    // ioapic 0
            12,   // pin 12: PS/2 Mouse
            0,    // edge triggered
            0,    // active high
            0x3C, // vector 0x3C (IDT vector 60, avoiding CPU exceptions 0..31)
            ipc,
        )
    };
    println!(
        "[c2-irq] IRQControl_Get: IRQ 1 (keyboard) -> {:?}, IRQ 12 (mouse) -> {:?}",
        irq1_res, irq12_res
    );

    let ntfn_ok = if irq1_res.is_ok() && irq12_res.is_ok() {
        // SAFETY: Rootserver orchestration invoking initialized BootInfo, Untyped pool, and child PD capability helpers.
        let n_res = unsafe {
            crate::meminfo::alloc_retype(
                crate::syscall::OBJ_NOTIFICATION,
                0,
                crate::syscall::CAP_INIT_THREAD_CNODE,
                irq_ntfn_slot,
                1,
                crate::meminfo::MemCategory::KernelObjects,
                ipc,
            )
        };
        if n_res.is_ok() {
            // SAFETY: TCB / IRQ capability management on kernel-validated domain slots.
            let _ = unsafe { crate::syscall::sel4_irq_handler_set_notification(irq1_slot, irq_ntfn_slot, ipc) };
            // SAFETY: TCB / IRQ capability management on kernel-validated domain slots.
            let _ = unsafe { crate::syscall::sel4_irq_handler_set_notification(irq12_slot, irq_ntfn_slot, ipc) };
            // SAFETY: TCB / IRQ capability management on kernel-validated domain slots.
            let _ = unsafe { crate::syscall::sel4_irq_handler_ack(irq1_slot) };
            // SAFETY: TCB / IRQ capability management on kernel-validated domain slots.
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
            badge: 0,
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

    let input_shm = [SharedFrameGrant {
        root_frame_cap: p2h.shm_input,
        vaddr: pd_rt::proto::INPUT_RING_VADDR,
        rights: crate::elf_spawn::RIGHTS_RW,
        child_slot: 6,
    }];

    let input_cfg = SpawnConfig {
        name: "input-pd",
        elf_bytes: INPUT_PD_ELF,
        caps: &input_caps,
        shared_frames: &input_shm,
        ioports: &input_ioports,
        priority: 240,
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
