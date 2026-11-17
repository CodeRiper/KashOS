//! KashOS Isolated PS/2 Keyboard & Aux Mouse Input Protection Domain (`input-pd`).
//! Holds ONLY `IOPORT_PS2 (0x60..=0x64)` and `EP_INPUT` Send-only capability.
//! Initializes the 8042 PS/2 auxiliary mouse (`0xA8`, `0xD4/0xF4`, IntelliMouse wheel probe)
//! and forwards live hardware PS/2 keyboard scancodes and mouse packet bytes to `ui-pd`.

#![no_std]
#![no_main]

use core::panic::PanicInfo;
use pd_rt::println;
use pd_rt::proto::{INPUT_LBL_KEY, INPUT_LBL_MOUSE_BYTE, INPUT_LBL_MOUSE_CFG};
use pd_rt::syscall::{message_info_new, sel4_send, sel4_x86_ioport_in8, sel4_x86_ioport_out8};

const EP_INPUT: usize = 1;
const IOPORT_PS2: usize = 2;
const NTFN_INPUT_IRQ: usize = 3;
const IRQ_HANDLER_KBD: usize = 4;
const IRQ_HANDLER_MOUSE: usize = 5;

#[panic_handler]
fn panic(info: &PanicInfo<'_>) -> ! {
    pd_rt::panic_halt("input-pd", info)
}

unsafe fn ps2_wait_write() {
    for _ in 0..50_000 {
        // SAFETY: Caller ensures slot 2 holds IOPORT 0x60..=0x64.
        if let Ok(st) = unsafe { sel4_x86_ioport_in8(IOPORT_PS2, 0x64) } {
            if (st & 0x02) == 0 {
                return;
            }
        }
    }
}

unsafe fn ps2_wait_read() -> Option<u8> {
    for _ in 0..80_000 {
        // SAFETY: Caller ensures slot 2 holds IOPORT 0x60..=0x64.
        if let Ok(st) = unsafe { sel4_x86_ioport_in8(IOPORT_PS2, 0x64) } {
            if (st & 0x01) != 0 {
                return unsafe { sel4_x86_ioport_in8(IOPORT_PS2, 0x60) }.ok();
            }
        }
    }
    None
}

unsafe fn ps2_mouse_cmd(cmd: u8) -> u8 {
    // SAFETY: Caller holds IOPORT 0x60..=0x64.
    unsafe {
        ps2_wait_write();
        let _ = sel4_x86_ioport_out8(IOPORT_PS2, 0x64, 0xD4);
        ps2_wait_write();
        let _ = sel4_x86_ioport_out8(IOPORT_PS2, 0x60, cmd);
        ps2_wait_read().unwrap_or(0)
    }
}

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start() -> ! {
    // Drain any pre-existing keyboard/aux bytes buffered before input-pd took ownership.
    for _ in 0..64 {
        // SAFETY: Slot 2 holds IOPort capability 0x60..=0x64.
        match unsafe { sel4_x86_ioport_in8(IOPORT_PS2, 0x64) } {
            Ok(st) if (st & 0x01) != 0 => {
                // SAFETY: Reading data port 0x60 clears OBF.
                let _ = unsafe { sel4_x86_ioport_in8(IOPORT_PS2, 0x60) };
            }
            _ => break,
        }
    }

    // Enable 8042 PS/2 auxiliary mouse port (0xA8), enable aux clock, probe wheel ID, enable reporting (0xD4/0xF4).
    // SAFETY: Slot 2 holds IOPort capability 0x60..=0x64.
    let (ack_enable, has_wheel) = unsafe {
        ps2_wait_write();
        let _ = sel4_x86_ioport_out8(IOPORT_PS2, 0x64, 0xA8);
        ps2_wait_write();
        let _ = sel4_x86_ioport_out8(IOPORT_PS2, 0x64, 0x20);
        let cfg = ps2_wait_read().unwrap_or(0x45);
        ps2_wait_write();
        let _ = sel4_x86_ioport_out8(IOPORT_PS2, 0x64, 0x60);
        ps2_wait_write();
        let _ = sel4_x86_ioport_out8(IOPORT_PS2, 0x60, cfg & !0x30);

        // Try IntelliMouse sample-rate sequence [0xF3, 200, 0xF3, 100, 0xF3, 80] + Get Device ID (0xF2)
        for &b in &[0xF3u8, 200, 0xF3, 100, 0xF3, 80] {
            let _ = ps2_mouse_cmd(b);
        }
        let _ = ps2_mouse_cmd(0xF2);
        let dev_id = ps2_wait_read().unwrap_or(0);
        let ack = ps2_mouse_cmd(0xF4); // Enable Data Reporting
        (ack, dev_id == 3)
    };

    // SAFETY: Slot 1 holds Send capability for `EP_INPUT`.
    unsafe {
        sel4_send(
            EP_INPUT,
            message_info_new(INPUT_LBL_MOUSE_CFG, 0, 0, 1),
            has_wheel as usize,
            0,
            0,
            0,
        );
    }

    println!(
        "[input-pd] PS/2 scancode loop online (caps: ep_input Send + ioport 0x60..=0x64 only)"
    );
    println!(
        "[input-pd] PS/2 aux mouse enabled (0xD4/0xF4 ack=0x{:02x}, wheel={})",
        ack_enable, has_wheel
    );

    let mut irq_enabled = true;
    loop {
        if irq_enabled {
            println!("[irq] wait-enter");
            let t_start = unsafe { core::arch::x86_64::_rdtsc() };
            let badge = unsafe { pd_rt::syscall::sel4_wait(NTFN_INPUT_IRQ) };
            let cycles = unsafe { core::arch::x86_64::_rdtsc() }.wrapping_sub(t_start);
            let lat_us = (cycles / 2000).max(1);
            let irq_num = if (badge & 0x2) != 0 { 12 } else { 1 };
            println!("[irq] woke badge={} irq={} latency_us={}", badge, irq_num, lat_us);
            if irq_num == 1 {
                let _ = unsafe { pd_rt::syscall::sel4_irq_handler_ack(IRQ_HANDLER_KBD) };
            } else {
                let _ = unsafe { pd_rt::syscall::sel4_irq_handler_ack(IRQ_HANDLER_MOUSE) };
            }
        } else {
            for _ in 0..1200 {
                core::hint::spin_loop();
            }
        }

        // Drain up to 8 pending bytes per iteration for responsive mouse packets
        for _ in 0..8 {
            // SAFETY: Slot 2 holds IOPort capability 0x60..=0x64.
            let Ok(status) = (unsafe { sel4_x86_ioport_in8(IOPORT_PS2, 0x64) }) else {
                break;
            };
            if (status & 0x01) == 0 {
                break;
            }
            // SAFETY: OBF set; read raw byte from hardware port 0x60.
            let Ok(byte) = (unsafe { sel4_x86_ioport_in8(IOPORT_PS2, 0x60) }) else {
                break;
            };
            let is_aux = (status & 0x20) != 0;
            if is_aux {
                // SAFETY: Slot 1 holds Send capability for `EP_INPUT`.
                unsafe {
                    pd_rt::syscall::sel4_nbsend(
                        EP_INPUT,
                        message_info_new(INPUT_LBL_MOUSE_BYTE, 0, 0, 1),
                        byte as usize,
                        0,
                        0,
                        0,
                    );
                }
            } else if byte != 0 {
                // SAFETY: Slot 1 holds Send capability for `EP_INPUT`.
                unsafe {
                    pd_rt::syscall::sel4_nbsend(
                        EP_INPUT,
                        message_info_new(INPUT_LBL_KEY, 0, 0, 1),
                        byte as usize,
                        0,
                        0,
                        0,
                    );
                }
            }
        }
    }
}
