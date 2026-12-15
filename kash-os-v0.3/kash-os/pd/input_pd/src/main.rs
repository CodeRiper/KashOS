//! KashOS Isolated PS/2 Keyboard & Aux Mouse Input Protection Domain (`input-pd`).
//! Holds ONLY `IOPORT_PS2 (0x60..=0x64)` and `EP_INPUT` Send-only capability.
//! Initializes the 8042 PS/2 auxiliary mouse (`0xA8`, `0xD4/0xF4`, IntelliMouse wheel probe)
//! and forwards live hardware PS/2 keyboard scancodes and mouse packet bytes to `ui-pd`.

#![no_std]
#![no_main]

use core::panic::PanicInfo;
use core::sync::atomic::Ordering;
use pd_rt::println;
use pd_rt::proto::{
    SharedInputPage, INPUT_LBL_KEY, INPUT_LBL_MOUSE_BATCH, INPUT_LBL_MOUSE_CFG,
    INPUT_LBL_RING_WAKE, INPUT_RING_MAGIC, INPUT_RING_VADDR,
};
use pd_rt::syscall::{
    message_info_new, sel4_irq_handler_ack, sel4_nbsend, sel4_send, sel4_wait, sel4_x86_ioport_in8,
    sel4_x86_ioport_out8,
};

const EP_INPUT: usize = 1;
const IOPORT_PS2: usize = 2;
const NTFN_INPUT_IRQ: usize = 3;
const IRQ_HANDLER_KBD: usize = 4;
const IRQ_HANDLER_MOUSE: usize = 5;

#[global_allocator]
static ALLOC: pd_rt::heap::FreeListAllocator = pd_rt::heap::FreeListAllocator::new();

#[panic_handler]
fn panic(info: &PanicInfo<'_>) -> ! {
    pd_rt::panic_halt("input-pd", info)
}

// SAFETY: Caller must ensure exclusive controller ownership and valid mapped MMIO/DMA/IOPort caps for `ps2_wait_write`.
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

// SAFETY: Caller must ensure exclusive controller ownership and valid mapped MMIO/DMA/IOPort caps for `ps2_wait_read_aux`.
unsafe fn ps2_wait_read_aux() -> Option<u8> {
    for _ in 0..100_000 {
        // SAFETY: Caller ensures slot 2 holds IOPORT 0x60..=0x64.
        if let Ok(st) = unsafe { sel4_x86_ioport_in8(IOPORT_PS2, 0x64) } {
            if (st & 0x01) != 0 {
                let b = unsafe { sel4_x86_ioport_in8(IOPORT_PS2, 0x60) }.ok()?;
                if (st & 0x20) != 0 {
                    return Some(b);
                }
            }
        }
    }
    None
}

// SAFETY: Caller must ensure exclusive controller ownership and valid mapped MMIO/DMA/IOPort caps for `ps2_wait_read_any`.
unsafe fn ps2_wait_read_any() -> Option<u8> {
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

// SAFETY: Caller must ensure exclusive controller ownership and valid mapped MMIO/DMA/IOPort caps for `ps2_mouse_cmd`.
unsafe fn ps2_mouse_cmd(cmd: u8) -> u8 {
    // SAFETY: Caller holds IOPORT 0x60..=0x64.
    unsafe {
        ps2_wait_write();
        let _ = sel4_x86_ioport_out8(IOPORT_PS2, 0x64, 0xD4);
        ps2_wait_write();
        let _ = sel4_x86_ioport_out8(IOPORT_PS2, 0x60, cmd);
        ps2_wait_read_aux().or_else(|| ps2_wait_read_any()).unwrap_or(0)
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
    let (ack_enable, has_wheel, dev_id) = unsafe {
        ps2_wait_write();
        let _ = sel4_x86_ioport_out8(IOPORT_PS2, 0x64, 0xA8);
        ps2_wait_write();
        let _ = sel4_x86_ioport_out8(IOPORT_PS2, 0x64, 0x20);
        let cfg = ps2_wait_read_any().unwrap_or(0x45);
        ps2_wait_write();
        let _ = sel4_x86_ioport_out8(IOPORT_PS2, 0x64, 0x60);
        ps2_wait_write();
        // Enable IRQ 1 (kbd), IRQ 12 (mouse), Set 1 translation, and enable both clocks (clear bits 4, 5)
        let new_cfg = (cfg | 0x03 | 0x40) & !0x30;
        let _ = sel4_x86_ioport_out8(IOPORT_PS2, 0x60, new_cfg);

        // Set default parameters on mouse & reset scaling 1:1
        let _ = ps2_mouse_cmd(0xF6);
        // Set sample rate 100 Hz cleanly
        let _ = ps2_mouse_cmd(0xF3);
        let _ = ps2_mouse_cmd(100);

        // Try IntelliMouse sample-rate sequence [0xF3, 200, 0xF3, 100, 0xF3, 80] + Get Device ID (0xF2)
        for &b in &[0xF3u8, 200, 0xF3, 100, 0xF3, 80] {
            let _ = ps2_mouse_cmd(b);
        }
        let ack_id = ps2_mouse_cmd(0xF2);
        let mut dev_id = ps2_wait_read_aux().unwrap_or(0);
        if ack_id != 0xFA && (ack_id == 0 || ack_id == 3 || ack_id == 4) {
            dev_id = ack_id;
        }
        let ack = ps2_mouse_cmd(0xF4); // Enable Data Reporting

        // Drain any leftover status/ack bytes before entering the main loop
        for _ in 0..32 {
            if let Ok(st) = sel4_x86_ioport_in8(IOPORT_PS2, 0x64) {
                if (st & 0x01) != 0 {
                    let _ = sel4_x86_ioport_in8(IOPORT_PS2, 0x60);
                } else {
                    break;
                }
            } else {
                break;
            }
        }
        // Explicitly unmask/ack both IOAPIC IRQs right before waiting so edge triggers never stall
        let _ = sel4_irq_handler_ack(IRQ_HANDLER_KBD);
        let _ = sel4_irq_handler_ack(IRQ_HANDLER_MOUSE);
        (ack, dev_id == 3 || dev_id == 4, dev_id)
    };

    // Initialize lock-free shared input ring page mapped at INPUT_RING_VADDR
    // SAFETY: seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer.
    let ring = unsafe { &*(INPUT_RING_VADDR as *const SharedInputPage) };
    ring.ps2_cfg_wheel.store(has_wheel as u32, Ordering::Release);
    ring.magic.store(INPUT_RING_MAGIC, Ordering::Release);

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
        "[input-pd] PS/2 aux mouse enabled (0xD4/0xF4 ack=0x{:02x}, dev_id={}, wheel={})",
        ack_enable, dev_id, has_wheel
    );

    loop {
        // SAFETY: seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer.
        let _badge = unsafe { sel4_wait(NTFN_INPUT_IRQ) };

        loop {
            let mut key_buf = [0u8; 64];
            let mut key_n = 0usize;
            let mut aux_buf = [0u8; 192];
            let mut aux_n = 0usize;

            // Drain hardware 8042 FIFO completely before acknowledging IRQs or sending IPC
            for _ in 0..256 {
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
                if (status & 0x20) != 0 {
                    if aux_n < aux_buf.len() {
                        aux_buf[aux_n] = byte;
                        aux_n += 1;
                    }
                } else if byte != 0 && key_n < key_buf.len() {
                    key_buf[key_n] = byte;
                    key_n += 1;
                }
            }

            // Acknowledge IOAPIC edge-triggered IRQ lines BEFORE sending IPC so hardware never overflows
            // SAFETY: TCB / IRQ capability management on kernel-validated domain slots.
            let _ = unsafe { sel4_irq_handler_ack(IRQ_HANDLER_KBD) };
            // SAFETY: TCB / IRQ capability management on kernel-validated domain slots.
            let _ = unsafe { sel4_irq_handler_ack(IRQ_HANDLER_MOUSE) };

            // Push mouse bytes in packed 4-byte batches + keyboard scancodes into lock-free shared ring
            // so ui-pd NEVER misses clicks or motion even when busy rendering a frame.
            let mut pushed = false;
            let mut i = 0usize;
            while i < aux_n {
                let cnt = (aux_n - i).min(4);
                let b0 = aux_buf[i] as usize;
                let b1 = if cnt > 1 { aux_buf[i + 1] as usize } else { 0 };
                let b2 = if cnt > 2 { aux_buf[i + 2] as usize } else { 0 };
                let b3 = if cnt > 3 { aux_buf[i + 3] as usize } else { 0 };
                let mr0 = cnt | (b0 << 8) | (b1 << 16) | (b2 << 24);
                let w0 = (INPUT_LBL_MOUSE_BATCH as u64) | ((mr0 as u64) << 32);
                let w1 = b3 as u64;
                if ring.push_ps2(w0, w1) {
                    pushed = true;
                } else {
                    // SAFETY: seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer.
                    unsafe {
                        sel4_nbsend(
                            EP_INPUT,
                            message_info_new(INPUT_LBL_MOUSE_BATCH, 0, 0, 2),
                            mr0,
                            b3,
                            0,
                            0,
                        );
                    }
                }
                i += cnt;
            }

            // Dispatch keyboard scancodes into ring cleanly (with IPC fallback if ring full)
            for &byte in &key_buf[..key_n] {
                let w0 = (INPUT_LBL_KEY as u64) | ((byte as u64) << 16);
                if ring.push_ps2(w0, 0) {
                    pushed = true;
                } else {
                    // SAFETY: seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer.
                    unsafe {
                        sel4_nbsend(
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

            if pushed {
                // SAFETY: seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer.
                unsafe {
                    let _ = sel4_nbsend(
                        EP_INPUT,
                        message_info_new(INPUT_LBL_RING_WAKE, 0, 0, 0),
                        0,
                        0,
                        0,
                        0,
                    );
                }
            }

            // If new bytes arrived while we sent IPCs, keep draining instead of sleeping on an already-consumed edge
            // SAFETY: VSpace / IOPort / IOSpace capability syscall within authorized driver or rootserver slots.
            let more = unsafe { sel4_x86_ioport_in8(IOPORT_PS2, 0x64) }
                .map(|s| (s & 0x01) != 0)
                .unwrap_or(false);
            if !more {
                break;
            }
        }
    }
}
