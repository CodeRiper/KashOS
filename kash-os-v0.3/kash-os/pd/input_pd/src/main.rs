//! KashOS Isolated PS/2 Input Protection Domain (`input-pd`).
//! Holds ONLY `IOPORT_PS2 (0x60..=0x64)` and `EP_INPUT` Send-only capability.
//! Reads live hardware PS/2 keyboard scancodes in a real polling loop (zero hardcoded keys).

#![no_std]
#![no_main]

use core::panic::PanicInfo;
use pd_rt::println;
use pd_rt::syscall::{
    message_info_new, sel4_send, sel4_x86_ioport_in8,
};

const EP_INPUT: usize = 1;
const IOPORT_PS2: usize = 2;

#[panic_handler]
fn panic(info: &PanicInfo<'_>) -> ! {
    pd_rt::panic_halt("input-pd", info)
}

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start() -> ! {
    // Drain any pre-existing scancode bytes buffered before input-pd took ownership.
    for _ in 0..32 {
        // SAFETY: Slot 2 holds IOPort capability 0x60..=0x64.
        match unsafe { sel4_x86_ioport_in8(IOPORT_PS2, 0x64) } {
            Ok(st) if (st & 0x01) != 0 => {
                // SAFETY: Reading data port 0x60 clears OBF.
                let _ = unsafe { sel4_x86_ioport_in8(IOPORT_PS2, 0x60) };
            }
            _ => break,
        }
    }

    println!("[input-pd] PS/2 scancode loop online (caps: ep_input Send + ioport 0x60..=0x64 only)");

    loop {
        for _ in 0..2000 {
            core::hint::spin_loop();
        }
        // SAFETY: Slot 2 holds IOPort capability 0x60..=0x64.
        if let Ok(status) = unsafe { sel4_x86_ioport_in8(IOPORT_PS2, 0x64) } {
            if (status & 0x01) != 0 {
                // SAFETY: OBF set; read raw hardware Set 1 scancode from port 0x60.
                if let Ok(scancode) = unsafe { sel4_x86_ioport_in8(IOPORT_PS2, 0x60) } {
                    // Skip AUX mouse data (status bit 5) and zero bytes
                    if (status & 0x20) == 0 && scancode != 0 {
                        // SAFETY: Slot 1 holds Send capability for `EP_INPUT`.
                        unsafe {
                            sel4_send(
                                EP_INPUT,
                                message_info_new(1, 0, 0, 1),
                                scancode as usize,
                                0,
                                0,
                                0,
                            );
                        }
                    }
                }
            }
        }
    }
}
