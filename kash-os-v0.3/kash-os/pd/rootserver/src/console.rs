//! Console output for KashOS seL4 Root Task via COM1 UART IOPort capability (and debug put-char fallback).

use core::fmt::{self, Write};
use core::sync::atomic::{AtomicBool, Ordering};

static CONSOLE_LOCK: AtomicBool = AtomicBool::new(false);

pub struct ConsoleLockGuard;

impl ConsoleLockGuard {
    pub fn acquire() -> Self {
        while CONSOLE_LOCK
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        ConsoleLockGuard
    }
}

impl Drop for ConsoleLockGuard {
    fn drop(&mut self) {
        CONSOLE_LOCK.store(false, Ordering::Release);
    }
}

#[no_mangle]
static mut CONSOLE_SAVED_RSP: usize = 0;

static mut COM1_IOPORT_CAP: usize = 0;

/// Register the dedicated COM1 IOPort capability (ports 0x3F8..=0x3FF)
/// so that user-visible output is emitted directly to hardware COM1 UART
/// without relying on seL4 debug syscalls (required for release builds).
#[cfg(feature = "selftest")]
pub fn register_com1_ioport(cap: usize) {
    // SAFETY: Single-threaded PD static state synchronized by sequential domain event loop.
    unsafe {
        COM1_IOPORT_CAP = cap;
    }
}

#[cfg(not(feature = "selftest"))]
pub fn register_com1_ioport(_cap: usize) {}

pub fn has_com1_ioport() -> bool {
    // SAFETY: Single-threaded PD static state synchronized by sequential domain event loop.
    cfg!(feature = "selftest") && unsafe { COM1_IOPORT_CAP != 0 }
}

/// Emit a single character to the serial console (compiled out in release builds).
#[inline(never)]
pub fn putc(c: u8) {
    #[cfg(not(feature = "selftest"))]
    {
        let _ = c;
    }
    #[cfg(feature = "selftest")]
    {
        if c == b'\n' {
            putc(b'\r');
        }
        // SAFETY: seL4 x86_64 syscall ABI via syscall instruction preserving rsp in r12.
        unsafe {
            if COM1_IOPORT_CAP != 0 {
                // Write directly to COM1 Data Register (0x3F8) via seL4 IOPort capability
                let _ = crate::syscall::sel4_x86_ioport_out8(COM1_IOPORT_CAP, 0x3F8, c);
                return;
            }
            core::arch::asm!(
                "lea r11, [rip + CONSOLE_SAVED_RSP]",
                "mov [r11], rsp",
                "syscall",
                "lea r11, [rip + CONSOLE_SAVED_RSP]",
                "mov rsp, [r11]",
                inout("rdx") -9isize => _,
                inout("rdi") c as usize => _,
                out("rax") _,
                out("rcx") _,
                out("rsi") _,
                out("r8")  _,
                out("r9")  _,
                out("r10") _,
                out("r11") _,
                options(nostack),
            );
        }
    }
}

/// Emit a string slice to the seL4 microkernel debug console.
pub fn puts(s: &str) {
    for &b in s.as_bytes() {
        putc(b);
    }
}

/// A zero-allocation formatter for seL4 console output.
pub struct ConsoleWriter;

impl Write for ConsoleWriter {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        puts(s);
        Ok(())
    }

    fn write_char(&mut self, c: char) -> fmt::Result {
        let mut buf = [0u8; 4];
        let s = c.encode_utf8(&mut buf);
        puts(s);
        Ok(())
    }
}

pub fn print_locked(args: fmt::Arguments<'_>) {
    let _guard = ConsoleLockGuard::acquire();
    let _ = ConsoleWriter.write_fmt(args);
}

pub fn println_locked(args: fmt::Arguments<'_>) {
    let _guard = ConsoleLockGuard::acquire();
    let _ = ConsoleWriter.write_fmt(args);
    putc(b'\n');
}

#[cfg(feature = "selftest")]
#[macro_export]
macro_rules! klog {
    () => {
        $crate::console::println_locked(core::format_args!(""));
    };
    ($($arg:tt)*) => {{
        $crate::console::println_locked(core::format_args!($($arg)*));
    }};
}

#[cfg(not(feature = "selftest"))]
#[macro_export]
macro_rules! klog {
    () => {{}};
    ($($arg:tt)*) => {{}};
}

#[cfg(feature = "selftest")]
#[macro_export]
macro_rules! eprintln {
    ($($arg:tt)*) => {{
        $crate::console::println_locked(core::format_args!($($arg)*));
    }};
}

#[cfg(not(feature = "selftest"))]
#[macro_export]
macro_rules! eprintln {
    ($($arg:tt)*) => {{}};
}

#[cfg(feature = "selftest")]
#[macro_export]
macro_rules! print {
    ($($arg:tt)*) => {{
        $crate::console::print_locked(core::format_args!($($arg)*));
    }};
}

#[cfg(not(feature = "selftest"))]
#[macro_export]
macro_rules! print {
    ($($arg:tt)*) => {{}};
}

#[cfg(feature = "selftest")]
#[macro_export]
macro_rules! println {
    () => {
        $crate::console::println_locked(core::format_args!(""));
    };
    ($($arg:tt)*) => {{
        $crate::console::println_locked(core::format_args!($($arg)*));
    }};
}

#[cfg(not(feature = "selftest"))]
#[macro_export]
macro_rules! println {
    () => {{}};
    ($($arg:tt)*) => {{}};
}
