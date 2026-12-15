//! Minimal seL4 DebugPutChar console driver (works from any Ring 3 Protection Domain
//! without IOPort capabilities on debug-enabled seL4 builds).

use core::fmt::{self, Write};
use core::sync::atomic::{AtomicBool, Ordering};

static RT_CONSOLE_LOCK: AtomicBool = AtomicBool::new(false);
static RT_DEBUG_PRINT_ENABLED: AtomicBool = AtomicBool::new(cfg!(feature = "selftest"));

pub fn set_debug_print_enabled(enabled: bool) {
    RT_DEBUG_PRINT_ENABLED.store(enabled, Ordering::Release);
}

struct DebugConsole;

impl Write for DebugConsole {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        if !cfg!(feature = "selftest") || !RT_DEBUG_PRINT_ENABLED.load(Ordering::Relaxed) {
            return Ok(());
        }
        for &b in s.as_bytes() {
            if b == b'\n' {
                crate::syscall::sel4_debug_put_char(b'\r');
            }
            crate::syscall::sel4_debug_put_char(b);
        }
        Ok(())
    }
}

pub fn _print(args: fmt::Arguments<'_>) {
    if !cfg!(feature = "selftest") {
        return;
    }
    while RT_CONSOLE_LOCK
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
    let mut con = DebugConsole;
    let _ = con.write_fmt(args);
    RT_CONSOLE_LOCK.store(false, Ordering::Release);
}

#[cfg(feature = "selftest")]
#[macro_export]
macro_rules! klog {
    () => ($crate::print!("\n"));
    ($($arg:tt)*) => ($crate::print!("{}\n", core::format_args!($($arg)*)));
}

#[cfg(not(feature = "selftest"))]
#[macro_export]
macro_rules! klog {
    () => {{}};
    ($($arg:tt)*) => {{}};
}

#[cfg(feature = "selftest")]
#[macro_export]
macro_rules! print {
    ($($arg:tt)*) => {
        $crate::console::_print(core::format_args!($($arg)*))
    };
}

#[cfg(not(feature = "selftest"))]
#[macro_export]
macro_rules! print {
    ($($arg:tt)*) => {{}};
}

#[cfg(feature = "selftest")]
#[macro_export]
macro_rules! println {
    () => ($crate::print!("\n"));
    ($($arg:tt)*) => ($crate::print!("{}\n", core::format_args!($($arg)*)));
}

#[cfg(not(feature = "selftest"))]
#[macro_export]
macro_rules! println {
    () => {{}};
    ($($arg:tt)*) => {{}};
}
