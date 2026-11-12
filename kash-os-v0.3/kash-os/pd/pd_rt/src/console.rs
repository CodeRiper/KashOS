//! Minimal seL4 DebugPutChar console driver (works from any Ring 3 Protection Domain
//! without IOPort capabilities on debug-enabled seL4 builds).

use core::fmt::{self, Write};

struct DebugConsole;

impl Write for DebugConsole {
    fn write_str(&mut self, s: &str) -> fmt::Result {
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
    let mut con = DebugConsole;
    let _ = con.write_fmt(args);
}

#[macro_export]
macro_rules! print {
    ($($arg:tt)*) => {
        $crate::console::_print(core::format_args!($($arg)*))
    };
}

#[macro_export]
macro_rules! println {
    () => ($crate::print!("\n"));
    ($($arg:tt)*) => ($crate::print!("{}\n", core::format_args!($($arg)*)));
}
