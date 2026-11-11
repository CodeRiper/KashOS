//! Console output for KashOS seL4 Root Task via seL4_SysDebugPutChar.

use core::fmt::{self, Write};

#[no_mangle]
static mut CONSOLE_SAVED_RSP: usize = 0;

/// Emit a single character to the seL4 microkernel debug serial console.
#[inline(never)]
pub fn putc(c: u8) {
    if c == b'\n' {
        putc(b'\r');
    }
    // SAFETY: seL4_SysDebugPutChar (-9) is an official seL4 debug syscall.
    // rsp is saved to CONSOLE_SAVED_RSP using rip-relative addressing and r11.
    // seL4 clears rsp on sysretq; we restore rsp from CONSOLE_SAVED_RSP.
    // All scratch registers clobbered by syscall/sysret are declared to rustc.
    // Callee-saved registers (rbx, rbp, r12-r15) are strictly preserved.
    unsafe {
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

#[macro_export]
macro_rules! print {
    ($($arg:tt)*) => {{
        use core::fmt::Write as _;
        let _ = $crate::console::ConsoleWriter.write_fmt(core::format_args!($($arg)*));
    }};
}

#[macro_export]
macro_rules! println {
    () => {
        $crate::console::putc(b'\n');
    };
    ($($arg:tt)*) => {{
        use core::fmt::Write as _;
        let _ = $crate::console::ConsoleWriter.write_fmt(core::format_args!($($arg)*));
        $crate::console::putc(b'\n');
    }};
}
