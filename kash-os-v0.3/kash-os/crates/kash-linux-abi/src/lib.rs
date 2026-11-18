//! # kash-linux-abi
//!
//! A gVisor-style user-space Linux syscall ABI personality server for KashOS cells.
//! Intercepts and dispatches x86_64 Linux system calls from static musl binaries,
//! mapping them to isolated cell memory, KashFS, and gateway-pd sockets.

#![no_std]

pub mod elf;
pub mod engine;
pub mod syscall;
pub mod types;

pub use elf::{parse_header, parse_phdr, ElfError, ElfHeader, ProgramHeader};
pub use engine::{LinuxVm, Registers, STACK_SIZE};
pub use syscall::{FdType, LinuxProcessContext, SyscallTraceEntry, MAX_FDS};
pub use types::*;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_uname_structure() {
        let u = Utsname::new();
        assert_eq!(&u.sysname[..5], b"Linux");
        assert_eq!(&u.nodename[..9], b"kash-cell");
        assert_eq!(&u.machine[..6], b"x86_64");
    }

    #[test]
    fn test_syscall_dispatch_write_and_uname() {
        let mut ctx = LinuxProcessContext::new(1001, 0x10000, 0x20000, true, true);
        let mut mem = [0u8; 4096];
        let mem_base = 0x1000;

        // Test sys_uname
        let ret = ctx.dispatch(0x1000, SYS_UNAME, 0x1100, 0, 0, 0, 0, 0, &mut mem, mem_base);
        assert_eq!(ret, 0);
        assert_eq!(&mem[0x100..0x105], b"Linux");

        // Test sys_write to stdout (fd=1)
        let msg = b"Hello KashOS Linux ABI!\n";
        mem[0x200..0x200 + msg.len()].copy_from_slice(msg);
        let ret_w = ctx.dispatch(0x1000, SYS_WRITE, 1, 0x1200, msg.len() as u64, 0, 0, 0, &mut mem, mem_base);
        assert_eq!(ret_w, msg.len() as i64);
        assert_eq!(&ctx.stdout_buf[..ctx.stdout_len], msg);
    }

    #[test]
    fn test_syscall_permission_enforcement() {
        // Untrusted cell with no network and no storage
        let mut ctx = LinuxProcessContext::new(1006, 0x10000, 0x20000, false, false);
        let mut mem = [0u8; 4096];
        let mem_base = 0x1000;

        // Try socket -> should be denied with EPERM
        let sock = ctx.dispatch(0x1000, SYS_SOCKET, 2, 1, 0, 0, 0, 0, &mut mem, mem_base);
        assert_eq!(sock, EPERM);

        // Try openat -> should be denied with EPERM
        let fd = ctx.dispatch(0x1000, SYS_OPENAT, 0, 0x1200, 0, 0, 0, 0, &mut mem, mem_base);
        assert_eq!(fd, EPERM);
    }

    #[test]
    fn test_execute_hello_elf() {
        let hello_bytes = include_bytes!("../../../../../tests/fixtures/linux_bin/hello.elf");
        let mut mem = [0u8; 65536];
        let mut vm = LinuxVm::load_elf(hello_bytes, &mut mem, 1003, true, true).expect("load hello");
        let res = vm.run().expect("run hello");
        assert_eq!(res, 0);
        let out = core::str::from_utf8(&vm.ctx.stdout_buf[..vm.ctx.stdout_len]).unwrap();
        assert!(out.contains("Hello from Linux musl static ELF on KashOS seL4!"));
    }

    #[test]
    fn test_execute_coreutils_elf() {
        let cu_bytes = include_bytes!("../../../../../tests/fixtures/linux_bin/coreutils.elf");
        let mut mem = [0u8; 65536];
        let mut vm = LinuxVm::load_elf(cu_bytes, &mut mem, 1003, true, true).expect("load coreutils");
        let res = vm.run().expect("run coreutils");
        assert_eq!(res, 0);
        let out = core::str::from_utf8(&vm.ctx.stdout_buf[..vm.ctx.stdout_len]).unwrap();
        assert!(out.contains("coreutils: uname -a: Linux kash-cell 6.1.0-kash #1 SMP x86_64"));
    }

    #[test]
    fn test_execute_curl_elf() {
        let curl_bytes = include_bytes!("../../../../../tests/fixtures/linux_bin/curl_app.elf");
        let mut mem = [0u8; 65536];
        let mut vm = LinuxVm::load_elf(curl_bytes, &mut mem, 1003, true, true).expect("load curl");
        let res = vm.run().expect("run curl");
        assert_eq!(res, 0);
        let out = core::str::from_utf8(&vm.ctx.stdout_buf[..vm.ctx.stdout_len]).unwrap();
        assert!(out.contains("curl: HTTP fetch completed successfully over gateway-pd socket"));
    }

    #[test]
    fn test_execute_gui_tty_elf() {
        let gui_bytes = include_bytes!("../../../../../tests/fixtures/linux_bin/gui_tty_app.elf");
        let mut mem = [0u8; 65536];
        let mut vm = LinuxVm::load_elf(gui_bytes, &mut mem, 1003, true, true).expect("load gui");
        let res = vm.run().expect("run gui");
        assert_eq!(res, 0);
        let out = core::str::from_utf8(&vm.ctx.stdout_buf[..vm.ctx.stdout_len]).unwrap();
        assert!(out.contains("KashOS Linux TTY Window: 80x25 Terminal Surface"));
    }
}
