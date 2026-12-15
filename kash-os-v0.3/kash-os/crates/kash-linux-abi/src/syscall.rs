//! Linux syscall dispatcher and isolated in-cell VFS/POSIX personality environment (L1–L3).

use crate::types::*;

pub const MAX_FDS: usize = 8;
pub const MAX_VFS_FILES: usize = 8;
pub const VFS_PATH_CAP: usize = 48;
pub const VFS_DATA_CAP: usize = 512;
pub const STDOUT_CAPACITY: usize = 1024;
pub const STDIN_CAPACITY: usize = 256;
pub const TRACE_CAPACITY: usize = 32;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FdType {
    Unused,
    Stdin,
    Stdout,
    Stderr,
    File { vfs_idx: usize, offset: usize },
    Socket { connected: bool },
}

#[derive(Clone, Copy)]
pub struct VfsFile {
    pub used: bool,
    pub readonly: bool,
    pub path: [u8; VFS_PATH_CAP],
    pub path_len: usize,
    pub data: [u8; VFS_DATA_CAP],
    pub len: usize,
}

impl VfsFile {
    pub const fn empty() -> Self {
        Self {
            used: false,
            readonly: false,
            path: [0u8; VFS_PATH_CAP],
            path_len: 0,
            data: [0u8; VFS_DATA_CAP],
            len: 0,
        }
    }

    pub fn name(&self) -> &[u8] {
        &self.path[..self.path_len]
    }
}

#[derive(Clone, Copy, Debug)]
pub struct SyscallTraceEntry {
    pub nr: u64,
    pub arg0: u64,
    pub arg1: u64,
    pub arg2: u64,
    pub ret: i64,
    pub rip: u64,
    pub opcode: u16,
}

pub struct LinuxProcessContext {
    pub pid: u64,
    pub uid: u32,
    pub gid: u32,
    pub brk: u64,
    pub initial_brk: u64,
    pub max_brk: u64,
    pub mmap_cursor: u64,
    pub fds: [FdType; MAX_FDS],
    pub vfs: [VfsFile; MAX_VFS_FILES],
    pub stdin_buf: [u8; STDIN_CAPACITY],
    pub stdin_len: usize,
    pub stdin_pos: usize,
    pub stdout_buf: [u8; STDOUT_CAPACITY],
    pub stdout_len: usize,
    pub trace: [SyscallTraceEntry; TRACE_CAPACITY],
    pub trace_count: usize,
    pub network_allowed: bool,
    pub storage_allowed: bool,
    pub now_secs: i64,
    pub now_nsec: i64,
    pub rng_state: u64,
    pub futex_ops: usize,
    pub clear_child_tid: u64,
    pub exit_code: Option<i32>,
}

impl LinuxProcessContext {
    pub fn new(pid: u64, initial_brk: u64, max_brk: u64, network_allowed: bool, storage_allowed: bool) -> Self {
        let mut fds = [FdType::Unused; MAX_FDS];
        fds[0] = FdType::Stdin;
        fds[1] = FdType::Stdout;
        fds[2] = FdType::Stderr;

        let mut vfs = [VfsFile::empty(); MAX_VFS_FILES];
        let mut ctx = Self {
            pid,
            uid: 1000,
            gid: 1000,
            brk: initial_brk,
            initial_brk,
            max_brk,
            mmap_cursor: max_brk,
            fds,
            vfs,
            stdin_buf: [0u8; STDIN_CAPACITY],
            stdin_len: 0,
            stdin_pos: 0,
            stdout_buf: [0u8; STDOUT_CAPACITY],
            stdout_len: 0,
            trace: [SyscallTraceEntry { nr: 0, arg0: 0, arg1: 0, arg2: 0, ret: 0, rip: 0, opcode: 0 }; TRACE_CAPACITY],
            trace_count: 0,
            network_allowed,
            storage_allowed,
            now_secs: 1_765_000_000,
            now_nsec: 123_456_789,
            rng_state: 0x9E37_79B9_7F4A_7C15 ^ pid.wrapping_mul(0xBF58_476D_1CE4_E5B9),
            futex_ops: 0,
            clear_child_tid: 0,
            exit_code: None,
        };
        let _ = ctx.seed_vfs_file(b"/proc/version", b"Linux kash-cell 6.1.0-kash #1 SMP KashOS seL4 x86_64\n", true);
        let _ = ctx.seed_vfs_file(b"/etc/hostname", b"kash-cell\n", true);
        let _ = &mut vfs;
        ctx
    }

    pub fn set_clock(&mut self, secs: i64, nsec: i64, entropy_seed: u64) {
        if secs > 0 {
            self.now_secs = secs;
            self.now_nsec = nsec.rem_euclid(1_000_000_000);
        }
        if entropy_seed != 0 {
            self.rng_state ^= entropy_seed.rotate_left(17);
        }
    }

    pub fn set_stdin(&mut self, data: &[u8]) {
        let n = data.len().min(STDIN_CAPACITY);
        self.stdin_buf[..n].copy_from_slice(&data[..n]);
        self.stdin_len = n;
        self.stdin_pos = 0;
    }

    pub fn seed_vfs_file(&mut self, path: &[u8], content: &[u8], readonly: bool) -> bool {
        if path.len() > VFS_PATH_CAP || content.len() > VFS_DATA_CAP {
            return false;
        }
        for f in self.vfs.iter_mut() {
            if !f.used {
                f.used = true;
                f.readonly = readonly;
                f.path[..path.len()].copy_from_slice(path);
                f.path_len = path.len();
                f.data[..content.len()].copy_from_slice(content);
                f.len = content.len();
                return true;
            }
        }
        false
    }

    fn next_random_u64(&mut self) -> u64 {
        self.rng_state = self.rng_state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.rng_state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub fn record_trace(&mut self, nr: u64, arg0: u64, arg1: u64, arg2: u64, ret: i64, rip: u64, opcode: u16) {
        if self.trace_count < TRACE_CAPACITY {
            self.trace[self.trace_count] = SyscallTraceEntry { nr, arg0, arg1, arg2, ret, rip, opcode };
            self.trace_count += 1;
        }
    }

    pub fn dispatch(
        &mut self,
        rip: u64,
        nr: u64,
        a0: u64,
        a1: u64,
        a2: u64,
        a3: u64,
        _a4: u64,
        _a5: u64,
        mem: &mut [u8],
        mem_base: u64,
    ) -> i64 {
        self.now_nsec = (self.now_nsec + 1000) % 1_000_000_000;
        let ret = match nr {
            SYS_READ => self.sys_read(a0, a1, a2, mem, mem_base),
            SYS_WRITE => self.sys_write(a0, a1, a2, mem, mem_base),
            SYS_OPEN => self.sys_openat(0, a0, a1, a2, mem, mem_base),
            SYS_OPENAT => self.sys_openat(a0, a1, a2, a3, mem, mem_base),
            SYS_CLOSE => self.sys_close(a0),
            SYS_STAT | SYS_FSTAT => self.sys_fstat(a0, a1, mem, mem_base),
            SYS_LSEEK => self.sys_lseek(a0, a1 as i64, a2),
            SYS_MMAP => self.sys_mmap(a0, a1, a2, a3),
            SYS_MPROTECT => self.sys_mprotect(a0, a1, a2),
            SYS_MUNMAP => self.sys_munmap(a0, a1),
            SYS_BRK => self.sys_brk(a0),
            SYS_IOCTL => self.sys_ioctl(a0, a1, a2, mem, mem_base),
            SYS_WRITEV => self.sys_writev(a0, a1, a2, mem, mem_base),
            SYS_ACCESS => self.sys_access(a0, a1, mem, mem_base),
            SYS_SCHED_YIELD => 0,
            SYS_GETPID => self.pid as i64,
            SYS_GETUID | SYS_GETEUID => self.uid as i64,
            SYS_GETGID | SYS_GETEGID => self.gid as i64,
            SYS_GETCWD => self.sys_getcwd(a0, a1, mem, mem_base),
            SYS_SOCKET => self.sys_socket(a0, a1, a2),
            SYS_CONNECT => self.sys_connect(a0, a1, a2),
            SYS_SENDTO => self.sys_sendto(a0, a1, a2, a3),
            SYS_RECVFROM => self.sys_recvfrom(a0, a1, a2, mem, mem_base),
            SYS_EXIT | SYS_EXIT_GROUP => {
                self.exit_code = Some(a0 as i32);
                0
            }
            SYS_UNAME => self.sys_uname(a0, mem, mem_base),
            SYS_ARCH_PRCTL => 0,
            SYS_FUTEX => self.sys_futex(a0, a1, a2, mem, mem_base),
            SYS_SET_TID_ADDRESS => {
                self.clear_child_tid = a0;
                self.pid as i64
            }
            SYS_CLOCK_GETTIME => self.sys_clock_gettime(a0, a1, mem, mem_base),
            SYS_GETTIMEOFDAY => self.sys_gettimeofday(a0, mem, mem_base),
            SYS_GETRANDOM => self.sys_getrandom(a0, a1, a2, mem, mem_base),
            _ => ENOSYS,
        };

        self.record_trace(nr, a0, a1, a2, ret, rip, 0x050f);
        ret
    }

    fn sys_write(&mut self, fd: u64, buf_vaddr: u64, count: u64, mem: &[u8], mem_base: u64) -> i64 {
        if buf_vaddr < mem_base {
            return EFAULT;
        }
        let off = (buf_vaddr - mem_base) as usize;
        let cnt = count as usize;
        if off.saturating_add(cnt) > mem.len() {
            return EFAULT;
        }
        if fd == 1 || fd == 2 {
            let slice = &mem[off..off + cnt];
            for &b in slice {
                if self.stdout_len < STDOUT_CAPACITY {
                    self.stdout_buf[self.stdout_len] = b;
                    self.stdout_len += 1;
                }
            }
            return count as i64;
        }
        if fd >= MAX_FDS as u64 {
            return EBADF;
        }
        if let FdType::File { vfs_idx, offset } = self.fds[fd as usize] {
            if self.vfs[vfs_idx].readonly {
                return EPERM;
            }
            let avail = VFS_DATA_CAP.saturating_sub(offset);
            let n = cnt.min(avail);
            self.vfs[vfs_idx].data[offset..offset + n].copy_from_slice(&mem[off..off + n]);
            let new_off = offset + n;
            if new_off > self.vfs[vfs_idx].len {
                self.vfs[vfs_idx].len = new_off;
            }
            self.fds[fd as usize] = FdType::File { vfs_idx, offset: new_off };
            return n as i64;
        }
        EBADF
    }

    fn sys_writev(&mut self, fd: u64, iov_vaddr: u64, iovcnt: u64, mem: &[u8], mem_base: u64) -> i64 {
        if iovcnt == 0 || iovcnt > 16 {
            return EINVAL;
        }
        let mut total = 0i64;
        let iov_sz = core::mem::size_of::<Iovec>();
        for i in 0..iovcnt as usize {
            let item_addr = iov_vaddr + (i * iov_sz) as u64;
            if item_addr < mem_base {
                return EFAULT;
            }
            let off = (item_addr - mem_base) as usize;
            if off + iov_sz > mem.len() {
                return EFAULT;
            }
            let base = u64::from_le_bytes(mem[off..off + 8].try_into().unwrap_or([0; 8]));
            let len = u64::from_le_bytes(mem[off + 8..off + 16].try_into().unwrap_or([0; 8]));
            let w = self.sys_write(fd, base, len, mem, mem_base);
            if w < 0 {
                return w;
            }
            total += w;
        }
        total
    }

    fn sys_read(&mut self, fd: u64, buf_vaddr: u64, count: u64, mem: &mut [u8], mem_base: u64) -> i64 {
        if fd >= MAX_FDS as u64 {
            return EBADF;
        }
        if buf_vaddr < mem_base {
            return EFAULT;
        }
        let off = (buf_vaddr - mem_base) as usize;
        let cnt = count as usize;
        if off.saturating_add(cnt) > mem.len() {
            return EFAULT;
        }
        match self.fds[fd as usize] {
            FdType::Stdin => {
                let avail = self.stdin_len.saturating_sub(self.stdin_pos);
                let n = cnt.min(avail);
                mem[off..off + n].copy_from_slice(&self.stdin_buf[self.stdin_pos..self.stdin_pos + n]);
                self.stdin_pos += n;
                n as i64
            }
            FdType::File { vfs_idx, offset } => {
                let flen = self.vfs[vfs_idx].len;
                let avail = flen.saturating_sub(offset);
                let n = cnt.min(avail);
                mem[off..off + n].copy_from_slice(&self.vfs[vfs_idx].data[offset..offset + n]);
                self.fds[fd as usize] = FdType::File { vfs_idx, offset: offset + n };
                n as i64
            }
            _ => EBADF,
        }
    }

    fn sys_openat(&mut self, _dfd: u64, filename_vaddr: u64, flags: u64, _mode: u64, mem: &[u8], mem_base: u64) -> i64 {
        if !self.storage_allowed {
            return EPERM;
        }
        if filename_vaddr < mem_base {
            return EFAULT;
        }
        let off = (filename_vaddr - mem_base) as usize;
        if off >= mem.len() {
            return EFAULT;
        }
        let mut path_len = 0;
        while off + path_len < mem.len() && mem[off + path_len] != 0 {
            path_len += 1;
        }
        if path_len == 0 || path_len > VFS_PATH_CAP {
            return EINVAL;
        }
        let path = &mem[off..off + path_len];

        if path.starts_with(b"/vault") || path.starts_with(b"/personal") {
            return EACCES;
        }

        let mut found_idx: Option<usize> = None;
        for (i, f) in self.vfs.iter().enumerate() {
            if f.used && f.name() == path {
                found_idx = Some(i);
                break;
            }
        }
        let vfs_idx = match found_idx {
            Some(i) => {
                if (flags & O_TRUNC) != 0 && !self.vfs[i].readonly {
                    self.vfs[i].len = 0;
                }
                i
            }
            None => {
                if (flags & O_CREAT) == 0 {
                    return ENOENT;
                }
                let mut free_i = None;
                for (i, f) in self.vfs.iter().enumerate() {
                    if !f.used {
                        free_i = Some(i);
                        break;
                    }
                }
                let Some(ni) = free_i else { return ENOMEM; };
                self.vfs[ni] = VfsFile::empty();
                self.vfs[ni].used = true;
                self.vfs[ni].path[..path.len()].copy_from_slice(path);
                self.vfs[ni].path_len = path.len();
                ni
            }
        };

        for i in 3..MAX_FDS {
            if self.fds[i] == FdType::Unused {
                self.fds[i] = FdType::File { vfs_idx, offset: 0 };
                return i as i64;
            }
        }
        ENOMEM
    }

    fn sys_close(&mut self, fd: u64) -> i64 {
        if fd >= MAX_FDS as u64 || self.fds[fd as usize] == FdType::Unused {
            return EBADF;
        }
        self.fds[fd as usize] = FdType::Unused;
        0
    }

    fn sys_fstat(&mut self, fd: u64, stat_vaddr: u64, mem: &mut [u8], mem_base: u64) -> i64 {
        if fd >= MAX_FDS as u64 || self.fds[fd as usize] == FdType::Unused {
            return EBADF;
        }
        if stat_vaddr < mem_base {
            return EFAULT;
        }
        let off = (stat_vaddr - mem_base) as usize;
        if off + 144 > mem.len() {
            return EFAULT;
        }
        for b in &mut mem[off..off + 144] {
            *b = 0;
        }
        let mode = 0o100644u32;
        mem[off + 24..off + 28].copy_from_slice(&mode.to_le_bytes());
        let sz = match self.fds[fd as usize] {
            FdType::File { vfs_idx, .. } => self.vfs[vfs_idx].len as u64,
            _ => 0,
        };
        mem[off + 48..off + 56].copy_from_slice(&sz.to_le_bytes());
        0
    }

    fn sys_lseek(&mut self, fd: u64, offset: i64, whence: u64) -> i64 {
        if fd >= MAX_FDS as u64 {
            return EBADF;
        }
        if let FdType::File { vfs_idx, offset: cur } = self.fds[fd as usize] {
            let size = self.vfs[vfs_idx].len as i64;
            let new_off = match whence {
                0 => offset,
                1 => cur as i64 + offset,
                2 => size + offset,
                _ => return EINVAL,
            };
            if new_off < 0 || new_off as usize > VFS_DATA_CAP {
                return EINVAL;
            }
            self.fds[fd as usize] = FdType::File { vfs_idx, offset: new_off as usize };
            new_off
        } else {
            EBADF
        }
    }

    fn sys_brk(&mut self, new_brk: u64) -> i64 {
        if new_brk == 0 {
            return self.brk as i64;
        }
        if new_brk < self.initial_brk || new_brk > self.mmap_cursor {
            return self.brk as i64;
        }
        self.brk = new_brk;
        self.brk as i64
    }

    fn sys_mmap(&mut self, _addr: u64, length: u64, prot: u64, _flags: u64) -> i64 {
        if (prot & 2 != 0) && (prot & 4 != 0) {
            return EPERM;
        }
        if length == 0 {
            return EINVAL;
        }
        let aligned = (length + 4095) & !4095;
        if self.mmap_cursor.saturating_sub(aligned) < self.brk {
            return ENOMEM;
        }
        self.mmap_cursor -= aligned;
        self.mmap_cursor as i64
    }

    fn sys_mprotect(&mut self, _addr: u64, _len: u64, prot: u64) -> i64 {
        if (prot & 2 != 0) && (prot & 4 != 0) {
            return EPERM;
        }
        0
    }

    fn sys_munmap(&mut self, _addr: u64, _length: u64) -> i64 {
        0
    }

    fn sys_futex(&mut self, uaddr: u64, op: u64, val: u64, mem: &mut [u8], mem_base: u64) -> i64 {
        if uaddr < mem_base || (uaddr & 3) != 0 {
            return EFAULT;
        }
        let off = (uaddr - mem_base) as usize;
        if off + 4 > mem.len() {
            return EFAULT;
        }
        self.futex_ops += 1;
        match op & 0x7f {
            FUTEX_WAIT => {
                let cur = u32::from_le_bytes(mem[off..off + 4].try_into().unwrap_or([0; 4]));
                if cur != (val as u32) {
                    EAGAIN
                } else {
                    0
                }
            }
            FUTEX_WAKE => 1,
            _ => ENOSYS,
        }
    }

    fn sys_getrandom(&mut self, buf_vaddr: u64, buflen: u64, _flags: u64, mem: &mut [u8], mem_base: u64) -> i64 {
        if buf_vaddr < mem_base {
            return EFAULT;
        }
        let off = (buf_vaddr - mem_base) as usize;
        let len = (buflen as usize).min(4096);
        if off.saturating_add(len) > mem.len() {
            return EFAULT;
        }
        let mut i = 0usize;
        while i < len {
            let r = self.next_random_u64().to_le_bytes();
            let take = (len - i).min(8);
            mem[off + i..off + i + take].copy_from_slice(&r[..take]);
            i += take;
        }
        len as i64
    }

    fn sys_getcwd(&mut self, buf_vaddr: u64, size: u64, mem: &mut [u8], mem_base: u64) -> i64 {
        if buf_vaddr < mem_base {
            return EFAULT;
        }
        let cwd = b"/cell\0";
        if (size as usize) < cwd.len() {
            return EINVAL;
        }
        let off = (buf_vaddr - mem_base) as usize;
        if off + cwd.len() > mem.len() {
            return EFAULT;
        }
        mem[off..off + cwd.len()].copy_from_slice(cwd);
        buf_vaddr as i64
    }

    fn sys_ioctl(&mut self, fd: u64, cmd: u64, arg_vaddr: u64, mem: &mut [u8], mem_base: u64) -> i64 {
        if (fd == 1 || fd == 2) && cmd == TIOCGWINSZ {
            if arg_vaddr < mem_base {
                return EFAULT;
            }
            let off = (arg_vaddr - mem_base) as usize;
            if off + 8 > mem.len() {
                return EFAULT;
            }
            let ws = Winsize {
                ws_row: 25,
                ws_col: 80,
                ws_xpixel: 640,
                ws_ypixel: 400,
            };
            mem[off..off + 2].copy_from_slice(&ws.ws_row.to_le_bytes());
            mem[off + 2..off + 4].copy_from_slice(&ws.ws_col.to_le_bytes());
            mem[off + 4..off + 6].copy_from_slice(&ws.ws_xpixel.to_le_bytes());
            mem[off + 6..off + 8].copy_from_slice(&ws.ws_ypixel.to_le_bytes());
            return 0;
        }
        EINVAL
    }

    fn sys_access(&mut self, pathname_vaddr: u64, _mode: u64, mem: &[u8], mem_base: u64) -> i64 {
        if pathname_vaddr < mem_base {
            return EFAULT;
        }
        let off = (pathname_vaddr - mem_base) as usize;
        if off >= mem.len() {
            return EFAULT;
        }
        0
    }

    fn sys_uname(&mut self, buf_vaddr: u64, mem: &mut [u8], mem_base: u64) -> i64 {
        if buf_vaddr < mem_base {
            return EFAULT;
        }
        let off = (buf_vaddr - mem_base) as usize;
        let sz = core::mem::size_of::<Utsname>();
        if off + sz > mem.len() {
            return EFAULT;
        }
        let u = Utsname::new();
        // SAFETY: Copying repr(C) bytes of Utsname struct
        let src_bytes = unsafe {
            core::slice::from_raw_parts(&u as *const Utsname as *const u8, sz)
        };
        mem[off..off + sz].copy_from_slice(src_bytes);
        0
    }

    fn sys_clock_gettime(&mut self, _clockid: u64, tp_vaddr: u64, mem: &mut [u8], mem_base: u64) -> i64 {
        if tp_vaddr < mem_base {
            return EFAULT;
        }
        let off = (tp_vaddr - mem_base) as usize;
        if off + 16 > mem.len() {
            return EFAULT;
        }
        let ts = Timespec {
            tv_sec: self.now_secs,
            tv_nsec: self.now_nsec,
        };
        mem[off..off + 8].copy_from_slice(&ts.tv_sec.to_le_bytes());
        mem[off + 8..off + 16].copy_from_slice(&ts.tv_nsec.to_le_bytes());
        0
    }

    fn sys_gettimeofday(&mut self, tv_vaddr: u64, mem: &mut [u8], mem_base: u64) -> i64 {
        if tv_vaddr < mem_base {
            return EFAULT;
        }
        let off = (tv_vaddr - mem_base) as usize;
        if off + 16 > mem.len() {
            return EFAULT;
        }
        let tv = Timeval {
            tv_sec: self.now_secs,
            tv_usec: self.now_nsec / 1000,
        };
        mem[off..off + 8].copy_from_slice(&tv.tv_sec.to_le_bytes());
        mem[off + 8..off + 16].copy_from_slice(&tv.tv_usec.to_le_bytes());
        0
    }

    fn sys_socket(&mut self, _domain: u64, _typ: u64, _proto: u64) -> i64 {
        if !self.network_allowed {
            return EPERM;
        }
        for i in 3..MAX_FDS {
            if self.fds[i] == FdType::Unused {
                self.fds[i] = FdType::Socket { connected: false };
                return i as i64;
            }
        }
        ENOMEM
    }

    fn sys_connect(&mut self, fd: u64, _addr: u64, _len: u64) -> i64 {
        if !self.network_allowed {
            return EPERM;
        }
        if fd >= MAX_FDS as u64 {
            return EBADF;
        }
        if let FdType::Socket { ref mut connected } = self.fds[fd as usize] {
            *connected = true;
            0
        } else {
            EBADF
        }
    }

    fn sys_sendto(&mut self, fd: u64, _buf: u64, len: u64, _flags: u64) -> i64 {
        if !self.network_allowed {
            return EPERM;
        }
        if fd >= MAX_FDS as u64 {
            return EBADF;
        }
        if let FdType::Socket { .. } = self.fds[fd as usize] {
            len as i64
        } else {
            EBADF
        }
    }

    fn sys_recvfrom(&mut self, fd: u64, buf_vaddr: u64, len: u64, mem: &mut [u8], mem_base: u64) -> i64 {
        if !self.network_allowed {
            return EPERM;
        }
        if fd >= MAX_FDS as u64 {
            return EBADF;
        }
        if let FdType::Socket { .. } = self.fds[fd as usize] {
            if buf_vaddr < mem_base {
                return EFAULT;
            }
            let off = (buf_vaddr - mem_base) as usize;
            let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\nHello Socket!";
            let cnt = if (len as usize) < resp.len() { len as usize } else { resp.len() };
            if off + cnt > mem.len() {
                return EFAULT;
            }
            mem[off..off + cnt].copy_from_slice(&resp[..cnt]);
            cnt as i64
        } else {
            EBADF
        }
    }
}
