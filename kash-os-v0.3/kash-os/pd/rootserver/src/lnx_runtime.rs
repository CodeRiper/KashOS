//! On-demand native CPL3 x86_64 Linux ELF runtime (`LNXPAK1` @ LBA 210_000).
//!
//! Executes unmodified Debian x86_64 Linux binaries (`hello_static.elf`, `/bin/true`,
//! `/bin/echo`, `/usr/bin/uname`) directly at CPL3 using seL4 patch 0005
//! (`seL4_TCBFlag_linuxPersonality = 0x2`) with ZERO VT-x VM required (`vtx=0`).
//!
//! Every invocation carves a temporary 8 MiB untyped (`ut_lnx`), loads ELF blobs lazily
//! from `LNXPAK1` via `storage-pd`, translates Linux x86_64 syscalls, then suspends the
//! TCB, revokes & deletes `ut_lnx`, and zeroizes temporary ELF buffers on exit (no leaks).

use alloc::vec::Vec;
use crate::bootinfo::IpcBuffer;
use crate::elf_spawn::ROOT_SCRATCH_VADDR;
use crate::syscall::*;

const LNX_UT_BITS: usize = 23; // 8 MiB temporary untyped per Linux process
const MAX_PTS: usize = 32;
const MAX_PAGES: usize = 1280; // up to 5 MiB of 4K guest pages
const MAX_FDS: usize = 8;
const MAX_ARGS: usize = 12;

const PT_LOAD: u32 = 1;
const PT_INTERP: u32 = 3;

const AT_NULL: u64 = 0;
const AT_PHDR: u64 = 3;
const AT_PHENT: u64 = 4;
const AT_PHNUM: u64 = 5;
const AT_PAGESZ: u64 = 6;
const AT_BASE: u64 = 7;
const AT_FLAGS: u64 = 8;
const AT_ENTRY: u64 = 9;
const AT_UID: u64 = 11;
const AT_EUID: u64 = 12;
const AT_GID: u64 = 13;
const AT_EGID: u64 = 14;
const AT_HWCAP: u64 = 16;
const AT_CLKTCK: u64 = 17;
const AT_SECURE: u64 = 23;
const AT_RANDOM: u64 = 25;
const AT_EXECFN: u64 = 31;

const MAP_FIXED: usize = 0x10;
const MAP_ANONYMOUS: usize = 0x20;

const ENOENT: isize = -2;
const EBADF: isize = -9;
const EINVAL: isize = -22;
const ENOTTY: isize = -25;
const ENOSYS: isize = -38;

/// Maximum real stdout bytes returned directly in IPC reply payload.
pub const MAX_LINUX_STDOUT: usize = 420;

/// Result of one real CPL3 Linux ELF execution.
pub struct LinuxRunResult {
    pub ok: bool,
    pub exit_code: i32,
    pub syscalls: u32,
    pub stdout: [u8; MAX_LINUX_STDOUT],
    pub stdout_len: usize,
}

impl LinuxRunResult {
    pub const fn fail(msg: &[u8]) -> Self {
        let mut stdout = [0u8; MAX_LINUX_STDOUT];
        let n = if msg.len() < MAX_LINUX_STDOUT { msg.len() } else { MAX_LINUX_STDOUT };
        let mut i = 0;
        while i < n {
            stdout[i] = msg[i];
            i += 1;
        }
        Self { ok: false, exit_code: -1, syscalls: 0, stdout, stdout_len: n }
    }
}

#[derive(Clone, Copy)]
struct GuestFd {
    active: bool,
    file_id: u8, // 1 = libc.so.6, 2 = ld-linux-x86-64.so.2
    pos: usize,
}

impl GuestFd {
    const fn empty() -> Self {
        Self { active: false, file_id: 0, pos: 0 }
    }
}

struct LnxVm {
    ut_cap: usize,
    pml4: usize,
    pts: [(usize, usize); MAX_PTS],
    pt_count: usize,
    pages: [(usize, usize, usize); MAX_PAGES],
    page_count: usize,
    brk_base: usize,
    brk_cur: usize,
    mmap_cur: usize,
    tls_base: usize,
    fds: [GuestFd; MAX_FDS],
}

impl LnxVm {
    fn new(ut_cap: usize, pml4: usize) -> Self {
        Self {
            ut_cap,
            pml4,
            pts: [(0, 0); MAX_PTS],
            pt_count: 0,
            pages: [(0, 0, 0); MAX_PAGES],
            page_count: 0,
            brk_base: 0x0300_0000,
            brk_cur: 0x0300_0000,
            mmap_cur: 0x0400_0000,
            tls_base: 0,
            fds: [GuestFd::empty(); MAX_FDS],
        }
    }
}

#[inline]
fn rd_u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}
#[inline]
fn rd_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}
#[inline]
fn rd_u64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        b[off], b[off + 1], b[off + 2], b[off + 3], b[off + 4], b[off + 5], b[off + 6], b[off + 7],
    ])
}
#[inline]
fn align_down_4k(v: usize) -> usize {
    v & !0xFFF
}
#[inline]
fn align_up_4k(v: usize) -> usize {
    (v + 0xFFF) & !0xFFF
}
fn ends_with(hay: &[u8], needle: &[u8]) -> bool {
    hay.len() >= needle.len() && &hay[hay.len() - needle.len()..] == needle
}

// SAFETY: Single-threaded rootserver; allocates kernel object from temporary `vm.ut_cap`.
unsafe fn retype_from_lnx(ut_cap: usize, obj_type: usize, size_bits: usize, slot: usize, ipc: &mut IpcBuffer) -> bool {
    sel4_untyped_retype(ut_cap, obj_type, size_bits, CAP_INIT_THREAD_CNODE, slot, 1, ipc).is_ok()
}

// SAFETY: Single-threaded rootserver; ensures a 4K page table exists for `va`.
unsafe fn ensure_pt(vm: &mut LnxVm, va: usize, dest_slot: &mut usize, ipc: &mut IpcBuffer) -> bool {
    let bucket = va >> 21;
    for i in 0..vm.pt_count {
        if vm.pts[i].0 == bucket {
            return true;
        }
    }
    if vm.pt_count >= MAX_PTS {
        return false;
    }
    let pt = *dest_slot;
    *dest_slot += 1;
    if !retype_from_lnx(vm.ut_cap, OBJ_X86_PAGE_TABLE, 0, pt, ipc) {
        return false;
    }
    if sel4_x86_page_table_map(pt, vm.pml4, bucket << 21, 0, ipc).is_err() {
        return false;
    }
    vm.pts[vm.pt_count] = (bucket, pt);
    vm.pt_count += 1;
    true
}

// SAFETY: Single-threaded rootserver; allocates and maps a zeroed 4K guest frame.
unsafe fn ensure_page(vm: &mut LnxVm, page_va: usize, rights: usize, dest_slot: &mut usize, ipc: &mut IpcBuffer) -> Option<usize> {
    let aligned = align_down_4k(page_va);
    for i in 0..vm.page_count {
        if vm.pages[i].0 == aligned {
            let (_, cap, old_r) = vm.pages[i];
            let new_r = if rights == 0 { 0 } else { old_r | rights };
            if new_r != old_r && new_r != 0 {
                let _ = sel4_x86_page_unmap(cap);
                let _ = sel4_x86_page_map(cap, vm.pml4, aligned, new_r, 0, ipc);
                vm.pages[i].2 = new_r;
            }
            return Some(i);
        }
    }
    if !ensure_pt(vm, aligned, dest_slot, ipc) || vm.page_count >= MAX_PAGES {
        return None;
    }
    let frame = *dest_slot;
    *dest_slot += 1;
    if !retype_from_lnx(vm.ut_cap, OBJ_X86_4K, 0, frame, ipc) {
        return None;
    }
    if sel4_x86_page_map(frame, CAP_INIT_THREAD_VSPACE, ROOT_SCRATCH_VADDR, 3, 0, ipc).is_err() {
        return None;
    }
    core::ptr::write_bytes(ROOT_SCRATCH_VADDR as *mut u8, 0, 4096);
    let _ = sel4_x86_page_unmap(frame);
    let map_r = if rights == 0 { 3 } else { rights };
    if sel4_x86_page_map(frame, vm.pml4, aligned, map_r, 0, ipc).is_err() {
        return None;
    }
    let idx = vm.page_count;
    vm.pages[idx] = (aligned, frame, map_r);
    vm.page_count += 1;
    Some(idx)
}

// SAFETY: Single-threaded rootserver; temporarily maps guest page to `ROOT_SCRATCH_VADDR` for copy.
unsafe fn write_guest_bytes(vm: &mut LnxVm, va: usize, data: &[u8], dest_slot: &mut usize, ipc: &mut IpcBuffer) -> bool {
    let mut off = 0usize;
    while off < data.len() {
        let cur_va = va + off;
        let page_va = align_down_4k(cur_va);
        let page_off = cur_va & 0xFFF;
        let chunk = core::cmp::min(4096 - page_off, data.len() - off);
        let Some(idx) = ensure_page(vm, page_va, 7, dest_slot, ipc) else {
            return false;
        };
        let (_, frame, rights) = vm.pages[idx];
        let _ = sel4_x86_page_unmap(frame);
        if sel4_x86_page_map(frame, CAP_INIT_THREAD_VSPACE, ROOT_SCRATCH_VADDR, 3, 0, ipc).is_err() {
            return false;
        }
        core::ptr::copy_nonoverlapping(
            data.as_ptr().add(off),
            (ROOT_SCRATCH_VADDR + page_off) as *mut u8,
            chunk,
        );
        let _ = sel4_x86_page_unmap(frame);
        let _ = sel4_x86_page_map(frame, vm.pml4, page_va, if rights == 0 { 7 } else { rights }, 0, ipc);
        off += chunk;
    }
    true
}

// SAFETY: Single-threaded rootserver; temporarily maps guest page to `ROOT_SCRATCH_VADDR` for read.
unsafe fn read_guest_bytes(vm: &LnxVm, va: usize, out: &mut [u8], ipc: &mut IpcBuffer) -> usize {
    let mut off = 0usize;
    while off < out.len() {
        let cur_va = va + off;
        let page_va = align_down_4k(cur_va);
        let page_off = cur_va & 0xFFF;
        let chunk = core::cmp::min(4096 - page_off, out.len() - off);
        let mut found = None;
        for i in 0..vm.page_count {
            if vm.pages[i].0 == page_va {
                found = Some(vm.pages[i]);
                break;
            }
        }
        let Some((_, frame, rights)) = found else {
            break;
        };
        let _ = sel4_x86_page_unmap(frame);
        if sel4_x86_page_map(frame, CAP_INIT_THREAD_VSPACE, ROOT_SCRATCH_VADDR, 2, 0, ipc).is_err() {
            break;
        }
        core::ptr::copy_nonoverlapping(
            (ROOT_SCRATCH_VADDR + page_off) as *const u8,
            out.as_mut_ptr().add(off),
            chunk,
        );
        let _ = sel4_x86_page_unmap(frame);
        let _ = sel4_x86_page_map(frame, vm.pml4, page_va, if rights == 0 { 7 } else { rights }, 0, ipc);
        off += chunk;
    }
    off
}

// SAFETY: Single-threaded rootserver reading NUL-terminated string from guest memory.
unsafe fn read_guest_cstr(vm: &LnxVm, va: usize, buf: &mut [u8], ipc: &mut IpcBuffer) -> usize {
    let got = read_guest_bytes(vm, va, buf, ipc);
    for i in 0..got {
        if buf[i] == 0 {
            return i;
        }
    }
    got
}

// SAFETY: Single-threaded rootserver writing a 64-bit word into guest memory.
unsafe fn write_guest_u64(vm: &mut LnxVm, va: usize, val: u64, dest_slot: &mut usize, ipc: &mut IpcBuffer) -> bool {
    write_guest_bytes(vm, va, &val.to_le_bytes(), dest_slot, ipc)
}

// SAFETY: Single-threaded rootserver writing Linux x86_64 `struct stat` (144 B).
unsafe fn write_linux_stat(vm: &mut LnxVm, addr: usize, file_size: usize, is_chr: bool, dest_slot: &mut usize, ipc: &mut IpcBuffer) {
    let mut st = [0u8; 144];
    st[8..16].copy_from_slice(&(if is_chr { 1u64 } else { 100u64 }).to_le_bytes());
    st[16..24].copy_from_slice(&1u64.to_le_bytes());
    let mode: u32 = if is_chr { 0o020666 } else { 0o100755 };
    st[24..28].copy_from_slice(&mode.to_le_bytes());
    st[48..56].copy_from_slice(&(file_size as u64).to_le_bytes());
    st[56..64].copy_from_slice(&4096i64.to_le_bytes());
    let blocks = ((file_size + 511) / 512) as i64;
    st[64..72].copy_from_slice(&blocks.to_le_bytes());
    let _ = write_guest_bytes(vm, addr, &st, dest_slot, ipc);
}

// SAFETY: Single-threaded rootserver mapping ELF64 `PT_LOAD` segments into guest VSpace.
unsafe fn load_elf_segments(
    vm: &mut LnxVm,
    elf: &[u8],
    load_bias: usize,
    dest_slot: &mut usize,
    ipc: &mut IpcBuffer,
) -> Option<(u64, u64, u64, u64, bool)> {
    if elf.len() < 64 || &elf[0..4] != b"\x7fELF" || elf[4] != 2 {
        return None;
    }
    let e_entry = rd_u64(elf, 24) + load_bias as u64;
    let e_phoff = rd_u64(elf, 32) as usize;
    let e_phentsize = rd_u16(elf, 54) as usize;
    let e_phnum = rd_u16(elf, 56) as usize;
    let mut phdr_vaddr = 0u64;
    let mut has_interp = false;
    for i in 0..e_phnum {
        let off = e_phoff + i * e_phentsize;
        if off + 56 > elf.len() {
            break;
        }
        let p_type = rd_u32(elf, off);
        let p_offset = rd_u64(elf, off + 8) as usize;
        let p_vaddr = rd_u64(elf, off + 16) as usize;
        let p_filesz = rd_u64(elf, off + 32) as usize;
        let p_memsz = rd_u64(elf, off + 40) as usize;
        if p_type == PT_INTERP {
            has_interp = true;
        }
        if p_type != PT_LOAD || p_memsz == 0 {
            continue;
        }
        let seg_start = load_bias + p_vaddr;
        let seg_page_start = align_down_4k(seg_start);
        let seg_page_end = align_up_4k(seg_start + p_memsz);
        if phdr_vaddr == 0 && p_offset == 0 {
            phdr_vaddr = (seg_start + e_phoff) as u64;
        }
        let mut p = seg_page_start;
        while p < seg_page_end {
            if ensure_page(vm, p, 7, dest_slot, ipc).is_none() {
                return None;
            }
            p += 4096;
        }
        if p_filesz > 0 && p_offset + p_filesz <= elf.len() {
            if !write_guest_bytes(vm, seg_start, &elf[p_offset..p_offset + p_filesz], dest_slot, ipc) {
                return None;
            }
        }
    }
    Some((e_entry, phdr_vaddr, e_phentsize as u64, e_phnum as u64, has_interp))
}

fn zero_vec(v: &mut Vec<u8>) {
    for b in v.iter_mut() {
        // SAFETY: Valid mutable slice element zeroization before deallocation.
        unsafe { core::ptr::write_volatile(b, 0) };
    }
    v.clear();
}

/// Run an unmodified Debian x86_64 Linux ELF from `LNXPAK1` by command line (e.g. `"hello"`, `"true"`, `"uname -a"`, `"echo hi"`).
// SAFETY: Single-threaded rootserver event loop; carves and revokes one temporary 8 MiB untyped.
#[inline(never)]
pub unsafe fn run_linux_command(cmdline: &str, ipc: &mut IpcBuffer) -> LinuxRunResult {
    let trimmed = cmdline.trim();
    let mut parts = trimmed.split_whitespace();
    let prog = match parts.next() {
        Some(p) => p,
        None => return LinuxRunResult::fail(b"usage: linux <hello|true|uname|echo> [args...]"),
    };
    let (blob_id, argv0): (u32, &[u8]) = match prog {
        "hello" | "hello_static" | "hello-linux" => (1, b"/hello_static"),
        "true" | "/bin/true" => (2, b"/bin/true"),
        "echo" | "/bin/echo" => (3, b"/bin/echo"),
        "uname" | "/usr/bin/uname" => (4, b"/usr/bin/uname"),
        _ => return LinuxRunResult::fail(b"unknown linux app (available: hello, true, uname, echo)"),
    };

    let mut args: Vec<&[u8]> = Vec::new();
    args.push(argv0);
    for p in parts {
        if args.len() >= MAX_ARGS {
            break;
        }
        args.push(p.as_bytes());
    }

    let Some(mut exe_buf) = crate::app_launcher::load_lnx_blob_lazy(blob_id, ipc) else {
        return LinuxRunResult::fail(b"LNXPAK1 load failed (disk LBA 210000)");
    };
    let need_dyn = blob_id != 1;
    let mut ld_buf: Vec<u8> = if need_dyn {
        match crate::app_launcher::load_lnx_blob_lazy(100, ipc) {
            Some(b) => b,
            None => {
                zero_vec(&mut exe_buf);
                return LinuxRunResult::fail(b"failed loading ld-linux-x86-64.so.2 from LNXPAK1");
            }
        }
    } else {
        Vec::new()
    };
    let mut libc_buf: Vec<u8> = if need_dyn {
        match crate::app_launcher::load_lnx_blob_lazy(101, ipc) {
            Some(b) => b,
            None => {
                zero_vec(&mut exe_buf);
                zero_vec(&mut ld_buf);
                return LinuxRunResult::fail(b"failed loading libc.so.6 from LNXPAK1");
            }
        }
    } else {
        Vec::new()
    };

    let Some((ut_lnx, ut_bits, slot_start)) = crate::app_launcher::alloc_lnx_ut(LNX_UT_BITS, ipc) else {
        zero_vec(&mut exe_buf);
        zero_vec(&mut ld_buf);
        zero_vec(&mut libc_buf);
        return LinuxRunResult::fail(b"out of untyped RAM for 8 MiB Linux cell");
    };
    let mut dest_slot = slot_start;

    let ep = dest_slot; dest_slot += 1;
    let cnode = dest_slot; dest_slot += 1;
    let tcb = dest_slot; dest_slot += 1;
    let pml4 = dest_slot; dest_slot += 1;
    let pdpt = dest_slot; dest_slot += 1;
    let pd = dest_slot; dest_slot += 1;

    let alloc_ok = retype_from_lnx(ut_lnx, OBJ_ENDPOINT, 0, ep, ipc)
        && retype_from_lnx(ut_lnx, OBJ_CNODE, 8, cnode, ipc)
        && retype_from_lnx(ut_lnx, OBJ_TCB, 0, tcb, ipc)
        && retype_from_lnx(ut_lnx, OBJ_X64_PML4, 0, pml4, ipc)
        && retype_from_lnx(ut_lnx, OBJ_X86_PDPT, 0, pdpt, ipc)
        && retype_from_lnx(ut_lnx, OBJ_X86_PAGE_DIR, 0, pd, ipc);

    let mut result = LinuxRunResult::fail(b"kernel object alloc failed");
    if alloc_ok
        && sel4_asid_pool_assign(CAP_INIT_THREAD_ASID_POOL, pml4, ipc).is_ok()
        && sel4_x86_pdpt_map(pdpt, pml4, 0, 0, ipc).is_ok()
        && sel4_x86_page_directory_map(pd, pml4, 0, 0, ipc).is_ok()
    {
        let mut vm = alloc::boxed::Box::new(LnxVm::new(ut_lnx, pml4));
        let e_type = if exe_buf.len() >= 18 { rd_u16(&exe_buf, 16) } else { 0 };
        let exe_bias = if e_type == 3 { 0x0100_0000 } else { 0 };
        if let Some((exe_entry, exe_phdr, exe_phent, exe_phnum, has_interp)) =
            load_elf_segments(&mut vm, &exe_buf, exe_bias, &mut dest_slot, ipc)
        {
            let mut start_ok = true;
            let (start_rip, ld_base) = if has_interp {
                let base = 0x0200_0000usize;
                if let Some((ld_entry, _, _, _, _)) =
                    load_elf_segments(&mut vm, &ld_buf, base, &mut dest_slot, ipc)
                {
                    (ld_entry, base as u64)
                } else {
                    start_ok = false;
                    (0, 0)
                }
            } else {
                (exe_entry, 0u64)
            };

            if start_ok {
                let mut sp_va = 0x07FF_0000usize;
                while sp_va < 0x0800_0000usize {
                    if ensure_page(&mut vm, sp_va, 7, &mut dest_slot, ipc).is_none() {
                        start_ok = false;
                        break;
                    }
                    sp_va += 4096;
                }
            }

            if start_ok {
                let rand_addr = 0x07FF_FE00usize;
                let mut rand_bytes = [0u8; 16];
                pd_rt::entropy::fill_hw_entropy(&mut rand_bytes, b"kashos-lnx-at-random");
                let _ = write_guest_bytes(&mut vm, rand_addr, &rand_bytes, &mut dest_slot, ipc);

                // Write argv strings starting at 0x07FF_FE20
                let mut arg_ptrs = [0u64; MAX_ARGS];
                let mut str_cur = 0x07FF_FE20usize;
                for (i, a) in args.iter().enumerate() {
                    if str_cur + a.len() + 1 >= 0x07FF_FFE0 {
                        break;
                    }
                    let _ = write_guest_bytes(&mut vm, str_cur, a, &mut dest_slot, ipc);
                    let _ = write_guest_bytes(&mut vm, str_cur + a.len(), &[0], &mut dest_slot, ipc);
                    arg_ptrs[i] = str_cur as u64;
                    str_cur += a.len() + 1;
                }

                let auxv: [(u64, u64); 17] = [
                    (AT_PHDR, exe_phdr),
                    (AT_PHENT, exe_phent),
                    (AT_PHNUM, exe_phnum),
                    (AT_PAGESZ, 4096),
                    (AT_BASE, ld_base),
                    (AT_FLAGS, 0),
                    (AT_ENTRY, exe_entry),
                    (AT_UID, 1000),
                    (AT_EUID, 1000),
                    (AT_GID, 1000),
                    (AT_EGID, 1000),
                    (AT_HWCAP, 0x178b_fbff),
                    (AT_CLKTCK, 100),
                    (AT_SECURE, 0),
                    (AT_RANDOM, rand_addr as u64),
                    (AT_EXECFN, arg_ptrs[0]),
                    (AT_NULL, 0),
                ];
                let words = 1 + args.len() + 1 + 1 + auxv.len() * 2;
                let mut rsp = (0x07FF_FD00usize - words * 8) & !0xF;
                let mut cur = rsp;
                let _ = write_guest_u64(&mut vm, cur, args.len() as u64, &mut dest_slot, ipc); cur += 8;
                for i in 0..args.len() {
                    let _ = write_guest_u64(&mut vm, cur, arg_ptrs[i], &mut dest_slot, ipc); cur += 8;
                }
                let _ = write_guest_u64(&mut vm, cur, 0, &mut dest_slot, ipc); cur += 8; // argv NULL
                let _ = write_guest_u64(&mut vm, cur, 0, &mut dest_slot, ipc); cur += 8; // envp NULL
                for (k, v) in auxv {
                    let _ = write_guest_u64(&mut vm, cur, k, &mut dest_slot, ipc); cur += 8;
                    let _ = write_guest_u64(&mut vm, cur, v, &mut dest_slot, ipc); cur += 8;
                }

                let _ = sel4_cnode_mint(cnode, 1, 8, CAP_INIT_THREAD_CNODE, ep, 64, 7, 0x6001, ipc);
                let _ = sel4_tcb_set_space(tcb, 1, cnode, 56, pml4, 0, ipc);
                let _ = sel4_tcb_set_priority(tcb, CAP_INIT_THREAD_TCB, 224, ipc);
                if sel4_tcb_set_flags(tcb, 0, 0x2, ipc).is_err() {
                    result = LinuxRunResult::fail(b"kernel patch 0005 linuxPersonality unavailable");
                } else {
                    let mut regs = UserContext::default();
                    regs.rip = start_rip as usize;
                    regs.rsp = rsp;
                    regs.rflags = 0x202;
                    let _ = sel4_tcb_write_registers(tcb, false, 0, &regs, ipc);
                    let _ = sel4_tcb_resume(tcb);

                    let mut stdout = [0u8; MAX_LINUX_STDOUT];
                    let mut stdout_len = 0usize;
                    let mut exited = false;
                    let mut exit_code: i32 = -1;
                    let mut syscalls: u32 = 0;

                    while syscalls < 180 {
                        let (_b, info, mr0, mr1, mr2, mr3) = sel4_recv(ep);
                        let lbl = message_info_label(info);
                        let mut saved = [0usize; 18];
                        for i in 0..18 {
                            saved[i] = ipc.msg[i];
                        }
                        saved[0] = mr0;
                        saved[1] = mr1;
                        saved[2] = mr2;
                        saved[3] = mr3;

                        if lbl != 2 {
                            crate::println!(
                                "[lnx] {} FAULT lbl={} fip=0x{:x} mr0=0x{:x} mr1=0x{:x}",
                                prog, lbl, saved[15], mr0, mr1
                            );
                            break;
                        }
                        syscalls += 1;
                        let nr = mr0;
                        let a1 = saved[5]; // RDI
                        let a2 = saved[4]; // RSI
                        let a3 = mr3; // RDX
                        let a4 = saved[9]; // R10
                        let a5 = saved[7]; // R8
                        let a6 = saved[8]; // R9
                        let fip = saved[15];

                        let mut ret: isize = 0;
                        match nr {
                            0 => {
                                if a1 < MAX_FDS && vm.fds[a1].active {
                                    let src: &[u8] = if vm.fds[a1].file_id == 1 { &libc_buf } else { &ld_buf };
                                    let pos = vm.fds[a1].pos;
                                    if pos >= src.len() {
                                        ret = 0;
                                    } else {
                                        let n = core::cmp::min(a3, src.len() - pos);
                                        let _ = write_guest_bytes(&mut vm, a2, &src[pos..pos + n], &mut dest_slot, ipc);
                                        vm.fds[a1].pos += n;
                                        ret = n as isize;
                                    }
                                } else {
                                    ret = EBADF;
                                }
                            }
                            1 => {
                                if a1 == 1 || a1 == 2 {
                                    let mut tmp = [0u8; 128];
                                    let n = core::cmp::min(a3, tmp.len());
                                    let got = read_guest_bytes(&vm, a2, &mut tmp[..n], ipc);
                                    for i in 0..got {
                                        if stdout_len < MAX_LINUX_STDOUT {
                                            stdout[stdout_len] = tmp[i];
                                            stdout_len += 1;
                                        }
                                    }
                                    ret = got as isize;
                                } else {
                                    ret = EBADF;
                                }
                            }
                            3 => {
                                if a1 < MAX_FDS {
                                    vm.fds[a1] = GuestFd::empty();
                                }
                                ret = 0;
                            }
                            5 => {
                                if a1 == 1 || a1 == 2 {
                                    write_linux_stat(&mut vm, a2, 0, true, &mut dest_slot, ipc);
                                    ret = 0;
                                } else if a1 < MAX_FDS && vm.fds[a1].active {
                                    let sz = if vm.fds[a1].file_id == 1 { libc_buf.len() } else { ld_buf.len() };
                                    write_linux_stat(&mut vm, a2, sz, false, &mut dest_slot, ipc);
                                    ret = 0;
                                } else {
                                    ret = EBADF;
                                }
                            }
                            8 => {
                                if a1 < MAX_FDS && vm.fds[a1].active {
                                    let sz = (if vm.fds[a1].file_id == 1 { libc_buf.len() } else { ld_buf.len() }) as isize;
                                    let off = a2 as isize;
                                    let np = match a3 {
                                        0 => off,
                                        1 => vm.fds[a1].pos as isize + off,
                                        2 => sz + off,
                                        _ => -1,
                                    };
                                    if np >= 0 {
                                        vm.fds[a1].pos = np as usize;
                                        ret = np;
                                    } else {
                                        ret = EINVAL;
                                    }
                                } else {
                                    ret = EBADF;
                                }
                            }
                            9 => {
                                let len = align_up_4k(a2);
                                if len == 0 || len > 4 * 1024 * 1024 {
                                    ret = EINVAL;
                                } else {
                                    let base = if (a4 & MAP_FIXED) != 0 {
                                        align_down_4k(a1)
                                    } else {
                                        let b = vm.mmap_cur;
                                        vm.mmap_cur += len;
                                        b
                                    };
                                    let mut p = base;
                                    let mut ok = true;
                                    while p < base + len {
                                        if ensure_page(&mut vm, p, 7, &mut dest_slot, ipc).is_none() {
                                            ok = false;
                                            break;
                                        }
                                        p += 4096;
                                    }
                                    if ok && (a4 & MAP_ANONYMOUS) == 0 {
                                        let fd = a5 as i32;
                                        if fd >= 0 && (fd as usize) < MAX_FDS && vm.fds[fd as usize].active {
                                            let src: &[u8] = if vm.fds[fd as usize].file_id == 1 { &libc_buf } else { &ld_buf };
                                            if a6 < src.len() {
                                                let n = core::cmp::min(len, src.len() - a6);
                                                ok = write_guest_bytes(&mut vm, base, &src[a6..a6 + n], &mut dest_slot, ipc);
                                            }
                                        } else if fd >= 0 {
                                            ok = false;
                                        }
                                    } else if ok && (a4 & MAP_ANONYMOUS) != 0 {
                                        static ZERO_PAGE: [u8; 4096] = [0u8; 4096];
                                        let mut zp = base;
                                        while zp < base + len {
                                            if !write_guest_bytes(&mut vm, zp, &ZERO_PAGE, &mut dest_slot, ipc) {
                                                ok = false;
                                                break;
                                            }
                                            zp += 4096;
                                        }
                                    }
                                    ret = if ok { base as isize } else { EINVAL };
                                }
                            }
                            10 | 11 | 13 | 14 | 234 | 273 => ret = 0,
                            12 => {
                                if a1 >= vm.brk_base && a1 <= vm.brk_base + 0x0020_0000 {
                                    let mut p = align_up_4k(vm.brk_cur);
                                    while p < align_up_4k(a1) {
                                        let _ = ensure_page(&mut vm, p, 7, &mut dest_slot, ipc);
                                        p += 4096;
                                    }
                                    vm.brk_cur = a1;
                                }
                                ret = vm.brk_cur as isize;
                            }
                            16 => ret = ENOTTY,
                            17 => {
                                if a1 < MAX_FDS && vm.fds[a1].active {
                                    let src: &[u8] = if vm.fds[a1].file_id == 1 { &libc_buf } else { &ld_buf };
                                    if a4 >= src.len() {
                                        ret = 0;
                                    } else {
                                        let n = core::cmp::min(a3, src.len() - a4);
                                        let _ = write_guest_bytes(&mut vm, a2, &src[a4..a4 + n], &mut dest_slot, ipc);
                                        ret = n as isize;
                                    }
                                } else {
                                    ret = EBADF;
                                }
                            }
                            20 => {
                                if a1 == 1 || a1 == 2 {
                                    let mut total = 0isize;
                                    for i in 0..core::cmp::min(a3, 8) {
                                        let mut iov = [0u8; 16];
                                        if read_guest_bytes(&vm, a2 + i * 16, &mut iov, ipc) == 16 {
                                            let iov_base = rd_u64(&iov, 0) as usize;
                                            let iov_len = rd_u64(&iov, 8) as usize;
                                            let mut tmp = [0u8; 128];
                                            let n = core::cmp::min(iov_len, tmp.len());
                                            let got = read_guest_bytes(&vm, iov_base, &mut tmp[..n], ipc);
                                            for k in 0..got {
                                                if stdout_len < MAX_LINUX_STDOUT {
                                                    stdout[stdout_len] = tmp[k];
                                                    stdout_len += 1;
                                                }
                                            }
                                            total += iov_len as isize;
                                        }
                                    }
                                    ret = total;
                                } else {
                                    ret = EBADF;
                                }
                            }
                            21 => ret = ENOENT,
                            24 => { pd_rt::syscall::sel4_yield(); ret = 0; }
                            39 | 102 | 104 | 107 | 108 | 186 | 218 => ret = 1000,
                            110 => ret = 1,
                            60 | 231 => {
                                exited = true;
                                exit_code = a1 as i32;
                                let _ = sel4_tcb_suspend(tcb);
                                break;
                            }
                            63 => {
                                let mut u = [0u8; 390];
                                u[0..5].copy_from_slice(b"Linux");
                                u[65..71].copy_from_slice(b"kashos");
                                u[130..153].copy_from_slice(b"6.1.0-kashos-sel4-shim\0");
                                u[195..221].copy_from_slice(b"seL4 17.0.0 linuxPers\0\0\0\0\0");
                                u[260..266].copy_from_slice(b"x86_64");
                                let _ = write_guest_bytes(&mut vm, a1, &u, &mut dest_slot, ipc);
                                ret = 0;
                            }
                            158 => {
                                if a1 == 0x1002 {
                                    let _ = sel4_tcb_set_tls_base(tcb, a2, ipc);
                                    vm.tls_base = a2;
                                    ret = 0;
                                } else if a1 == 0x1003 {
                                    let tb = vm.tls_base as u64;
                                    let _ = write_guest_u64(&mut vm, a2, tb, &mut dest_slot, ipc);
                                    ret = 0;
                                } else {
                                    ret = EINVAL;
                                }
                            }
                            202 => {
                                let cmd = a2 & 0x7F;
                                if cmd == 0 {
                                    let mut w = [0u8; 4];
                                    if read_guest_bytes(&vm, a1, &mut w, ipc) == 4 && u32::from_le_bytes(w) != (a3 as u32) {
                                        ret = -11;
                                    } else {
                                        ret = 0;
                                    }
                                } else {
                                    ret = 0;
                                }
                            }
                            228 => {
                                if a2 != 0 {
                                    let tsc = core::arch::x86_64::_rdtsc();
                                    let ns_total = tsc / 2;
                                    let mut ts = [0u8; 16];
                                    ts[0..8].copy_from_slice(&(ns_total / 1_000_000_000).to_le_bytes());
                                    ts[8..16].copy_from_slice(&(ns_total % 1_000_000_000).to_le_bytes());
                                    let _ = write_guest_bytes(&mut vm, a2, &ts, &mut dest_slot, ipc);
                                    ret = 0;
                                } else {
                                    ret = EINVAL;
                                }
                            }
                            257 => {
                                let mut pbuf = [0u8; 128];
                                let plen = read_guest_cstr(&vm, a2, &mut pbuf, ipc);
                                let path = &pbuf[..plen];
                                let fid = if ends_with(path, b"/libc.so.6") || path == b"libc.so.6" {
                                    1
                                } else if ends_with(path, b"ld-linux-x86-64.so.2") {
                                    2
                                } else {
                                    0
                                };
                                if fid != 0 {
                                    let mut chosen = -1isize;
                                    for slot in 3..MAX_FDS {
                                        if !vm.fds[slot].active {
                                            vm.fds[slot] = GuestFd { active: true, file_id: fid, pos: 0 };
                                            chosen = slot as isize;
                                            break;
                                        }
                                    }
                                    ret = chosen;
                                } else {
                                    ret = ENOENT;
                                }
                            }
                            262 => {
                                if (a4 & 0x1000) != 0 {
                                    if a1 == 1 || a1 == 2 {
                                        write_linux_stat(&mut vm, a3, 0, true, &mut dest_slot, ipc);
                                        ret = 0;
                                    } else if a1 < MAX_FDS && vm.fds[a1].active {
                                        let sz = if vm.fds[a1].file_id == 1 { libc_buf.len() } else { ld_buf.len() };
                                        write_linux_stat(&mut vm, a3, sz, false, &mut dest_slot, ipc);
                                        ret = 0;
                                    } else {
                                        ret = EBADF;
                                    }
                                } else {
                                    ret = ENOENT;
                                }
                            }
                            302 => {
                                if a4 != 0 {
                                    let lim: [u8; 16] = [
                                        0x00, 0x00, 0x80, 0x00, 0, 0, 0, 0,
                                        0x00, 0x00, 0x80, 0x00, 0, 0, 0, 0,
                                    ];
                                    let _ = write_guest_bytes(&mut vm, a4, &lim, &mut dest_slot, ipc);
                                }
                                ret = 0;
                            }
                            318 => {
                                let mut tmp = [0u8; 64];
                                let n = core::cmp::min(a2, tmp.len());
                                pd_rt::entropy::fill_hw_entropy(&mut tmp[..n], b"kashos-lnx-getrandom");
                                let _ = write_guest_bytes(&mut vm, a1, &tmp[..n], &mut dest_slot, ipc);
                                ret = n as isize;
                            }
                            334 => ret = ENOSYS,
                            other => {
                                crate::println!("[lnx] {} unhandled syscall nr={}", prog, other);
                                ret = ENOSYS;
                            }
                        }
                        saved[0] = ret as usize;
                        saved[15] = fip + 2;
                        for i in 0..18 {
                            ipc.msg[i] = saved[i];
                        }
                        sel4_reply(message_info_new(0, 0, 0, 18), saved[0], saved[1], saved[2], saved[3]);
                    }
                    let _ = sel4_tcb_suspend(tcb);
                    result = LinuxRunResult { ok: exited, exit_code, syscalls, stdout, stdout_len };
                    crate::println!(
                        "[lnx] cmd=\"{}\" ok={} rc={} syscalls={} out_len={}",
                        trimmed, exited, exit_code, syscalls, stdout_len
                    );
                }
            }
        }
    }

    // Revoke all guest kernel objects & frames inside `ut_lnx` and return the clean 8 MiB untyped to the pool!
    crate::app_launcher::recycle_lnx_ut(ut_lnx, ut_bits, slot_start);
    zero_vec(&mut exe_buf);
    zero_vec(&mut ld_buf);
    zero_vec(&mut libc_buf);
    result
}
