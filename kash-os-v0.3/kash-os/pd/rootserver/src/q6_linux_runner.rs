//! Q6 real native CPL3 Linux ELF loader & syscall server (`#[cfg(feature = "q6-linux")]`).
//! Requires seL4 kernel patch `0005-x86_64-Add-per-thread-seL4_TCBFlag_linuxPersonality-.patch`
//! (`seL4_TCBFlag_linuxPersonality = 0x2` via `TCB_SetFlags = 16`, `TCB_SetTLSBase = 15`).
//!
//! Executes unmodified x86_64 Linux ELFs copied straight from WSL Debian:
//!   1. `hello_static.elf` (static `-nostdlib` ELF using `SYS_write` + `SYS_exit_group`).
//!   2. `/bin/true` + `/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2` + `libc.so.6` (dynamic glibc PIE).
//!
//! This feature is OFF in production, `release`, `selftest`, and `cli-only` builds.

use crate::bootinfo::IpcBuffer;
use crate::elf_spawn::ROOT_SCRATCH_VADDR;
use crate::syscall::*;

static HELLO_STATIC_ELF: &[u8] = include_bytes!("../../../../../tmp/q6_test/hello_static.elf");
static TRUE_DYN_ELF: &[u8] = include_bytes!("../../../../../tmp/q6_test/true_dyn.elf");
static LD_LINUX_ELF: &[u8] = include_bytes!("../../../../../tmp/q6_test/ld-linux-x86-64.so.2");
static LIBC_ELF: &[u8] = include_bytes!("../../../../../tmp/q6_test/libc.so.6");

const MAX_PTS: usize = 32;
const MAX_PAGES: usize = 1536; // 6 MiB of 4K guest pages
const MAX_FDS: usize = 8;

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

struct LinuxVmState {
    pml4: usize,
    tcb: usize,
    pts: [(usize, usize); MAX_PTS],
    pt_count: usize,
    pages: [(usize, usize, usize); MAX_PAGES], // (va, frame_cap, rights)
    page_count: usize,
    brk_base: usize,
    brk_cur: usize,
    mmap_cur: usize,
    tls_base: usize,
    fds: [GuestFd; MAX_FDS],
    stdout_buf: [u8; 256],
    stdout_len: usize,
}

impl LinuxVmState {
    const fn empty() -> Self {
        Self {
            pml4: 0,
            tcb: 0,
            pts: [(0, 0); MAX_PTS],
            pt_count: 0,
            pages: [(0, 0, 0); MAX_PAGES],
            page_count: 0,
            brk_base: 0,
            brk_cur: 0,
            mmap_cur: 0,
            tls_base: 0,
            fds: [GuestFd::empty(); MAX_FDS],
            stdout_buf: [0u8; 256],
            stdout_len: 0,
        }
    }

    fn reset(&mut self, pml4: usize, tcb: usize) {
        self.pml4 = pml4;
        self.tcb = tcb;
        self.pt_count = 0;
        self.page_count = 0;
        self.brk_base = 0x0300_0000;
        self.brk_cur = 0x0300_0000;
        self.mmap_cur = 0x0400_0000;
        self.tls_base = 0;
        self.fds = [GuestFd::empty(); MAX_FDS];
        self.stdout_len = 0;
    }
}

static mut VM: LinuxVmState = LinuxVmState::empty();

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

fn prot_to_rights(prot: usize) -> usize {
    // seL4 rights bitmask passed to sel4_x86_page_map: 7 = RWX (Read=2, Write=1, Grant/Exec handled by kernel)
    // Keep RWX for mapped pages or 2/3/7; on x86_64 seL4 capRights: Write=1, Read=2, Grant=4.
    if prot == 0 {
        0
    } else if (prot & 2) != 0 {
        3 // Read + Write (+ exec unless NX enforced)
    } else {
        2 // Read-only
    }
}

// SAFETY: Single-threaded rootserver init with valid initialized VM state and IPC buffer.
unsafe fn ensure_pt(va: usize, dest_slot: &mut usize, ipc: &mut IpcBuffer) -> bool {
    let bucket = va >> 21;
    let vm = &mut *core::ptr::addr_of_mut!(VM);
    for i in 0..vm.pt_count {
        if vm.pts[i].0 == bucket {
            return true;
        }
    }
    if vm.pt_count >= MAX_PTS {
        println!("[q6] FAIL: MAX_PTS reached for va=0x{:x}", va);
        return false;
    }
    let pt = *dest_slot;
    *dest_slot += 1;
    if crate::meminfo::alloc_paging_struct(OBJ_X86_PAGE_TABLE, pt, ipc).is_err() {
        println!("[q6] FAIL: alloc PT failed va=0x{:x}", va);
        return false;
    }
    let pt_va = bucket << 21;
    if sel4_x86_page_table_map(pt, vm.pml4, pt_va, 0, ipc).is_err() {
        println!("[q6] FAIL: map PT failed va=0x{:x}", pt_va);
        return false;
    }
    vm.pts[vm.pt_count] = (bucket, pt);
    vm.pt_count += 1;
    true
}

// SAFETY: Single-threaded rootserver init with valid initialized VM state and IPC buffer.
unsafe fn find_page_idx(page_va: usize) -> Option<usize> {
    let vm = &*core::ptr::addr_of!(VM);
    for i in 0..vm.page_count {
        if vm.pages[i].0 == page_va {
            return Some(i);
        }
    }
    None
}

// SAFETY: Single-threaded rootserver init; maps/allocates a zeroed 4K guest page at `page_va`.
unsafe fn ensure_page(page_va: usize, rights: usize, dest_slot: &mut usize, ipc: &mut IpcBuffer) -> Option<usize> {
    let aligned = align_down_4k(page_va);
    if let Some(idx) = find_page_idx(aligned) {
        let vm = &mut *core::ptr::addr_of_mut!(VM);
        let (_, cap, old_r) = vm.pages[idx];
        let new_r = if rights == 0 { 0 } else { old_r | rights };
        if new_r != old_r && new_r != 0 {
            let _ = sel4_x86_page_unmap(cap);
            let _ = sel4_x86_page_map(cap, vm.pml4, aligned, new_r, 0, ipc);
            vm.pages[idx].2 = new_r;
        }
        return Some(idx);
    }
    if !ensure_pt(aligned, dest_slot, ipc) {
        return None;
    }
    let vm = &mut *core::ptr::addr_of_mut!(VM);
    if vm.page_count >= MAX_PAGES {
        println!("[q6] FAIL: MAX_PAGES={} exhausted at va=0x{:x}", MAX_PAGES, aligned);
        return None;
    }
    let frame = *dest_slot;
    *dest_slot += 1;
    if crate::meminfo::alloc_4k(frame, crate::meminfo::MemCategory::PdImages, ipc).is_err() {
        println!("[q6] FAIL: alloc_4k failed va=0x{:x}", aligned);
        return None;
    }
    // Zero page via root scratch mapping before exposing to guest
    if sel4_x86_page_map(frame, CAP_INIT_THREAD_VSPACE, ROOT_SCRATCH_VADDR, 3, 0, ipc).is_err() {
        return None;
    }
    core::ptr::write_bytes(ROOT_SCRATCH_VADDR as *mut u8, 0, 4096);
    let _ = sel4_x86_page_unmap(frame);
    let map_r = if rights == 0 { 3 } else { rights };
    if sel4_x86_page_map(frame, vm.pml4, aligned, map_r, 0, ipc).is_err() {
        println!("[q6] FAIL: map guest page failed va=0x{:x}", aligned);
        return None;
    }
    let idx = vm.page_count;
    vm.pages[idx] = (aligned, frame, map_r);
    vm.page_count += 1;
    Some(idx)
}

// SAFETY: Single-threaded rootserver init; temporarily swaps frame mapping into root scratch.
unsafe fn write_guest_bytes(va: usize, data: &[u8], dest_slot: &mut usize, ipc: &mut IpcBuffer) -> bool {
    let mut off = 0usize;
    while off < data.len() {
        let cur_va = va + off;
        let page_va = align_down_4k(cur_va);
        let page_off = cur_va & 0xFFF;
        let chunk = core::cmp::min(4096 - page_off, data.len() - off);
        let Some(idx) = ensure_page(page_va, 7, dest_slot, ipc) else {
            return false;
        };
        let vm = &*core::ptr::addr_of!(VM);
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

// SAFETY: Single-threaded rootserver init; temporarily swaps frame mapping into root scratch.
unsafe fn read_guest_bytes(va: usize, out: &mut [u8], ipc: &mut IpcBuffer) -> usize {
    let mut off = 0usize;
    while off < out.len() {
        let cur_va = va + off;
        let page_va = align_down_4k(cur_va);
        let page_off = cur_va & 0xFFF;
        let chunk = core::cmp::min(4096 - page_off, out.len() - off);
        let Some(idx) = find_page_idx(page_va) else {
            break;
        };
        let vm = &*core::ptr::addr_of!(VM);
        let (_, frame, rights) = vm.pages[idx];
        let _ = sel4_x86_page_unmap(frame);
        if sel4_x86_page_map(frame, CAP_INIT_THREAD_VSPACE, ROOT_SCRATCH_VADDR, 3, 0, ipc).is_err() {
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

// SAFETY: Single-threaded rootserver init reading a NUL-terminated guest C string.
unsafe fn read_guest_cstr(va: usize, buf: &mut [u8], ipc: &mut IpcBuffer) -> usize {
    let max_n = buf.len();
    let got = read_guest_bytes(va, &mut buf[..max_n], ipc);
    for i in 0..got {
        if buf[i] == 0 {
            return i;
        }
    }
    got
}

// SAFETY: Single-threaded rootserver init writing a 64-bit word into guest memory.
unsafe fn write_guest_u64(va: usize, val: u64, dest_slot: &mut usize, ipc: &mut IpcBuffer) -> bool {
    write_guest_bytes(va, &val.to_le_bytes(), dest_slot, ipc)
}

// SAFETY: Single-threaded rootserver init; loads all PT_LOAD segments of an ELF64 at `load_bias`.
unsafe fn load_elf_segments(
    elf: &[u8],
    load_bias: usize,
    dest_slot: &mut usize,
    ipc: &mut IpcBuffer,
) -> Option<(u64, u64, u64, u64, bool)> {
    if elf.len() < 64 || &elf[0..4] != b"\x7fELF" || elf[4] != 2 {
        println!("[q6] FAIL: invalid ELF64 header");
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
            if ensure_page(p, 7, dest_slot, ipc).is_none() {
                return None;
            }
            p += 4096;
        }
        if p_filesz > 0 && p_offset + p_filesz <= elf.len() {
            if !write_guest_bytes(seg_start, &elf[p_offset..p_offset + p_filesz], dest_slot, ipc) {
                return None;
            }
        }
    }
    Some((e_entry, phdr_vaddr, e_phentsize as u64, e_phnum as u64, has_interp))
}

fn file_bytes(file_id: u8) -> &'static [u8] {
    match file_id {
        1 => LIBC_ELF,
        2 => LD_LINUX_ELF,
        _ => &[],
    }
}

fn ends_with(hay: &[u8], needle: &[u8]) -> bool {
    hay.len() >= needle.len() && &hay[hay.len() - needle.len()..] == needle
}

// SAFETY: Single-threaded rootserver init; writes minimal Linux x86_64 struct stat (144 B).
unsafe fn write_linux_stat(addr: usize, file_size: usize, dest_slot: &mut usize, ipc: &mut IpcBuffer) {
    let mut st = [0u8; 144];
    st[8..16].copy_from_slice(&100u64.to_le_bytes()); // st_ino
    st[16..24].copy_from_slice(&1u64.to_le_bytes()); // st_nlink
    st[24..28].copy_from_slice(&0o100755u32.to_le_bytes()); // st_mode (S_IFREG | 0755)
    st[48..56].copy_from_slice(&(file_size as u64).to_le_bytes()); // st_size
    st[56..64].copy_from_slice(&4096i64.to_le_bytes()); // st_blksize
    let blocks = ((file_size + 511) / 512) as i64;
    st[64..72].copy_from_slice(&blocks.to_le_bytes());
    let _ = write_guest_bytes(addr, &st, dest_slot, ipc);
}

// SAFETY: Single-threaded rootserver init; runs one unmodified Linux ELF binary at CPL3.
unsafe fn run_linux_elf(
    tag: &str,
    exe: &[u8],
    interp: Option<&[u8]>,
    argv0: &[u8],
    dest_slot: &mut usize,
    ipc: &mut IpcBuffer,
    max_syscalls: usize,
) -> (bool, i64, usize, bool) {
    let slot_start = *dest_slot;
    let ep = *dest_slot; *dest_slot += 1;
    let cnode = *dest_slot; *dest_slot += 1;
    let tcb = *dest_slot; *dest_slot += 1;
    let pml4 = *dest_slot; *dest_slot += 1;
    let pdpt = *dest_slot; *dest_slot += 1;
    let pd = *dest_slot; *dest_slot += 1;

    let alloc_ok = crate::meminfo::alloc_endpoint(ep, ipc).is_ok()
        && crate::meminfo::alloc_cnode_obj(8, cnode, ipc).is_ok()
        && crate::meminfo::alloc_tcb_obj(tcb, ipc).is_ok()
        && crate::meminfo::alloc_paging_struct(OBJ_X64_PML4, pml4, ipc).is_ok()
        && crate::meminfo::alloc_paging_struct(OBJ_X86_PDPT, pdpt, ipc).is_ok()
        && crate::meminfo::alloc_paging_struct(OBJ_X86_PAGE_DIR, pd, ipc).is_ok();
    if !alloc_ok {
        println!("[q6] {} FAIL: kernel object alloc failed", tag);
        return (false, -1, 0, false);
    }

    let vm_ok = sel4_asid_pool_assign(CAP_INIT_THREAD_ASID_POOL, pml4, ipc).is_ok()
        && sel4_x86_pdpt_map(pdpt, pml4, 0, 0, ipc).is_ok()
        && sel4_x86_page_directory_map(pd, pml4, 0, 0, ipc).is_ok();
    if !vm_ok {
        println!("[q6] {} FAIL: paging root setup failed", tag);
        return (false, -1, 0, false);
    }

    let vm = &mut *core::ptr::addr_of_mut!(VM);
    vm.reset(pml4, tcb);

    let e_type = rd_u16(exe, 16);
    let exe_bias = if e_type == 3 { 0x0100_0000 } else { 0 };
    let Some((exe_entry, exe_phdr, exe_phent, exe_phnum, has_interp)) =
        load_elf_segments(exe, exe_bias, dest_slot, ipc)
    else {
        return (false, -1, 0, false);
    };

    let (start_rip, ld_base) = if has_interp {
        let Some(ld_elf) = interp else {
            println!("[q6] {} FAIL: PT_INTERP requested without loader", tag);
            return (false, -1, 0, false);
        };
        let base = 0x0200_0000usize;
        let Some((ld_entry, _, _, _, _)) = load_elf_segments(ld_elf, base, dest_slot, ipc) else {
            return (false, -1, 0, false);
        };
        (ld_entry, base as u64)
    } else {
        (exe_entry, 0u64)
    };

    // Map 64 KiB user stack at 0x07FF_0000..0x0800_0000
    let mut sp_va = 0x07FF_0000usize;
    while sp_va < 0x0800_0000usize {
        if ensure_page(sp_va, 7, dest_slot, ipc).is_none() {
            return (false, -1, 0, false);
        }
        sp_va += 4096;
    }

    // Place argv[0], AT_EXECFN, and AT_RANDOM bytes near top of stack
    let rand_addr = 0x07FF_FE00usize;
    let rand_bytes: [u8; 16] = [
        0x4B, 0x61, 0x73, 0x68, 0x4F, 0x53, 0x51, 0x36,
        0x91, 0xA2, 0xB3, 0xC4, 0xD5, 0xE6, 0xF7, 0x08,
    ];
    let _ = write_guest_bytes(rand_addr, &rand_bytes, dest_slot, ipc);
    let argv0_addr = 0x07FF_FE40usize;
    let _ = write_guest_bytes(argv0_addr, argv0, dest_slot, ipc);

    // Build initial System V x86_64 stack (16-byte aligned RSP)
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
        (AT_EXECFN, argv0_addr as u64),
        (AT_NULL, 0),
    ];
    // words: argc(1) + argv[0] + NULL + envp[0]=NULL + auxv(17*2) = 38 words (304 B, 16-byte aligned!)
    let mut rsp = 0x07FF_FD00usize - 38 * 8;
    rsp &= !0xF;
    let mut cur = rsp;
    let _ = write_guest_u64(cur, 1, dest_slot, ipc); cur += 8; // argc
    let _ = write_guest_u64(cur, argv0_addr as u64, dest_slot, ipc); cur += 8; // argv[0]
    let _ = write_guest_u64(cur, 0, dest_slot, ipc); cur += 8; // argv terminator
    let _ = write_guest_u64(cur, 0, dest_slot, ipc); cur += 8; // envp terminator
    for (k, v) in auxv {
        let _ = write_guest_u64(cur, k, dest_slot, ipc); cur += 8;
        let _ = write_guest_u64(cur, v, dest_slot, ipc); cur += 8;
    }

    let _ = sel4_cnode_mint(cnode, 1, 8, CAP_INIT_THREAD_CNODE, ep, 64, 7, 0x6001, ipc);
    let _ = sel4_tcb_set_space(tcb, 1, cnode, 56, pml4, 0, ipc);
    let _ = sel4_tcb_set_priority(tcb, CAP_INIT_THREAD_TCB, 250, ipc);
    if sel4_tcb_set_flags(tcb, 0, 0x2, ipc).is_err() {
        println!("[q6] {} FAIL: patch 0005 linuxPersonality unavailable", tag);
        for s in (slot_start..*dest_slot).rev() {
            let _ = sel4_cnode_delete(CAP_INIT_THREAD_CNODE, s, 64);
        }
        *dest_slot = slot_start;
        return (false, -1, 0, false);
    }

    let mut regs = UserContext::default();
    regs.rip = start_rip as usize;
    regs.rsp = rsp;
    regs.rflags = 0x202;
    let _ = sel4_tcb_write_registers(tcb, false, 0, &regs, ipc);
    let _ = sel4_tcb_resume(tcb);

    let mut exited = false;
    let mut exit_code: i64 = -1;
    let mut syscalls = 0usize;
    let mut saw_tls = false;

    while syscalls < max_syscalls {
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
            // Print fault details honestly
            println!(
                "[q6] {} FAULT lbl={} mr0=0x{:x} mr1=0x{:x} mr2=0x{:x} mr3=0x{:x} fip=0x{:x} rsp=0x{:x}",
                tag, lbl, mr0, mr1, mr2, mr3, saved[15], saved[16]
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
                // read(fd, buf, count)
                let vm = &mut *core::ptr::addr_of_mut!(VM);
                if a1 < MAX_FDS && vm.fds[a1].active {
                    let src = file_bytes(vm.fds[a1].file_id);
                    let pos = vm.fds[a1].pos;
                    if pos >= src.len() {
                        ret = 0;
                    } else {
                        let n = core::cmp::min(a3, src.len() - pos);
                        let _ = write_guest_bytes(a2, &src[pos..pos + n], dest_slot, ipc);
                        vm.fds[a1].pos += n;
                        ret = n as isize;
                    }
                } else {
                    ret = EBADF;
                }
            }
            1 => {
                // write(fd, buf, count)
                if a1 == 1 || a1 == 2 {
                    let mut tmp = [0u8; 128];
                    let n = core::cmp::min(a3, tmp.len());
                    let got = read_guest_bytes(a2, &mut tmp[..n], ipc);
                    let vm = &mut *core::ptr::addr_of_mut!(VM);
                    for i in 0..got {
                        if vm.stdout_len < vm.stdout_buf.len() {
                            vm.stdout_buf[vm.stdout_len] = tmp[i];
                            vm.stdout_len += 1;
                        }
                    }
                    ret = got as isize;
                } else {
                    ret = EBADF;
                }
            }
            3 => {
                // close(fd)
                let vm = &mut *core::ptr::addr_of_mut!(VM);
                if a1 < MAX_FDS {
                    vm.fds[a1] = GuestFd::empty();
                }
                ret = 0;
            }
            5 => {
                // fstat(fd, statbuf)
                let vm = &*core::ptr::addr_of!(VM);
                if a1 < MAX_FDS && vm.fds[a1].active {
                    let sz = file_bytes(vm.fds[a1].file_id).len();
                    write_linux_stat(a2, sz, dest_slot, ipc);
                    ret = 0;
                } else {
                    ret = EBADF;
                }
            }
            8 => {
                // lseek(fd, off, whence)
                let vm = &mut *core::ptr::addr_of_mut!(VM);
                if a1 < MAX_FDS && vm.fds[a1].active {
                    let sz = file_bytes(vm.fds[a1].file_id).len() as isize;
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
                // mmap(addr, len, prot, flags, fd, offset)
                let len = align_up_4k(a2);
                if len == 0 || len > 4 * 1024 * 1024 {
                    ret = EINVAL;
                } else {
                    let vm = &mut *core::ptr::addr_of_mut!(VM);
                    let base = if (a4 & MAP_FIXED) != 0 {
                        align_down_4k(a1)
                    } else {
                        let b = vm.mmap_cur;
                        vm.mmap_cur += len;
                        b
                    };
                    let rights = if a3 == 0 { 7 } else { prot_to_rights(a3) };
                    let mut p = base;
                    let mut ok = true;
                    while p < base + len {
                        if ensure_page(p, rights.max(7), dest_slot, ipc).is_none() {
                            ok = false;
                            break;
                        }
                        p += 4096;
                    }
                    if ok && (a4 & MAP_ANONYMOUS) == 0 {
                        let fd = a5 as i32;
                        if fd >= 0 && (fd as usize) < MAX_FDS && vm.fds[fd as usize].active {
                            let src = file_bytes(vm.fds[fd as usize].file_id);
                            if a6 < src.len() {
                                let n = core::cmp::min(len, src.len() - a6);
                                ok = write_guest_bytes(base, &src[a6..a6 + n], dest_slot, ipc);
                            }
                        } else if fd >= 0 {
                            ok = false;
                        }
                    } else if ok && (a4 & MAP_ANONYMOUS) != 0 {
                        // POSIX/Linux: MAP_ANONYMOUS MUST return zero-filled pages even when
                        // MAP_FIXED replaces an existing file-backed mapping (e.g. glibc .bss!).
                        static ZERO_PAGE: [u8; 4096] = [0u8; 4096];
                        let mut p = base;
                        while p < base + len {
                            if !write_guest_bytes(p, &ZERO_PAGE, dest_slot, ipc) {
                                ok = false;
                                break;
                            }
                            p += 4096;
                        }
                    }
                    if ok {
                        ret = base as isize;
                    } else {
                        ret = EINVAL;
                    }
                }
            }
            10 => {
                // mprotect(addr, len, prot) — keep accessible on x86_64 seL4
                ret = 0;
            }
            11 => {
                // munmap
                ret = 0;
            }
            12 => {
                // brk(addr)
                let vm = &mut *core::ptr::addr_of_mut!(VM);
                if a1 >= vm.brk_base && a1 <= vm.brk_base + 0x0020_0000 {
                    let mut p = align_up_4k(vm.brk_cur);
                    while p < align_up_4k(a1) {
                        let _ = ensure_page(p, 7, dest_slot, ipc);
                        p += 4096;
                    }
                    vm.brk_cur = a1;
                }
                ret = vm.brk_cur as isize;
            }
            13 | 14 | 16 => {
                // rt_sigaction, rt_sigprocmask, ioctl
                ret = if nr == 16 { ENOTTY } else { 0 };
            }
            17 => {
                // pread64(fd, buf, count, offset)
                let vm = &*core::ptr::addr_of!(VM);
                if a1 < MAX_FDS && vm.fds[a1].active {
                    let src = file_bytes(vm.fds[a1].file_id);
                    if a4 >= src.len() {
                        ret = 0;
                    } else {
                        let n = core::cmp::min(a3, src.len() - a4);
                        let _ = write_guest_bytes(a2, &src[a4..a4 + n], dest_slot, ipc);
                        ret = n as isize;
                    }
                } else {
                    ret = EBADF;
                }
            }
            20 => {
                // writev(fd, iov, iovcnt)
                if a1 == 1 || a1 == 2 {
                    let mut total = 0isize;
                    let cnt = core::cmp::min(a3, 8);
                    for i in 0..cnt {
                        let mut iov = [0u8; 16];
                        if read_guest_bytes(a2 + i * 16, &mut iov, ipc) == 16 {
                            let iov_base = rd_u64(&iov, 0) as usize;
                            let iov_len = rd_u64(&iov, 8) as usize;
                            let mut tmp = [0u8; 128];
                            let n = core::cmp::min(iov_len, tmp.len());
                            let got = read_guest_bytes(iov_base, &mut tmp[..n], ipc);
                            let vm = &mut *core::ptr::addr_of_mut!(VM);
                            for k in 0..got {
                                if vm.stdout_len < vm.stdout_buf.len() {
                                    vm.stdout_buf[vm.stdout_len] = tmp[k];
                                    vm.stdout_len += 1;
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
            21 => {
                // access(pathname, mode)
                ret = ENOENT;
            }
            24 => {
                // sched_yield()
                sel4_yield();
                ret = 0;
            }
            39 => ret = 1000, // getpid
            110 => ret = 1, // getppid
            60 | 231 => {
                // exit / exit_group
                exited = true;
                exit_code = a1 as i64;
                let _ = sel4_tcb_suspend(tcb);
                break;
            }
            63 => {
                // uname
                let mut u = [0u8; 390];
                u[0..5].copy_from_slice(b"Linux");
                u[65..71].copy_from_slice(b"kashos");
                u[130..136].copy_from_slice(b"6.1.0\0");
                u[260..266].copy_from_slice(b"x86_64");
                let _ = write_guest_bytes(a1, &u, dest_slot, ipc);
                ret = 0;
            }
            102 | 104 | 107 | 108 => ret = 1000, // getuid/getgid/geteuid/getegid
            158 => {
                // arch_prctl(code, addr)
                let vm = &mut *core::ptr::addr_of_mut!(VM);
                if a1 == 0x1002 {
                    let _ = sel4_tcb_set_tls_base(tcb, a2, ipc);
                    vm.tls_base = a2;
                    saw_tls = true;
                    ret = 0;
                } else if a1 == 0x1003 {
                    let _ = write_guest_u64(a2, vm.tls_base as u64, dest_slot, ipc);
                    ret = 0;
                } else {
                    ret = EINVAL;
                }
            }
            186 => ret = 1000, // gettid
            202 => {
                // futex(uaddr, op, val, ...) — single-threaded guest: handle WAIT/WAKE cleanly
                let cmd = a2 & 0x7F;
                if cmd == 0 {
                    // FUTEX_WAIT: return -EAGAIN (-11) on mismatch, otherwise 0
                    let mut w = [0u8; 4];
                    if read_guest_bytes(a1, &mut w, ipc) == 4 && u32::from_le_bytes(w) != (a3 as u32) {
                        ret = -11;
                    } else {
                        ret = 0;
                    }
                } else {
                    // FUTEX_WAKE / FUTEX_WAKE_PRIVATE / etc.
                    ret = 0;
                }
            }
            218 => {
                // set_tid_address
                ret = 1000;
            }
            228 => {
                // clock_gettime(clk_id, tp) — monotonic RDTSC-derived timespec
                if a2 != 0 {
                    let tsc = core::arch::x86_64::_rdtsc();
                    let ns_total = tsc / 2; // conservative ~2 GHz approximation for elapsed counter
                    let sec = (ns_total / 1_000_000_000) as u64;
                    let nsec = (ns_total % 1_000_000_000) as u64;
                    let mut ts = [0u8; 16];
                    ts[0..8].copy_from_slice(&sec.to_le_bytes());
                    ts[8..16].copy_from_slice(&nsec.to_le_bytes());
                    let _ = write_guest_bytes(a2, &ts, dest_slot, ipc);
                    ret = 0;
                } else {
                    ret = EINVAL;
                }
            }
            234 => ret = 0, // tgkill
            257 => {
                // openat(dirfd, pathname, flags, mode)
                let mut pbuf = [0u8; 128];
                let plen = read_guest_cstr(a2, &mut pbuf, ipc);
                let path = &pbuf[..plen];
                let fid = if ends_with(path, b"/libc.so.6") || path == b"libc.so.6" {
                    1
                } else if ends_with(path, b"ld-linux-x86-64.so.2") {
                    2
                } else {
                    0
                };
                if fid != 0 {
                    let vm = &mut *core::ptr::addr_of_mut!(VM);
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
                // newfstatat(dirfd, path, statbuf, flags)
                if (a4 & 0x1000) != 0 {
                    // AT_EMPTY_PATH
                    let vm = &*core::ptr::addr_of!(VM);
                    if a1 < MAX_FDS && vm.fds[a1].active {
                        let sz = file_bytes(vm.fds[a1].file_id).len();
                        write_linux_stat(a3, sz, dest_slot, ipc);
                        ret = 0;
                    } else {
                        ret = EBADF;
                    }
                } else {
                    ret = ENOENT;
                }
            }
            273 => ret = 0, // set_robust_list
            302 => {
                // prlimit64
                if a4 != 0 {
                    let lim: [u8; 16] = [
                        0x00, 0x00, 0x80, 0x00, 0, 0, 0, 0, // 8 MiB cur
                        0x00, 0x00, 0x80, 0x00, 0, 0, 0, 0, // 8 MiB max
                    ];
                    let _ = write_guest_bytes(a4, &lim, dest_slot, ipc);
                }
                ret = 0;
            }
            318 => {
                // getrandom(buf, buflen, flags) — real hardware entropy via CSPRNG/RDRAND/TSC
                let mut tmp = [0u8; 64];
                let n = core::cmp::min(a2, tmp.len());
                pd_rt::entropy::fill_hw_entropy(&mut tmp[..n], b"kashos-q6-getrandom-v1");
                let _ = write_guest_bytes(a1, &tmp[..n], dest_slot, ipc);
                ret = n as isize;
            }
            334 => ret = ENOSYS, // rseq (glibc tolerates ENOSYS cleanly!)
            other => {
                println!("[q6] {} unhandled syscall nr={} rdi=0x{:x} rsi=0x{:x} rdx=0x{:x}", tag, other, a1, a2, a3);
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

    let vm = &*core::ptr::addr_of!(VM);
    if vm.stdout_len > 0 {
        if let Ok(s) = core::str::from_utf8(&vm.stdout_buf[..vm.stdout_len]) {
            let trimmed = s.trim_end_matches('\n');
            println!("[q6] {} stdout=\"{}\"", tag, trimmed);
        }
    }

    let _ = sel4_tcb_suspend(tcb);
    for s in (slot_start..*dest_slot).rev() {
        let _ = sel4_cnode_delete(CAP_INIT_THREAD_CNODE, s, 64);
    }
    *dest_slot = slot_start;
    (exited, exit_code, syscalls, saw_tls)
}

/// Runs both Q6 CPL3 Linux runtime checks: static `-nostdlib` hello and dynamic glibc `/bin/true`.
// SAFETY: Single-threaded rootserver init with clean `dest_slot` and valid `ipc`.
pub unsafe fn run_q6_linux_gate(dest_slot: &mut usize, ipc: &mut IpcBuffer) -> bool {
    let (s_ok, s_rc, s_calls, _) = run_linux_elf(
        "static_hello",
        HELLO_STATIC_ELF,
        None,
        b"/hello_static\0",
        dest_slot,
        ipc,
        32,
    );
    let vm = &*core::ptr::addr_of!(VM);
    let s_msg_ok = vm.stdout_len >= 18 && &vm.stdout_buf[..18] == b"Q6_STATIC_HELLO_OK";
    println!(
        "[q6] static_hello={} rc={} syscalls={} msg_ok={}",
        if s_ok && s_rc == 0 && s_msg_ok { "OK" } else { "FAIL" },
        s_rc,
        s_calls,
        s_msg_ok
    );

    let (d_ok, d_rc, d_calls, d_tls) = run_linux_elf(
        "dyn_true",
        TRUE_DYN_ELF,
        Some(LD_LINUX_ELF),
        b"/bin/true\0",
        dest_slot,
        ipc,
        80,
    );
    println!(
        "[q6] dyn_true={} rc={} syscalls={} tls_set={}",
        if d_ok && d_rc == 0 && d_tls { "OK" } else { "FAIL" },
        d_rc,
        d_calls,
        d_tls
    );

    s_ok && s_rc == 0 && s_msg_ok && d_ok && d_rc == 0 && d_tls
}
