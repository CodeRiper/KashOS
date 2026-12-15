//! Safe x86_64 CPU state and user execution engine for static musl/freestanding Linux ELFs.

use crate::elf::{parse_header, parse_phdr, ElfError, PT_LOAD};
use crate::syscall::LinuxProcessContext;

pub const STACK_SIZE: usize = 8192;

const CF: u64 = 1 << 0;
const ZF: u64 = 1 << 6;
const SF: u64 = 1 << 7;
const OF: u64 = 1 << 11;

#[derive(Clone, Copy, Debug)]
pub struct Registers {
    pub rax: u64,
    pub rbx: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub rbp: u64,
    pub rsp: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub rip: u64,
    pub rflags: u64,
}

impl Registers {
    pub fn new(entry: u64, stack_top: u64) -> Self {
        Self {
            rax: 0, rbx: 0, rcx: 0, rdx: 0, rsi: 0, rdi: 0, rbp: stack_top, rsp: stack_top,
            r8: 0, r9: 0, r10: 0, r11: 0, r12: 0, r13: 0, r14: 0, r15: 0,
            rip: entry, rflags: 0x202,
        }
    }
}

#[derive(Clone, Copy)]
enum RmLoc {
    Reg(u8),
    Mem(u64),
}

pub struct LinuxVm<'a> {
    pub regs: Registers,
    pub mem: &'a mut [u8],
    pub mem_base: u64,
    pub ctx: LinuxProcessContext,
    pub fuel: usize,
}

impl<'a> LinuxVm<'a> {
    pub fn load_elf(
        elf_bytes: &[u8],
        mem: &'a mut [u8],
        pid: u64,
        network_allowed: bool,
        storage_allowed: bool,
    ) -> Result<Self, ElfError> {
        Self::load_elf_with_args(elf_bytes, mem, pid, network_allowed, storage_allowed, &[b"elf"])
    }

    /// Load a static ELF64 image and initialize a standard x86_64 Linux stack `(argc, argv, envp=NULL)`.
    pub fn load_elf_with_args(
        elf_bytes: &[u8],
        mem: &'a mut [u8],
        pid: u64,
        network_allowed: bool,
        storage_allowed: bool,
        args: &[&[u8]],
    ) -> Result<Self, ElfError> {
        let hdr = parse_header(elf_bytes)?;
        let mut min_vaddr = u64::MAX;
        let mut max_vaddr = 0u64;

        for i in 0..hdr.phnum as usize {
            let ph = parse_phdr(elf_bytes, hdr.phoff as usize + i * hdr.phentsize as usize)?;
            if ph.p_type == PT_LOAD {
                min_vaddr = min_vaddr.min(ph.p_vaddr);
                max_vaddr = max_vaddr.max(ph.p_vaddr + ph.p_memsz);
            }
        }
        if min_vaddr == u64::MAX {
            return Err(ElfError::NotExecutable);
        }

        let mem_base = min_vaddr & !0xFFF;
        let total_needed = (max_vaddr - mem_base) as usize + STACK_SIZE;
        if total_needed > mem.len() {
            return Err(ElfError::SegmentOutOfBounds);
        }

        for b in mem.iter_mut() {
            *b = 0;
        }

        for i in 0..hdr.phnum as usize {
            let ph = parse_phdr(elf_bytes, hdr.phoff as usize + i * hdr.phentsize as usize)?;
            if ph.p_type == PT_LOAD {
                let off_in_mem = (ph.p_vaddr - mem_base) as usize;
                let filesz = ph.p_filesz as usize;
                let file_off = ph.p_offset as usize;
                if file_off + filesz > elf_bytes.len() {
                    return Err(ElfError::BufferTooSmall);
                }
                mem[off_in_mem..off_in_mem + filesz].copy_from_slice(&elf_bytes[file_off..file_off + filesz]);
            }
        }

        // Write NUL-terminated argv strings at the very top of guest memory, then build stack below.
        let mut cursor = mem_base + mem.len() as u64 - 16;
        let mut ptrs = [0u64; 16];
        let argc = args.len().min(16);
        for (idx, arg) in args.iter().take(argc).enumerate().rev() {
            let n = arg.len() + 1;
            cursor -= n as u64;
            let off = (cursor - mem_base) as usize;
            mem[off..off + arg.len()].copy_from_slice(arg);
            mem[off + arg.len()] = 0;
            ptrs[idx] = cursor;
        }
        cursor &= !15;
        let vec_words = 1 + argc + 1 + 1; // argc + argv[0..argc] + NULL + envp NULL
        let sp = (cursor - (vec_words as u64) * 8) & !15;
        let mut w_off = (sp - mem_base) as usize;
        mem[w_off..w_off + 8].copy_from_slice(&(argc as u64).to_le_bytes());
        w_off += 8;
        for i in 0..argc {
            mem[w_off..w_off + 8].copy_from_slice(&ptrs[i].to_le_bytes());
            w_off += 8;
        }
        mem[w_off..w_off + 8].copy_from_slice(&0u64.to_le_bytes());
        w_off += 8;
        mem[w_off..w_off + 8].copy_from_slice(&0u64.to_le_bytes());

        let initial_brk = (max_vaddr + 4095) & !4095;
        let max_brk = sp - (STACK_SIZE as u64) / 2;
        let regs = Registers::new(hdr.entry, sp);
        let ctx = LinuxProcessContext::new(pid, initial_brk, max_brk, network_allowed, storage_allowed);

        Ok(Self { regs, mem, mem_base, ctx, fuel: 400_000 })
    }

    pub fn run(&mut self) -> Result<i32, &'static str> {
        let mem_len = self.mem.len();
        while self.fuel > 0 {
            self.fuel -= 1;
            if let Some(code) = self.ctx.exit_code {
                return Ok(code);
            }
            if self.regs.rip < self.mem_base || self.regs.rip >= self.mem_base + mem_len as u64 {
                return Err("Segmentation fault: rip out of bounds");
            }

            let mut cur = (self.regs.rip - self.mem_base) as usize;
            let mut opsize_16 = false;
            let mut rex: Option<u8> = None;

            loop {
                let b = *self.mem.get(cur).ok_or("Fetch OOB")?;
                if b == 0x66 {
                    opsize_16 = true;
                    cur += 1;
                } else if (0x40..=0x4F).contains(&b) {
                    rex = Some(b);
                    cur += 1;
                } else {
                    break;
                }
            }

            let rex_v = rex.unwrap_or(0);
            let rex_w = (rex_v & 8) != 0;
            let rex_r = if (rex_v & 4) != 0 { 8u8 } else { 0u8 };
            let rex_x = if (rex_v & 2) != 0 { 8u8 } else { 0u8 };
            let rex_b = if (rex_v & 1) != 0 { 8u8 } else { 0u8 };
            let op = *self.mem.get(cur).ok_or("Fetch OOB")?;
            cur += 1;

            if op == 0x0F {
                let op2 = *self.mem.get(cur).ok_or("Fetch OOB")?;
                cur += 1;
                if op2 == 0x05 {
                    let ret = self.ctx.dispatch(
                        self.regs.rip, self.regs.rax, self.regs.rdi, self.regs.rsi,
                        self.regs.rdx, self.regs.r10, self.regs.r8, self.regs.r9,
                        self.mem, self.mem_base,
                    );
                    self.regs.rax = ret as u64;
                    self.regs.rcx = self.mem_base + cur as u64;
                    self.regs.r11 = self.regs.rflags;
                    self.regs.rip = self.mem_base + cur as u64;
                    continue;
                }
                if op2 == 0x1F {
                    let (_reg, _rm, nxt) = self.decode_modrm(cur, rex_r, rex_x, rex_b)?;
                    self.regs.rip = self.mem_base + nxt as u64;
                    continue;
                }
                if (0x40..=0x4F).contains(&op2) {
                    let w = if rex_w { 64 } else { 32 };
                    let (reg, rm, nxt) = self.decode_modrm(cur, rex_r, rex_x, rex_b)?;
                    if eval_cc(op2 & 0xF, self.regs.rflags) {
                        let v = self.read_rm(rm, w)?;
                        self.write_reg(reg, v, w);
                    }
                    self.regs.rip = self.mem_base + nxt as u64;
                    continue;
                }
                if (0x80..=0x8F).contains(&op2) {
                    let disp = self.read_i32_pc(cur)?;
                    let next_ip = self.mem_base + (cur + 4) as u64;
                    self.regs.rip = if eval_cc(op2 & 0xF, self.regs.rflags) {
                        (next_ip as i64 + disp as i64) as u64
                    } else {
                        next_ip
                    };
                    continue;
                }
                if (0x90..=0x9F).contains(&op2) {
                    let (_reg, rm, nxt) = self.decode_modrm(cur, rex_r, rex_x, rex_b)?;
                    let v = if eval_cc(op2 & 0xF, self.regs.rflags) { 1 } else { 0 };
                    self.write_rm(rm, v, 8, rex.is_some())?;
                    self.regs.rip = self.mem_base + nxt as u64;
                    continue;
                }
                if op2 == 0xB6 || op2 == 0xB7 {
                    let src_w = if op2 == 0xB6 { 8 } else { 16 };
                    let dst_w = if rex_w { 64 } else { 32 };
                    let (reg, rm, nxt) = self.decode_modrm(cur, rex_r, rex_x, rex_b)?;
                    let v = self.read_rm(rm, src_w)?;
                    self.write_reg(reg, v, dst_w);
                    self.regs.rip = self.mem_base + nxt as u64;
                    continue;
                }
                return Err("Unhandled 0F opcode");
            }

            match op {
                0x90 => { self.regs.rip = self.mem_base + cur as u64; }
                0xC3 => {
                    let ret_ip = self.pop64()?;
                    self.regs.rip = ret_ip;
                    if ret_ip == 0 {
                        return Ok(self.ctx.exit_code.unwrap_or(0));
                    }
                }
                0x50..=0x57 => {
                    let r = (op - 0x50) + rex_b;
                    let v = self.get_reg64(r);
                    self.push64(v)?;
                    self.regs.rip = self.mem_base + cur as u64;
                }
                0x58..=0x5F => {
                    let r = (op - 0x58) + rex_b;
                    let v = self.pop64()?;
                    self.set_reg64(r, v);
                    self.regs.rip = self.mem_base + cur as u64;
                }
                0xE8 => {
                    let disp = self.read_i32_pc(cur)?;
                    let next_ip = self.mem_base + (cur + 4) as u64;
                    self.push64(next_ip)?;
                    self.regs.rip = (next_ip as i64 + disp as i64) as u64;
                }
                0xE9 => {
                    let disp = self.read_i32_pc(cur)?;
                    let next_ip = self.mem_base + (cur + 4) as u64;
                    self.regs.rip = (next_ip as i64 + disp as i64) as u64;
                }
                0xEB => {
                    let disp = self.mem[cur] as i8;
                    let next_ip = self.mem_base + (cur + 1) as u64;
                    self.regs.rip = (next_ip as i64 + disp as i64) as u64;
                }
                0x70..=0x7F => {
                    let disp = self.mem[cur] as i8;
                    let next_ip = self.mem_base + (cur + 1) as u64;
                    self.regs.rip = if eval_cc(op & 0xF, self.regs.rflags) {
                        (next_ip as i64 + disp as i64) as u64
                    } else {
                        next_ip
                    };
                }
                0xB0..=0xB7 => {
                    let r = (op - 0xB0) + rex_b;
                    let imm = self.mem[cur] as u64;
                    self.write_reg8(r, imm, rex.is_some());
                    self.regs.rip = self.mem_base + (cur + 1) as u64;
                }
                0xB8..=0xBF => {
                    let r = (op - 0xB8) + rex_b;
                    if rex_w {
                        let imm = u64::from_le_bytes(self.mem[cur..cur + 8].try_into().unwrap_or([0; 8]));
                        self.set_reg64(r, imm);
                        self.regs.rip = self.mem_base + (cur + 8) as u64;
                    } else {
                        let imm = u32::from_le_bytes(self.mem[cur..cur + 4].try_into().unwrap_or([0; 4])) as u64;
                        self.write_reg(r, imm, if opsize_16 { 16 } else { 32 });
                        self.regs.rip = self.mem_base + (cur + 4) as u64;
                    }
                }
                0x88 | 0x89 | 0x8A | 0x8B => {
                    let w = if (op & 1) == 0 { 8 } else if rex_w { 64 } else if opsize_16 { 16 } else { 32 };
                    let (reg, rm, nxt) = self.decode_modrm(cur, rex_r, rex_x, rex_b)?;
                    if (op & 2) == 0 {
                        let v = self.read_reg(reg, w, rex.is_some());
                        self.write_rm(rm, v, w, rex.is_some())?;
                    } else {
                        let v = self.read_rm(rm, w)?;
                        self.write_reg_w(reg, v, w, rex.is_some());
                    }
                    self.regs.rip = self.mem_base + nxt as u64;
                }
                0x8D => {
                    let w = if rex_w { 64 } else { 32 };
                    let (reg, rm, nxt) = self.decode_modrm_with_next(cur, rex_r, rex_x, rex_b, 0)?;
                    match rm {
                        RmLoc::Mem(addr) => self.write_reg(reg, addr, w),
                        RmLoc::Reg(_) => return Err("Invalid LEA reg"),
                    }
                    self.regs.rip = self.mem_base + nxt as u64;
                }
                0xC6 | 0xC7 => {
                    let w = if op == 0xC6 { 8 } else if rex_w { 64 } else if opsize_16 { 16 } else { 32 };
                    let (_reg, rm, nxt) = self.decode_modrm(cur, rex_r, rex_x, rex_b)?;
                    let (val, imm_sz) = if op == 0xC6 {
                        (self.mem[nxt] as u64, 1usize)
                    } else if opsize_16 {
                        (u16::from_le_bytes(self.mem[nxt..nxt + 2].try_into().unwrap_or([0; 2])) as u64, 2usize)
                    } else {
                        (self.read_i32_pc(nxt)? as i64 as u64, 4usize)
                    };
                    self.write_rm(rm, val, w, rex.is_some())?;
                    self.regs.rip = self.mem_base + (nxt + imm_sz) as u64;
                }
                0x00..=0x03 | 0x08..=0x0B | 0x20..=0x23 | 0x28..=0x2B | 0x30..=0x33 | 0x38..=0x3B => {
                    let alu_op = (op >> 3) & 7;
                    let w = if (op & 1) == 0 { 8 } else if rex_w { 64 } else if opsize_16 { 16 } else { 32 };
                    let dir = (op & 2) != 0;
                    let (reg, rm, nxt) = self.decode_modrm(cur, rex_r, rex_x, rex_b)?;
                    let (lhs, rhs) = if dir {
                        (self.read_reg(reg, w, rex.is_some()), self.read_rm(rm, w)?)
                    } else {
                        (self.read_rm(rm, w)?, self.read_reg(reg, w, rex.is_some()))
                    };
                    if let Some(res) = self.exec_alu(alu_op, lhs, rhs, w) {
                        if dir {
                            self.write_reg_w(reg, res, w, rex.is_some());
                        } else {
                            self.write_rm(rm, res, w, rex.is_some())?;
                        }
                    }
                    self.regs.rip = self.mem_base + nxt as u64;
                }
                0x80 | 0x81 | 0x83 => {
                    let w = if op == 0x80 { 8 } else if rex_w { 64 } else if opsize_16 { 16 } else { 32 };
                    let (alu_op, rm, nxt) = self.decode_modrm(cur, rex_r, rex_x, rex_b)?;
                    let (imm, imm_sz) = if op == 0x80 || op == 0x83 {
                        (self.mem[nxt] as i8 as i64 as u64, 1usize)
                    } else if opsize_16 {
                        (u16::from_le_bytes(self.mem[nxt..nxt + 2].try_into().unwrap_or([0; 2])) as i16 as i64 as u64, 2usize)
                    } else {
                        (self.read_i32_pc(nxt)? as i64 as u64, 4usize)
                    };
                    let lhs = self.read_rm(rm, w)?;
                    if let Some(res) = self.exec_alu(alu_op & 7, lhs, imm, w) {
                        self.write_rm(rm, res, w, rex.is_some())?;
                    }
                    self.regs.rip = self.mem_base + (nxt + imm_sz) as u64;
                }
                0x04 | 0x05 | 0x0C | 0x0D | 0x24 | 0x25 | 0x2C | 0x2D | 0x34 | 0x35 | 0x3C | 0x3D => {
                    let alu_op = (op >> 3) & 7;
                    let w = if (op & 1) == 0 { 8 } else if rex_w { 64 } else if opsize_16 { 16 } else { 32 };
                    let (imm, imm_sz) = if w == 8 {
                        (self.mem[cur] as i8 as i64 as u64, 1usize)
                    } else if opsize_16 {
                        (u16::from_le_bytes(self.mem[cur..cur + 2].try_into().unwrap_or([0; 2])) as i16 as i64 as u64, 2usize)
                    } else {
                        (self.read_i32_pc(cur)? as i64 as u64, 4usize)
                    };
                    let lhs = self.read_reg(0, w, rex.is_some());
                    if let Some(res) = self.exec_alu(alu_op, lhs, imm, w) {
                        self.write_reg_w(0, res, w, rex.is_some());
                    }
                    self.regs.rip = self.mem_base + (cur + imm_sz) as u64;
                }
                0xA8 | 0xA9 => {
                    let w = if op == 0xA8 { 8 } else if rex_w { 64 } else if opsize_16 { 16 } else { 32 };
                    let (imm, imm_sz) = if w == 8 {
                        (self.mem[cur] as u64, 1usize)
                    } else if opsize_16 {
                        (u16::from_le_bytes(self.mem[cur..cur + 2].try_into().unwrap_or([0; 2])) as u64, 2usize)
                    } else {
                        (self.read_i32_pc(cur)? as i64 as u64, 4usize)
                    };
                    let lhs = self.read_reg(0, w, rex.is_some());
                    let _ = self.exec_alu(4, lhs, imm, w);
                    self.regs.rip = self.mem_base + (cur + imm_sz) as u64;
                }
                0xFE => {
                    let (subop, rm, nxt) = self.decode_modrm(cur, rex_r, rex_x, rex_b)?;
                    let v = self.read_rm(rm, 8)?;
                    match subop & 7 {
                        0 => {
                            let res = self.exec_incdec(v, true, 8);
                            self.write_rm(rm, res, 8, rex.is_some())?;
                        }
                        1 => {
                            let res = self.exec_incdec(v, false, 8);
                            self.write_rm(rm, res, 8, rex.is_some())?;
                        }
                        _ => return Err("Unhandled FE op"),
                    }
                    self.regs.rip = self.mem_base + nxt as u64;
                }
                0x84 | 0x85 => {
                    let w = if op == 0x84 { 8 } else if rex_w { 64 } else if opsize_16 { 16 } else { 32 };
                    let (reg, rm, nxt) = self.decode_modrm(cur, rex_r, rex_x, rex_b)?;
                    let lhs = self.read_rm(rm, w)?;
                    let rhs = self.read_reg(reg, w, rex.is_some());
                    let _ = self.exec_alu(4, lhs, rhs, w);
                    self.regs.rip = self.mem_base + nxt as u64;
                }
                0xD0 | 0xD1 | 0xD2 | 0xD3 | 0xC0 | 0xC1 => {
                    let w = if (op & 1) == 0 { 8 } else if rex_w { 64 } else if opsize_16 { 16 } else { 32 };
                    let (subop, rm, nxt) = self.decode_modrm(cur, rex_r, rex_x, rex_b)?;
                    let (cnt, imm_sz) = if op == 0xC0 || op == 0xC1 {
                        ((self.mem[nxt] & 0x3F) as u32, 1usize)
                    } else if op == 0xD0 || op == 0xD1 {
                        (1u32, 0usize)
                    } else {
                        ((self.regs.rcx & 0x3F) as u32, 0usize)
                    };
                    let lhs = self.read_rm(rm, w)?;
                    let res = self.exec_shift(subop & 7, lhs, cnt, w)?;
                    self.write_rm(rm, res, w, rex.is_some())?;
                    self.regs.rip = self.mem_base + (nxt + imm_sz) as u64;
                }
                0xF6 | 0xF7 => {
                    let w = if op == 0xF6 { 8 } else if rex_w { 64 } else if opsize_16 { 16 } else { 32 };
                    let (subop, rm, nxt) = self.decode_modrm(cur, rex_r, rex_x, rex_b)?;
                    let v = self.read_rm(rm, w)?;
                    match subop & 7 {
                        0 => {
                            let (imm, imm_sz) = if op == 0xF6 {
                                (self.mem[nxt] as u64, 1)
                            } else {
                                (self.read_i32_pc(nxt)? as i64 as u64, 4)
                            };
                            let _ = self.exec_alu(4, v, imm, w);
                            self.regs.rip = self.mem_base + (nxt + imm_sz) as u64;
                        }
                        3 => {
                            let res = self.exec_alu(5, 0, v, w).unwrap_or(0);
                            self.write_rm(rm, res, w, rex.is_some())?;
                            self.regs.rip = self.mem_base + nxt as u64;
                        }
                        6 => {
                            // Unsigned DIV by `rm`: (RDX:RAX) / v
                            if v == 0 { return Err("Division by zero"); }
                            if w == 64 {
                                let dividend = ((self.regs.rdx as u128) << 64) | (self.regs.rax as u128);
                                self.regs.rax = (dividend / (v as u128)) as u64;
                                self.regs.rdx = (dividend % (v as u128)) as u64;
                            } else {
                                let dividend = (((self.regs.rdx as u32) as u64) << 32) | ((self.regs.rax as u32) as u64);
                                self.regs.rax = (dividend / v) as u32 as u64;
                                self.regs.rdx = (dividend % v) as u32 as u64;
                            }
                            self.regs.rip = self.mem_base + nxt as u64;
                        }
                        _ => return Err("Unhandled F6/F7 op"),
                    }
                }
                0xFF => {
                    let (subop, rm, nxt) = self.decode_modrm(cur, rex_r, rex_x, rex_b)?;
                    let w = if rex_w { 64 } else { 32 };
                    match subop & 7 {
                        0 => {
                            let v = self.read_rm(rm, w)?;
                            let res = self.exec_incdec(v, true, w);
                            self.write_rm(rm, res, w, rex.is_some())?;
                            self.regs.rip = self.mem_base + nxt as u64;
                        }
                        1 => {
                            let v = self.read_rm(rm, w)?;
                            let res = self.exec_incdec(v, false, w);
                            self.write_rm(rm, res, w, rex.is_some())?;
                            self.regs.rip = self.mem_base + nxt as u64;
                        }
                        2 => {
                            let target = self.read_rm(rm, 64)?;
                            let next_ip = self.mem_base + nxt as u64;
                            self.push64(next_ip)?;
                            self.regs.rip = target;
                        }
                        4 => {
                            let target = self.read_rm(rm, 64)?;
                            self.regs.rip = target;
                        }
                        6 => {
                            let v = self.read_rm(rm, 64)?;
                            self.push64(v)?;
                            self.regs.rip = self.mem_base + nxt as u64;
                        }
                        _ => return Err("Unhandled FF op"),
                    }
                }
                _ => return Err("Encountered unhandled instruction opcode"),
            }
        }
        Err("CPU execution fuel exhausted")
    }

    fn exec_alu(&mut self, op: u8, lhs: u64, rhs: u64, w: u8) -> Option<u64> {
        let mask = width_mask(w);
        let sign = 1u64 << (w - 1);
        let a = lhs & mask;
        let b = rhs & mask;
        match op {
            0 => { // ADD
                let res = a.wrapping_add(b) & mask;
                let cf = ((a as u128 + b as u128) >> w) != 0;
                let of = (((a ^ res) & (b ^ res)) & sign) != 0;
                self.set_flags(res, w, cf, of);
                Some(res)
            }
            1 => { // OR
                let res = (a | b) & mask;
                self.set_flags(res, w, false, false);
                Some(res)
            }
            4 => { // AND / TEST
                let res = (a & b) & mask;
                self.set_flags(res, w, false, false);
                None
            }
            5 => { // SUB
                let res = a.wrapping_sub(b) & mask;
                let cf = a < b;
                let of = (((a ^ b) & (a ^ res)) & sign) != 0;
                self.set_flags(res, w, cf, of);
                Some(res)
            }
            6 => { // XOR
                let res = (a ^ b) & mask;
                self.set_flags(res, w, false, false);
                Some(res)
            }
            7 => { // CMP
                let res = a.wrapping_sub(b) & mask;
                let cf = a < b;
                let of = (((a ^ b) & (a ^ res)) & sign) != 0;
                self.set_flags(res, w, cf, of);
                None
            }
            _ => None,
        }
    }

    fn exec_incdec(&mut self, val: u64, inc: bool, w: u8) -> u64 {
        let old_cf = (self.regs.rflags & CF) != 0;
        let res = if inc {
            self.exec_alu(0, val, 1, w).unwrap_or(0)
        } else {
            self.exec_alu(5, val, 1, w).unwrap_or(0)
        };
        if old_cf { self.regs.rflags |= CF; } else { self.regs.rflags &= !CF; }
        res
    }

    fn exec_shift(&mut self, subop: u8, val: u64, cnt: u32, w: u8) -> Result<u64, &'static str> {
        let mask = width_mask(w);
        let a = val & mask;
        if cnt == 0 {
            return Ok(a);
        }
        let res = match subop {
            4 => (a.wrapping_shl(cnt)) & mask,
            5 => (a.wrapping_shr(cnt)) & mask,
            7 => {
                let s = sign_extend(a, w);
                (s.wrapping_shr(cnt) as u64) & mask
            }
            _ => return Err("Unhandled shift op"),
        };
        self.set_flags(res, w, false, false);
        Ok(res)
    }

    fn set_flags(&mut self, res: u64, w: u8, cf: bool, of: bool) {
        let sign = 1u64 << (w - 1);
        self.regs.rflags &= !(CF | ZF | SF | OF);
        if cf { self.regs.rflags |= CF; }
        if (res & width_mask(w)) == 0 { self.regs.rflags |= ZF; }
        if (res & sign) != 0 { self.regs.rflags |= SF; }
        if of { self.regs.rflags |= OF; }
    }

    fn decode_modrm(&self, cur: usize, rex_r: u8, rex_x: u8, rex_b: u8) -> Result<(u8, RmLoc, usize), &'static str> {
        self.decode_modrm_with_next(cur, rex_r, rex_x, rex_b, 0)
    }

    fn decode_modrm_with_next(&self, mut cur: usize, rex_r: u8, rex_x: u8, rex_b: u8, _extra: usize) -> Result<(u8, RmLoc, usize), &'static str> {
        let modrm = *self.mem.get(cur).ok_or("ModR/M OOB")?;
        cur += 1;
        let mod_bits = (modrm >> 6) & 3;
        let reg = ((modrm >> 3) & 7) + rex_r;
        let rm_low = modrm & 7;
        if mod_bits == 3 {
            return Ok((reg, RmLoc::Reg(rm_low + rex_b), cur));
        }

        let mut base_addr = if rm_low == 4 {
            let sib = *self.mem.get(cur).ok_or("SIB OOB")?;
            cur += 1;
            let scale = 1u64 << ((sib >> 6) & 3);
            let idx_raw = ((sib >> 3) & 7) + rex_x;
            let base_raw = (sib & 7) + rex_b;
            let idx_val = if idx_raw == 4 { 0 } else { self.get_reg64(idx_raw) };
            let base_val = if mod_bits == 0 && (sib & 7) == 5 {
                let d = self.read_i32_pc(cur)?;
                cur += 4;
                d as i64 as u64
            } else {
                self.get_reg64(base_raw)
            };
            base_val.wrapping_add(idx_val.wrapping_mul(scale))
        } else if mod_bits == 0 && rm_low == 5 {
            let d = self.read_i32_pc(cur)?;
            cur += 4;
            let next_ip = self.mem_base + cur as u64;
            return Ok((reg, RmLoc::Mem((next_ip as i64 + d as i64) as u64), cur));
        } else {
            self.get_reg64(rm_low + rex_b)
        };

        let disp: i64 = match mod_bits {
            1 => {
                let d = *self.mem.get(cur).ok_or("disp8 OOB")? as i8 as i64;
                cur += 1;
                d
            }
            2 => {
                let d = self.read_i32_pc(cur)? as i64;
                cur += 4;
                d
            }
            _ => 0,
        };
        base_addr = (base_addr as i64).wrapping_add(disp) as u64;
        Ok((reg, RmLoc::Mem(base_addr), cur))
    }

    fn read_i32_pc(&self, cur: usize) -> Result<i32, &'static str> {
        if cur + 4 > self.mem.len() {
            return Err("Imm32 OOB");
        }
        Ok(i32::from_le_bytes(self.mem[cur..cur + 4].try_into().unwrap_or([0; 4])))
    }

    fn read_rm(&self, rm: RmLoc, w: u8) -> Result<u64, &'static str> {
        match rm {
            RmLoc::Reg(r) => Ok(self.get_reg64(r) & width_mask(w)),
            RmLoc::Mem(addr) => {
                let bytes = (w as usize) / 8;
                if addr < self.mem_base || addr + (bytes as u64) > self.mem_base + self.mem.len() as u64 {
                    return Err("Memory read out of bounds");
                }
                let off = (addr - self.mem_base) as usize;
                let mut buf = [0u8; 8];
                buf[..bytes].copy_from_slice(&self.mem[off..off + bytes]);
                Ok(u64::from_le_bytes(buf) & width_mask(w))
            }
        }
    }

    fn write_rm(&mut self, rm: RmLoc, val: u64, w: u8, has_rex: bool) -> Result<(), &'static str> {
        match rm {
            RmLoc::Reg(r) => {
                self.write_reg_w(r, val, w, has_rex);
                Ok(())
            }
            RmLoc::Mem(addr) => {
                let bytes = (w as usize) / 8;
                if addr < self.mem_base || addr + (bytes as u64) > self.mem_base + self.mem.len() as u64 {
                    return Err("Memory write out of bounds");
                }
                let off = (addr - self.mem_base) as usize;
                let le = (val & width_mask(w)).to_le_bytes();
                self.mem[off..off + bytes].copy_from_slice(&le[..bytes]);
                Ok(())
            }
        }
    }

    fn read_reg(&self, idx: u8, w: u8, has_rex: bool) -> u64 {
        if w == 8 && !has_rex && (4..=7).contains(&idx) {
            return (self.get_reg64(idx - 4) >> 8) & 0xFF;
        }
        self.get_reg64(idx) & width_mask(w)
    }

    fn write_reg(&mut self, idx: u8, val: u64, w: u8) {
        self.write_reg_w(idx, val, w, true);
    }

    fn write_reg8(&mut self, idx: u8, val: u64, has_rex: bool) {
        self.write_reg_w(idx, val, 8, has_rex);
    }

    fn write_reg_w(&mut self, idx: u8, val: u64, w: u8, has_rex: bool) {
        match w {
            64 => self.set_reg64(idx, val),
            32 => self.set_reg64(idx, val & 0xFFFF_FFFF),
            16 => {
                let cur = self.get_reg64(idx);
                self.set_reg64(idx, (cur & !0xFFFF) | (val & 0xFFFF));
            }
            8 => {
                if !has_rex && (4..=7).contains(&idx) {
                    let r = idx - 4;
                    let cur = self.get_reg64(r);
                    self.set_reg64(r, (cur & !0xFF00) | ((val & 0xFF) << 8));
                } else {
                    let cur = self.get_reg64(idx);
                    self.set_reg64(idx, (cur & !0xFF) | (val & 0xFF));
                }
            }
            _ => {}
        }
    }

    fn push64(&mut self, val: u64) -> Result<(), &'static str> {
        if self.regs.rsp < self.mem_base + 8 {
            return Err("Stack overflow");
        }
        self.regs.rsp -= 8;
        let sp = (self.regs.rsp - self.mem_base) as usize;
        self.mem[sp..sp + 8].copy_from_slice(&val.to_le_bytes());
        Ok(())
    }

    fn pop64(&mut self) -> Result<u64, &'static str> {
        let mem_len = self.mem.len();
        if self.regs.rsp + 8 > self.mem_base + mem_len as u64 {
            return Err("Stack underflow");
        }
        let sp = (self.regs.rsp - self.mem_base) as usize;
        let val = u64::from_le_bytes(self.mem[sp..sp + 8].try_into().unwrap_or([0; 8]));
        self.regs.rsp += 8;
        Ok(val)
    }

    fn get_reg64(&self, idx: u8) -> u64 {
        match idx {
            0 => self.regs.rax, 1 => self.regs.rcx, 2 => self.regs.rdx, 3 => self.regs.rbx,
            4 => self.regs.rsp, 5 => self.regs.rbp, 6 => self.regs.rsi, 7 => self.regs.rdi,
            8 => self.regs.r8, 9 => self.regs.r9, 10 => self.regs.r10, 11 => self.regs.r11,
            12 => self.regs.r12, 13 => self.regs.r13, 14 => self.regs.r14, 15 => self.regs.r15,
            _ => 0,
        }
    }

    fn set_reg64(&mut self, idx: u8, val: u64) {
        match idx {
            0 => self.regs.rax = val, 1 => self.regs.rcx = val, 2 => self.regs.rdx = val, 3 => self.regs.rbx = val,
            4 => self.regs.rsp = val, 5 => self.regs.rbp = val, 6 => self.regs.rsi = val, 7 => self.regs.rdi = val,
            8 => self.regs.r8 = val, 9 => self.regs.r9 = val, 10 => self.regs.r10 = val, 11 => self.regs.r11 = val,
            12 => self.regs.r12 = val, 13 => self.regs.r13 = val, 14 => self.regs.r14 = val, 15 => self.regs.r15 = val,
            _ => {}
        }
    }
}

#[inline(always)]
const fn width_mask(w: u8) -> u64 {
    match w {
        8 => 0xFF,
        16 => 0xFFFF,
        32 => 0xFFFF_FFFF,
        _ => u64::MAX,
    }
}

#[inline(always)]
const fn sign_extend(v: u64, w: u8) -> i64 {
    let shift = 64 - w;
    ((v << shift) as i64) >> shift
}

#[inline(always)]
fn eval_cc(cc: u8, rflags: u64) -> bool {
    let cf = (rflags & CF) != 0;
    let zf = (rflags & ZF) != 0;
    let sf = (rflags & SF) != 0;
    let of = (rflags & OF) != 0;
    match cc & 0xF {
        0x0 => of, 0x1 => !of,
        0x2 => cf, 0x3 => !cf,
        0x4 => zf, 0x5 => !zf,
        0x6 => cf || zf, 0x7 => !cf && !zf,
        0x8 => sf, 0x9 => !sf,
        0xC => sf != of, 0xD => sf == of,
        0xE => zf || (sf != of), 0xF => !zf && (sf == of),
        _ => false,
    }
}
