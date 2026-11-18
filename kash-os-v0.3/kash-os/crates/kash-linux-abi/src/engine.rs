//! Safe x86_64 CPU state and user execution engine for static musl Linux ELFs.

use crate::elf::{parse_header, parse_phdr, ElfError, PT_LOAD};
use crate::syscall::LinuxProcessContext;

pub const STACK_SIZE: usize = 4096;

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
            rax: 0,
            rbx: 0,
            rcx: 0,
            rdx: 0,
            rsi: 0,
            rdi: 0,
            rbp: stack_top,
            rsp: stack_top,
            r8: 0,
            r9: 0,
            r10: 0,
            r11: 0,
            r12: 0,
            r13: 0,
            r14: 0,
            r15: 0,
            rip: entry,
            rflags: 0x202,
        }
    }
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
        let hdr = parse_header(elf_bytes)?;
        let mut min_vaddr = u64::MAX;
        let mut max_vaddr = 0u64;

        for i in 0..hdr.phnum as usize {
            let ph = parse_phdr(elf_bytes, hdr.phoff as usize + i * hdr.phentsize as usize)?;
            if ph.p_type == PT_LOAD {
                if ph.p_vaddr < min_vaddr {
                    min_vaddr = ph.p_vaddr;
                }
                if ph.p_vaddr + ph.p_memsz > max_vaddr {
                    max_vaddr = ph.p_vaddr + ph.p_memsz;
                }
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

        let stack_top = mem_base + mem.len() as u64 - 16;
        let regs = Registers::new(hdr.entry, stack_top);
        let initial_brk = max_vaddr;
        let max_brk = stack_top - STACK_SIZE as u64;

        let ctx = LinuxProcessContext::new(pid, initial_brk, max_brk, network_allowed, storage_allowed);

        Ok(Self {
            regs,
            mem,
            mem_base,
            ctx,
            fuel: 200_000,
        })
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

            let pc = (self.regs.rip - self.mem_base) as usize;
            if pc + 2 > mem_len {
                return Err("Instruction fetch out of bounds");
            }

            let b0 = self.mem[pc];

            // 0x66 prefix
            if b0 == 0x66 {
                // 0x66 0x0F 0x1F ... nopw
                if self.mem[pc + 1] == 0x0F && self.mem[pc + 2] == 0x1F {
                    self.regs.rip += 9;
                    continue;
                }
            }

            // 0x0F prefixes
            if b0 == 0x0F {
                let b1 = self.mem[pc + 1];
                // SYSCALL: 0x0F 0x05
                if b1 == 0x05 {
                    let rip_at_trap = self.regs.rip;
                    let ret = self.ctx.dispatch(
                        rip_at_trap,
                        self.regs.rax,
                        self.regs.rdi,
                        self.regs.rsi,
                        self.regs.rdx,
                        self.regs.r10,
                        self.regs.r8,
                        self.regs.r9,
                        self.mem,
                        self.mem_base,
                    );
                    self.regs.rax = ret as u64;
                    self.regs.rcx = self.regs.rip + 2;
                    self.regs.r11 = self.regs.rflags;
                    self.regs.rip += 2;
                    continue;
                }
                // NOPL: 0x0F 0x1F ...
                if b1 == 0x1F {
                    self.regs.rip += 3;
                    continue;
                }
                // JL rel32: 0x0F 0x8C disp32
                if b1 == 0x8C {
                    let disp = i32::from_le_bytes(self.mem[pc + 2..pc + 6].try_into().unwrap_or([0; 4]));
                    let sf = (self.regs.rflags & 0x80) != 0;
                    let of = (self.regs.rflags & 0x800) != 0;
                    if sf != of {
                        self.regs.rip = (self.regs.rip as i64 + 6 + disp as i64) as u64;
                    } else {
                        self.regs.rip += 6;
                    }
                    continue;
                }
            }

            // NOP: 0x90
            if b0 == 0x90 {
                self.regs.rip += 1;
                continue;
            }

            // RET: 0xC3
            if b0 == 0xC3 {
                if self.regs.rsp < self.mem_base || self.regs.rsp + 8 > self.mem_base + mem_len as u64 {
                    return Err("Stack fault on RET");
                }
                let sp = (self.regs.rsp - self.mem_base) as usize;
                self.regs.rip = u64::from_le_bytes(self.mem[sp..sp + 8].try_into().unwrap_or([0; 8]));
                self.regs.rsp += 8;
                if self.regs.rip == 0 {
                    return Ok(self.ctx.exit_code.unwrap_or(0));
                }
                continue;
            }

            // PUSH reg (0x50..=0x57)
            if (0x50..=0x57).contains(&b0) {
                let reg_idx = b0 - 0x50;
                let val = self.get_reg64(reg_idx);
                self.push64(val)?;
                self.regs.rip += 1;
                continue;
            }

            // POP reg (0x58..=0x5F)
            if (0x58..=0x5F).contains(&b0) {
                let reg_idx = b0 - 0x58;
                let val = self.pop64()?;
                self.set_reg64(reg_idx, val);
                self.regs.rip += 1;
                continue;
            }

            // CALL rel32: 0xE8
            if b0 == 0xE8 {
                let disp = i32::from_le_bytes(self.mem[pc + 1..pc + 5].try_into().unwrap_or([0; 4]));
                let next_ip = self.regs.rip + 5;
                self.push64(next_ip)?;
                self.regs.rip = (next_ip as i64 + disp as i64) as u64;
                continue;
            }

            // JMP rel32: 0xE9
            if b0 == 0xE9 {
                let disp = i32::from_le_bytes(self.mem[pc + 1..pc + 5].try_into().unwrap_or([0; 4]));
                self.regs.rip = (self.regs.rip as i64 + 5 + disp as i64) as u64;
                continue;
            }

            // JMP rel8: 0xEB
            if b0 == 0xEB {
                let disp = self.mem[pc + 1] as i8;
                self.regs.rip = (self.regs.rip as i64 + 2 + disp as i64) as u64;
                continue;
            }

            // JZ rel8: 0x74
            if b0 == 0x74 {
                let disp = self.mem[pc + 1] as i8;
                if (self.regs.rflags & 0x40) != 0 {
                    self.regs.rip = (self.regs.rip as i64 + 2 + disp as i64) as u64;
                } else {
                    self.regs.rip += 2;
                }
                continue;
            }

            // JNZ rel8: 0x75
            if b0 == 0x75 {
                let disp = self.mem[pc + 1] as i8;
                if (self.regs.rflags & 0x40) == 0 {
                    self.regs.rip = (self.regs.rip as i64 + 2 + disp as i64) as u64;
                } else {
                    self.regs.rip += 2;
                }
                continue;
            }

            // XOR reg32, reg32 (0x31)
            if b0 == 0x31 {
                let b1 = self.mem[pc + 1];
                let dst = (b1 >> 3) & 7;
                let src = b1 & 7;
                let res = (self.get_reg64(dst) as u32 ^ self.get_reg64(src) as u32) as u64;
                self.set_reg64(dst, res);
                if res == 0 {
                    self.regs.rflags |= 0x40;
                } else {
                    self.regs.rflags &= !0x40;
                }
                self.regs.rip += 2;
                continue;
            }

            // MOV reg32, reg32 (0x89 ModR/M with mod=3)
            if b0 == 0x89 {
                let b1 = self.mem[pc + 1];
                let mod_bits = (b1 >> 6) & 3;
                if mod_bits == 3 {
                    let src = (b1 >> 3) & 7;
                    let dst = b1 & 7;
                    let val = self.get_reg64(src) as u32 as u64;
                    self.set_reg64(dst, val);
                    self.regs.rip += 2;
                    continue;
                }
            }

            // MOV reg32, imm32 (0xB8..=0xBF)
            if (0xB8..=0xBF).contains(&b0) {
                let reg_idx = b0 - 0xB8;
                let imm = u32::from_le_bytes(self.mem[pc + 1..pc + 5].try_into().unwrap_or([0; 4]));
                self.set_reg64(reg_idx, imm as u64);
                self.regs.rip += 5;
                continue;
            }

            // REX prefixes: 0x40..=0x4F
            if (0x40..=0x4F).contains(&b0) {
                let rex = b0;
                let rex_r = if (rex & 4) != 0 { 8u8 } else { 0u8 };
                let rex_b = if (rex & 1) != 0 { 8u8 } else { 0u8 };
                let b1 = self.mem[pc + 1];
                let b2 = self.mem[pc + 2];
                let mod_bits = (b2 >> 6) & 3;
                let reg = ((b2 >> 3) & 7) + rex_r;
                let rm = (b2 & 7) + rex_b;

                // 0x89: MOV reg to reg/mem
                if b1 == 0x89 {
                    if mod_bits == 3 {
                        let val = self.get_reg64(reg);
                        self.set_reg64(rm, val);
                        self.regs.rip += 3;
                        continue;
                    }
                    if mod_bits == 1 && (b2 & 7) == 5 {
                        let disp = self.mem[pc + 3] as i8;
                        let addr = (self.regs.rbp as i64 + disp as i64) as u64;
                        let val = self.get_reg64(reg);
                        self.write_mem64(addr, val)?;
                        self.regs.rip += 4;
                        continue;
                    }
                }

                // 0x8B: MOV mem to reg
                if b1 == 0x8B {
                    if mod_bits == 3 {
                        let val = self.get_reg64(rm);
                        self.set_reg64(reg, val);
                        self.regs.rip += 3;
                        continue;
                    }
                    if mod_bits == 1 && (b2 & 7) == 5 {
                        let disp = self.mem[pc + 3] as i8;
                        let addr = (self.regs.rbp as i64 + disp as i64) as u64;
                        let val = self.read_mem64(addr)?;
                        self.set_reg64(reg, val);
                        self.regs.rip += 4;
                        continue;
                    }
                }

                // 0x8D: LEA
                if b1 == 0x8D {
                    if mod_bits == 0 && (b2 & 7) == 5 {
                        let disp = i32::from_le_bytes(self.mem[pc + 3..pc + 7].try_into().unwrap_or([0; 4]));
                        let next_ip = self.regs.rip + 7;
                        let target = (next_ip as i64 + disp as i64) as u64;
                        self.set_reg64(reg, target);
                        self.regs.rip = next_ip;
                        continue;
                    }
                    if mod_bits == 1 && (b2 & 7) == 5 {
                        let disp = self.mem[pc + 3] as i8;
                        let target = (self.regs.rbp as i64 + disp as i64) as u64;
                        self.set_reg64(reg, target);
                        self.regs.rip += 4;
                        continue;
                    }
                    if mod_bits == 2 && (b2 & 7) == 5 {
                        let disp = i32::from_le_bytes(self.mem[pc + 3..pc + 7].try_into().unwrap_or([0; 4]));
                        let target = (self.regs.rbp as i64 + disp as i64) as u64;
                        self.set_reg64(reg, target);
                        self.regs.rip += 7;
                        continue;
                    }
                }

                // 0xC7: MOV imm32 to mem: 48 C7 04 24 imm32 (movq $imm32, (%rsp))
                if b1 == 0xC7 {
                    if b2 == 0x04 && self.mem[pc + 3] == 0x24 {
                        let imm = i32::from_le_bytes(self.mem[pc + 4..pc + 8].try_into().unwrap_or([0; 4]));
                        self.write_mem64(self.regs.rsp, imm as i64 as u64)?;
                        self.regs.rip += 8;
                        continue;
                    }
                }

                // 0x83: immediate 8-bit arithmetic
                if b1 == 0x83 {
                    // SUB %rsp, imm8
                    if b2 == 0xEC {
                        let imm = self.mem[pc + 3] as u64;
                        self.regs.rsp = self.regs.rsp.wrapping_sub(imm);
                        self.regs.rip += 4;
                        continue;
                    }
                    // ADD %rsp, imm8 (0x48 0x83 0xC4 imm8)
                    if b2 == 0xC4 {
                        let imm = self.mem[pc + 3] as u64;
                        self.regs.rsp = self.regs.rsp.wrapping_add(imm);
                        self.regs.rip += 4;
                        continue;
                    }
                    // CMP disp8(%rbp), imm8
                    if b2 == 0x7D {
                        let disp = self.mem[pc + 3] as i8;
                        let imm = self.mem[pc + 4] as i8 as i64 as u64;
                        let addr = (self.regs.rbp as i64 + disp as i64) as u64;
                        let val = self.read_mem64(addr)?;
                        if val == imm {
                            self.regs.rflags |= 0x40;
                        } else {
                            self.regs.rflags &= !0x40;
                        }
                        if (val as i64) < (imm as i64) {
                            self.regs.rflags |= 0x80;
                        } else {
                            self.regs.rflags &= !0x80;
                        }
                        self.regs.rip += 5;
                        continue;
                    }
                }

                // 0x81: immediate 32-bit arithmetic
                if b1 == 0x81 {
                    if b2 == 0xEC {
                        let imm = u32::from_le_bytes(self.mem[pc + 3..pc + 7].try_into().unwrap_or([0; 4])) as u64;
                        self.regs.rsp = self.regs.rsp.wrapping_sub(imm);
                        self.regs.rip += 7;
                        continue;
                    }
                }

                // 0x31: XOR reg64, reg64
                if b1 == 0x31 && mod_bits == 3 {
                    let res = self.get_reg64(rm) ^ self.get_reg64(reg);
                    self.set_reg64(rm, res);
                    if res == 0 {
                        self.regs.rflags |= 0x40;
                    } else {
                        self.regs.rflags &= !0x40;
                    }
                    self.regs.rip += 3;
                    continue;
                }
            }

            return Err("Encountered unhandled instruction opcode");
        }

        Err("CPU execution fuel exhausted")
    }

    fn read_mem64(&self, addr: u64) -> Result<u64, &'static str> {
        let mem_len = self.mem.len();
        if addr < self.mem_base || addr + 8 > self.mem_base + mem_len as u64 {
            return Err("Memory read out of bounds");
        }
        let off = (addr - self.mem_base) as usize;
        Ok(u64::from_le_bytes(self.mem[off..off + 8].try_into().unwrap_or([0; 8])))
    }

    fn write_mem64(&mut self, addr: u64, val: u64) -> Result<(), &'static str> {
        let mem_len = self.mem.len();
        if addr < self.mem_base || addr + 8 > self.mem_base + mem_len as u64 {
            return Err("Memory write out of bounds");
        }
        let off = (addr - self.mem_base) as usize;
        self.mem[off..off + 8].copy_from_slice(&val.to_le_bytes());
        Ok(())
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
            0 => self.regs.rax,
            1 => self.regs.rcx,
            2 => self.regs.rdx,
            3 => self.regs.rbx,
            4 => self.regs.rsp,
            5 => self.regs.rbp,
            6 => self.regs.rsi,
            7 => self.regs.rdi,
            8 => self.regs.r8,
            9 => self.regs.r9,
            10 => self.regs.r10,
            11 => self.regs.r11,
            12 => self.regs.r12,
            13 => self.regs.r13,
            14 => self.regs.r14,
            15 => self.regs.r15,
            _ => 0,
        }
    }

    fn set_reg64(&mut self, idx: u8, val: u64) {
        match idx {
            0 => self.regs.rax = val,
            1 => self.regs.rcx = val,
            2 => self.regs.rdx = val,
            3 => self.regs.rbx = val,
            4 => self.regs.rsp = val,
            5 => self.regs.rbp = val,
            6 => self.regs.rsi = val,
            7 => self.regs.rdi = val,
            8 => self.regs.r8 = val,
            9 => self.regs.r9 = val,
            10 => self.regs.r10 = val,
            11 => self.regs.r11 = val,
            12 => self.regs.r12 = val,
            13 => self.regs.r13 = val,
            14 => self.regs.r14 = val,
            15 => self.regs.r15 = val,
            _ => {}
        }
    }
}
