//! Static ELF64 parser and loader for x86_64 binaries.


pub const ELF_MAGIC: [u8; 4] = [0x7F, b'E', b'L', b'F'];
pub const ELF_CLASS_64: u8 = 2;
pub const ELF_DATA_LSB: u8 = 1;
pub const ELF_MACHINE_X86_64: u16 = 0x3E;
pub const ELF_TYPE_EXEC: u16 = 2;

pub const PT_LOAD: u32 = 1;
pub const PF_X: u32 = 1;
pub const PF_W: u32 = 2;
pub const PF_R: u32 = 4;

#[derive(Clone, Copy, Debug)]
pub struct ElfHeader {
    pub entry: u64,
    pub phoff: u64,
    pub phentsize: u16,
    pub phnum: u16,
}

#[derive(Clone, Copy, Debug)]
pub struct ProgramHeader {
    pub p_type: u32,
    pub p_flags: u32,
    pub p_offset: u64,
    pub p_vaddr: u64,
    pub p_filesz: u64,
    pub p_memsz: u64,
    pub p_align: u64,
}

#[derive(Debug)]
pub enum ElfError {
    BadMagic,
    Not64Bit,
    NotLittleEndian,
    NotX86_64,
    NotExecutable,
    BufferTooSmall,
    SegmentOutOfBounds,
}

pub fn parse_header(buf: &[u8]) -> Result<ElfHeader, ElfError> {
    if buf.len() < 64 {
        return Err(ElfError::BufferTooSmall);
    }
    if buf[0..4] != ELF_MAGIC {
        return Err(ElfError::BadMagic);
    }
    if buf[4] != ELF_CLASS_64 {
        return Err(ElfError::Not64Bit);
    }
    if buf[5] != ELF_DATA_LSB {
        return Err(ElfError::NotLittleEndian);
    }

    let e_type = u16::from_le_bytes([buf[16], buf[17]]);
    if e_type != ELF_TYPE_EXEC {
        return Err(ElfError::NotExecutable);
    }

    let e_machine = u16::from_le_bytes([buf[18], buf[19]]);
    if e_machine != ELF_MACHINE_X86_64 {
        return Err(ElfError::NotX86_64);
    }

    let entry = u64::from_le_bytes([
        buf[24], buf[25], buf[26], buf[27], buf[28], buf[29], buf[30], buf[31],
    ]);
    let phoff = u64::from_le_bytes([
        buf[32], buf[33], buf[34], buf[35], buf[36], buf[37], buf[38], buf[39],
    ]);
    let phentsize = u16::from_le_bytes([buf[54], buf[55]]);
    let phnum = u16::from_le_bytes([buf[56], buf[57]]);

    Ok(ElfHeader {
        entry,
        phoff,
        phentsize,
        phnum,
    })
}

pub fn parse_phdr(buf: &[u8], offset: usize) -> Result<ProgramHeader, ElfError> {
    if offset + 56 > buf.len() {
        return Err(ElfError::BufferTooSmall);
    }
    let p = &buf[offset..offset + 56];
    let p_type = u32::from_le_bytes([p[0], p[1], p[2], p[3]]);
    let p_flags = u32::from_le_bytes([p[4], p[5], p[6], p[7]]);
    let p_offset = u64::from_le_bytes([p[8], p[9], p[10], p[11], p[12], p[13], p[14], p[15]]);
    let p_vaddr = u64::from_le_bytes([p[16], p[17], p[18], p[19], p[20], p[21], p[22], p[23]]);
    let p_filesz = u64::from_le_bytes([p[32], p[33], p[34], p[35], p[36], p[37], p[38], p[39]]);
    let p_memsz = u64::from_le_bytes([p[40], p[41], p[42], p[43], p[44], p[45], p[46], p[47]]);
    let p_align = u64::from_le_bytes([p[48], p[49], p[50], p[51], p[52], p[53], p[54], p[55]]);

    Ok(ProgramHeader {
        p_type,
        p_flags,
        p_offset,
        p_vaddr,
        p_filesz,
        p_memsz,
        p_align,
    })
}
