#[inline]
fn read_u16_le(b: &[u8], off: usize) -> Option<u16> {
    if off + 2 <= b.len() {
        Some(u16::from_le_bytes([b[off], b[off + 1]]))
    } else {
        None
    }
}

#[inline]
fn read_u32_le(b: &[u8], off: usize) -> Option<u32> {
    if off + 4 <= b.len() {
        Some(u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]]))
    } else {
        None
    }
}

#[inline]
fn read_u64_le(b: &[u8], off: usize) -> Option<u64> {
    if off + 8 <= b.len() {
        Some(u64::from_le_bytes([
            b[off], b[off + 1], b[off + 2], b[off + 3], b[off + 4], b[off + 5], b[off + 6], b[off + 7],
        ]))
    } else {
        None
    }
}

pub fn test_one_input(data: &[u8]) -> Result<(), ()> {
    if data.len() < 16 {
        return Err(());
    }

    let mut any_valid = false;

    // Test 1: ELF64 Parser
    if data.len() >= 64 && &data[0..4] == b"\x7fELF" && data[4] == 2 {
        let e_machine = read_u16_le(data, 18).unwrap_or(0);
        let _e_entry = read_u64_le(data, 24).unwrap_or(0);
        let e_phoff = read_u64_le(data, 32).unwrap_or(0) as usize;
        let e_phentsize = read_u16_le(data, 54).unwrap_or(0) as usize;
        let e_phnum = read_u16_le(data, 56).unwrap_or(0) as usize;

        if e_machine == 62 && e_phentsize >= 56 && e_phnum <= 64 {
            let mut wx_violation = false;
            let mut valid_loads = 0;

            for i in 0..e_phnum {
                let off = match e_phoff.checked_add(i * e_phentsize) {
                    Some(o) => o,
                    None => break,
                };

                let p_type = match read_u32_le(data, off) {
                    Some(t) => t,
                    None => break,
                };
                if p_type != 1 {
                    continue; // PT_LOAD
                }

                let p_flags = read_u32_le(data, off + 4).unwrap_or(0);
                let _p_offset = read_u64_le(data, off + 8).unwrap_or(0) as usize;
                let p_vaddr = read_u64_le(data, off + 16).unwrap_or(0) as usize;
                let _p_filesz = read_u64_le(data, off + 32).unwrap_or(0) as usize;
                let p_memsz = read_u64_le(data, off + 40).unwrap_or(0) as usize;

                let is_exec = (p_flags & 1) != 0;
                let is_write = (p_flags & 2) != 0;
                if is_exec && is_write {
                    wx_violation = true;
                }

                if let Some(end_addr) = p_vaddr.checked_add(p_memsz) {
                    let _start_page = p_vaddr & !0xFFF;
                    let _end_page = (end_addr.saturating_add(0xFFF)) & !0xFFF;
                    valid_loads += 1;
                }
            }

            if valid_loads > 0 && !wx_violation {
                any_valid = true;
            }
        }
    }

    // Test 2: Multiboot 1 & Multiboot 2 header parser
    if data.len() >= 16 {
        let mb1_magic = read_u32_le(data, 0).unwrap_or(0);
        if mb1_magic == 0x1BAD_B002 {
            let flags = read_u32_le(data, 4).unwrap_or(0);
            let checksum = read_u32_le(data, 8).unwrap_or(0);
            if mb1_magic.wrapping_add(flags).wrapping_add(checksum) == 0 {
                any_valid = true;
            }
        }

        let mb2_magic = read_u32_le(data, 0).unwrap_or(0);
        if mb2_magic == 0xE852_50D6 && data.len() >= 24 {
            let total_len = read_u32_le(data, 8).unwrap_or(0) as usize;
            if total_len <= data.len() && total_len >= 16 {
                let mut tag_off = 16;
                let mut tags_parsed = 0;
                while tag_off + 8 <= total_len && tags_parsed < 64 {
                    let tag_type = read_u16_le(data, tag_off).unwrap_or(0);
                    let tag_size = read_u32_le(data, tag_off + 4).unwrap_or(0) as usize;
                    if tag_size < 8 || tag_off + tag_size > total_len {
                        break;
                    }
                    if tag_type == 0 {
                        any_valid = true;
                        break;
                    }
                    tag_off = match tag_off.checked_add((tag_size + 7) & !7) {
                        Some(next) if next > tag_off => next,
                        _ => break,
                    };
                    tags_parsed += 1;
                }
            }
        }
    }

    if any_valid {
        Ok(())
    } else {
        Err(())
    }
}
