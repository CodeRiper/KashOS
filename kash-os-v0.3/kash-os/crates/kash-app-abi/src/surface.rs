//! Shared surface layout & bounded validator (`#![no_std]`, `#![forbid(unsafe_code)]`).

use crate::AbiErr;

/// Magic identifier `"KAPS"` for a valid shared app cell surface header.
pub const APP_SURF_MAGIC: u32 = 0x4B41_5053;
/// Surface header ABI version.
pub const APP_SURF_VERSION: u32 = 1;
/// Offset in bytes from the start of the `2 MiB` frame where ARGB pixels begin.
pub const APP_SURF_PIX_OFFSET: usize = 4096;
/// Maximum supported pixel width of an app cell surface.
pub const MAX_SURF_W: usize = 880;
/// Maximum supported pixel height of an app cell surface.
pub const MAX_SURF_H: usize = 560;
/// Total `2 MiB` shared surface frame bytes.
pub const APP_SURF_FRAME_BYTES: usize = 2 * 1024 * 1024;
/// Maximum usable pixel bytes inside a `2 MiB` frame (`2,093,056` B).
pub const MAX_SURF_PIX_BYTES: usize = APP_SURF_FRAME_BYTES - APP_SURF_PIX_OFFSET;
/// Number of input ring entries in the surface header.
pub const INPUT_RING_CAP: usize = 128;
/// Byte offset of the 128-entry `InputSlot` ring inside the 4 KiB header (`512..2560`).
pub const INPUT_RING_OFFSET: usize = 512;

/// Event kind delivered from `ui-pd` into an active focused app cell's input ring.
pub const INPUT_KIND_MOVE: u8 = 1;
pub const INPUT_KIND_DOWN: u8 = 2;
pub const INPUT_KIND_UP: u8 = 3;
pub const INPUT_KIND_WHEEL: u8 = 4;
pub const INPUT_KIND_KEY: u8 = 5;
pub const INPUT_KIND_CMD: u8 = 6;
pub const INPUT_KIND_PASTE: u8 = 7;

/// Single 16-byte input slot in shared surface header (written by `ui-pd`, consumed by app).
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct InputSlot {
    pub kind: u8,
    pub flags: u8,
    pub key_code: u16,
    pub x_or_ch: i32,
    pub y_or_dy: i32,
    pub aux: u32,
}

/// Validated view of an untrusted surface header read by `ui-pd`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ValidSurfaceMeta {
    pub badge: u32,
    pub w: usize,
    pub h: usize,
    pub stride_px: usize,
    pub dirty_seq: u32,
    pub dirty_x: usize,
    pub dirty_y: usize,
    pub dirty_w: usize,
    pub dirty_h: usize,
}

fn rd_u16(b: &[u8], off: usize) -> Result<u16, AbiErr> {
    let s = b.get(off..off + 2).ok_or(AbiErr::Truncated)?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn rd_u32(b: &[u8], off: usize) -> Result<u32, AbiErr> {
    let s = b.get(off..off + 4).ok_or(AbiErr::Truncated)?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// Layout of the 4 KiB header at the start of an isolated `2 MiB` app surface:
/// - `0..4`: `magic` (`APP_SURF_MAGIC`)
/// - `4..8`: `version` (`1`)
/// - `8..12`: `badge`
/// - `12..16`: `w`
/// - `16..20`: `h`
/// - `20..24`: `stride_px`
/// - `24..28`: `dirty_seq`
/// - `28..36`: `dirty_x, dirty_y, dirty_w, dirty_h` (`u16` x 4)
/// - `36..40`: `input_head` (`u32`, written by `ui-pd`)
/// - `40..44`: `input_tail` (`u32`, written by app cell)
/// - `44..48`: `focus` (`u32`, `1` when focused)
/// - `512..2560`: `128 x 16-byte InputSlot` (`INPUT_RING_OFFSET..`)
/// - `256..512`: scoped clipboard paste inbox (`clip_seq: u32`, `clip_len: u32`, `data: [u8; 240]`)
///
/// Parse and bounds-check an untrusted surface header without trusting any dimensions or dirty rect.
pub fn validate_surface_header(hdr: &[u8]) -> Result<ValidSurfaceMeta, AbiErr> {
    if hdr.len() < 64 {
        return Err(AbiErr::Truncated);
    }
    let magic = rd_u32(hdr, 0)?;
    if magic != APP_SURF_MAGIC {
        return Err(AbiErr::BadMagic);
    }
    let ver = rd_u32(hdr, 4)?;
    if ver != APP_SURF_VERSION {
        return Err(AbiErr::UnknownTag);
    }
    let badge = rd_u32(hdr, 8)?;
    let w = rd_u32(hdr, 12)? as usize;
    let h = rd_u32(hdr, 16)? as usize;
    let stride_px = rd_u32(hdr, 20)? as usize;
    let dirty_seq = rd_u32(hdr, 24)?;
    let dx = rd_u16(hdr, 28)? as usize;
    let dy = rd_u16(hdr, 30)? as usize;
    let dw = rd_u16(hdr, 32)? as usize;
    let dh = rd_u16(hdr, 34)? as usize;

    if w == 0 || h == 0 || w > MAX_SURF_W || h > MAX_SURF_H || stride_px < w || stride_px > MAX_SURF_W {
        return Err(AbiErr::OutOfBounds);
    }
    let pix_bytes = stride_px
        .checked_mul(h)
        .and_then(|p| p.checked_mul(4))
        .ok_or(AbiErr::Overflow)?;
    if pix_bytes > MAX_SURF_PIX_BYTES {
        return Err(AbiErr::OutOfBounds);
    }
    let rx = dx.checked_add(dw).ok_or(AbiErr::Overflow)?;
    let ry = dy.checked_add(dh).ok_or(AbiErr::Overflow)?;
    if rx > w || ry > h {
        return Err(AbiErr::OutOfBounds);
    }

    Ok(ValidSurfaceMeta {
        badge,
        w,
        h,
        stride_px,
        dirty_seq,
        dirty_x: dx,
        dirty_y: dy,
        dirty_w: dw,
        dirty_h: dh,
    })
}

/// Encode surface header fields into the first 36 bytes of a surface page.
pub fn write_surface_header(
    hdr: &mut [u8],
    badge: u32,
    w: u32,
    h: u32,
    dirty_seq: u32,
    dirty_rect: (u16, u16, u16, u16),
) -> Result<(), AbiErr> {
    if hdr.len() < 36 {
        return Err(AbiErr::Truncated);
    }
    let wb = (w as usize)
        .checked_mul(h as usize)
        .and_then(|p| p.checked_mul(4))
        .ok_or(AbiErr::Overflow)?;
    if w == 0 || h == 0 || w as usize > MAX_SURF_W || h as usize > MAX_SURF_H || wb > MAX_SURF_PIX_BYTES {
        return Err(AbiErr::OutOfBounds);
    }
    hdr[0..4].copy_from_slice(&APP_SURF_MAGIC.to_le_bytes());
    hdr[4..8].copy_from_slice(&APP_SURF_VERSION.to_le_bytes());
    hdr[8..12].copy_from_slice(&badge.to_le_bytes());
    hdr[12..16].copy_from_slice(&w.to_le_bytes());
    hdr[16..20].copy_from_slice(&h.to_le_bytes());
    hdr[20..24].copy_from_slice(&w.to_le_bytes());
    hdr[24..28].copy_from_slice(&dirty_seq.to_le_bytes());
    hdr[28..30].copy_from_slice(&dirty_rect.0.to_le_bytes());
    hdr[30..32].copy_from_slice(&dirty_rect.1.to_le_bytes());
    hdr[32..34].copy_from_slice(&dirty_rect.2.to_le_bytes());
    hdr[34..36].copy_from_slice(&dirty_rect.3.to_le_bytes());
    Ok(())
}

/// Pack an `InputSlot` into `16` bytes at `slot_buf`.
pub fn encode_input_slot(s: &InputSlot, out: &mut [u8]) -> Result<(), AbiErr> {
    if out.len() < 16 {
        return Err(AbiErr::Truncated);
    }
    out[0] = s.kind;
    out[1] = s.flags;
    out[2..4].copy_from_slice(&s.key_code.to_le_bytes());
    out[4..8].copy_from_slice(&s.x_or_ch.to_le_bytes());
    out[8..12].copy_from_slice(&s.y_or_dy.to_le_bytes());
    out[12..16].copy_from_slice(&s.aux.to_le_bytes());
    Ok(())
}

/// Decode a `16`-byte `InputSlot`.
pub fn decode_input_slot(inp: &[u8]) -> Result<InputSlot, AbiErr> {
    if inp.len() < 16 {
        return Err(AbiErr::Truncated);
    }
    Ok(InputSlot {
        kind: inp[0],
        flags: inp[1],
        key_code: u16::from_le_bytes([inp[2], inp[3]]),
        x_or_ch: i32::from_le_bytes([inp[4], inp[5], inp[6], inp[7]]),
        y_or_dy: i32::from_le_bytes([inp[8], inp[9], inp[10], inp[11]]),
        aux: u32::from_le_bytes([inp[12], inp[13], inp[14], inp[15]]),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn surface_header_clamping_rejects_oom_dims() {
        let mut hdr = [0u8; 64];
        write_surface_header(&mut hdr, 14, 600, 400, 3, (0, 0, 600, 400)).unwrap();
        let m = validate_surface_header(&hdr).unwrap();
        assert_eq!((m.badge, m.w, m.h, m.dirty_seq), (14, 600, 400, 3));

        // Malicious spoofed oversized width inside header
        hdr[12..16].copy_from_slice(&100_000u32.to_le_bytes());
        assert_eq!(validate_surface_header(&hdr), Err(AbiErr::OutOfBounds));
    }
}
