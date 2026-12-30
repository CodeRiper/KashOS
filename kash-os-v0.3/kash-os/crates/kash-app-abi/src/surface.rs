//! Shared surface layout & bounded validator (`#![no_std]`, `#![forbid(unsafe_code)]`).

use crate::AbiErr;

/// Magic identifier `"KAPS"` for a valid shared app cell surface header.
pub const APP_SURF_MAGIC: u32 = 0x4B41_5053;
/// Surface header ABI version.
pub const APP_SURF_VERSION: u32 = 1;
/// Offset in bytes from the start of the `2 MiB` frame where ARGB pixels begin.
pub const APP_SURF_PIX_OFFSET: usize = 4096;
/// Maximum supported pixel width of an app cell surface.
pub const MAX_SURF_W: usize = 1024;
/// Maximum supported pixel height of an app cell surface.
pub const MAX_SURF_H: usize = 680;
/// Pixel format: 32-bit `0x00RRGGBB` / `0xAARRGGBB` (`4` bytes/pixel).
pub const PIX_FMT_ARGB32: u8 = 0;
/// Pixel format: 24-bit packed BGR (`3` bytes/pixel) allowing full `940x640` within `2 MiB`.
pub const PIX_FMT_RGB24: u8 = 1;
/// Offset of pixel format byte (`PIX_FMT_*`) inside the 64-byte surface header.
pub const SURF_HDR_PIX_FMT_OFF: usize = 48;
/// Offset of `over_widget` hint byte inside the 64-byte surface header.
pub const SURF_HDR_OVER_WIDGET_OFF: usize = 49;
/// Offset of `overflow_count: u32` inside the 64-byte surface header (52..56).
pub const SURF_HDR_OVERFLOW_OFF: usize = 52;
/// Offset of `ui_ack_seq: u32` written by `ui-pd` after copying a flush (60..64).
pub const SURF_HDR_ACK_SEQ_OFF: usize = 60;
/// Byte offset of `UiSyncHeader` inside the 4 KiB surface header (`2560..2816`).
pub const UI_SYNC_OFFSET: usize = 2560;
/// Byte offset of `AppCmdOut` ring/slot inside the 4 KiB surface header (`3584..3840`).
pub const APP_CMD_OFFSET: usize = 3584;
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
/// Resynchronization packet carrying current pointer position & button mask after ring saturation.
pub const INPUT_KIND_RESYNC: u8 = 8;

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
    pub pix_fmt: u8,
    pub over_widget: bool,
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

    let pix_fmt = hdr[SURF_HDR_PIX_FMT_OFF];
    if pix_fmt != PIX_FMT_ARGB32 && pix_fmt != PIX_FMT_RGB24 {
        return Err(AbiErr::UnknownTag);
    }
    let over_widget = hdr[SURF_HDR_OVER_WIDGET_OFF] != 0;
    let bpp = if pix_fmt == PIX_FMT_RGB24 { 3 } else { 4 };

    if w == 0 || h == 0 || w > MAX_SURF_W || h > MAX_SURF_H || stride_px < w || stride_px > MAX_SURF_W {
        return Err(AbiErr::OutOfBounds);
    }
    let pix_bytes = stride_px
        .checked_mul(h)
        .and_then(|p| p.checked_mul(bpp))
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
        pix_fmt,
        over_widget,
    })
}

/// Encode surface header fields including pixel format (`PIX_FMT_*`) into `hdr`.
pub fn write_surface_header_fmt(
    hdr: &mut [u8],
    badge: u32,
    w: u32,
    h: u32,
    dirty_seq: u32,
    dirty_rect: (u16, u16, u16, u16),
    pix_fmt: u8,
) -> Result<(), AbiErr> {
    if hdr.len() < 64 {
        return Err(AbiErr::Truncated);
    }
    let bpp = match pix_fmt {
        PIX_FMT_ARGB32 => 4usize,
        PIX_FMT_RGB24 => 3usize,
        _ => return Err(AbiErr::UnknownTag),
    };
    let wb = (w as usize)
        .checked_mul(h as usize)
        .and_then(|p| p.checked_mul(bpp))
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
    hdr[SURF_HDR_PIX_FMT_OFF] = pix_fmt;
    Ok(())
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

/// Read the cumulative input-ring overflow counter at `SURF_HDR_OVERFLOW_OFF`.
#[inline]
pub fn input_ring_overflow_count(hdr: &[u8]) -> u32 {
    if hdr.len() < SURF_HDR_OVERFLOW_OFF + 4 {
        return 0;
    }
    u32::from_le_bytes([
        hdr[SURF_HDR_OVERFLOW_OFF],
        hdr[SURF_HDR_OVERFLOW_OFF + 1],
        hdr[SURF_HDR_OVERFLOW_OFF + 2],
        hdr[SURF_HDR_OVERFLOW_OFF + 3],
    ])
}

/// Push an `InputSlot` into the shared surface ring with wrapping `u32` indices.
///
/// Guarantees:
/// - `INPUT_KIND_MOVE` events coalesce (updating the newest queued `MOVE` when full).
/// - Non-`MOVE` events (`DOWN`, `UP`, `KEY`, `WHEEL`, `PASTE`, `CMD`, `RESYNC`) evict the oldest
///   queued `MOVE` when full rather than overwriting unread critical input.
/// - Only if all `INPUT_RING_CAP` slots hold non-`MOVE` events does the push return `false` and
///   increment `SURF_HDR_OVERFLOW_OFF` so the producer schedules `INPUT_KIND_RESYNC`.
pub fn push_input_ring(hdr: &mut [u8], slot: InputSlot) -> bool {
    if hdr.len() < INPUT_RING_OFFSET + INPUT_RING_CAP * 16 {
        return false;
    }
    let head = u32::from_le_bytes([hdr[36], hdr[37], hdr[38], hdr[39]]);
    let tail = u32::from_le_bytes([hdr[40], hdr[41], hdr[42], hdr[43]]);
    let used = head.wrapping_sub(tail) as usize;

    #[cfg(not(feature = "no-ring-fullcheck"))]
    if used >= INPUT_RING_CAP {
        if slot.kind == INPUT_KIND_MOVE {
            // Coalesce into the newest MOVE slot (scan backwards from head - 1 down to tail).
            for back in 1..=INPUT_RING_CAP {
                let seq = head.wrapping_sub(back as u32);
                let idx = (seq as usize) % INPUT_RING_CAP;
                let off = INPUT_RING_OFFSET + idx * 16;
                if hdr[off] == INPUT_KIND_MOVE {
                    let _ = encode_input_slot(&slot, &mut hdr[off..off + 16]);
                    return true;
                }
            }
            // No MOVE in ring: drop MOVE silently without losing critical events.
            return true;
        }
        // Critical event: find the oldest MOVE slot, shift newer entries down by 1, append at head-1.
        let mut evict_rel: Option<usize> = None;
        for rel in 0..INPUT_RING_CAP {
            let seq = tail.wrapping_add(rel as u32);
            let idx = (seq as usize) % INPUT_RING_CAP;
            let off = INPUT_RING_OFFSET + idx * 16;
            if hdr[off] == INPUT_KIND_MOVE {
                evict_rel = Some(rel);
                break;
            }
        }
        if let Some(rel) = evict_rel {
            for r in rel..(INPUT_RING_CAP - 1) {
                let dst_seq = tail.wrapping_add(r as u32);
                let src_seq = tail.wrapping_add((r + 1) as u32);
                let dst_off = INPUT_RING_OFFSET + ((dst_seq as usize) % INPUT_RING_CAP) * 16;
                let src_off = INPUT_RING_OFFSET + ((src_seq as usize) % INPUT_RING_CAP) * 16;
                let mut tmp = [0u8; 16];
                tmp.copy_from_slice(&hdr[src_off..src_off + 16]);
                hdr[dst_off..dst_off + 16].copy_from_slice(&tmp);
            }
            let last_off = INPUT_RING_OFFSET + ((head.wrapping_sub(1) as usize) % INPUT_RING_CAP) * 16;
            let _ = encode_input_slot(&slot, &mut hdr[last_off..last_off + 16]);
            return true;
        }
        // All slots are non-MOVE critical events: record overflow and ask caller to RESYNC.
        let ov = input_ring_overflow_count(hdr).saturating_add(1);
        hdr[SURF_HDR_OVERFLOW_OFF..SURF_HDR_OVERFLOW_OFF + 4].copy_from_slice(&ov.to_le_bytes());
        return false;
    }

    let idx = (head as usize) % INPUT_RING_CAP;
    let off = INPUT_RING_OFFSET + idx * 16;
    let _ = encode_input_slot(&slot, &mut hdr[off..off + 16]);
    hdr[36..40].copy_from_slice(&head.wrapping_add(1).to_le_bytes());
    true
}

/// Pop the oldest `InputSlot` from the shared surface ring, advancing `tail` with wrapping `u32`.
pub fn pop_input_ring(hdr: &mut [u8]) -> Option<InputSlot> {
    if hdr.len() < INPUT_RING_OFFSET + INPUT_RING_CAP * 16 {
        return None;
    }
    let head = u32::from_le_bytes([hdr[36], hdr[37], hdr[38], hdr[39]]);
    let tail = u32::from_le_bytes([hdr[40], hdr[41], hdr[42], hdr[43]]);
    if head == tail {
        return None;
    }
    let idx = (tail as usize) % INPUT_RING_CAP;
    let off = INPUT_RING_OFFSET + idx * 16;
    let slot = decode_input_slot(&hdr[off..off + 16]).ok()?;
    hdr[40..44].copy_from_slice(&tail.wrapping_add(1).to_le_bytes());
    Some(slot)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn surface_header_clamping_rejects_oom_dims() {
        let mut hdr = [0u8; 64];
        write_surface_header(&mut hdr, 14, 600, 400, 3, (0, 0, 600, 400)).unwrap();
        let m = validate_surface_header(&hdr).unwrap();
        assert_eq!((m.badge, m.w, m.h, m.dirty_seq, m.pix_fmt), (14, 600, 400, 3, PIX_FMT_ARGB32));

        // RGB24 allows full 940x640 (1,804,800 B <= 2,093,056 B) inside a single 2 MiB frame.
        write_surface_header_fmt(&mut hdr, 13, 940, 640, 4, (0, 0, 940, 640), PIX_FMT_RGB24).unwrap();
        let m24 = validate_surface_header(&hdr).unwrap();
        assert_eq!((m24.w, m24.h, m24.pix_fmt), (940, 640, PIX_FMT_RGB24));

        // Same dimensions in ARGB32 exceed 2 MiB pixel region and must fail closed.
        assert_eq!(
            write_surface_header_fmt(&mut hdr, 13, 940, 640, 5, (0, 0, 940, 640), PIX_FMT_ARGB32),
            Err(AbiErr::OutOfBounds)
        );

        // Malicious spoofed oversized width inside header
        hdr[12..16].copy_from_slice(&100_000u32.to_le_bytes());
        assert_eq!(validate_surface_header(&hdr), Err(AbiErr::OutOfBounds));
    }

    #[test]
    fn ui_sync_and_app_cmd_roundtrip() {
        let mut s = UiSyncState::default();
        s.sync_seq = 7;
        s.unix_secs = 1_760_000_000;
        s.tz_offset_min = 330;
        s.clock24 = 1;
        s.appearance = 2;
        s.accent = 4;
        s.win_w = 880;
        s.win_h = 640;
        s.natural_scroll = 1;
        s.scroll_speed_bits = 0.75f32.to_bits();
        s.alt_down = 1;
        s.stage_a_scroll = 0x07;
        s.set_user_login("alice");
        s.set_user_name("Alice");
        let mut buf = [0u8; UI_SYNC_BYTES];
        encode_ui_sync(&s, &mut buf).unwrap();
        let d = decode_ui_sync(&buf).unwrap();
        assert_eq!(d.sync_seq, 7);
        assert_eq!(d.unix_secs, 1_760_000_000);
        assert_eq!(d.tz_offset_min, 330);
        assert_eq!((d.win_w, d.win_h), (880, 640));
        assert_eq!((d.natural_scroll, d.alt_down, d.stage_a_scroll), (1, 1, 0x07));
        assert_eq!(f32::from_bits(d.scroll_speed_bits), 0.75f32);
        assert_eq!(d.user_login_str(), "alice");
        assert_eq!(d.user_name_str(), "Alice");

        let mut cbuf = [0u8; APP_CMD_BYTES];
        let mut cmd = AppCmdOut::empty(11, APP_CMD_TOAST);
        cmd.set_str("hello");
        encode_app_cmd(&cmd, &mut cbuf).unwrap();
        let dc = decode_app_cmd(&cbuf).unwrap();
        assert_eq!((dc.seq, dc.cmd_kind, dc.as_str()), (11, APP_CMD_TOAST, "hello"));
    }

    #[test]
    fn ring_full_coalesces_moves_preserves_up_key_wheel() {
        let mut hdr = [0u8; APP_SURF_PIX_OFFSET];
        // Fill with 127 MOVEs + 1 button UP
        for i in 0..(INPUT_RING_CAP - 1) {
            assert!(push_input_ring(&mut hdr, InputSlot { kind: INPUT_KIND_MOVE, x_or_ch: i as i32, y_or_dy: 0, ..Default::default() }));
        }
        assert!(push_input_ring(&mut hdr, InputSlot { kind: INPUT_KIND_UP, x_or_ch: 10, y_or_dy: 20, ..Default::default() }));
        // Push 50 more MOVEs + 1 KEY + 1 WHEEL: none of UP/KEY/WHEEL may be lost!
        for i in 0..50 {
            assert!(push_input_ring(&mut hdr, InputSlot { kind: INPUT_KIND_MOVE, x_or_ch: 500 + i, y_or_dy: 1, ..Default::default() }));
        }
        assert!(push_input_ring(&mut hdr, InputSlot { kind: INPUT_KIND_KEY, key_code: 65, x_or_ch: b'A' as i32, ..Default::default() }));
        assert!(push_input_ring(&mut hdr, InputSlot { kind: INPUT_KIND_WHEEL, x_or_ch: 0, y_or_dy: 300, ..Default::default() }));
        let mut got_up = false;
        let mut got_key = false;
        let mut got_wheel = 0i32;
        while let Some(ev) = pop_input_ring(&mut hdr) {
            match ev.kind {
                INPUT_KIND_UP => got_up = true,
                INPUT_KIND_KEY => got_key = true,
                INPUT_KIND_WHEEL => got_wheel += ev.y_or_dy,
                _ => {}
            }
        }
        assert!(got_up, "button UP was lost under ring pressure!");
        assert!(got_key, "KEY event was lost under ring pressure!");
        assert_eq!(got_wheel, 300, "WHEEL sum was corrupted!");
    }

    #[test]
    fn ring_u32_wraparound_and_overflow_counter() {
        let mut hdr = [0u8; APP_SURF_PIX_OFFSET];
        let start = u32::MAX - 5;
        hdr[36..40].copy_from_slice(&start.to_le_bytes());
        hdr[40..44].copy_from_slice(&start.to_le_bytes());
        let mut sum = 0i32;
        for i in 0..INPUT_RING_CAP {
            let dy = if i % 2 == 0 { 100 } else { -50 };
            sum += dy;
            assert!(push_input_ring(&mut hdr, InputSlot { kind: INPUT_KIND_WHEEL, y_or_dy: dy, ..Default::default() }));
        }
        // All 128 slots are WHEEL (non-MOVE): next push must return false & increment overflow_count.
        assert!(!push_input_ring(&mut hdr, InputSlot { kind: INPUT_KIND_WHEEL, y_or_dy: 100, ..Default::default() }));
        assert_eq!(input_ring_overflow_count(&hdr), 1);
        let mut drained = 0i32;
        let mut n = 0usize;
        while let Some(ev) = pop_input_ring(&mut hdr) {
            drained += ev.y_or_dy;
            n += 1;
        }
        assert_eq!(n, INPUT_RING_CAP);
        assert_eq!(drained, sum);
    }
}

/// Magic for `UiSyncState` block (`"KUSY"`).
pub const UI_SYNC_MAGIC: u32 = 0x5953_554B;
/// Byte length of serialized `UiSyncState` region inside surface header (`2560..2816`).
pub const UI_SYNC_BYTES: usize = 256;
/// Magic for `AppCmdOut` block (`"KACD"`).
pub const APP_CMD_MAGIC: u32 = 0x4443_414B;
/// Byte length of serialized `AppCmdOut` region inside surface header (`3584..3840`).
pub const APP_CMD_BYTES: usize = 256;

/// `AppCmdOut` command kinds validated by `ui-pd` against the sender's kernel badge.
pub const APP_CMD_NONE: u16 = 0;
pub const APP_CMD_TOAST: u16 = 1;
pub const APP_CMD_OPEN_APP: u16 = 2;
pub const APP_CMD_OPEN_SETTINGS_PANE: u16 = 3;
pub const APP_CMD_CLOSE_WINDOW: u16 = 4;
pub const APP_CMD_LOCK: u16 = 5;
pub const APP_CMD_SHUTDOWN: u16 = 6;
pub const APP_CMD_RESTART: u16 = 7;
pub const APP_CMD_SETTINGS_SYNC: u16 = 10;
pub const APP_CMD_SET_TZ: u16 = 11;
pub const APP_CMD_HW_GATE: u16 = 12;
pub const APP_CMD_LOCKDOWN: u16 = 13;
pub const APP_CMD_USB_APPROVE: u16 = 14;
pub const APP_CMD_LINK_FLAP: u16 = 15;
pub const APP_CMD_TIMED_LOG: u16 = 16;
pub const APP_CMD_DEV_MODE: u16 = 17;
pub const APP_CMD_OPEN_PERMS: u16 = 18;
pub const APP_CMD_ALL_FILES: u16 = 19;
pub const APP_CMD_ALL_FILES_LOCK: u16 = 20;
pub const APP_CMD_CLIP_COPY: u16 = 21;
pub const APP_CMD_LINUX_RUN: u16 = 22;
pub const APP_CMD_SET_DISPLAY_MODE: u16 = 23;

/// Reply mailbox inside the 4 KiB surface header (`2816..3328`) for CPL3 Linux ELF stdout/exit code.
pub const LNX_REPLY_OFFSET: usize = 2816;
pub const LNX_REPLY_BYTES: usize = 512;
pub const LNX_REPLY_MAGIC: u32 = 0x5258_4E4C; // "LNXR"

/// Non-secret compositor-to-app display/clock/theme/identity snapshot (no passphrases or keys).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct UiSyncState {
    pub sync_seq: u32,
    pub unix_secs: i64,
    pub tz_offset_min: i32,
    pub clock24: u8,
    pub appearance: u8,
    pub accent: u8,
    pub reduce_transparency: u8,
    pub bold_text: u8,
    pub reduce_motion: u8,
    pub mem_tier: u8,
    pub dev_mode: u8,
    pub hw_revoked_mask: u32,
    pub net_up: u8,
    pub wifi: u8,
    pub bluetooth: u8,
    pub anon_gateway: u8,
    pub kill_switch: u8,
    pub packet_filter: u8,
    pub user_admin: u8,
    pub duress_active: u8,
    pub duress_decoy_mode: u8,
    pub wallpaper: u8,
    pub dock_size_bits: u32,
    pub dock_magnify_bits: u32,
    pub dock_magnify_on: u8,
    pub dock_autohide: u8,
    pub dock_icon_style: u8,
    pub clarity_bits: u32,
    pub glass_blur_bits: u32,
    pub lock_idle: u8,
    pub lock_clock: u8,
    pub lock_user: u8,
    pub lock_buttons: u8,
    pub lock_gateway: u8,
    pub bios_on_boot: u8,
    pub timed_log_mode: u8,
    pub mac_rand: u8,
    pub block_inbound: u8,
    pub secure_paste: u8,
    pub usb_unlocked: u8,
    pub usb_scratch_avail: u8,
    pub natural_scroll: u8,
    pub scroll_speed_bits: u32,
    pub alt_down: u8,
    pub stage_a_scroll: u8,
    pub shell_preset: u8,
    pub shell_bar: u8,
    pub shell_dock: u8,
    pub shell_caption: u8,
    pub shell_quick: u8,
    pub shell_widgets: u8,
    pub shell_flags: u8,
    pub shell_corner: u8,
    pub shell_bar_height: u8,
    pub shell_bar_bg: u8,
    pub cursor_size_bits: u32,
    pub dock_zoom_spread_bits: u32,
    pub dock_glass_bits: u32,
    pub dock_shadow_bits: u32,
    pub dock_round_bits: u32,
    pub dock_spacing_bits: u32,
    pub dock_margin_bits: u32,
    pub dock_pill_gap_bits: u32,
    pub all_files_unlocked: u8,
    pub req_pane: u16,
    pub win_w: u16,
    pub win_h: u16,
    pub user_login: [u8; 32],
    pub user_name: [u8; 32],
}

impl Default for UiSyncState {
    fn default() -> Self {
        Self {
            sync_seq: 0,
            unix_secs: 0,
            tz_offset_min: 0,
            clock24: 0,
            appearance: 0,
            accent: 0,
            reduce_transparency: 0,
            bold_text: 0,
            reduce_motion: 0,
            mem_tier: 1,
            dev_mode: 0,
            hw_revoked_mask: 0,
            net_up: 0,
            wifi: 0,
            bluetooth: 0,
            anon_gateway: 0,
            kill_switch: 1,
            packet_filter: 1,
            user_admin: 0,
            duress_active: 0,
            duress_decoy_mode: 1,
            wallpaper: 0,
            dock_size_bits: 0.45f32.to_bits(),
            dock_magnify_bits: 0.44f32.to_bits(),
            dock_magnify_on: 1,
            dock_autohide: 0,
            dock_icon_style: 1,
            clarity_bits: 0.55f32.to_bits(),
            glass_blur_bits: 0.5f32.to_bits(),
            lock_idle: 0,
            lock_clock: 1,
            lock_user: 1,
            lock_buttons: 1,
            lock_gateway: 1,
            bios_on_boot: 0,
            timed_log_mode: 0,
            mac_rand: 2,
            block_inbound: 1,
            secure_paste: 1,
            usb_unlocked: 0,
            usb_scratch_avail: 0,
            natural_scroll: 0,
            scroll_speed_bits: 0.5f32.to_bits(),
            alt_down: 0,
            stage_a_scroll: 0x07, // bit0=edge-scroll, bit1=alt+drag, bit2=middle-drag
            shell_preset: 0,
            shell_bar: 0,
            shell_dock: 1,
            shell_caption: 0,
            shell_quick: 1,
            shell_widgets: 2,
            shell_flags: 0x04 | 0x10 | 0x20 | 0x40 | 0x80, // clock_date | shake_locate | trash | allfiles | folder_pill
            shell_corner: 22,
            shell_bar_height: 30,
            shell_bar_bg: 1,
            cursor_size_bits: 0.0f32.to_bits(),
            dock_zoom_spread_bits: 0.5f32.to_bits(),
            dock_glass_bits: 0.5f32.to_bits(),
            dock_shadow_bits: 0.5f32.to_bits(),
            dock_round_bits: 0.5f32.to_bits(),
            dock_spacing_bits: 0.5f32.to_bits(),
            dock_margin_bits: 0.5f32.to_bits(),
            dock_pill_gap_bits: 0.5f32.to_bits(),
            all_files_unlocked: 0,
            req_pane: 0xFFFF,
            win_w: 0,
            win_h: 0,
            user_login: [0; 32],
            user_name: [0; 32],
        }
    }
}

impl UiSyncState {
    /// Copy up to 32 UTF-8 bytes into `user_login`.
    pub fn set_user_login(&mut self, s: &str) {
        self.user_login = [0; 32];
        let b = s.as_bytes();
        let n = b.len().min(32);
        self.user_login[..n].copy_from_slice(&b[..n]);
    }
    /// Copy up to 32 UTF-8 bytes into `user_name`.
    pub fn set_user_name(&mut self, s: &str) {
        self.user_name = [0; 32];
        let b = s.as_bytes();
        let n = b.len().min(32);
        self.user_name[..n].copy_from_slice(&b[..n]);
    }
    /// View `user_login` as a NUL-trimmed UTF-8 string.
    pub fn user_login_str(&self) -> &str {
        let len = self.user_login.iter().position(|&b| b == 0).unwrap_or(32);
        core::str::from_utf8(&self.user_login[..len]).unwrap_or("")
    }
    /// View `user_name` as a NUL-trimmed UTF-8 string.
    pub fn user_name_str(&self) -> &str {
        let len = self.user_name.iter().position(|&b| b == 0).unwrap_or(32);
        core::str::from_utf8(&self.user_name[..len]).unwrap_or("")
    }
}

fn rd_u64(b: &[u8], off: usize) -> Result<u64, AbiErr> {
    let s = b.get(off..off + 8).ok_or(AbiErr::Truncated)?;
    Ok(u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
}

/// Encode `UiSyncState` into a 256-byte header slice.
pub fn encode_ui_sync(st: &UiSyncState, out: &mut [u8]) -> Result<(), AbiErr> {
    if out.len() < UI_SYNC_BYTES {
        return Err(AbiErr::Truncated);
    }
    out[..UI_SYNC_BYTES].fill(0);
    out[0..4].copy_from_slice(&UI_SYNC_MAGIC.to_le_bytes());
    out[4..8].copy_from_slice(&st.sync_seq.to_le_bytes());
    out[8..16].copy_from_slice(&st.unix_secs.to_le_bytes());
    out[16..20].copy_from_slice(&st.tz_offset_min.to_le_bytes());
    out[20] = st.clock24;
    out[21] = st.appearance;
    out[22] = st.accent;
    out[23] = st.reduce_transparency;
    out[24] = st.bold_text;
    out[25] = st.reduce_motion;
    out[26] = st.mem_tier;
    out[27] = st.dev_mode;
    out[28..32].copy_from_slice(&st.hw_revoked_mask.to_le_bytes());
    out[32] = st.net_up;
    out[33] = st.wifi;
    out[34] = st.bluetooth;
    out[35] = st.anon_gateway;
    out[36] = st.kill_switch;
    out[37] = st.packet_filter;
    out[38] = st.user_admin;
    out[39] = st.duress_active;
    out[40] = st.duress_decoy_mode;
    out[41] = st.wallpaper;
    out[42] = st.dock_magnify_on;
    out[43] = st.dock_autohide;
    out[44] = st.dock_icon_style;
    out[45] = st.lock_idle;
    out[46] = st.lock_clock;
    out[47] = st.lock_user;
    out[48..52].copy_from_slice(&st.dock_size_bits.to_le_bytes());
    out[52..56].copy_from_slice(&st.dock_magnify_bits.to_le_bytes());
    out[56..60].copy_from_slice(&st.clarity_bits.to_le_bytes());
    out[60..64].copy_from_slice(&st.glass_blur_bits.to_le_bytes());
    out[64] = st.lock_buttons;
    out[65] = st.lock_gateway;
    out[66] = st.bios_on_boot;
    out[67] = st.timed_log_mode;
    out[68] = st.mac_rand;
    out[69] = st.block_inbound;
    out[70] = st.secure_paste;
    out[71] = st.usb_unlocked;
    out[72] = st.usb_scratch_avail;
    out[73] = st.natural_scroll;
    out[74..76].copy_from_slice(&st.req_pane.to_le_bytes());
    out[76..78].copy_from_slice(&st.win_w.to_le_bytes());
    out[78..80].copy_from_slice(&st.win_h.to_le_bytes());
    out[80..112].copy_from_slice(&st.user_login);
    out[112..144].copy_from_slice(&st.user_name);
    out[144..148].copy_from_slice(&st.scroll_speed_bits.to_le_bytes());
    out[148] = st.alt_down;
    out[149] = st.stage_a_scroll;
    out[150] = st.shell_preset;
    out[151] = st.shell_bar;
    out[152] = st.shell_dock;
    out[153] = st.shell_caption;
    out[154] = st.shell_quick;
    out[155] = st.shell_widgets;
    out[156] = st.shell_flags;
    out[157] = st.shell_corner;
    out[158] = st.shell_bar_height;
    out[159] = st.shell_bar_bg;
    out[160..164].copy_from_slice(&st.cursor_size_bits.to_le_bytes());
    out[164..168].copy_from_slice(&st.dock_zoom_spread_bits.to_le_bytes());
    out[168..172].copy_from_slice(&st.dock_glass_bits.to_le_bytes());
    out[172..176].copy_from_slice(&st.dock_shadow_bits.to_le_bytes());
    out[176..180].copy_from_slice(&st.dock_round_bits.to_le_bytes());
    out[180..184].copy_from_slice(&st.dock_spacing_bits.to_le_bytes());
    out[184..188].copy_from_slice(&st.dock_margin_bits.to_le_bytes());
    out[188..192].copy_from_slice(&st.dock_pill_gap_bits.to_le_bytes());
    out[192] = st.all_files_unlocked;
    Ok(())
}

/// Decode `UiSyncState` from a 256-byte header slice.
pub fn decode_ui_sync(inp: &[u8]) -> Result<UiSyncState, AbiErr> {
    if inp.len() < UI_SYNC_BYTES {
        return Err(AbiErr::Truncated);
    }
    if rd_u32(inp, 0)? != UI_SYNC_MAGIC {
        return Err(AbiErr::BadMagic);
    }
    let mut user_login = [0u8; 32];
    let mut user_name = [0u8; 32];
    user_login.copy_from_slice(&inp[80..112]);
    user_name.copy_from_slice(&inp[112..144]);
    Ok(UiSyncState {
        sync_seq: rd_u32(inp, 4)?,
        unix_secs: rd_u64(inp, 8)? as i64,
        tz_offset_min: rd_u32(inp, 16)? as i32,
        clock24: inp[20],
        appearance: inp[21],
        accent: inp[22],
        reduce_transparency: inp[23],
        bold_text: inp[24],
        reduce_motion: inp[25],
        mem_tier: inp[26],
        dev_mode: inp[27],
        hw_revoked_mask: rd_u32(inp, 28)?,
        net_up: inp[32],
        wifi: inp[33],
        bluetooth: inp[34],
        anon_gateway: inp[35],
        kill_switch: inp[36],
        packet_filter: inp[37],
        user_admin: inp[38],
        duress_active: inp[39],
        duress_decoy_mode: inp[40],
        wallpaper: inp[41],
        dock_magnify_on: inp[42],
        dock_autohide: inp[43],
        dock_icon_style: inp[44],
        lock_idle: inp[45],
        lock_clock: inp[46],
        lock_user: inp[47],
        dock_size_bits: rd_u32(inp, 48)?,
        dock_magnify_bits: rd_u32(inp, 52)?,
        clarity_bits: rd_u32(inp, 56)?,
        glass_blur_bits: rd_u32(inp, 60)?,
        lock_buttons: inp[64],
        lock_gateway: inp[65],
        bios_on_boot: inp[66],
        timed_log_mode: inp[67],
        mac_rand: inp[68],
        block_inbound: inp[69],
        secure_paste: inp[70],
        usb_unlocked: inp[71],
        usb_scratch_avail: inp[72],
        natural_scroll: inp[73],
        scroll_speed_bits: {
            let v = rd_u32(inp, 144)?;
            if v == 0 { 0.5f32.to_bits() } else { v }
        },
        alt_down: inp[148],
        stage_a_scroll: if inp[149] == 0 && rd_u32(inp, 144)? == 0 { 0x07 } else { inp[149] },
        shell_preset: inp[150],
        shell_bar: inp[151],
        shell_dock: inp[152],
        shell_caption: inp[153],
        shell_quick: inp[154],
        shell_widgets: inp[155],
        shell_flags: if inp[158] == 0 { 0x04 | 0x10 | 0x20 | 0x40 | 0x80 } else { inp[156] },
        shell_corner: if inp[157] == 0 { 22 } else { inp[157] },
        shell_bar_height: if inp[158] == 0 { 30 } else { inp[158] },
        shell_bar_bg: if inp[158] == 0 { 1 } else { inp[159] },
        cursor_size_bits: rd_u32(inp, 160)?,
        dock_zoom_spread_bits: if inp[158] == 0 { 0.5f32.to_bits() } else { rd_u32(inp, 164)? },
        dock_glass_bits: if inp[158] == 0 { 0.5f32.to_bits() } else { rd_u32(inp, 168)? },
        dock_shadow_bits: if inp[158] == 0 { 0.5f32.to_bits() } else { rd_u32(inp, 172)? },
        dock_round_bits: if inp[158] == 0 { 0.5f32.to_bits() } else { rd_u32(inp, 176)? },
        dock_spacing_bits: if inp[158] == 0 { 0.5f32.to_bits() } else { rd_u32(inp, 180)? },
        dock_margin_bits: if inp[158] == 0 { 0.5f32.to_bits() } else { rd_u32(inp, 184)? },
        dock_pill_gap_bits: if inp[158] == 0 { 0.5f32.to_bits() } else { rd_u32(inp, 188)? },
        all_files_unlocked: inp[192],
        req_pane: rd_u16(inp, 74)?,
        win_w: rd_u16(inp, 76)?,
        win_h: rd_u16(inp, 78)?,
        user_login,
        user_name,
    })
}

/// Outbound UI/compositor command written by an isolated app cell and validated by `ui-pd`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AppCmdOut {
    pub seq: u32,
    pub cmd_kind: u16,
    pub arg_u32: u32,
    pub arg2_u32: u32,
    pub str_len: u16,
    pub data: [u8; 160],
}

impl AppCmdOut {
    /// Construct an empty `AppCmdOut`.
    pub const fn empty(seq: u32, cmd_kind: u16) -> Self {
        Self { seq, cmd_kind, arg_u32: 0, arg2_u32: 0, str_len: 0, data: [0; 160] }
    }
    /// Copy up to 160 bytes of UTF-8 text payload.
    pub fn set_str(&mut self, s: &str) {
        self.data = [0; 160];
        let b = s.as_bytes();
        let n = b.len().min(160);
        self.data[..n].copy_from_slice(&b[..n]);
        self.str_len = n as u16;
    }
    /// Interpret payload bytes as UTF-8 text.
    pub fn as_str(&self) -> &str {
        let n = (self.str_len as usize).min(160);
        core::str::from_utf8(&self.data[..n]).unwrap_or("")
    }
}

/// Encode `AppCmdOut` into a 256-byte header slice.
pub fn encode_app_cmd(cmd: &AppCmdOut, out: &mut [u8]) -> Result<(), AbiErr> {
    if out.len() < APP_CMD_BYTES {
        return Err(AbiErr::Truncated);
    }
    out[..APP_CMD_BYTES].fill(0);
    out[0..4].copy_from_slice(&APP_CMD_MAGIC.to_le_bytes());
    out[4..8].copy_from_slice(&cmd.seq.to_le_bytes());
    out[8..10].copy_from_slice(&cmd.cmd_kind.to_le_bytes());
    out[10..12].copy_from_slice(&cmd.str_len.min(160).to_le_bytes());
    out[12..16].copy_from_slice(&cmd.arg_u32.to_le_bytes());
    out[16..20].copy_from_slice(&cmd.arg2_u32.to_le_bytes());
    out[20..180].copy_from_slice(&cmd.data);
    Ok(())
}

/// Decode `AppCmdOut` from a 256-byte header slice.
pub fn decode_app_cmd(inp: &[u8]) -> Result<AppCmdOut, AbiErr> {
    if inp.len() < APP_CMD_BYTES {
        return Err(AbiErr::Truncated);
    }
    if rd_u32(inp, 0)? != APP_CMD_MAGIC {
        return Err(AbiErr::BadMagic);
    }
    let str_len = rd_u16(inp, 10)?.min(160);
    let mut data = [0u8; 160];
    data.copy_from_slice(&inp[20..180]);
    Ok(AppCmdOut {
        seq: rd_u32(inp, 4)?,
        cmd_kind: rd_u16(inp, 8)?,
        arg_u32: rd_u32(inp, 12)?,
        arg2_u32: rd_u32(inp, 16)?,
        str_len,
        data,
    })
}
