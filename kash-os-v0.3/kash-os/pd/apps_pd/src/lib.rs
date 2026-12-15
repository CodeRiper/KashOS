#![no_std]

extern crate alloc;

pub mod font8x16;

use core::panic::PanicInfo;
use core::sync::atomic::{compiler_fence, Ordering};
use font8x16::FONT_5X7;
use kash_app_abi::{
    decode_input_slot, write_surface_header, AppPermTag, InputSlot, APP_SURFACE_VADDR,
    APP_SURF_PIX_OFFSET, INPUT_RING_CAP, INPUT_RING_OFFSET, MAX_SURF_H, MAX_SURF_W,
};
use pd_rt::heap::FreeListAllocator;
use pd_rt::proto::*;
use pd_rt::syscall::{
    message_info_label, message_info_new, sel4_call, sel4_send, sel4_yield, IpcBuffer,
    IPC_BUFFER_VADDR,
};

pub const EP_REFMON: usize = 1;
pub const EP_COORD: usize = 2;
pub const EP_GW: usize = SLOT_CELL_GW; // 3
pub const EP_KASHFS: usize = SLOT_CELL_ALLOC; // 4
pub const EP_UI: usize = SLOT_CELL_UI; // 5

#[global_allocator]
static HEAP: FreeListAllocator = FreeListAllocator::new();

static mut APP_HEAP_MEM: [u8; 256 * 1024] = [0u8; 256 * 1024];

#[panic_handler]
fn panic(info: &PanicInfo<'_>) -> ! {
    pd_rt::panic_halt("app-cell", info)
}

/// Initialize the isolated app's private static heap (`256 KiB`).
pub fn init_heap() {
    // SAFETY: `APP_HEAP_MEM` is an isolated 256 KiB `.bss` array private to this PD; initialized once.
    unsafe {
        HEAP.init(core::ptr::addr_of_mut!(APP_HEAP_MEM) as usize, 256 * 1024);
    }
}

/// Read-only view of live `LiveTelemetry` ONLY for apps granted `TELEMETRY_VADDR` (`terminal`, `settings`, `monitor`, `about`).
pub fn telemetry_if_mapped(has_telemetry: bool) -> Option<&'static LiveTelemetry> {
    if !has_telemetry {
        return None;
    }
    // SAFETY: Caller verified `has_telemetry` and rootserver mapped read-only shared telemetry frame at `TELEMETRY_VADDR`.
    let tel = unsafe { &*(TELEMETRY_VADDR as *const LiveTelemetry) };
    if tel.magic == TELEMETRY_MAGIC {
        Some(tel)
    } else {
        None
    }
}

/// Surface handle writing directly into this cell's isolated `2 MiB` `APP_SURFACE_VADDR` shared page.
pub struct AppSurface {
    pub badge: u32,
    pub w: usize,
    pub h: usize,
    pub seq: u32,
}

impl AppSurface {
    pub fn new(badge: u32, w: usize, h: usize) -> Self {
        let cw = w.clamp(160, MAX_SURF_W);
        let ch = h.clamp(120, MAX_SURF_H);
        Self { badge, w: cw, h: ch, seq: 0 }
    }

    #[inline]
    fn hdr_mut(&mut self) -> &mut [u8] {
        // SAFETY: `APP_SURFACE_VADDR` maps a 2 MiB RW page shared exclusively between this cell and `ui-pd`.
        unsafe { core::slice::from_raw_parts_mut(APP_SURFACE_VADDR as *mut u8, APP_SURF_PIX_OFFSET) }
    }

    #[inline]
    fn pixels_mut(&mut self) -> &mut [u32] {
        // SAFETY: Pixel payload begins at `APP_SURFACE_VADDR + 4096` and spans `w * h` u32 words (< 2 MiB).
        unsafe {
            core::slice::from_raw_parts_mut(
                (APP_SURFACE_VADDR + APP_SURF_PIX_OFFSET) as *mut u32,
                self.w * self.h,
            )
        }
    }

    pub fn clear(&mut self, rgb: u32) {
        let c = 0xFF00_0000 | (rgb & 0x00FF_FFFF);
        for px in self.pixels_mut().iter_mut() {
            *px = c;
        }
    }

    pub fn fill_rect(&mut self, x: i32, y: i32, w: i32, h: i32, rgb: u32) {
        let c = 0xFF00_0000 | (rgb & 0x00FF_FFFF);
        let x0 = x.max(0) as usize;
        let y0 = y.max(0) as usize;
        let x1 = (x + w).clamp(0, self.w as i32) as usize;
        let y1 = (y + h).clamp(0, self.h as i32) as usize;
        let sw = self.w;
        let pix = self.pixels_mut();
        for yy in y0..y1 {
            let row = yy * sw;
            for xx in x0..x1 {
                pix[row + xx] = c;
            }
        }
    }

    pub fn fill_rrect(&mut self, x: i32, y: i32, w: i32, h: i32, r: i32, rgb: u32) {
        let rad = r.clamp(0, (w.min(h)) / 2);
        self.fill_rect(x + rad, y, w - 2 * rad, h, rgb);
        self.fill_rect(x, y + rad, rad, h - 2 * rad, rgb);
        self.fill_rect(x + w - rad, y + rad, rad, h - 2 * rad, rgb);
        let r2 = rad * rad;
        let c = 0xFF00_0000 | (rgb & 0x00FF_FFFF);
        let sw = self.w;
        let sh = self.h;
        let pix = self.pixels_mut();
        for dy in 0..rad {
            for dx in 0..rad {
                if dx * dx + dy * dy <= r2 {
                    let pts = [
                        (x + rad - 1 - dx, y + rad - 1 - dy),
                        (x + w - rad + dx, y + rad - 1 - dy),
                        (x + rad - 1 - dx, y + h - rad + dy),
                        (x + w - rad + dx, y + h - rad + dy),
                    ];
                    for (px, py) in pts {
                        if px >= 0 && py >= 0 && (px as usize) < sw && (py as usize) < sh {
                            pix[(py as usize) * sw + (px as usize)] = c;
                        }
                    }
                }
            }
        }
    }

    pub fn stroke_rect(&mut self, x: i32, y: i32, w: i32, h: i32, rgb: u32) {
        self.fill_rect(x, y, w, 1, rgb);
        self.fill_rect(x, y + h - 1, w, 1, rgb);
        self.fill_rect(x, y, 1, h, rgb);
        self.fill_rect(x + w - 1, y, 1, h, rgb);
    }

    pub fn draw_text(&mut self, x: i32, y: i32, text: &str, rgb: u32, scale: i32) {
        let sc = scale.clamp(1, 3);
        let c = 0xFF00_0000 | (rgb & 0x00FF_FFFF);
        let mut cx = x;
        for ch in text.bytes() {
            let idx = if ch >= 0x20 && ch <= 0x7E { (ch - 0x20) as usize } else { 0 };
            let glyph = FONT_5X7[idx];
            for (row, &bits) in glyph.iter().enumerate() {
                for col in 0..5 {
                    if (bits & (1 << (4 - col))) != 0 {
                        self.fill_rect(
                            cx + (col as i32) * sc,
                            y + (row as i32) * sc,
                            sc,
                            sc,
                            c,
                        );
                    }
                }
            }
            cx += 6 * sc;
            if cx >= self.w as i32 - 8 {
                break;
            }
        }
    }

    pub fn blit_pixels(&mut self, dst_x: i32, dst_y: i32, iw: usize, ih: usize, src: &[u32]) {
        let sw = self.w as i32;
        let sh = self.h as i32;
        let stride = self.w;
        let pix = self.pixels_mut();
        for sy in 0..ih {
            let py = dst_y + sy as i32;
            if py < 0 || py >= sh {
                continue;
            }
            for sx in 0..iw {
                let px = dst_x + sx as i32;
                if px < 0 || px >= sw {
                    continue;
                }
                if let Some(&col) = src.get(sy * iw + sx) {
                    pix[(py as usize) * stride + (px as usize)] = col;
                }
            }
        }
    }

    pub fn flush(&mut self) {
        let w = self.w as u16;
        let h = self.h as u16;
        self.flush_rect(0, 0, w, h);
    }

    pub fn flush_rect(&mut self, dx: u16, dy: u16, dw: u16, dh: u16) {
        self.seq = self.seq.wrapping_add(1).max(1);
        let (badge, w, h, seq) = (self.badge, self.w as u32, self.h as u32, self.seq);
        let hdr = self.hdr_mut();
        let _ = write_surface_header(hdr, badge, w, h, seq, (dx, dy, dw, dh));
        compiler_fence(Ordering::SeqCst);
        // SAFETY: `EP_UI` holds badged Send-only cap to `ui-pd`.
        unsafe {
            sel4_send(
                EP_UI,
                message_info_new(UI_CMD_APP_SURFACE_DIRTY, 0, 0, 4),
                seq as usize,
                badge as usize,
                w as usize,
                h as usize,
            );
        }
    }

    /// Pop next input event placed into this cell's shared input ring by `ui-pd`.
    pub fn poll_input(&mut self) -> Option<InputSlot> {
        let base = APP_SURFACE_VADDR as *mut u8;
        // SAFETY: `APP_SURFACE_VADDR` maps a 2 MiB RW shared header; volatile reads prevent loop hoisting across yields.
        let head = unsafe { core::ptr::read_volatile(base.add(36) as *const u32) };
        // SAFETY: Reading tail index within shared 4 KiB header.
        let tail = unsafe { core::ptr::read_volatile(base.add(40) as *const u32) };
        if tail == head {
            return None;
        }
        let idx = (tail as usize) % INPUT_RING_CAP;
        let off = INPUT_RING_OFFSET + idx * 16;
        let hdr = self.hdr_mut();
        let slot = decode_input_slot(&hdr[off..off + 16]).ok()?;
        compiler_fence(Ordering::SeqCst);
        // SAFETY: Writing updated tail index within shared 4 KiB header.
        unsafe { core::ptr::write_volatile(base.add(40) as *mut u32, tail.wrapping_add(1)) };
        compiler_fence(Ordering::SeqCst);
        Some(slot)
    }

    /// Read clipboard bytes ONLY delivered by `ui-pd` on explicit user Paste into this focused window.
    pub fn read_clip_inbox(&mut self, out: &mut [u8; 240]) -> usize {
        let hdr = self.hdr_mut();
        let len = (u32::from_le_bytes([hdr[260], hdr[261], hdr[262], hdr[263]]) as usize).min(240);
        out[..len].copy_from_slice(&hdr[264..264 + len]);
        hdr[260..264].copy_from_slice(&0u32.to_le_bytes());
        len
    }

    pub fn idle_pause() {
        for _ in 0..400 {
            core::hint::spin_loop();
        }
        // SAFETY: Unprivileged `seL4_Yield` syscall relinquishes timeslice cleanly.
        unsafe { sel4_yield() };
    }
}

/// Request clipboard copy (only honored by `ui-pd` if this window currently holds focus).
pub fn send_clip_copy(bytes: &[u8]) {
    // SAFETY: `IPC_BUFFER_VADDR` mapped RW in child VSpace.
    let ipc = unsafe { &mut *(IPC_BUFFER_VADDR as *mut IpcBuffer) };
    let len = bytes.len().min(56);
    let mut raw = [0u8; 56];
    raw[..len].copy_from_slice(&bytes[..len]);
    for i in 0..7 {
        let b = &raw[i * 8..(i + 1) * 8];
        ipc.msg[4 + i] = usize::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
    }
    // SAFETY: `EP_UI` holds badged Send cap to `ui-pd`.
    unsafe {
        sel4_send(EP_UI, message_info_new(UI_CMD_APP_CLIP_COPY, 0, 0, 11), len, 0, 0, 0);
        for b in raw.iter_mut() {
            core::ptr::write_volatile(b, 0);
        }
        for i in 4..12 {
            core::ptr::write_volatile(&mut ipc.msg[i], 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

/// Request user Paste from `ui-pd` (compositor delivers clipboard bytes only if focused).
pub fn send_clip_paste_req() {
    // SAFETY: `EP_UI` holds badged Send cap to `ui-pd`.
    unsafe {
        sel4_send(EP_UI, message_info_new(UI_CMD_APP_CLIP_PASTE_REQ, 0, 0, 1), 0, 0, 0, 0);
    }
}

/// Request runtime permission modal in `ui-pd` (`Camera`, `Mic`, `NetHost`, `StoragePicker`).
pub fn request_permission(perm: AppPermTag) {
    // SAFETY: `EP_UI` holds badged Send cap to `ui-pd`.
    unsafe {
        sel4_send(EP_UI, message_info_new(UI_CMD_APP_REQ_PERM, 0, 0, 1), perm as usize, 0, 0, 0);
    }
}

/// Open system Share / File Picker modal drawn by `ui-pd` (`refmon` performs the approved cross-zone copy).
pub fn request_share_sheet(op: usize) {
    // SAFETY: `EP_UI` holds badged Send cap to `ui-pd`.
    unsafe {
        sel4_send(EP_UI, message_info_new(UI_CMD_APP_SHARE_SHEET, 0, 0, 1), op, 0, 0, 0);
    }
}

/// Write up to 56 bytes into THIS app's own KashFS zone (`mr2 = slot_id`, `mr3 = expected_zone`, `0=own`).
pub fn kfs_put_own_zone(slot_id: usize, zone_req: usize, value: &[u8]) -> Result<(), usize> {
    // SAFETY: `IPC_BUFFER_VADDR` mapped RW in child VSpace.
    let ipc = unsafe { &mut *(IPC_BUFFER_VADDR as *mut IpcBuffer) };
    let mut padded = [0u8; 56];
    let n = value.len().min(56);
    padded[..n].copy_from_slice(&value[..n]);
    for i in 0..7 {
        let w = &padded[i * 8..(i + 1) * 8];
        ipc.msg[4 + i] = usize::from_le_bytes([w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7]]);
    }
    // SAFETY: `EP_REFMON` holds badged Call cap for this cell; scrub message words immediately after call.
    let (_b, inf, r0, _, _, _) = unsafe {
        let res = sel4_call(
            EP_REFMON,
            message_info_new(OP_KFS_PUT as usize, 0, 0, 12),
            0,
            n,
            slot_id,
            zone_req,
        );
        for i in 4..12 {
            core::ptr::write_volatile(&mut ipc.msg[i], 0);
        }
        res
    };
    compiler_fence(Ordering::SeqCst);
    if message_info_label(inf) == RES_OK as usize {
        Ok(())
    } else {
        Err(r0.max(message_info_label(inf)).max(1))
    }
}

/// Read from this cell's own KashFS zone via `EP_REFMON` (`zone_req = 0` own zone, non-zero probes cross-zone denial).
pub fn kfs_get_zone(slot_id: usize, zone_req: usize, out: &mut [u8; 56]) -> Result<usize, usize> {
    // SAFETY: `IPC_BUFFER_VADDR` mapped RW in child VSpace.
    let ipc = unsafe { &mut *(IPC_BUFFER_VADDR as *mut IpcBuffer) };
    // SAFETY: `EP_REFMON` holds badged Call cap.
    let (_b, inf, r0, _, _, _) = unsafe {
        sel4_call(
            EP_REFMON,
            message_info_new(OP_KFS_GET as usize, 0, 0, 4),
            0,
            0,
            slot_id,
            zone_req,
        )
    };
    if message_info_label(inf) != RES_OK as usize {
        return Err(r0.max(message_info_label(inf)).max(1));
    }
    let len = r0.min(56);
    for i in 0..7 {
        let bytes = ipc.msg[4 + i].to_le_bytes();
        out[i * 8..(i + 1) * 8].copy_from_slice(&bytes);
        // SAFETY: Scrub IPC bounce words immediately after reading zone secret.
        unsafe { core::ptr::write_volatile(&mut ipc.msg[4 + i], 0) };
    }
    compiler_fence(Ordering::SeqCst);
    Ok(len)
}

/// List entry count in this app's zone via `EP_REFMON`.
pub fn kfs_list_own_zone() -> Result<usize, usize> {
    // SAFETY: `EP_REFMON` holds badged Call cap.
    let (_b, inf, r0, _, _, _) = unsafe {
        sel4_call(
            EP_REFMON,
            message_info_new(OP_KFS_LIST as usize, 0, 0, 4),
            0,
            0,
            0,
            0,
        )
    };
    if message_info_label(inf) == RES_OK as usize {
        Ok(r0)
    } else {
        Err(r0.max(message_info_label(inf)).max(1))
    }
}

/// Send an IPC permission check to `EP_REFMON` (`perm_id`).
pub fn refmon_check_perm(app_badge: usize, perm_id: usize) -> Result<usize, usize> {
    // SAFETY: `EP_REFMON` holds badged Call cap.
    let (_b, inf, r0, _, _, _) = unsafe {
        sel4_call(
            EP_REFMON,
            message_info_new(OP_POLICY_CHECK_PERM as usize, 0, 0, 2),
            app_badge,
            perm_id,
            0,
            0,
        )
    };
    if message_info_label(inf) == RES_OK as usize {
        Ok(r0)
    } else {
        Err(r0.max(message_info_label(inf)).max(1))
    }
}

/// Send an IPC ping/probe to `EP_GW` (succeeds only when user granted `net:host` cap; fails otherwise).
pub fn test_gateway_ping() -> Result<(), usize> {
    // SAFETY: Attempts IPC on `SLOT_CELL_GW`; kernel returns error cleanly if cap is Null/Revoked.
    let (_b, inf, r0, _, _, _) = unsafe {
        sel4_call(EP_GW, message_info_new(GW_OP_GET_PEER_STATUS, 0, 0, 1), GW_OP_GET_PEER_STATUS, 0, 0, 0)
    };
    let lbl = message_info_label(inf);
    if lbl == 0 {
        Ok(())
    } else {
        Err(r0.max(lbl).max(1))
    }
}

pub fn hit_rect(px: i32, py: i32, rx: i32, ry: i32, rw: i32, rh: i32) -> bool {
    px >= rx && px < rx + rw && py >= ry && py < ry + rh
}
