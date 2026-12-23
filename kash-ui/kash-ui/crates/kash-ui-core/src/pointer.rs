//! Mouse plumbing for a kernel: a PS/2 packet decoder and a pointer integrator that turns raw
//! relative motion into the absolute `mouse` position `Desktop::frame` expects.
//!
//! ```ignore
//! let mut dec = Ps2Decoder::new(true);          // true if the mouse accepted ENABLE_WHEEL (device id 3)
//! let mut ptr = Pointer::new(fb_w, fb_h);
//! // IRQ12 / polling loop:  for every byte read from port 0x60 that belongs to the mouse
//! if let Some(p) = dec.push(byte) { ptr.feed(&p, &desktop.sys); }
//! // every frame:
//! let input = ptr.take_input(&desktop.sys, keys, dt, alt_held);
//! desktop.frame(&input);
//! ```
use alloc::vec::Vec;
use crate::desktop::Input;
use crate::geom::Pt;
use crate::ui::{KeyEv, SysState};

/// Send these (each pair = `0xF3` "set sample rate" + rate), then `0xF2` "get id": an IntelliMouse answers `3`
/// and from then on sends 4-byte packets with a wheel byte.
pub const ENABLE_WHEEL: [u8; 6] = [0xF3, 200, 0xF3, 100, 0xF3, 80];
/// Same trick for 5-button mice (answer `4`): rates 200, 200, 80.
pub const ENABLE_5_BUTTON: [u8; 6] = [0xF3, 200, 0xF3, 200, 0xF3, 80];
/// Finally enable data reporting.
pub const ENABLE_REPORTING: u8 = 0xF4;

/// One decoded PS/2 mouse packet. `dy` is already flipped to screen orientation (positive = down).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Ps2Packet { pub dx: i32, pub dy: i32, pub wheel: i32, pub left: bool, pub right: bool, pub middle: bool, pub btn4: bool, pub btn5: bool }

/// Byte-at-a-time PS/2 packet decoder with resynchronisation (byte 0 must have bit 3 set).
/// Supports standard 3-byte (ID 0), IntelliMouse 4-byte wheel (ID 3), and IntelliMouse Explorer 5-button (ID 4).
pub struct Ps2Decoder { buf: [u8; 4], n: usize, wheel: bool, explorer: bool, pub dropped: u32, consec_drops: u32 }

impl Ps2Decoder {
    pub fn new(has_wheel: bool) -> Ps2Decoder { Ps2Decoder { buf: [0; 4], n: 0, wheel: has_wheel, explorer: false, dropped: 0, consec_drops: 0 } }
    pub fn set_wheel(&mut self, on: bool) { self.wheel = on; self.n = 0; self.consec_drops = 0; }
    pub fn set_device_id(&mut self, id: u8) {
        self.wheel = id == 3 || id == 4;
        self.explorer = id == 4;
        self.n = 0;
        self.consec_drops = 0;
    }
    /// Forget a half-received packet (call after a long gap between bytes or after a controller reset).
    pub fn reset(&mut self) { self.n = 0; self.consec_drops = 0; }
    #[inline] fn len(&self) -> usize { if self.wheel { 4 } else { 3 } }

    /// Feed one byte; returns a packet when one is complete. Packets with an overflow flag are dropped
    /// (the motion is garbage), packets that fail the sync bit make the decoder slide forward one byte.
    /// Auto-synchronizes with both 3-byte (standard PS/2 mouse / trackpad) and 4-byte (IntelliMouse wheel) streams.
    pub fn push(&mut self, b: u8) -> Option<Ps2Packet> {
        // If configured for 4-byte wheel mode, but we have 3 valid bytes and the incoming byte is clearly
        // a next-packet header (bit 3 set, no overflow, <= 3 buttons) rather than a wheel count,
        // emit the 3-byte packet immediately and auto-switch to 3-byte standard mode.
        if self.wheel && self.n == 3 {
            let h0 = self.buf[0];
            let is_h0_valid = (h0 & 0x08) != 0 && (h0 & 0xC0) == 0;
            let is_b_header = (b & 0x08) != 0 && (b & 0xC0) == 0 && (b & 0x07) <= 3;
            if is_h0_valid && is_b_header {
                let dx = self.buf[1] as i32 - if h0 & 0x10 != 0 { 256 } else { 0 };
                let dy = self.buf[2] as i32 - if h0 & 0x20 != 0 { 256 } else { 0 };
                let pkt = Ps2Packet { dx, dy: -dy, wheel: 0, left: h0 & 1 != 0, right: h0 & 2 != 0, middle: h0 & 4 != 0, btn4: false, btn5: false };
                self.buf[0] = b;
                self.n = 1;
                self.wheel = false; // adapt to 3-byte stream
                self.consec_drops = 0;
                return Some(pkt);
            }
        }

        self.buf[self.n] = b;
        self.n += 1;
        if self.n < self.len() {
            // First byte must have bit 3 set (sync bit)
            if self.n == 1 && (self.buf[0] & 0x08) == 0 {
                self.n = 0;
                self.dropped += 1;
                self.consec_drops += 1;
                if self.wheel && self.consec_drops >= 3 {
                    self.wheel = false;
                    self.consec_drops = 0;
                }
            }
            return None;
        }

        let h = self.buf[0];
        // Validate bit 3 is set and no overflow
        if (h & 0x08) == 0 || (h & 0xC0) != 0 {
            // Shift buffer left by 1 to re-align
            self.buf[0] = self.buf[1];
            self.buf[1] = self.buf[2];
            if self.len() > 3 {
                self.buf[2] = self.buf[3];
            }
            self.n -= 1;
            self.dropped += 1;
            self.consec_drops += 1;
            if self.wheel && self.consec_drops >= 3 {
                self.wheel = false;
                self.consec_drops = 0;
                self.n = 0;
            }
            return None;
        }

        self.n = 0;
        self.consec_drops = 0;
        let dx = self.buf[1] as i32 - if h & 0x10 != 0 { 256 } else { 0 };
        let dy = self.buf[2] as i32 - if h & 0x20 != 0 { 256 } else { 0 };
        let (wheel, btn4, btn5) = if self.wheel {
            let w = (self.buf[3] & 0x0F) as i32;
            let sw = if w & 0x08 != 0 { w - 16 } else { w };
            let b4 = self.explorer && (self.buf[3] & 0x10) != 0;
            let b5 = self.explorer && (self.buf[3] & 0x20) != 0;
            (sw, b4, b5)
        } else {
            (0, false, false)
        };
        Some(Ps2Packet { dx, dy: -dy, wheel, left: h & 1 != 0, right: h & 2 != 0, middle: h & 4 != 0, btn4, btn5 })
    }
}

/// Integrates relative motion into a clamped absolute position with sub-pixel precision and optional
/// acceleration (honours `SysState::tracking` and `SysState::pointer_accel` from Settings → Mouse).
pub struct Pointer { pub x: f32, pub y: f32, pub w: f32, pub h: f32, pub left: bool, pub right: bool, pub middle: bool, pub wheel: f32 }

impl Pointer {
    pub fn new(w: i32, h: i32) -> Pointer { Pointer { x: w as f32 * 0.5, y: h as f32 * 0.5, w: w as f32, h: h as f32, left: false, right: false, middle: false, wheel: 0.0 } }
    pub fn resize(&mut self, w: i32, h: i32) { self.w = w as f32; self.h = h as f32; self.x = self.x.clamp(0.0, self.w - 1.0); self.y = self.y.clamp(0.0, self.h - 1.0); }
    pub fn pos(&self) -> Pt { Pt::new(self.x, self.y) }

    /// Map normalized coordinates (0.0..1.0) to absolute screen coordinates (USB tablet / absolute digitizer).
    pub fn set_absolute(&mut self, x_norm: f32, y_norm: f32) {
        self.x = (x_norm * (self.w - 1.0)).clamp(0.0, self.w - 1.0);
        self.y = (y_norm * (self.h - 1.0)).clamp(0.0, self.h - 1.0);
    }

    /// Gain applied to a motion report of `speed` counts: linear (precise) for slow movement,
    /// ramping up for fast flicks — about 4.0× at 20 counts/packet when `accel` is on.
    pub fn gain(tracking: f32, accel: bool, speed: f32) -> f32 {
        let base = 0.8 + 2.2 * tracking.clamp(0.0, 1.0);
        if !accel { return base; }
        let extra = (speed - 1.5).max(0.0);
        (base * (1.0 + 0.16 * extra)).min(base * 4.0)
    }

    pub fn motion(&mut self, dx: i32, dy: i32, tracking: f32, accel: bool) {
        if dx == 0 && dy == 0 { return; }
        let (fx, fy) = (dx as f32, dy as f32);
        let speed = libm::sqrtf(fx * fx + fy * fy);
        let g = Self::gain(tracking, accel, speed);
        self.x = (self.x + fx * g).clamp(0.0, self.w - 1.0);
        self.y = (self.y + fy * g).clamp(0.0, self.h - 1.0);
    }
    pub fn buttons(&mut self, l: bool, r: bool, m: bool) { self.left = l; self.right = r; self.middle = m; }
    /// Wheel notches since the last frame (positive = scroll down, as reported by PS/2).
    pub fn wheel(&mut self, notches: i32) { self.wheel += notches as f32; }

    /// Apply a decoded packet using the user's mouse settings.
    pub fn feed(&mut self, p: &Ps2Packet, sys: &SysState) {
        self.motion(p.dx, p.dy, sys.tracking, sys.pointer_accel);
        self.buttons(p.left, p.right, p.middle);
        self.wheel(p.wheel);
    }

    /// Build this frame's `Input` (consumes the accumulated wheel notches). `alt`: see [`Input::alt`].
    pub fn take_input(&mut self, keys: Vec<KeyEv>, dt: f32, alt: Option<bool>) -> Input {
        let wheel = Pt::new(0.0, self.wheel); self.wheel = 0.0;
        Input { mouse: Pt::new(self.x, self.y), left: self.left, wheel, keys, dt, right: self.right, alt }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn decodes_basic_packet() {
        let mut d = Ps2Decoder::new(false);
        // left button down, dx=+5, dy=+3 (up) → screen dy = -3
        assert_eq!(d.push(0x09), None); assert_eq!(d.push(5), None);
        assert_eq!(d.push(3), Some(Ps2Packet { dx: 5, dy: -3, wheel: 0, left: true, right: false, middle: false, btn4: false, btn5: false }));
    }
    #[test]
    fn sign_extension_and_wheel() {
        let mut d = Ps2Decoder::new(true);
        // X and Y sign bits set: dx = 0xFE → -2, dy = 0xFF → -1 (up=-1 → screen +1); wheel nibble 0xF → -1 (scroll up)
        d.push(0x08 | 0x10 | 0x20 | 0x02); d.push(0xFE); d.push(0xFF);
        let p = d.push(0x0F).unwrap();
        assert_eq!((p.dx, p.dy, p.wheel, p.right, p.left), (-2, 1, -1, true, false));
    }
    #[test]
    fn resyncs_on_garbage_and_drops_overflow() {
        let mut d = Ps2Decoder::new(false);
        assert_eq!(d.push(0x00), None); assert_eq!(d.push(0x07), None); // bit 3 clear → skipped
        assert_eq!(d.dropped, 2);
        d.push(0x08 | 0x40); d.push(1); assert_eq!(d.push(1), None); // X overflow → dropped
        assert_eq!(d.dropped, 3);
        d.push(0x08); d.push(1); assert!(d.push(1).is_some());
    }
    #[test]
    fn pointer_clamps_and_accelerates() {
        let mut p = Pointer::new(100, 50);
        p.motion(-1000, -1000, 0.5, false);
        assert_eq!((p.x, p.y), (0.0, 0.0));
        p.motion(2000, 2000, 0.5, false);
        assert_eq!((p.x, p.y), (99.0, 49.0));
        // acceleration: a fast report travels further than the same count slowly
        let slow = Pointer::gain(0.5, true, 1.0); let fast = Pointer::gain(0.5, true, 20.0);
        assert!(fast > slow * 2.5 && fast <= Pointer::gain(0.5, false, 0.0) * 4.0);
        assert_eq!(slow, Pointer::gain(0.5, false, 0.0));
    }
    #[test]
    fn wheel_is_consumed_once() {
        let mut p = Pointer::new(10, 10);
        p.wheel(2); p.wheel(-1);
        let i = p.take_input(Vec::new(), 0.016, None);
        assert_eq!(i.wheel.y, 1.0);
        assert_eq!(p.take_input(Vec::new(), 0.016, None).wheel.y, 0.0);
    }
    #[test]
    fn auto_adapts_from_wheel_to_3byte_stream() {
        // Starts with wheel = true, but stream delivers 3-byte packets
        let mut d = Ps2Decoder::new(true);
        // Packet 1: [0x09 (left btn down), dx=10, dy=5]
        assert_eq!(d.push(0x09), None);
        assert_eq!(d.push(10), None);
        assert_eq!(d.push(5), None);
        // Next packet header arrives: 0x08 (no buttons)
        let p1 = d.push(0x08);
        assert_eq!(p1, Some(Ps2Packet { dx: 10, dy: -5, wheel: 0, left: true, right: false, middle: false, btn4: false, btn5: false }));
        // Decoder auto-adapted to 3-byte mode, buffered 0x08 as packet 2 byte 0
        assert_eq!(d.push(20), None);
        let p2 = d.push(15);
        assert_eq!(p2, Some(Ps2Packet { dx: 20, dy: -15, wheel: 0, left: false, right: false, middle: false, btn4: false, btn5: false }));
    }
}
