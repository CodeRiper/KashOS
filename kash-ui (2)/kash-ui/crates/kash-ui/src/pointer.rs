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
pub struct Ps2Packet { pub dx: i32, pub dy: i32, pub wheel: i32, pub left: bool, pub right: bool, pub middle: bool }

/// Byte-at-a-time PS/2 packet decoder with resynchronisation (byte 0 must have bit 3 set).
pub struct Ps2Decoder { buf: [u8; 4], n: usize, wheel: bool, pub dropped: u32 }

impl Ps2Decoder {
    pub fn new(has_wheel: bool) -> Ps2Decoder { Ps2Decoder { buf: [0; 4], n: 0, wheel: has_wheel, dropped: 0 } }
    pub fn set_wheel(&mut self, on: bool) { self.wheel = on; self.n = 0; }
    /// Forget a half-received packet (call after a long gap between bytes or after a controller reset).
    pub fn reset(&mut self) { self.n = 0; }
    #[inline] fn len(&self) -> usize { if self.wheel { 4 } else { 3 } }

    /// Feed one byte; returns a packet when one is complete. Packets with an overflow flag are dropped
    /// (the motion is garbage), packets that fail the sync bit make the decoder slide forward one byte.
    pub fn push(&mut self, b: u8) -> Option<Ps2Packet> {
        if self.n == 0 && b & 0x08 == 0 { self.dropped += 1; return None; } // out of sync: wait for a header byte
        self.buf[self.n] = b; self.n += 1;
        if self.n < self.len() { return None; }
        self.n = 0;
        let h = self.buf[0];
        if h & 0xC0 != 0 { self.dropped += 1; return None; } // X/Y overflow
        let dx = self.buf[1] as i32 - if h & 0x10 != 0 { 256 } else { 0 };
        let dy = self.buf[2] as i32 - if h & 0x20 != 0 { 256 } else { 0 };
        let wheel = if self.wheel { let w = (self.buf[3] & 0x0F) as i32; if w & 0x08 != 0 { w - 16 } else { w } } else { 0 };
        Some(Ps2Packet { dx, dy: -dy, wheel, left: h & 1 != 0, right: h & 2 != 0, middle: h & 4 != 0 })
    }
}

/// Integrates relative motion into a clamped absolute position with sub-pixel precision and optional
/// acceleration (honours `SysState::tracking` and `SysState::pointer_accel` from Settings → Mouse).
pub struct Pointer { pub x: f32, pub y: f32, w: f32, h: f32, pub left: bool, pub right: bool, pub middle: bool, wheel: f32 }

impl Pointer {
    pub fn new(w: i32, h: i32) -> Pointer { Pointer { x: w as f32 * 0.5, y: h as f32 * 0.5, w: w as f32, h: h as f32, left: false, right: false, middle: false, wheel: 0.0 } }
    pub fn resize(&mut self, w: i32, h: i32) { self.w = w as f32; self.h = h as f32; self.x = self.x.clamp(0.0, self.w - 1.0); self.y = self.y.clamp(0.0, self.h - 1.0); }
    pub fn pos(&self) -> Pt { Pt::new(self.x, self.y) }

    /// Gain applied to a motion report of `speed` counts: linear (precise) for slow movement,
    /// ramping up for fast flicks — about 3.4× at 20 counts/packet when `accel` is on.
    pub fn gain(tracking: f32, accel: bool, speed: f32) -> f32 {
        let base = 0.4 + 1.2 * tracking.clamp(0.0, 1.0);
        if !accel { return base; }
        let extra = (speed - 2.0).max(0.0);
        (base * (1.0 + 0.14 * extra)).min(base * 4.0)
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
        assert_eq!(d.push(3), Some(Ps2Packet { dx: 5, dy: -3, wheel: 0, left: true, right: false, middle: false }));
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
}
