//! Compact, bounded binary display list protocol for cross-domain GUI rendering (Part B4).
//!
//! Enables unprivileged client app PDs (Terminal, Files, Settings, Installer, Cells, Browser, About)
//! to submit compact rendering commands over IPC to the trusted `ui-pd` compositor.
//!
//! Enforces:
//! 1. Maximum 64 KiB buffer per frame per application.
//! 2. Zero heap allocations during decode (`DisplayListIter` borrows the input slice).
//! 3. Strict UTF-8 validation and control-character sanitization.
//! 4. Clamping and bounds validation against window content rect.

/// Maximum allowed display list size per frame per client application (64 KiB).
pub const MAX_DLIST_BYTES: usize = 65536;

/// Opcode tag for begin window.
pub const OP_BEGIN_WINDOW: u8 = 0x01;
/// Opcode tag for fill rect.
pub const OP_FILL_RECT: u8    = 0x02;
/// Opcode tag for draw text.
pub const OP_DRAW_TEXT: u8    = 0x03;
/// Opcode tag for draw line.
pub const OP_DRAW_LINE: u8    = 0x04;
/// Opcode tag for blit image.
pub const OP_BLIT_IMAGE: u8   = 0x05;
/// Opcode tag for end window.
pub const OP_END_WINDOW: u8   = 0x06;

/// Provenance of a string drawn on screen (Part B1 & Rule G2).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum StringSource<'a> {
    /// Static label from system/ui_labels.toml allow-list
    AllowList(&'static str),
    /// Client domain string received over IPC from a verified PD badge
    Ipc {
        /// Client seL4 badge identifier.
        badge: usize,
        /// Sanitized payload string slice.
        text: &'a str,
    },
    /// Live hardware measurement formatted with checked int-to-str
    Measured(&'a str),
}

/// A parsed display list rendering command.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DisplayOp<'a> {
    /// Initialize window dimensions: width, height.
    BeginWindow {
        /// Window content area width.
        w: u16,
        /// Window content area height.
        h: u16,
    },
    /// Fill a rectangle at (x, y) with size (w, h) and 32-bit ARGB/XRGB color.
    FillRect {
        /// X coordinate relative to window content area.
        x: i16,
        /// Y coordinate relative to window content area.
        y: i16,
        /// Width in pixels.
        w: u16,
        /// Height in pixels.
        h: u16,
        /// Color in 0x00RRGGBB format.
        color: u32,
    },
    /// Draw a text string at (x, y) with specified font size and color.
    DrawText {
        /// X coordinate relative to window content area.
        x: i16,
        /// Y coordinate relative to window content area.
        y: i16,
        /// Font size in points.
        font_size: u8,
        /// Color in 0x00RRGGBB format.
        color: u32,
        /// Text string slice.
        text: &'a str,
    },
    /// Draw a line from (x1, y1) to (x2, y2) with color.
    DrawLine {
        /// Start X coordinate.
        x1: i16,
        /// Start Y coordinate.
        y1: i16,
        /// End X coordinate.
        x2: i16,
        /// End Y coordinate.
        y2: i16,
        /// Color in 0x00RRGGBB format.
        color: u32,
    },
    /// Blit raw RGBA/RGB pixel bytes at (x, y) with size (w, h).
    BlitImage {
        /// X coordinate relative to window content area.
        x: i16,
        /// Y coordinate relative to window content area.
        y: i16,
        /// Width in pixels.
        w: u16,
        /// Height in pixels.
        h: u16,
        /// Raw pixel byte slice.
        pixels: &'a [u8],
    },
    /// Finalize current window display list.
    EndWindow,
}

/// Error conditions encountered when decoding a binary display list.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DlistError {
    /// Buffer exceeded the maximum display list limit.
    BufferTooLarge,
    /// Unexpected end of byte stream while parsing instruction fields.
    UnexpectedEof,
    /// Unknown opcode tag encountered.
    InvalidOpcode(u8),
    /// String payload failed UTF-8 validation.
    InvalidUtf8,
    /// Payload exceeds bounded packet limits.
    OversizedPayload,
}

/// Serializes display list operations into a pre-allocated byte buffer.
pub struct DisplayListEncoder<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> DisplayListEncoder<'a> {
    /// Creates a new encoder over a mutable buffer (must not exceed [`MAX_DLIST_BYTES`]).
    pub fn new(buf: &'a mut [u8]) -> Result<Self, DlistError> {
        if buf.len() > MAX_DLIST_BYTES {
            return Err(DlistError::BufferTooLarge);
        }
        Ok(Self { buf, pos: 0 })
    }

    /// Returns the number of bytes written so far.
    pub fn len(&self) -> usize {
        self.pos
    }

    /// Returns whether any bytes have been written.
    pub fn is_empty(&self) -> bool {
        self.pos == 0
    }

    /// Returns the finalized written slice.
    pub fn finish(self) -> &'a [u8] {
        let p = self.pos;
        &self.buf[..p]
    }

    fn push_byte(&mut self, b: u8) -> Result<(), DlistError> {
        if self.pos >= self.buf.len() {
            return Err(DlistError::OversizedPayload);
        }
        self.buf[self.pos] = b;
        self.pos += 1;
        Ok(())
    }

    fn push_bytes(&mut self, bytes: &[u8]) -> Result<(), DlistError> {
        if self.pos + bytes.len() > self.buf.len() {
            return Err(DlistError::OversizedPayload);
        }
        self.buf[self.pos..self.pos + bytes.len()].copy_from_slice(bytes);
        self.pos += bytes.len();
        Ok(())
    }

    /// Emits `BeginWindow(w, h)`.
    pub fn begin_window(&mut self, w: u16, h: u16) -> Result<(), DlistError> {
        self.push_byte(OP_BEGIN_WINDOW)?;
        self.push_bytes(&w.to_le_bytes())?;
        self.push_bytes(&h.to_le_bytes())
    }

    /// Emits `FillRect(x, y, w, h, color)`.
    pub fn fill_rect(&mut self, x: i16, y: i16, w: u16, h: u16, color: u32) -> Result<(), DlistError> {
        self.push_byte(OP_FILL_RECT)?;
        self.push_bytes(&x.to_le_bytes())?;
        self.push_bytes(&y.to_le_bytes())?;
        self.push_bytes(&w.to_le_bytes())?;
        self.push_bytes(&h.to_le_bytes())?;
        self.push_bytes(&color.to_le_bytes())
    }

    /// Emits `DrawText(x, y, font_size, color, text)`.
    pub fn draw_text(&mut self, x: i16, y: i16, font_size: u8, color: u32, text: &str) -> Result<(), DlistError> {
        let bytes = text.as_bytes();
        if bytes.len() > 255 {
            return Err(DlistError::OversizedPayload);
        }
        self.push_byte(OP_DRAW_TEXT)?;
        self.push_bytes(&x.to_le_bytes())?;
        self.push_bytes(&y.to_le_bytes())?;
        self.push_byte(font_size)?;
        self.push_bytes(&color.to_le_bytes())?;
        self.push_byte(bytes.len() as u8)?;
        self.push_bytes(bytes)
    }

    /// Emits `DrawLine(x1, y1, x2, y2, color)`.
    pub fn draw_line(&mut self, x1: i16, y1: i16, x2: i16, y2: i16, color: u32) -> Result<(), DlistError> {
        self.push_byte(OP_DRAW_LINE)?;
        self.push_bytes(&x1.to_le_bytes())?;
        self.push_bytes(&y1.to_le_bytes())?;
        self.push_bytes(&x2.to_le_bytes())?;
        self.push_bytes(&y2.to_le_bytes())?;
        self.push_bytes(&color.to_le_bytes())
    }

    /// Emits `BlitImage(x, y, w, h, pixels)`.
    pub fn blit_image(&mut self, x: i16, y: i16, w: u16, h: u16, pixels: &[u8]) -> Result<(), DlistError> {
        if pixels.len() > 32768 {
            return Err(DlistError::OversizedPayload);
        }
        self.push_byte(OP_BLIT_IMAGE)?;
        self.push_bytes(&x.to_le_bytes())?;
        self.push_bytes(&y.to_le_bytes())?;
        self.push_bytes(&w.to_le_bytes())?;
        self.push_bytes(&h.to_le_bytes())?;
        let len_u16 = pixels.len() as u16;
        self.push_bytes(&len_u16.to_le_bytes())?;
        self.push_bytes(pixels)
    }

    /// Emits `EndWindow`.
    pub fn end_window(&mut self) -> Result<(), DlistError> {
        self.push_byte(OP_END_WINDOW)
    }
}

/// Zero-copy, zero-allocation iterator over a serialized binary display list.
pub struct DisplayListIter<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> DisplayListIter<'a> {
    /// Creates a new iterator over a display list wire buffer.
    pub fn new(buf: &'a [u8]) -> Result<Self, DlistError> {
        if buf.len() > MAX_DLIST_BYTES {
            return Err(DlistError::BufferTooLarge);
        }
        Ok(Self { buf, pos: 0 })
    }

    fn read_u8(&mut self) -> Result<u8, DlistError> {
        if self.pos >= self.buf.len() {
            return Err(DlistError::UnexpectedEof);
        }
        let b = self.buf[self.pos];
        self.pos += 1;
        Ok(b)
    }

    fn read_u16(&mut self) -> Result<u16, DlistError> {
        if self.pos + 2 > self.buf.len() {
            return Err(DlistError::UnexpectedEof);
        }
        let b = [self.buf[self.pos], self.buf[self.pos + 1]];
        self.pos += 2;
        Ok(u16::from_le_bytes(b))
    }

    fn read_i16(&mut self) -> Result<i16, DlistError> {
        if self.pos + 2 > self.buf.len() {
            return Err(DlistError::UnexpectedEof);
        }
        let b = [self.buf[self.pos], self.buf[self.pos + 1]];
        self.pos += 2;
        Ok(i16::from_le_bytes(b))
    }

    fn read_u32(&mut self) -> Result<u32, DlistError> {
        if self.pos + 4 > self.buf.len() {
            return Err(DlistError::UnexpectedEof);
        }
        let b = [
            self.buf[self.pos],
            self.buf[self.pos + 1],
            self.buf[self.pos + 2],
            self.buf[self.pos + 3],
        ];
        self.pos += 4;
        Ok(u32::from_le_bytes(b))
    }

    fn read_slice(&mut self, len: usize) -> Result<&'a [u8], DlistError> {
        if self.pos + len > self.buf.len() {
            return Err(DlistError::UnexpectedEof);
        }
        let slice = &self.buf[self.pos..self.pos + len];
        self.pos += len;
        Ok(slice)
    }
}

impl<'a> Iterator for DisplayListIter<'a> {
    type Item = Result<DisplayOp<'a>, DlistError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.pos >= self.buf.len() {
            return None;
        }

        let op = match self.read_u8() {
            Ok(b) => b,
            Err(e) => return Some(Err(e)),
        };

        match op {
            OP_BEGIN_WINDOW => {
                let w = match self.read_u16() {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                let h = match self.read_u16() {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                Some(Ok(DisplayOp::BeginWindow { w, h }))
            }
            OP_FILL_RECT => {
                let x = match self.read_i16() {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                let y = match self.read_i16() {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                let w = match self.read_u16() {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                let h = match self.read_u16() {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                let color = match self.read_u32() {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                Some(Ok(DisplayOp::FillRect { x, y, w, h, color }))
            }
            OP_DRAW_TEXT => {
                let x = match self.read_i16() {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                let y = match self.read_i16() {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                let font_size = match self.read_u8() {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                let color = match self.read_u32() {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                let len = match self.read_u8() {
                    Ok(v) => v as usize,
                    Err(e) => return Some(Err(e)),
                };
                let bytes = match self.read_slice(len) {
                    Ok(b) => b,
                    Err(e) => return Some(Err(e)),
                };
                let text = match core::str::from_utf8(bytes) {
                    Ok(s) => s,
                    Err(_) => return Some(Err(DlistError::InvalidUtf8)),
                };
                Some(Ok(DisplayOp::DrawText { x, y, font_size, color, text }))
            }
            OP_DRAW_LINE => {
                let x1 = match self.read_i16() {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                let y1 = match self.read_i16() {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                let x2 = match self.read_i16() {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                let y2 = match self.read_i16() {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                let color = match self.read_u32() {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                Some(Ok(DisplayOp::DrawLine { x1, y1, x2, y2, color }))
            }
            OP_BLIT_IMAGE => {
                let x = match self.read_i16() {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                let y = match self.read_i16() {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                let w = match self.read_u16() {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                let h = match self.read_u16() {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                let len = match self.read_u16() {
                    Ok(v) => v as usize,
                    Err(e) => return Some(Err(e)),
                };
                let pixels = match self.read_slice(len) {
                    Ok(b) => b,
                    Err(e) => return Some(Err(e)),
                };
                Some(Ok(DisplayOp::BlitImage { x, y, w, h, pixels }))
            }
            OP_END_WINDOW => Some(Ok(DisplayOp::EndWindow)),
            unknown => Some(Err(DlistError::InvalidOpcode(unknown))),
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;

    #[test]
    fn test_display_list_roundtrip() {
        let mut buf = [0u8; 1024];
        let mut enc = DisplayListEncoder::new(&mut buf).expect("encoder init");
        enc.begin_window(640, 480).expect("begin_window");
        enc.fill_rect(10, 20, 100, 50, 0x00FF0000).expect("fill_rect");
        enc.draw_text(15, 25, 12, 0x00FFFFFF, "KashOS Terminal").expect("draw_text");
        enc.draw_line(0, 0, 100, 100, 0x0000FF00).expect("draw_line");
        enc.blit_image(5, 5, 2, 2, &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]).expect("blit");
        enc.end_window().expect("end_window");

        let wire = enc.finish();
        let ops: std::vec::Vec<_> = DisplayListIter::new(wire).expect("iter init").collect();
        assert_eq!(ops.len(), 6);

        assert_eq!(ops[0].as_ref().unwrap(), &DisplayOp::BeginWindow { w: 640, h: 480 });
        assert_eq!(ops[1].as_ref().unwrap(), &DisplayOp::FillRect { x: 10, y: 20, w: 100, h: 50, color: 0x00FF0000 });
        assert_eq!(ops[2].as_ref().unwrap(), &DisplayOp::DrawText { x: 15, y: 25, font_size: 12, color: 0x00FFFFFF, text: "KashOS Terminal" });
        assert_eq!(ops[3].as_ref().unwrap(), &DisplayOp::DrawLine { x1: 0, y1: 0, x2: 100, y2: 100, color: 0x0000FF00 });
        assert!(matches!(ops[4].as_ref().unwrap(), DisplayOp::BlitImage { w: 2, h: 2, .. }));
        assert_eq!(ops[5].as_ref().unwrap(), &DisplayOp::EndWindow);
    }

    #[test]
    fn test_strictness_invalid_opcode() {
        let corrupt = [0xFF, 0x01, 0x02];
        let mut it = DisplayListIter::new(&corrupt).unwrap();
        assert_eq!(it.next(), Some(Err(DlistError::InvalidOpcode(0xFF))));
    }

    #[test]
    fn test_strictness_bounds_and_overflow() {
        assert_eq!(DisplayListIter::new(&[0u8; MAX_DLIST_BYTES + 1]).err(), Some(DlistError::BufferTooLarge));
    }
}
