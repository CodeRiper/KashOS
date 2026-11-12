//! KashOS Isolated UI Protection Domain (`ui-pd`).
//! Holds ONLY mapped GOP framebuffer frames (0x2800_0000), Receive cap on `EP_INPUT` (slot 1),
//! and `EP_UI_READY` Send notification cap (slot 2). Zero IOPorts, zero storage/network caps.

#![no_std]
#![no_main]

mod font;

use core::fmt::Write;
use core::panic::PanicInfo;
use pd_rt::println;
use pd_rt::syscall::{message_info_new, sel4_recv, sel4_send};

const EP_INPUT: usize = 1;
const EP_UI_READY: usize = 2;
const FB_VADDR: usize = 0x2800_0000;

#[panic_handler]
fn panic(info: &PanicInfo<'_>) -> ! {
    pd_rt::panic_halt("ui-pd", info)
}

struct Fb {
    ptr: *mut u32,
    w: usize,
    h: usize,
    stride_px: usize,
}

impl Fb {
    #[inline(always)]
    fn put_px(&mut self, x: usize, y: usize, rgb: u32) {
        if x < self.w && y < self.h {
            // SAFETY: GOP device frame mapped RW covering `stride_px * h * 4` bytes at `FB_VADDR`.
            unsafe {
                self.ptr.add(y * self.stride_px + x).write_volatile(rgb);
            }
        }
    }

    fn fill_rect(&mut self, x: usize, y: usize, rw: usize, rh: usize, rgb: u32) {
        let x_end = (x + rw).min(self.w);
        let y_end = (y + rh).min(self.h);
        for py in y..y_end {
            for px in x..x_end {
                self.put_px(px, py, rgb);
            }
        }
    }

    fn stroke_rect(&mut self, x: usize, y: usize, rw: usize, rh: usize, thick: usize, rgb: u32) {
        self.fill_rect(x, y, rw, thick, rgb);
        self.fill_rect(x, y + rh.saturating_sub(thick), rw, thick, rgb);
        self.fill_rect(x, y, thick, rh, rgb);
        self.fill_rect(x + rw.saturating_sub(thick), y, thick, rh, rgb);
    }

    fn draw_char(&mut self, x: usize, y: usize, ch: u8, scale: usize, fg: u32, bg: u32) {
        let bits = font::glyph(ch);
        for row in 0..8usize {
            let line = bits[row];
            for col in 0..8usize {
                let on = (line & (0x80 >> col)) != 0;
                let color = if on { fg } else { bg };
                self.fill_rect(x + col * scale, y + row * scale, scale, scale, color);
            }
        }
    }

    fn draw_str(&mut self, x: usize, y: usize, s: &str, scale: usize, fg: u32, bg: u32) {
        let mut cx = x;
        for &b in s.as_bytes() {
            if cx + 8 * scale > self.w {
                break;
            }
            self.draw_char(cx, y, b, scale, fg, bg);
            cx += 8 * scale;
        }
    }
}

struct LineFmt<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> LineFmt<N> {
    const fn new() -> Self {
        Self {
            buf: [0; N],
            len: 0,
        }
    }
    fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }
}

impl<const N: usize> Write for LineFmt<N> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        for &b in s.as_bytes() {
            if self.len < N {
                self.buf[self.len] = b;
                self.len += 1;
            }
        }
        Ok(())
    }
}

/// Set 1 PS/2 make scancode -> ASCII char (US QWERTY).
fn decode_scancode_set1(sc: u8, shift: bool) -> Option<u8> {
    let ch = match sc {
        0x02 => if shift { b'!' } else { b'1' },
        0x03 => if shift { b'@' } else { b'2' },
        0x04 => if shift { b'#' } else { b'3' },
        0x05 => if shift { b'$' } else { b'4' },
        0x06 => if shift { b'%' } else { b'5' },
        0x08 => if shift { b'&' } else { b'7' },
        0x09 => if shift { b'*' } else { b'8' },
        0x0A => if shift { b'(' } else { b'9' },
        0x0B => if shift { b')' } else { b'0' },
        0x0C => if shift { b'_' } else { b'-' },
        0x0D => if shift { b'+' } else { b'=' },
        0x10 => if shift { b'Q' } else { b'q' },
        0x11 => if shift { b'W' } else { b'w' },
        0x12 => if shift { b'E' } else { b'e' },
        0x13 => if shift { b'R' } else { b'r' },
        0x14 => if shift { b'T' } else { b't' },
        0x15 => if shift { b'Y' } else { b'y' },
        0x16 => if shift { b'U' } else { b'u' },
        0x17 => if shift { b'I' } else { b'i' },
        0x18 => if shift { b'O' } else { b'o' },
        0x19 => if shift { b'P' } else { b'p' },
        0x1E => if shift { b'A' } else { b'a' },
        0x1F => if shift { b'S' } else { b's' },
        0x20 => if shift { b'D' } else { b'd' },
        0x21 => if shift { b'F' } else { b'f' },
        0x22 => if shift { b'G' } else { b'g' },
        0x23 => if shift { b'H' } else { b'h' },
        0x24 => if shift { b'J' } else { b'j' },
        0x25 => if shift { b'K' } else { b'k' },
        0x26 => if shift { b'L' } else { b'l' },
        0x2C => if shift { b'Z' } else { b'z' },
        0x2D => if shift { b'X' } else { b'x' },
        0x2E => if shift { b'C' } else { b'c' },
        0x2F => if shift { b'V' } else { b'v' },
        0x30 => if shift { b'B' } else { b'b' },
        0x31 => if shift { b'N' } else { b'n' },
        0x32 => if shift { b'M' } else { b'm' },
        0x34 => if shift { b'>' } else { b'.' },
        0x35 => if shift { b'?' } else { b'/' },
        0x39 => b' ',
        _ => return None,
    };
    Some(ch)
}

fn draw_prompt_box(
    fb: &mut Fb,
    input_len: usize,
    last_sc: u8,
    last_ch: u8,
    submitted: bool,
) {
    let bx = 110usize;
    let by = 430usize;
    let bw = 1060usize;
    let bh = 250usize;

    let card_bg = 0x001E293Bu32;
    let field_bg = 0x000F172Au32;
    let border = if submitted { 0x0022C55Eu32 } else { 0x0038BDF8u32 };

    fb.fill_rect(bx, by, bw, bh, card_bg);
    fb.stroke_rect(bx, by, bw, bh, 3, border);

    fb.draw_str(
        bx + 32,
        by + 28,
        "KashOS Passphrase / Session Login Prompt",
        2,
        0x00F8FAFC,
        card_bg,
    );
    fb.draw_str(
        bx + 32,
        by + 68,
        "Type passphrase via hardware PS/2 keyboard (Enter to submit):",
        2,
        0x0094A3B8,
        card_bg,
    );

    // Input field
    fb.fill_rect(bx + 32, by + 112, bw - 64, 48, field_bg);
    fb.stroke_rect(bx + 32, by + 112, bw - 64, 48, 2, 0x0064748B);

    let stars_max = input_len.min(36);
    let mut mask = [b'*'; 36];
    let mask_str = core::str::from_utf8(&mask[..stars_max]).unwrap_or("");
    fb.draw_str(bx + 48, by + 128, mask_str, 2, 0x0038BDF8, field_bg);
    // Solid block cursor right after stars
    let cur_x = bx + 48 + stars_max * 16;
    fb.fill_rect(cur_x, by + 124, 12, 22, if submitted { 0x0022C55E } else { 0x00F8FAFC });
    let _ = &mut mask;

    // Status line
    let mut line = LineFmt::<80>::new();
    if submitted {
        let _ = write!(
            line,
            "SUBMITTED: {} chars (last=0x{:02x}) [INPUT LOCKED -> OK]",
            input_len, last_sc
        );
        fb.fill_rect(bx + 32, by + 184, bw - 64, 40, 0x0014532D);
        fb.draw_str(bx + 44, by + 196, line.as_str(), 2, 0x0086EFAC, 0x0014532D);
    } else {
        let show_ch = if last_ch >= 0x20 && last_ch < 0x7F {
            last_ch as char
        } else {
            '-'
        };
        let _ = write!(
            line,
            "Live PS/2 buffer: {} chars | last scancode=0x{:02x} ('{}')",
            input_len, last_sc, show_ch
        );
        fb.draw_str(bx + 32, by + 192, line.as_str(), 2, 0x00E2E8F0, card_bg);
    }
}

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start(width: usize, height: usize, stride_px: usize) -> ! {
    let mut fb = Fb {
        ptr: FB_VADDR as *mut u32,
        w: if width > 0 { width } else { 1280 },
        h: if height > 0 { height } else { 800 },
        stride_px: if stride_px > 0 { stride_px } else { 1280 },
    };

    // Draw background & top header bar
    fb.fill_rect(0, 0, fb.w, fb.h, 0x000F172A);
    fb.fill_rect(0, 0, fb.w, 64, 0x001E293B);
    fb.fill_rect(0, 62, fb.w, 3, 0x0038BDF8);
    fb.draw_str(
        32,
        22,
        "KashOS v0.3 - Isolated Display Compositor PD (ui-pd)",
        2,
        0x00F8FAFC,
        0x001E293B,
    );

    // Text console panel
    fb.fill_rect(110, 96, 1060, 296, 0x00111827);
    fb.stroke_rect(110, 96, 1060, 296, 2, 0x00334155);
    fb.draw_str(142, 118, "[console] seL4 Microkernel + Ring-3 Protection Domains Active", 2, 0x0038BDF8, 0x00111827);
    let mut info_line = LineFmt::<80>::new();
    let _ = write!(info_line, "[gop] fb=0x{:08x} ({}x{} stride={})", FB_VADDR, fb.w, fb.h, fb.stride_px);
    fb.draw_str(142, 154, info_line.as_str(), 2, 0x00E2E8F0, 0x00111827);
    fb.draw_str(142, 190, "[caps] ui-pd holds ONLY: FB device frames + EP_INPUT(Recv)", 2, 0x0086EFAC, 0x00111827);
    fb.draw_str(142, 226, "[caps] input-pd holds ONLY: PS/2 0x60..=0x64 + EP_INPUT(Send)", 2, 0x0086EFAC, 0x00111827);
    fb.draw_str(142, 262, "[policy] policy-pd / refmon-pd / kashfs-pd isolated via seL4 IPC", 2, 0x00CBD5E1, 0x00111827);
    fb.draw_str(142, 298, "[net] e1000 WireGuard Noise_IKpsk2 + hardware killswitch", 2, 0x00CBD5E1, 0x00111827);
    fb.draw_str(142, 342, "Status: Awaiting live PS/2 keystrokes...", 2, 0x00FACC15, 0x00111827);

    draw_prompt_box(&mut fb, 0, 0, 0, false);

    println!(
        "[ui-pd] GOP console + passphrase prompt drawn ({}x{} stride={}); waiting for live PS/2 input",
        fb.w, fb.h, fb.stride_px
    );

    // Notify rootserver that initial GOP framebuffer screen is rendered
    // SAFETY: Slot 2 holds Send cap for `EP_UI_READY`.
    unsafe {
        sel4_send(EP_UI_READY, message_info_new(1, 0, 0, 1), 1, 0, 0, 0);
    }

    let mut shift_down = false;
    let mut input_len = 0usize;
    let mut submitted = false;

    loop {
        // SAFETY: Slot 1 holds Receive cap for `EP_INPUT`.
        let (_badge, _info, sc_raw, _, _, _) = unsafe { sel4_recv(EP_INPUT) };
        let sc = (sc_raw & 0xFF) as u8;

        if sc == 0x2A || sc == 0x36 {
            shift_down = true;
            continue;
        }
        if sc == 0xAA || sc == 0xB6 {
            shift_down = false;
            continue;
        }
        if (sc & 0x80) != 0 || sc == 0xE0 || sc == 0xE1 {
            // Break code or extended prefix
            continue;
        }

        if sc == 0x0E {
            // Backspace
            if input_len > 0 && !submitted {
                input_len -= 1;
            }
            draw_prompt_box(&mut fb, input_len, sc, b'<', submitted);
            println!("[ui-pd] key scancode=0x{:02x} backspace len={}", sc, input_len);
        } else if sc == 0x1C {
            // Enter
            submitted = true;
            draw_prompt_box(&mut fb, input_len, sc, b'\n', true);
            println!("[ui-pd] key scancode=0x1c SUBMIT len={}", input_len);
        } else if let Some(ch) = decode_scancode_set1(sc, shift_down) {
            if !submitted && input_len < 64 {
                input_len += 1;
            }
            draw_prompt_box(&mut fb, input_len, sc, ch, submitted);
            println!("[ui-pd] key scancode=0x{:02x} char='{}' len={}", sc, ch as char, input_len);
        }
    }
}
