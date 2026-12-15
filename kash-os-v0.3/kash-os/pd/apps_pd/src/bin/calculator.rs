#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use apps_pd::{hit_rect, init_heap, AppSurface};
use kash_app_abi::{INPUT_KIND_DOWN, INPUT_KIND_KEY};

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start(badge: usize) -> ! {
    init_heap();
    let mut surf = AppSurface::new(badge as u32, 320, 400);
    let mut disp = String::from("0");
    let mut acc: i64 = 0;
    let mut op: u8 = 0;
    let mut reset_next = true;

    let keys = [
        ["7", "8", "9", "/"],
        ["4", "5", "6", "*"],
        ["1", "2", "3", "-"],
        ["C", "0", "=", "+"],
    ];

    let apply = |k: &str, disp: &mut String, acc: &mut i64, op: &mut u8, reset_next: &mut bool| {
        if let Some(b) = k.bytes().next() {
            if b.is_ascii_digit() {
                if *reset_next || disp == "0" {
                    disp.clear();
                    *reset_next = false;
                }
                if disp.len() < 14 {
                    disp.push(b as char);
                }
            } else if b == b'C' {
                *disp = String::from("0");
                *acc = 0;
                *op = 0;
                *reset_next = true;
            } else if b == b'=' {
                let rhs = disp.parse::<i64>().unwrap_or(0);
                let out = match *op {
                    b'+' => acc.saturating_add(rhs),
                    b'-' => acc.saturating_sub(rhs),
                    b'*' => acc.saturating_mul(rhs),
                    b'/' => if rhs != 0 { *acc / rhs } else { 0 },
                    _ => rhs,
                };
                *disp = if *op == b'/' && rhs == 0 { String::from("Div0") } else { format!("{}", out) };
                *acc = out;
                *op = 0;
                *reset_next = true;
            } else if matches!(b, b'+' | b'-' | b'*' | b'/') {
                *acc = disp.parse::<i64>().unwrap_or(0);
                *op = b;
                *reset_next = true;
            }
        }
    };

    let draw = |s: &mut AppSurface, d: &str, keys: &[[&str; 4]; 4]| {
        s.clear(0x1C1C1E);
        s.fill_rect(0, 0, s.w as i32, 30, 0x2C2C2E);
        s.draw_text(12, 10, "Calculator (0 FS / 0 Net)", 0xAEAEB2, 1);
        s.fill_rrect(16, 44, s.w as i32 - 32, 62, 10, 0x0A0A0C);
        s.draw_text(28, 66, d, 0xFFFFFF, 2);
        for (r, row) in keys.iter().enumerate() {
            for (c, &lbl) in row.iter().enumerate() {
                let bx = 18 + (c as i32) * 72;
                let by = 122 + (r as i32) * 64;
                let bg = if c == 3 || lbl == "=" { 0xFF9F0A } else if lbl == "C" { 0x636366 } else { 0x3A3A3C };
                s.fill_rrect(bx, by, 64, 54, 10, bg);
                s.draw_text(bx + 24, by + 20, lbl, 0xFFFFFF, 2);
            }
        }
        s.flush();
    };

    draw(&mut surf, &disp, &keys);

    loop {
        let mut dirty = false;
        while let Some(ev) = surf.poll_input() {
            if ev.kind == INPUT_KIND_DOWN {
                let (mx, my) = (ev.x_or_ch, ev.y_or_dy);
                for (r, row) in keys.iter().enumerate() {
                    for (c, &lbl) in row.iter().enumerate() {
                        let bx = 18 + (c as i32) * 72;
                        let by = 122 + (r as i32) * 64;
                        if hit_rect(mx, my, bx, by, 64, 54) {
                            apply(lbl, &mut disp, &mut acc, &mut op, &mut reset_next);
                            dirty = true;
                        }
                    }
                }
            } else if ev.kind == INPUT_KIND_KEY {
                if ev.key_code == 0x0D {
                    apply("=", &mut disp, &mut acc, &mut op, &mut reset_next);
                    dirty = true;
                } else if let Some(ch) = char::from_u32(ev.x_or_ch as u32) {
                    let mut tmp = [0u8; 4];
                    let s = ch.encode_utf8(&mut tmp);
                    apply(s, &mut disp, &mut acc, &mut op, &mut reset_next);
                    dirty = true;
                }
            }
        }
        if dirty {
            draw(&mut surf, &disp, &keys);
        }
        AppSurface::idle_pause();
    }
}
