#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use apps_pd::{hit_rect, init_heap, kfs_get_zone, kfs_put_own_zone, send_clip_copy, send_clip_paste_req, AppSurface};
use kash_app_abi::{INPUT_KIND_DOWN, INPUT_KIND_KEY, INPUT_KIND_PASTE};

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start(badge: usize) -> ! {
    init_heap();
    let mut surf = AppSurface::new(badge as u32, 640, 420);
    let mut text = String::new();
    let mut status = String::from("Isolated Notes Cell (KashFS zone=notes only)");

    let mut init_buf = [0u8; 56];
    if let Ok(n) = kfs_get_zone(0, 0, &mut init_buf) {
        if let Ok(s) = core::str::from_utf8(&init_buf[..n]) {
            text.push_str(s);
        }
    }

    let draw = |s: &mut AppSurface, body: &str, st: &str| {
        s.clear(0x1C1917);
        s.fill_rect(0, 0, s.w as i32, 38, 0x292524);
        s.draw_text(14, 14, "Notes (.kapp isolated zone=notes)", 0xFDE047, 1);

        let btns = [
            (14, 50, 90, 28, 0x2563EB, "Save"),
            (114, 50, 90, 28, 0x059669, "Load"),
            (214, 50, 90, 28, 0x7C3AED, "Copy"),
            (314, 50, 90, 28, 0xD97706, "Paste"),
        ];
        for (x, y, w, h, col, lbl) in btns {
            s.fill_rrect(x, y, w, h, 6, col);
            s.draw_text(x + 22, y + 9, lbl, 0xFFFFFF, 1);
        }

        s.fill_rrect(14, 92, s.w as i32 - 28, 280, 8, 0x292524);
        s.draw_text(26, 112, &format!("{}_", body), 0xFAFAF9, 1);
        s.draw_text(14, 390, st, 0xA8A29E, 1);
        s.flush();
    };

    draw(&mut surf, &text, &status);

    loop {
        let mut dirty = false;
        while let Some(ev) = surf.poll_input() {
            dirty = true;
            if ev.kind == INPUT_KIND_PASTE {
                let mut tmp = [0u8; 240];
                let n = surf.read_clip_inbox(&mut tmp);
                if let Ok(s) = core::str::from_utf8(&tmp[..n]) {
                    for ch in s.chars() {
                        if text.len() < 54 {
                            text.push(ch);
                        }
                    }
                    status = format!("Pasted {} B from ui-pd scoped clipboard", n);
                }
            } else if ev.kind == INPUT_KIND_DOWN {
                let (mx, my) = (ev.x_or_ch, ev.y_or_dy);
                if hit_rect(mx, my, 14, 50, 90, 28) {
                    match kfs_put_own_zone(0, 0, text.as_bytes()) {
                        Ok(()) => status = format!("Saved {} B to zone=notes", text.len()),
                        Err(e) => status = format!("Save refused err={}", e),
                    }
                } else if hit_rect(mx, my, 114, 50, 90, 28) {
                    let mut buf = [0u8; 56];
                    match kfs_get_zone(0, 0, &mut buf) {
                        Ok(n) => {
                            text.clear();
                            if let Ok(s) = core::str::from_utf8(&buf[..n]) {
                                text.push_str(s);
                            }
                            status = format!("Loaded {} B from zone=notes", n);
                        }
                        Err(e) => status = format!("Load err={}", e),
                    }
                } else if hit_rect(mx, my, 214, 50, 90, 28) {
                    send_clip_copy(text.as_bytes());
                    status = String::from("Copied to ui-pd RAM clipboard");
                } else if hit_rect(mx, my, 314, 50, 90, 28) {
                    send_clip_paste_req();
                    status = String::from("Requested scoped paste from ui-pd");
                }
            } else if ev.kind == INPUT_KIND_KEY {
                if ev.key_code == 0x08 {
                    text.pop();
                } else if let Some(ch) = char::from_u32(ev.x_or_ch as u32) {
                    if !ch.is_control() && text.len() < 54 {
                        text.push(ch);
                    }
                }
            }
        }
        if dirty {
            draw(&mut surf, &text, &status);
        }
        AppSurface::idle_pause();
    }
}
