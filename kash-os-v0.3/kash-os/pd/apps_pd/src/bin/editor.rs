//! First-party isolated Code Editor `.kapp` (Q13) backed by `#![forbid(unsafe_code)]` `kash-editor`.
#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use apps_pd::{init_heap, AppSurface};

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start(badge: usize, _w: usize, _h: usize, _has_tel: usize) -> ! {
    init_heap();
    let mut surf = AppSurface::new(badge as u32, 600, 380);
    let mut buf = kash_editor::TextBuffer::from_str_bounded("fn main() {}\n").unwrap_or_else(kash_editor::TextBuffer::new);
    let _ = buf.insert_at(0, 12, " // ready");
    let lines = buf.line_count();
    let line0 = buf.viewport(0, 1).first().map(|s| s.as_str()).unwrap_or("");
    let toks = kash_editor::tokenize_line(line0).len();

    surf.clear(0x1C1C1E);
    surf.fill_rect(0, 0, surf.w as i32, 42, 0x2C2C2E);
    surf.draw_text(18, 15, "KashOS Code Editor", 0xF5F5F7, 1);
    surf.fill_rrect(18, 58, surf.w as i32 - 36, 290, 10, 0x242426);
    surf.draw_text(32, 82, "Engine: kash-editor (#![forbid(unsafe_code)], no_std)", 0x30D158, 1);
    surf.draw_text(32, 112, &format!("Limits: {} MiB doc, {} undo steps", kash_editor::MAX_DOC_BYTES / (1024 * 1024), kash_editor::MAX_UNDO_STEPS), 0xA1A1A6, 1);
    surf.draw_text(32, 142, &format!("Buffer lines={} tokens(line 0)={}", lines, toks), 0x0A84FF, 1);
    surf.flush();

    loop {
        while surf.poll_input().is_some() {}
        AppSurface::idle_pause();
    }
}
