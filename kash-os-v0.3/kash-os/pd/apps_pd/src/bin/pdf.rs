//! First-party isolated PDF Viewer `.kapp` (Q13) backed by `#![forbid(unsafe_code)]` `kash-pdf`.
#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use apps_pd::{init_heap, AppSurface};

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start(badge: usize, _w: usize, _h: usize, _has_tel: usize) -> ! {
    init_heap();
    let mut surf = AppSurface::new(badge as u32, 560, 360);
    // Probe active-content rejection (/JavaScript blocked by default)
    let js_blocked = kash_pdf::inspect_and_extract(b"%PDF-1.7\n/JavaScript (x)\n%%EOF\n").is_err();

    surf.clear(0x1C1C1E);
    surf.fill_rect(0, 0, surf.w as i32, 42, 0x2C2C2E);
    surf.draw_text(18, 15, "KashOS PDF Viewer", 0xF5F5F7, 1);
    surf.fill_rrect(18, 58, surf.w as i32 - 36, 270, 10, 0x242426);
    surf.draw_text(32, 82, "Engine: kash-pdf (#![forbid(unsafe_code)], no_std)", 0x30D158, 1);
    surf.draw_text(32, 112, "Policy: /JavaScript /JS /Launch /OpenAction blocked", 0xF5F5F7, 1);
    surf.draw_text(32, 142, &format!("Limits: {} MiB, {} objects", kash_pdf::MAX_PDF_BYTES / (1024 * 1024), kash_pdf::MAX_PDF_OBJECTS), 0xA1A1A6, 1);
    surf.draw_text(32, 172, &format!("Active-content block probe: {}", js_blocked), 0x0A84FF, 1);
    surf.flush();

    loop {
        while surf.poll_input().is_some() {}
        AppSurface::idle_pause();
    }
}
