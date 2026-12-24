//! First-party isolated Archive Tool `.kapp` (Q13) backed by `#![forbid(unsafe_code)]` `kash-archive`.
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
    // Validate an empty ustar buffer safely at boot to link real kash-archive logic
    let empty_check = kash_archive::parse_tar(&[0u8; 1024]);
    let entries = empty_check.map(|v| v.len()).unwrap_or(0);

    surf.clear(0x1C1C1E);
    surf.fill_rect(0, 0, surf.w as i32, 42, 0x2C2C2E);
    surf.draw_text(18, 15, "KashOS Archive Tool", 0xF5F5F7, 1);
    surf.fill_rrect(18, 58, surf.w as i32 - 36, 270, 10, 0x242426);
    surf.draw_text(32, 82, "Engine: kash-archive (#![forbid(unsafe_code)], no_std)", 0x30D158, 1);
    surf.draw_text(32, 112, "Checks: path traversal, symlinks, duplicates, ZIP bombs", 0xF5F5F7, 1);
    surf.draw_text(32, 142, &format!("Limits: {} entries, {} MiB/entry, {}x max ratio", kash_archive::MAX_ENTRIES, kash_archive::MAX_ENTRY_BYTES / (1024 * 1024), kash_archive::MAX_RATIO), 0xA1A1A6, 1);
    surf.draw_text(32, 172, &format!("ustar probe entries={}", entries), 0x0A84FF, 1);
    surf.flush();

    loop {
        while surf.poll_input().is_some() {}
        AppSurface::idle_pause();
    }
}
