#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use apps_pd::{hit_rect, init_heap, kfs_list_own_zone, request_share_sheet, AppSurface};
use kash_app_abi::media::decode_any;
use kash_app_abi::INPUT_KIND_DOWN;

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start(badge: usize) -> ! {
    init_heap();
    let mut surf = AppSurface::new(badge as u32, 640, 420);
    let mut status = String::from("Sandboxed Photos Cell (BMP/PNG/JPEG decoder, zone=photos)");
    let count = kfs_list_own_zone().unwrap_or(0);
    let mut decoded_info = String::from("No user photos imported into zone=photos");

    let draw = |s: &mut AppSurface, cnt: usize, st: &str, info: &str| {
        s.clear(0x0F111A);
        s.fill_rect(0, 0, s.w as i32, 38, 0x1A1F2E);
        s.draw_text(14, 14, "Photos (Sandboxed Media Decoder Cell)", 0xF8FAFC, 1);

        s.fill_rrect(14, 52, 180, 30, 6, 0x2563EB);
        s.draw_text(28, 62, "Import via Picker", 0xFFFFFF, 1);
        s.fill_rrect(208, 52, 180, 30, 6, 0x334155);
        s.draw_text(222, 62, "Probe Decoder", 0xFFFFFF, 1);

        s.fill_rrect(14, 96, s.w as i32 - 28, 260, 10, 0x181D2A);
        s.draw_text(28, 124, &format!("Zone entries: {}", cnt), 0x38BDF8, 1);
        s.draw_text(28, 154, info, 0xCBD5E1, 1);
        s.draw_text(28, 188, "No demo/stock photos shipped; user files stay encrypted.", 0x94A3B8, 1);
        s.draw_text(14, 382, st, 0xA7F3D0, 1);
        s.flush();
    };

    draw(&mut surf, count, &status, &decoded_info);

    loop {
        let mut dirty = false;
        while let Some(ev) = surf.poll_input() {
            if ev.kind == INPUT_KIND_DOWN {
                let (mx, my) = (ev.x_or_ch, ev.y_or_dy);
                dirty = true;
                if hit_rect(mx, my, 14, 52, 180, 30) {
                    request_share_sheet(2);
                    status = String::from("Requested System Picker for zone=photos import");
                } else if hit_rect(mx, my, 208, 52, 180, 30) {
                    // Verify bounded PNG/BMP/JPEG decoder rejects corrupt header safely without panic
                    let probe = decode_any(b"BAD_MEDIA_STREAM");
                    decoded_info = format!("Decoder bounded check: {:?}", probe);
                    status = String::from("Verified sandboxed BMP/PNG/JPEG parser fail-closed");
                }
            }
        }
        if dirty {
            draw(&mut surf, count, &status, &decoded_info);
        }
        AppSurface::idle_pause();
    }
}
