#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use apps_pd::{hit_rect, init_heap, kfs_get_zone, kfs_list_own_zone, kfs_put_own_zone, request_share_sheet, AppSurface};
use kash_app_abi::{INPUT_KIND_DOWN, MAX_SURF_W};

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start(badge: usize) -> ! {
    init_heap();
    let mut surf = AppSurface::new(badge as u32, 640, 420);
    let mut status = String::from("Zone: /personal (encrypted AES-CTR + XChaCha20)");
    let mut count = kfs_list_own_zone().unwrap_or(0);
    let mut preview = String::from("Click Refresh, Write, Read, or Share Sheet");

    let draw = |s: &mut AppSurface, cnt: usize, st: &str, prev: &str| {
        s.clear(0x131722);
        s.fill_rect(0, 0, s.w as i32, 38, 0x1E293B);
        s.draw_text(14, 14, "KashFS Encrypted Files", 0xF8FAFC, 1);
        s.fill_rrect(14, 52, (s.w as i32 - 28).min(MAX_SURF_W as i32 - 28), 64, 8, 0x1E2538);
        s.draw_text(24, 64, st, 0x38BDF8, 1);
        s.draw_text(24, 86, &format!("Entries in /personal: {}", cnt), 0xE2E8F0, 1);

        // Action buttons
        let btns = [
            (14, 132, 110, 32, 0x2563EB, "Refresh"),
            (134, 132, 130, 32, 0x059669, "Write Note"),
            (274, 132, 120, 32, 0x4F46E5, "Read File"),
            (404, 132, 150, 32, 0xD97706, "Share Sheet"),
        ];
        for (x, y, w, h, col, lbl) in btns {
            s.fill_rrect(x, y, w, h, 6, col);
            s.draw_text(x + 12, y + 11, lbl, 0xFFFFFF, 1);
        }

        s.fill_rrect(14, 182, s.w as i32 - 28, 180, 8, 0x0F172A);
        s.draw_text(24, 200, prev, 0xA7F3D0, 1);
        s.draw_text(24, 386, "Vault: Private Zone isolated (no cross-cell disk access)", 0x94A3B8, 1);
        s.flush();
    };

    draw(&mut surf, count, &status, &preview);

    loop {
        let mut dirty = false;
        while let Some(ev) = surf.poll_input() {
            if ev.kind == INPUT_KIND_DOWN {
                let (mx, my) = (ev.x_or_ch, ev.y_or_dy);
                dirty = true;
                if hit_rect(mx, my, 14, 132, 110, 32) {
                    count = kfs_list_own_zone().unwrap_or(0);
                    status = format!("Listed /personal ({} entries)", count);
                } else if hit_rect(mx, my, 134, 132, 130, 32) {
                    match kfs_put_own_zone(1, 0, b"KashOS Files cell write verified") {
                        Ok(()) => {
                            count = kfs_list_own_zone().unwrap_or(count);
                            status = String::from("Encrypted write OK (/personal/m12_proof.txt)");
                        }
                        Err(e) => status = format!("Write error: {}", e),
                    }
                } else if hit_rect(mx, my, 274, 132, 120, 32) {
                    let mut buf = [0u8; 56];
                    match kfs_get_zone(1, 0, &mut buf) {
                        Ok(n) => {
                            let s = core::str::from_utf8(&buf[..n]).unwrap_or("<binary>");
                            preview = String::from(s);
                            status = format!("Decrypted read {} B", n);
                        }
                        Err(e) => status = format!("Read error: {}", e),
                    }
                } else if hit_rect(mx, my, 404, 132, 150, 32) {
                    request_share_sheet(1);
                    status = String::from("Requested System Share Picker in ui-pd");
                }
            }
        }
        if dirty {
            draw(&mut surf, count, &status, &preview);
        }
        AppSurface::idle_pause();
    }
}
