#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use apps_pd::{hit_rect, init_heap, request_permission, test_gateway_ping, AppSurface};
use kash_app_abi::{AppPermTag, INPUT_KIND_DOWN, INPUT_KIND_KEY};

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start(badge: usize) -> ! {
    init_heap();
    let mut surf = AppSurface::new(badge as u32, 640, 420);
    let mut url = String::from("https://example.org");
    let mut status = String::from("Offline: Default-DENY (click Request Net or Fetch)");

    let draw = |s: &mut AppSurface, u: &str, st: &str| {
        s.clear(0x0F172A);
        s.fill_rect(0, 0, s.w as i32, 42, 0x1E293B);
        s.fill_rrect(12, 8, 360, 26, 6, 0x0B0F17);
        s.draw_text(20, 16, u, 0xE2E8F0, 1);
        s.fill_rrect(384, 8, 90, 26, 6, 0x2563EB);
        s.draw_text(404, 16, "Fetch", 0xFFFFFF, 1);
        s.fill_rrect(484, 8, 140, 26, 6, 0xD97706);
        s.draw_text(496, 16, "Request Net", 0xFFFFFF, 1);

        s.fill_rrect(16, 60, s.w as i32 - 32, 320, 8, 0x1E2538);
        s.draw_text(30, 84, "KashOS Sandboxed Web Viewer (zero ambient network)", 0x38BDF8, 1);
        s.draw_text(30, 114, st, 0xF8FAFC, 1);
        s.draw_text(30, 148, "Browser holds 0 FS / USB / Camera capabilities.", 0x94A3B8, 1);
        s.flush();
    };

    draw(&mut surf, &url, &status);

    loop {
        let mut dirty = false;
        while let Some(ev) = surf.poll_input() {
            dirty = true;
            if ev.kind == INPUT_KIND_DOWN {
                let (mx, my) = (ev.x_or_ch, ev.y_or_dy);
                if hit_rect(mx, my, 384, 8, 90, 26) {
                    match test_gateway_ping() {
                        Ok(()) => status = format!("Gateway IPC OK for {}", url),
                        Err(e) => status = format!("DENIED: gateway cap absent/revoked (seL4 err={})", e),
                    }
                } else if hit_rect(mx, my, 484, 8, 140, 26) {
                    request_permission(AppPermTag::NetHost);
                    status = String::from("Requested net:host prompt in trusted UI");
                }
            } else if ev.kind == INPUT_KIND_KEY {
                if ev.key_code == 0x08 {
                    url.pop();
                } else if ev.key_code == 0x0D {
                    match test_gateway_ping() {
                        Ok(()) => status = format!("Gateway IPC OK for {}", url),
                        Err(e) => status = format!("DENIED: gateway cap absent/revoked (seL4 err={})", e),
                    }
                } else if let Some(ch) = char::from_u32(ev.x_or_ch as u32) {
                    if !ch.is_control() && url.len() < 48 {
                        url.push(ch);
                    }
                }
            }
        }
        if dirty {
            draw(&mut surf, &url, &status);
        }
        AppSurface::idle_pause();
    }
}
