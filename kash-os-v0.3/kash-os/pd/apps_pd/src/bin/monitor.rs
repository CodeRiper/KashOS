#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use apps_pd::{init_heap, telemetry_if_mapped, AppSurface};
use kash_app_abi::INPUT_KIND_DOWN;

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start(badge: usize, _w: usize, _h: usize, has_tel: usize) -> ! {
    init_heap();
    let mut surf = AppSurface::new(badge as u32, 640, 420);

    let draw = |s: &mut AppSurface| {
        s.clear(0x0B1220);
        s.fill_rect(0, 0, s.w as i32, 38, 0x162032);
        s.draw_text(14, 14, "Activity Monitor (Live Kernel PD & Untyped Telemetry)", 0x38BDF8, 1);

        if let Some(tel) = telemetry_if_mapped(has_tel != 0) {
            let hdr = format!(
                "RAM: {} MiB total | {} MiB used | {} MiB free | PDs: {}",
                tel.ram_total_kib / 1024,
                tel.ram_used_kib / 1024,
                tel.ram_free_kib / 1024,
                tel.pd_count
            );
            s.fill_rrect(14, 48, s.w as i32 - 28, 30, 6, 0x1E293B);
            s.draw_text(22, 58, &hdr, 0x30D158, 1);

            let cnt = (tel.pd_count as usize).min(tel.pds.len()).min(18);
            for i in 0..cnt {
                let p = &tel.pds[i];
                let nl = p.name.iter().position(|&b| b == 0).unwrap_or(p.name.len());
                let nm = core::str::from_utf8(&p.name[..nl]).unwrap_or("?");
                let row = format!("pid={:<2}  caps={:<4}  {:>6} KiB  {}", p.pid, p.caps, p.mem_kib, nm);
                s.draw_text(18, 92 + (i as i32) * 17, &row, 0xE2E8F0, 1);
            }
        } else {
            s.draw_text(20, 80, "Live telemetry frame not mapped", 0xFF453A, 1);
        }
        s.flush();
    };

    draw(&mut surf);
    let mut last_seq = telemetry_if_mapped(has_tel != 0).map(|t| t.seq).unwrap_or(0);

    loop {
        let mut dirty = false;
        if let Some(tel) = telemetry_if_mapped(has_tel != 0) {
            if tel.seq != last_seq {
                last_seq = tel.seq;
                dirty = true;
            }
        }
        while let Some(ev) = surf.poll_input() {
            if ev.kind == INPUT_KIND_DOWN {
                dirty = true;
            }
        }
        if dirty {
            draw(&mut surf);
        }
        AppSurface::idle_pause();
    }
}
