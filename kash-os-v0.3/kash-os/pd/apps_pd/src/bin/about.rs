#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use apps_pd::{init_heap, telemetry_if_mapped, AppSurface};

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start(badge: usize, _w: usize, _h: usize, has_tel: usize) -> ! {
    init_heap();
    let mut surf = AppSurface::new(badge as u32, 520, 340);

    surf.clear(0x111827);
    surf.fill_rect(0, 0, surf.w as i32, 42, 0x1F2937);
    surf.draw_text(18, 15, "About KashOS v0.3", 0xFFFFFF, 1);
    surf.fill_rrect(18, 56, surf.w as i32 - 36, 250, 10, 0x1E2538);

    surf.draw_text(32, 74, "Microkernel: seL4 17.0.0 + local patches (debug, non-formal-proof)", 0xFBBF24, 1);
    if let Some(tel) = telemetry_if_mapped(has_tel != 0) {
        let cl = tel.cpu_model.iter().position(|&b| b == 0).unwrap_or(tel.cpu_model.len());
        let cpu = core::str::from_utf8(&tel.cpu_model[..cl]).unwrap_or("x86_64");
        let dl = tel.disk_model.iter().position(|&b| b == 0).unwrap_or(tel.disk_model.len());
        let disk = core::str::from_utf8(&tel.disk_model[..dl]).unwrap_or("none");
        surf.draw_text(32, 104, &format!("CPU: {} ({} cores)", cpu, tel.cpu_cores), 0xE2E8F0, 1);
        surf.draw_text(32, 130, &format!("Memory: {} MiB RAM ({} KiB free)", tel.ram_total_kib / 1024, tel.ram_free_kib), 0xE2E8F0, 1);
        surf.draw_text(32, 156, &format!("Disk: {} | KashFS={} MiB", disk, (tel.kashfs_part_sectors * 512) / (1024 * 1024)), 0xE2E8F0, 1);
        surf.draw_text(32, 182, &format!("Display: {}x{} {}bpp | Active PDs={}", tel.fb_w, tel.fb_h, tel.fb_bpp, tel.pd_count), 0x38BDF8, 1);
        surf.draw_text(32, 208, &format!("HwFlags: 0x{:x} | Test Score: {}/{}", tel.hw_flags, tel.selftest_passed, tel.selftest_total), 0x30D158, 1);
    } else {
        surf.draw_text(32, 104, "Telemetry frame unavailable", 0xFF453A, 1);
    }
    surf.draw_text(32, 248, "Sandbox: Isolated signed .kapp Protection Domain", 0x94A3B8, 1);
    surf.flush();

    loop {
        while surf.poll_input().is_some() {}
        AppSurface::idle_pause();
    }
}
