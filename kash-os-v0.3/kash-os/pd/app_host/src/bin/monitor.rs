#![no_std]
#![no_main]

use kash_ui_core::apps::tools::ActivityMonitor;

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start(badge: usize, w: usize, h: usize, flags: usize) -> ! {
    app_host::run_app_fn(badge, w, h, flags, ActivityMonitor::new)
}
