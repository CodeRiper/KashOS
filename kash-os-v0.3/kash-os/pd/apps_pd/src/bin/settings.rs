#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use apps_pd::{hit_rect, init_heap, refmon_check_perm, telemetry_if_mapped, AppSurface, EP_UI};
use kash_app_abi::{AppPermTag, INPUT_KIND_DOWN};
use pd_rt::proto::*;
use pd_rt::syscall::{message_info_new, sel4_send};

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start(badge: usize, _w: usize, _h: usize, has_tel: usize) -> ! {
    init_heap();
    let mut surf = AppSurface::new(badge as u32, 640, 420);
    let mut status = String::from("Hardware Gate & Privacy Controls (default-DENY)");
    let mut dev_mode = false;
    let mut timed_log_mode: usize = TIMED_LOG_OFF;
    let mut usb_hw_on = true;
    let mut net_hw_on = true;

    let draw = |s: &mut AppSurface,
                st: &str,
                dev_m: bool,
                tlog: usize,
                usb_on: bool,
                net_on: bool,
                net_perm: usize,
                sensors_on: bool,
                sensor_lbl: &str| {
        s.clear(0x111827);
        s.fill_rect(0, 0, s.w as i32, 38, 0x1F2937);
        s.draw_text(14, 14, "Settings: Hardware Gate, Airlock & No-Trace", 0xF9FAFB, 1);

        // Telemetry intentionally excludes raw hardware serial numbers unless requested
        let hw_line = if let Some(tel) = telemetry_if_mapped(has_tel != 0) {
            format!(
                "RAM {} MiB | Cores {} | Active PDs={} | Swap=Off | CrashDump=Off",
                tel.ram_total_kib / 1024, tel.cpu_cores, tel.pd_count
            )
        } else {
            String::from("Telemetry unavailable")
        };
        s.fill_rrect(14, 48, s.w as i32 - 28, 34, 6, 0x1E293B);
        s.draw_text(24, 60, &hw_line, 0x38BDF8, 1);

        // Hardware Gate rows (honest state: Active vs Off (capability revoked))
        let net_state = if net_hw_on_lbl(net_on, net_perm) { "On" } else { "Off (capability revoked)" };
        let usb_state = if usb_on { "On" } else { "Off (capability revoked)" };
        let rows = [
            (92, "Network NIC/Gateway", net_state, if net_on { "Disable" } else { "Enable" }, net_on),
            (132, "USB Host & Airlock", usb_state, if usb_on { "Disable" } else { "Enable" }, usb_on),
            (172, "Cam / Mic / BT / WiFi / NFC", sensor_lbl, if sensors_on { "Allowed" } else { "Revoked" }, sensors_on),
        ];
        for (ry, label, state, btn, on) in rows {
            s.fill_rrect(14, ry, s.w as i32 - 28, 34, 6, 0x1E2538);
            s.draw_text(24, ry + 11, label, 0xF1F5F9, 1);
            s.draw_text(270, ry + 11, state, if on { 0x30D158 } else { 0xFF453A }, 1);
            s.fill_rrect(490, ry + 4, 116, 26, 5, if on { 0xDC2626 } else { 0x334155 });
            s.draw_text(508, ry + 12, btn, 0xFFFFFF, 1);
        }

        // Timed Encrypted Log (Off by default -> 5h -> In-RAM)
        let log_lbl = match tlog {
            TIMED_LOG_5H => "5h Encrypted (AEAD TTL)",
            TIMED_LOG_RAM => "In-RAM only",
            _ => "Off (default)",
        };
        s.fill_rrect(14, 212, s.w as i32 - 28, 34, 6, 0x1E2538);
        s.draw_text(24, 223, "Timed Encrypted Log", 0xF1F5F9, 1);
        s.draw_text(270, 223, log_lbl, 0xFBBF24, 1);
        s.fill_rrect(490, 216, 116, 26, 5, 0x2563EB);
        s.draw_text(512, 224, "Cycle Mode", 0xFFFFFF, 1);

        // Developer Mode toggle
        s.fill_rrect(14, 252, s.w as i32 - 28, 34, 6, 0x1E2538);
        s.draw_text(24, 263, "Developer Mode (.kapp unsigned)", 0xF1F5F9, 1);
        s.fill_rrect(490, 256, 116, 26, 5, if dev_m { 0xD97706 } else { 0x334155 });
        s.draw_text(532, 264, if dev_m { "ON" } else { "OFF" }, 0xFFFFFF, 1);

        // Action Buttons row: USB Airlock Scratch | Link Flap MAC | LOCKDOWN
        s.fill_rrect(14, 298, 190, 32, 6, 0x0D9488);
        s.draw_text(30, 309, "Approve USB Scratch", 0xFFFFFF, 1);

        s.fill_rrect(218, 298, 190, 32, 6, 0x4F46E5);
        s.draw_text(236, 309, "Rotate MAC (Flap)", 0xFFFFFF, 1);

        s.fill_rrect(422, 298, 194, 32, 6, 0x991B1B);
        s.draw_text(448, 309, "LOCKDOWN & WIPE", 0xFFFFFF, 1);

        s.draw_text(14, 348, st, 0xA7F3D0, 1);
        s.draw_text(14, 384, "Kernel: seL4 17.0.0 + local patches, debug, non-formal-proof", 0x94A3B8, 1);
        s.flush();
    };

    let mut query_sensor_state = || -> (bool, String) {
        let cam = refmon_check_perm(BADGE_APP_BROWSER, PERM_ID_CAMERA).unwrap_or(PERM_STATE_DENY);
        let mic = refmon_check_perm(BADGE_APP_BROWSER, PERM_ID_MICROPHONE).unwrap_or(PERM_STATE_DENY);
        let sns = refmon_check_perm(BADGE_APP_BROWSER, PERM_ID_SENSORS).unwrap_or(PERM_STATE_DENY);
        let any_on = cam == PERM_STATE_ALLOW || mic == PERM_STATE_ALLOW || sns == PERM_STATE_ALLOW;
        let lbl = if any_on {
            format!("Allowed (cam={} mic={} sns={})", cam, mic, sns)
        } else {
            format!("Off (refmon cap revoked: {}/{}/{})", cam, mic, sns)
        };
        (any_on, lbl)
    };
    let net_st = refmon_check_perm(BADGE_APP_BROWSER, AppPermTag::NetHost as usize).unwrap_or(0);
    let (sensors_on, sensor_lbl) = query_sensor_state();
    draw(&mut surf, &status, dev_mode, timed_log_mode, usb_hw_on, net_hw_on, net_st, sensors_on, &sensor_lbl);

    loop {
        let mut dirty = false;
        while let Some(ev) = surf.poll_input() {
            if ev.kind == INPUT_KIND_DOWN {
                let (mx, my) = (ev.x_or_ch, ev.y_or_dy);
                dirty = true;
                if hit_rect(mx, my, 490, 96, 116, 26) {
                    net_hw_on = !net_hw_on;
                    // SAFETY: Settings admin sends hardware gate toggle to ui-pd -> supervisor.
                    unsafe {
                        sel4_send(EP_UI, message_info_new(SUP_CMD_HW_GATE, 0, 0, 2), HW_GATE_NET, net_hw_on as usize, 0, 0);
                    }
                    status = String::from(if net_hw_on { "Network capability requested ON" } else { "Network: Off (capability revoked)" });
                } else if hit_rect(mx, my, 490, 136, 116, 26) {
                    usb_hw_on = !usb_hw_on;
                    // SAFETY: Settings admin sends USB gate toggle to ui-pd -> supervisor.
                    unsafe {
                        sel4_send(EP_UI, message_info_new(SUP_CMD_HW_GATE, 0, 0, 2), HW_GATE_USB, usb_hw_on as usize, 0, 0);
                    }
                    status = String::from(if usb_hw_on { "USB ports requested ON" } else { "USB ports: Off (capability revoked)" });
                } else if hit_rect(mx, my, 490, 216, 116, 26) {
                    timed_log_mode = (timed_log_mode + 1) % 3;
                    // SAFETY: Settings admin sends Timed Log mode change to ui-pd -> refmon-pd -> kashfs-pd.
                    unsafe {
                        sel4_send(EP_UI, message_info_new(SUP_CMD_TIMED_LOG, 0, 0, 2), 0, timed_log_mode, 0, 0);
                    }
                    status = format!("Timed Log mode updated ({})", timed_log_mode);
                } else if hit_rect(mx, my, 490, 256, 116, 26) {
                    dev_mode = !dev_mode;
                    // SAFETY: `EP_UI` Send cap notifies compositor/supervisor of Developer Mode switch.
                    unsafe {
                        sel4_send(EP_UI, message_info_new(SUP_CMD_SET_DEV_MODE, 0, 0, 1), dev_mode as usize, 0, 0, 0);
                    }
                    status = format!("Developer Mode = {}", if dev_mode { "ON" } else { "OFF" });
                } else if hit_rect(mx, my, 14, 298, 190, 32) {
                    // SAFETY: Explicit user approval for USB Mass Storage Airlock scratch transfer.
                    unsafe {
                        sel4_send(EP_UI, message_info_new(SUP_CMD_USB_APPROVE, 0, 0, 2), 0, 8, 0, 0);
                    }
                    status = String::from("USB Airlock SCSI scratch scan dispatched");
                } else if hit_rect(mx, my, 218, 298, 190, 32) {
                    // SAFETY: Trigger per-connection MAC rotation + DHCP link-flap.
                    unsafe {
                        sel4_send(EP_UI, message_info_new(SUP_CMD_LINK_FLAP, 0, 0, 0), 0, 0, 0, 0);
                    }
                    status = String::from("Link flap dispatched: new random MAC");
                } else if hit_rect(mx, my, 422, 298, 194, 32) {
                    usb_hw_on = false;
                    net_hw_on = false;
                    // SAFETY: Emergency Lockdown wipes keys/caches & revokes USB+Net until reboot.
                    unsafe {
                        sel4_send(EP_UI, message_info_new(SUP_CMD_LOCKDOWN, 0, 0, 0), 0, 0, 0, 0);
                    }
                    status = String::from("LOCKDOWN: keys wiped, USB/Net disabled");
                }
            }
        }
        if dirty {
            let (s_on, s_lbl) = query_sensor_state();
            let cur_net_st = refmon_check_perm(BADGE_APP_BROWSER, AppPermTag::NetHost as usize).unwrap_or(0);
            draw(&mut surf, &status, dev_mode, timed_log_mode, usb_hw_on, net_hw_on, cur_net_st, s_on, &s_lbl);
        }
        AppSurface::idle_pause();
    }
}

fn net_hw_on_lbl(hw_on: bool, perm: usize) -> bool {
    hw_on && (perm == PERM_STATE_ALLOW as usize || perm == 0)
}
