#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use apps_pd::{init_heap, kfs_list_own_zone, refmon_check_perm, telemetry_if_mapped, AppSurface, EP_UI};
use kash_app_abi::{INPUT_KIND_KEY, INPUT_KIND_PASTE};
use pd_rt::proto::*;
use pd_rt::syscall::{message_info_new, sel4_send};

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start(badge: usize, _w: usize, _h: usize, has_tel: usize) -> ! {
    init_heap();
    #[cfg(feature = "selftest")]
    pd_rt::println!("[terminal-app] _start badge={} tel={}", badge, has_tel);
    let mut surf = AppSurface::new(badge as u32, 640, 420);
    let mut lines: Vec<(u32, String)> = Vec::new();
    let mut cmd = String::new();
    lines.push((0x38BDF8, String::from("KashShell 0.3 [isolated terminal-app]")));
    lines.push((0x94A3B8, String::from("cmds: help ps mem ls caps id whoami uname clear lock wipe")));

    let draw = |s: &mut AppSurface, lines: &[(u32, String)], cmd: &str| {
        s.clear(0x0B0F17);
        s.fill_rect(0, 0, s.w as i32, 26, 0x111827);
        s.draw_text(10, 9, "terminal-app :: KashOS Cell Sandbox", 0x94A3B8, 1);
        let max_rows = (s.h.saturating_sub(62)) / 14;
        let start = lines.len().saturating_sub(max_rows);
        for (i, (col, line)) in lines[start..].iter().enumerate() {
            s.draw_text(10, 34 + (i as i32) * 14, line, *col, 1);
        }
        let py = (s.h as i32) - 24;
        s.fill_rect(0, py - 4, s.w as i32, 28, 0x111827);
        let prompt = format!("kash> {}_", cmd);
        s.draw_text(10, py + 4, &prompt, 0xE2E8F0, 1);
        s.flush();
    };

    draw(&mut surf, &lines, &cmd);
    #[cfg(feature = "selftest")]
    pd_rt::println!("[terminal-app] initial flush done seq={}", surf.seq);
    let mut last_seq = 0u32;

    loop {
        let mut dirty = false;
        if let Some(tel) = telemetry_if_mapped(has_tel != 0) {
            if tel.seq != last_seq {
                last_seq = tel.seq;
            }
        }
        while let Some(ev) = surf.poll_input() {
            dirty = true;
            if ev.kind == INPUT_KIND_PASTE {
                let mut tmp = [0u8; 240];
                let n = surf.read_clip_inbox(&mut tmp);
                if let Ok(p) = core::str::from_utf8(&tmp[..n]) {
                    cmd.push_str(p);
                }
            } else if ev.kind == INPUT_KIND_KEY {
                let kc = ev.key_code;
                if kc == 0x08 {
                    cmd.pop();
                } else if kc == 0x0D {
                    let c = cmd.trim();
                    #[cfg(feature = "selftest")]
                    pd_rt::println!("[terminal-app] exec cmd={}", c);
                    lines.push((0xFFFFFF, format!("kash> {}", c)));
                    let mut tokens: Vec<&str> = c.split_whitespace().collect();
                    let op = tokens.first().copied().unwrap_or("");
                    match op {
                        "" => {}
                        "help" => {
                            lines.push((0x94A3B8, String::from("help ps mem free ls caps id whoami uname echo for if lscpu user-selftest sudo-check clear lock wipe")));
                        }
                        "clear" => {
                            lines.clear();
                        }
                        "id" => {
                            // SAFETY: `apps_pd::EP_REFMON` holds badged Call cap to `refmon-pd` -> `policy-pd`.
                            let (_b, inf, r0, _, _, _) = unsafe {
                                pd_rt::syscall::sel4_call(
                                    apps_pd::EP_REFMON,
                                    message_info_new(OP_POLICY_SUDO_CHECK as usize, 0, 0, 1),
                                    0,
                                    0,
                                    0,
                                    0,
                                )
                            };
                            let sudo_ok = pd_rt::syscall::message_info_label(inf) == RES_OK as usize && r0 == 1;
                            lines.push((0x30D158, format!("badge={} sudo_active={} policy=refmon", badge, sudo_ok)));
                        }
                        "whoami" => {
                            let st_perm = refmon_check_perm(badge, PERM_ID_STORAGE).unwrap_or(PERM_STATE_DENY);
                            lines.push((0x30D158, format!("session_badge={} storage_perm={}", badge, st_perm)));
                        }
                        "uname" => lines.push((0x30D158, String::from("KashOS 0.3 seL4-17.0.0 x86_64"))),
                        "echo" => {
                            let msg = if c.len() > 5 { &c[5..] } else { "" };
                            lines.push((0xE2E8F0, String::from(msg)));
                        }
                        "caps" => {
                            let st_p = refmon_check_perm(badge, PERM_ID_STORAGE).unwrap_or(PERM_STATE_DENY);
                            let nw_p = refmon_check_perm(badge, PERM_ID_NETWORK).unwrap_or(PERM_STATE_DENY);
                            let gw = telemetry_if_mapped(has_tel != 0).map(|t| t.gw_connected).unwrap_or(0);
                            lines.push((0x38BDF8, format!("badge={} EP_UI EP_REFMON storage_perm={} net_perm={} gw={}", badge, st_p, nw_p, gw)));
                        }
                        "ls" => match kfs_list_own_zone() {
                            Ok(cnt) => lines.push((0x30D158, format!("/personal: {} entries", cnt))),
                            Err(e) => lines.push((0xFF453A, format!("kashfs list err={}", e))),
                        },
                        "user-selftest" => {
                            // SAFETY: `apps_pd::EP_REFMON` holds badged Call cap to `refmon-pd` -> `kashfs-pd`.
                            let (_b, inf, r0, _, _, _) = unsafe {
                                pd_rt::syscall::sel4_call(
                                    apps_pd::EP_REFMON,
                                    message_info_new(OP_KFS_USER_SELFTEST as usize, 0, 0, 1),
                                    badge,
                                    0,
                                    0,
                                    0,
                                )
                            };
                            if pd_rt::syscall::message_info_label(inf) == RES_OK as usize && r0 == 1 {
                                lines.push((0x30D158, String::from("kashfs multi-user AEAD + 3-user isolation: PASS")));
                            } else {
                                lines.push((0xFF453A, format!("kashfs multi-user selftest err={}", r0)));
                            }
                        }
                        "sudo-check" => {
                            // SAFETY: `apps_pd::EP_REFMON` holds badged Call cap to `refmon-pd` -> `policy-pd`.
                            let (_b, inf, r0, _, _, _) = unsafe {
                                pd_rt::syscall::sel4_call(
                                    apps_pd::EP_REFMON,
                                    message_info_new(OP_POLICY_SUDO_CHECK as usize, 0, 0, 1),
                                    0,
                                    0,
                                    0,
                                    0,
                                )
                            };
                            let ok = pd_rt::syscall::message_info_label(inf) == RES_OK as usize && r0 == 1;
                            lines.push((if ok { 0x30D158 } else { 0xFF9F0A }, format!("policy-pd sudo active={}", ok)));
                        }
                        "ps" => {
                            if let Some(tel) = telemetry_if_mapped(has_tel != 0) {
                                let cnt = (tel.pd_count as usize).min(tel.pds.len());
                                lines.push((0x38BDF8, format!("active PDs={}", cnt)));
                                for i in 0..cnt {
                                    let p = &tel.pds[i];
                                    let nl = p.name.iter().position(|&b| b == 0).unwrap_or(p.name.len());
                                    let nm = core::str::from_utf8(&p.name[..nl]).unwrap_or("?");
                                    lines.push((0xCBD5E1, format!("pid={} caps={} {}KiB {}", p.pid, p.caps, p.mem_kib, nm)));
                                }
                            } else {
                                lines.push((0xFF453A, String::from("telemetry unmapped")));
                            }
                        }
                        "mem" | "free" => {
                            if let Some(tel) = telemetry_if_mapped(has_tel != 0) {
                                lines.push((0x30D158, format!("total={}KiB used={}KiB free={}KiB", tel.ram_total_kib, tel.ram_used_kib, tel.ram_free_kib)));
                            }
                        }
                        "lscpu" | "protections" => {
                            if let Some(tel) = telemetry_if_mapped(has_tel != 0) {
                                lines.push((0x30D158, format!("hw_flags=0x{:x} cores={} fb={}x{}", tel.hw_flags, tel.cpu_cores, tel.fb_w, tel.fb_h)));
                            }
                        }
                        "lock" => {
                            // S4: Request screen lock via ui-pd only; never trigger a wipe from Terminal.
                            s.send_cmd(kash_app_abi::APP_CMD_LOCK, 0, "");
                            lines.push((0xFF9F0A, String::from("screen lock requested via ui-pd")));
                        }
                        "wipe" => {
                            lines.push((0xFF453A, String::from("DENIED: crypto-erase wipe is trusted-UI only (Settings -> Panic)")));
                        }
                        _ => lines.push((0xFF453A, format!("unknown: {}", c))),
                    }
                    let _ = tokens.len();
                    cmd.clear();
                } else if let Some(ch) = char::from_u32(ev.x_or_ch as u32) {
                    if !ch.is_control() && cmd.len() < 48 {
                        cmd.push(ch);
                    }
                }
            }
        }
        if dirty {
            draw(&mut surf, &lines, &cmd);
        }
        AppSurface::idle_pause();
    }
}
