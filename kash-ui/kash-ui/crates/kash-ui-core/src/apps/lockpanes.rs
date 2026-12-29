//! Settings panes: Lock Screen (passphrase + duress), Users & Groups, Notifications, About.
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use crate::anim::*;
use crate::apps::settings::Settings;
use crate::color::*;
use crate::geom::*;
use crate::icons::*;
use crate::registry::*;
use crate::text::*;
use crate::ui::*;

fn field_row(cx: &mut Ctx, g: &mut Group, id: &str, label: &str, st: &mut FieldState, ph: &str) {
    let r = cx.group_row(g);
    let lc = cx.th.label();
    cx.text(r.x + 14.0, r.cy() + 4.7, label, 13.5, Weight::Regular, lc);
    cx.text_field(id, Rect::new(r.right() - 14.0 - 236.0, r.cy() - 15.0, 236.0, 30.0), st, ph, None);
}

fn msg_line(cx: &mut Ctx, f: &mut Form, m: &(String, bool)) {
    if m.0.is_empty() { return; }
    let c = if m.1 { Color::hex(0x30D158) } else { Color::hex(0xFF453A) };
    cx.text(f.x + 6.0, f.y - 4.0, &m.0, 12.0, Weight::Medium, c);
    f.y += 16.0;
}

impl Settings {
    pub(crate) fn pane_lock(&mut self, cx: &mut Ctx, f: &mut Form) {
        // Lock now
        let r = self.card(cx, f, 96.0, Icon::Lock, 0x1C1C1E, "Lock Screen", "Ctrl Shift L · or Apple menu → Lock Screen");
        if cx.button("lock_now", Rect::new(r.right() - 18.0 - 110.0, r.cy() - 14.0, 110.0, 28.0), "Lock Now", true) { cx.cmds.push(Cmd::Lock); }

        let mut g = cx.group_begin(f, 2, 56.0);
        let mut s = cx.sys.lock_idle;
        { let r = cx.group_row(&mut g); let lc = cx.th.label(); cx.text(r.x + 14.0, r.cy() + 4.7, "Lock after inactivity", 13.5, Weight::Regular, lc);
          cx.segmented("seg_lock_idle", Rect::new(r.right() - 14.0 - 270.0, r.cy() - 14.0, 270.0, 28.0), &["Never", "1 min", "5 min", "10 min"], &mut s); }
        cx.sys.lock_idle = s;
        self.seg_row(cx, &mut g, 3, "Require passphrase after lock", &["Now", "5 sec", "1 min", "5 min"], 270.0);

        cx.heading(f, "Lock screen");
        let mut g = cx.group_begin(f, 5, 50.0);
        let (mut a, mut b, mut c, mut d, mut e) = (cx.sys.lock_clock, cx.sys.lock_user, cx.sys.lock_buttons, cx.sys.lock_gateway, cx.sys.bios_on_boot);
        cx.row_toggle(&mut g, "lk_clock", "Show large clock", "", &mut a);
        cx.row_toggle(&mut g, "lk_user", "Show user name and Kash ID photo", "", &mut b);
        cx.row_toggle(&mut g, "lk_btn", "Show sleep, restart and shut down buttons", "", &mut c);
        cx.row_toggle(&mut g, "lk_gw", "Show Network Gateway status", "", &mut d);
        cx.row_toggle(&mut g, "lk_bios", "Show firmware startup screen", "POST lines and boot logo before the lock screen", &mut e);
        cx.sys.lock_clock = a; cx.sys.lock_user = b; cx.sys.lock_buttons = c; cx.sys.lock_gateway = d; cx.sys.bios_on_boot = e;
        cx.caption(f, "The lock screen never reveals notification contents while Lockdown Mode is on.");

        cx.heading(f, "Passphrase & duress");
        let status_sub = if cx.sys.access.kernel_verify {
            "Verified by KashFS kernel service · managed in Users & Groups"
        } else if cx.sys.pass().is_empty() {
            "Managed in Users & Groups"
        } else {
            "Passphrase is set · managed in Users & Groups"
        };
        let pr = self.card(cx, f, 88.0, Icon::Key, 0x0A84FF, "Account Passphrase", status_sub);
        if cx.button("lk_manage_pw", Rect::new(pr.right() - 18.0 - 168.0, pr.cy() - 14.0, 168.0, 28.0), "Users & Groups →", false) {
            cx.sys.settings_pane_request = Some(17);
        }
    }

    /// Passphrase + duress passphrase editors (shared by Lock Screen and Users & Groups).
    pub(crate) fn pane_credentials(&mut self, cx: &mut Ctx, f: &mut Form) {
        cx.heading(f, "Passphrase");
        let mut g = cx.group_begin(f, 4, 48.0);
        let mut pf = core::mem::take(&mut self.pw_f);
        field_row(cx, &mut g, "pw_cur", "Current passphrase", &mut pf[0], "Required");
        field_row(cx, &mut g, "pw_new", "New passphrase", &mut pf[1], "At least 6 characters");
        field_row(cx, &mut g, "pw_ver", "Verify", &mut pf[2], "Re-enter");
        field_row(cx, &mut g, "pw_hint", "Hint (optional)", &mut pf[3], "Shown after a failed attempt");
        let br = Rect::new(f.x + f.w - 170.0, f.y - 8.0, 170.0, 30.0);
        if cx.button("pw_save", br, "Change Passphrase", true) {
            let cur_ok = cx.sys.pass().is_empty() || pf[0].text == cx.sys.pass();
            if !cur_ok { self.pw_msg = (String::from("Current passphrase is incorrect."), false); }
            else if pf[1].text.chars().count() < crate::users::MIN_PASS { self.pw_msg = (String::from("Use at least 6 characters."), false); }
            else if pf[1].text != pf[2].text { self.pw_msg = (String::from("The two new passphrases don’t match."), false); }
            else if !cx.sys.duress_pass.is_empty() && pf[1].text == cx.sys.duress_pass { self.pw_msg = (String::from("Must differ from the duress passphrase."), false); }
            else {
                let (id, np, nh) = (cx.sys.users.cur().id, pf[1].text.clone(), pf[3].text.clone());
                let _ = cx.sys.users.set_pass(id, &np, Some(&nh));
                for i in 0..3 { pf[i].text.clear(); pf[i].caret = 0; }
                self.pw_msg = (String::from("Passphrase updated."), true);
                cx.cmds.push(Cmd::Toast(String::from("Passphrase updated")));
            }
        }
        let l2 = cx.th.label2();
        let pw_status = if cx.sys.access.kernel_verify {
            "Verified by KashFS kernel service."
        } else if cx.sys.pass().is_empty() {
            "No passphrase set — anyone can unlock this Mac."
        } else {
            "Passphrase is set."
        };
        cx.text(f.x + 6.0, f.y + 12.0, pw_status, 12.0, Weight::Regular, l2);
        f.y += 38.0;
        let pm = self.pw_msg.clone(); msg_line(cx, f, &pm);
        self.pw_f = pf;

        cx.heading(f, "Duress passphrase");
        let set = !cx.sys.duress_pass.is_empty();
        let mut g = cx.group_begin(f, 4, 48.0);
        { let r = cx.group_row(&mut g); let lc = cx.th.label(); let l2 = cx.th.label2();
          cx.text(r.x + 14.0, r.cy() + 4.7, "Status", 13.5, Weight::Regular, lc);
          let c = if set { Color::hex(0x30D158) } else { l2 };
          cx.text_in(Rect::new(r.x, r.y, r.w - 14.0, r.h), if set { "Armed" } else { "Not set" }, 13.0, Weight::Medium, c, Align::Right); }
        let mut df = core::mem::take(&mut self.dz_f);
        field_row(cx, &mut g, "dz_cur", "Your passphrase", &mut df[0], "Required");
        field_row(cx, &mut g, "dz_new", "Duress passphrase", &mut df[1], "Different from your passphrase");
        field_row(cx, &mut g, "dz_ver", "Verify", &mut df[2], "Re-enter");
        let y = f.y - 8.0;
        let set_r = Rect::new(f.x + f.w - 190.0, y, 190.0, 30.0);
        if cx.button("dz_set", set_r, "Set Duress Passphrase", true) {
            let cur_ok = cx.sys.pass().is_empty() || df[0].text == cx.sys.pass();
            if !cur_ok { self.dz_msg = (String::from("Your passphrase is incorrect."), false); }
            else if df[1].text.chars().count() < 4 { self.dz_msg = (String::from("Use at least 4 characters."), false); }
            else if df[1].text == cx.sys.pass() { self.dz_msg = (String::from("Must differ from your real passphrase."), false); }
            else if df[1].text != df[2].text { self.dz_msg = (String::from("The two entries don’t match."), false); }
            else {
                cx.sys.duress_pass = df[1].text.clone();
                for i in 0..3 { df[i].text.clear(); df[i].caret = 0; }
                self.dz_msg = (String::from("Duress passphrase armed."), true);
                cx.cmds.push(Cmd::Toast(String::from("Duress passphrase armed")));
            }
        }
        if set && cx.button("dz_clear", Rect::new(set_r.x - 112.0, y, 102.0, 30.0), "Remove", false) {
            if cx.sys.pass().is_empty() || df[0].text == cx.sys.pass() { cx.sys.duress_pass.clear(); cx.sys.duress_active = false; self.dz_msg = (String::from("Duress passphrase removed."), true); }
            else { self.dz_msg = (String::from("Enter your passphrase to remove it."), false); }
        }
        f.y += 34.0;
        let dm = self.dz_msg.clone(); msg_line(cx, f, &dm);
        self.dz_f = df;
        {
            let mut g = cx.group_begin(f, 1, 52.0);
            let r = cx.group_row(&mut g);
            let lc = cx.th.label();
            cx.text(r.x + 14.0, r.cy() + 4.7, "Duress trigger mode", 13.5, Weight::Regular, lc);
            let mut m = if cx.sys.duress_decoy_mode { 0 } else { 1 };
            cx.segmented("seg_dmode", Rect::new(r.right() - 14.0 - 240.0, r.cy() - 14.0, 240.0, 28.0), &["Open Decoy", "Crypto-Erase"], &mut m);
            cx.sys.duress_decoy_mode = m == 0;
        }
        cx.caption(f, "Open Decoy unlocks a clean decoy workspace; Crypto-Erase overwrites the volume header and wipes keys immediately.");
        let mut g = cx.group_begin(f, 2, 54.0);
        self.opt(cx, &mut g, 44, "Erase kvault keys after 10 failed attempts", "Cannot be undone — requires recovery key");
        self.opt(cx, &mut g, 45, "Lock the screen when the hardware key is removed", "");
    }

    pub(crate) fn pane_notifications(&mut self, cx: &mut Ctx, f: &mut Form) {
        let now = cx.sys.unix_secs; let _ = now;
        let mut g = cx.group_begin(f, 1, 52.0);
        let mut on = cx.sys.notifications;
        cx.row_toggle(&mut g, "notif_on", "Allow notifications", "", &mut on); cx.sys.notifications = on;
        if !on { cx.caption(f, "Notifications are turned off for every app."); return; }
        cx.caption(f, "Do Not Disturb and the switch above silence the shell's own banners (e.g. “Download complete”). The preview, grouping and per-app choices below are stored in the system state for the kernel's notification service to apply — no app posts notifications yet.");

        cx.heading(f, "Notification Center");
        let mut g = cx.group_begin(f, 2, 54.0);
        { let r = cx.group_row(&mut g); let lc = cx.th.label(); cx.text(r.x + 14.0, r.cy() + 4.7, "Show previews", 13.5, Weight::Regular, lc);
          let mut s = cx.sys.notif_preview; cx.segmented("seg_np", Rect::new(r.right() - 14.0 - 250.0, r.cy() - 14.0, 250.0, 28.0), &["Always", "Unlocked", "Never"], &mut s); cx.sys.notif_preview = s; }
        { let r = cx.group_row(&mut g); let lc = cx.th.label(); cx.text(r.x + 14.0, r.cy() + 4.7, "Group notifications", 13.5, Weight::Regular, lc);
          let mut s = cx.sys.notif_group; cx.segmented("seg_ng", Rect::new(r.right() - 14.0 - 250.0, r.cy() - 14.0, 250.0, 28.0), &["Automatic", "By App", "Off"], &mut s); cx.sys.notif_group = s; }

        cx.heading(f, "Allow notifications");
        let mut g = cx.group_begin(f, 3, 50.0);
        let (mut a, mut b, mut c) = (cx.sys.notif_locked, cx.sys.notif_sleeping, cx.sys.notif_mirror);
        cx.row_toggle(&mut g, "nl", "When the screen is locked", "Hidden entirely while Lockdown Mode is on", &mut a);
        cx.row_toggle(&mut g, "ns", "When the display is sleeping", "", &mut b);
        cx.row_toggle(&mut g, "nm", "When mirroring or sharing the display", "", &mut c);
        cx.sys.notif_locked = a; cx.sys.notif_sleeping = b; cx.sys.notif_mirror = c;

        cx.heading(f, "Application notifications");
        let list = cx.sys.reg.of_class(AppClass::Gui);
        let base = 58.0; let opt_h = 44.0; let n_opts = 5.0;
        // animated heights
        let mut hs: Vec<f32> = Vec::new(); let mut total = 0.0;
        for &i in list.iter() {
            let e = cx.anim_p(id2(id_of("nrow"), i as u32), if self.notif_open == Some(i) { 1.0 } else { 0.0 }, Preset::Smooth).clamp(0.0, 1.05);
            let h = base + e * (n_opts * opt_h + 44.0);
            hs.push(h); total += h;
        }
        let box_r = Rect::new(f.x, f.y, f.w, total.max(base));
        cx.group_box(box_r);
        let mut y = f.y;
        for (k, &i) in list.iter().enumerate() {
            let h = hs[k];
            let row = Rect::new(f.x, y, f.w, base);
            let full = Rect::new(f.x, y, f.w, h);
            if k > 0 { let c = cx.th.separator(); cx.cv.fill_rect(Rect::new(row.x + 14.0, row.y, row.w - 14.0, 1.0), c); }
            let (name, kind, blocked) = { let a = &cx.sys.reg.apps[i]; (a.name.clone(), a.kind, cx.sys.reg.blocked(i) || a.perms[Perm::Notifications.idx()] == PS::Deny) };
            let mut st = cx.sys.notif_apps[i];
            let hit = cx.hit(id_of(&name) ^ 0x7C1, row);
            if hit.hovered && self.notif_open != Some(i) { let hf = cx.th.hover_fill(); cx.cv.fill_rrect(row.inset(2.0), 10.0, hf); }
            if hit.clicked { self.notif_open = if self.notif_open == Some(i) { None } else { Some(i) }; }
            if let Some(k2) = kind { cx.app_icon(k2, Rect::new(row.x + 12.0, row.cy() - 17.0, 34.0, 34.0)); }
            let lc = cx.th.label(); let l2 = cx.th.label2();
            cx.text(row.x + 58.0, row.cy() - 2.0, &name, 13.5, Weight::Regular, lc);
            let sub = if blocked { String::from("Blocked in Privacy & Security") } else if !st.allow { String::from("Off") } else { format!("{}{}{}", ["None", "Banners", "Alerts"][st.style.min(2)], if st.sounds { " · Sounds" } else { "" }, if st.badges { " · Badges" } else { "" }) };
            cx.text(row.x + 58.0, row.cy() + 13.0, &sub, 11.5, Weight::Regular, l2);
            let e = ((h - base) / (n_opts * opt_h + 44.0)).clamp(0.0, 1.0);
            let ch = Rect::new(row.right() - 30.0, row.cy() - 7.0, 14.0, 14.0);
            if e > 0.5 { draw_icon(cx.cv, Icon::ChevD, ch, l2); } else { draw_icon(cx.cv, Icon::ChevR, ch, l2); }
            if h > base + 1.0 && !blocked {
                cx.cv.push_clip(full);
                let mut oy = y + base;
                let sep = cx.th.separator();
                let rows: [(&str, u8); 6] = [("Allow notifications", 0), ("Alert style", 1), ("Badge app icon", 2), ("Play sound for notifications", 3), ("Show on lock screen", 4), ("Show in Notification Center", 5)];
                for (ri, (lab, kd)) in rows.iter().enumerate() {
                    let rr = Rect::new(f.x, oy, f.w, if ri == 0 { 44.0 } else { opt_h });
                    cx.cv.fill_rect(Rect::new(rr.x + 14.0, rr.y, rr.w - 14.0, 1.0), sep);
                    cx.text(rr.x + 58.0, rr.cy() + 4.7, lab, 13.0, Weight::Regular, lc);
                    let id = format!("na{}_{}", i, kd);
                    let tg = Rect::new(rr.right() - 14.0 - 40.0, rr.cy() - 11.0, 40.0, 22.0);
                    match kd {
                        0 => { cx.toggle(&id, tg, &mut st.allow); }
                        1 => { let mut s = st.style; cx.segmented(&id, Rect::new(rr.right() - 14.0 - 210.0, rr.cy() - 13.0, 210.0, 26.0), &["None", "Banners", "Alerts"], &mut s); st.style = s; }
                        2 => { cx.toggle(&id, tg, &mut st.badges); }
                        3 => { cx.toggle(&id, tg, &mut st.sounds); }
                        4 => { cx.toggle(&id, tg, &mut st.lock_screen); }
                        _ => { cx.toggle(&id, tg, &mut st.center); }
                    }
                    oy += opt_h;
                }
                cx.cv.pop_clip();
            }
            cx.sys.notif_apps[i] = st;
            y += h;
        }
        f.y += total.max(base) + 18.0;
        cx.caption(f, "Per-app permission to send notifications at all lives in Privacy & Security → Notifications.");
    }

    pub(crate) fn pane_about(&mut self, cx: &mut Ctx, f: &mut Form) {
        let r = Rect::new(f.x, f.y, f.w, 232.0);
        cx.group_box(r);
        cx.app_icon(AppKind::About, Rect::new(r.cx() - 52.0, r.y + 22.0, 104.0, 104.0));
        let lc = cx.th.label(); let l2 = cx.th.label2();
        cx.text_in(Rect::new(r.x, r.y + 136.0, r.w, 30.0), "KashOS", 26.0, Weight::Bold, lc, Align::Center);
        cx.text_in(Rect::new(r.x, r.y + 166.0, r.w, 20.0), "Version 0.3 · seL4 17.0.0", 13.0, Weight::Regular, l2, Align::Center);
        let b = Rect::new(r.cx() - 62.0, r.y + 192.0, 124.0, 28.0);
        if cx.button("about_upd", b, "Software Update…", false) { cx.sys.settings_pane_request = Some(19); }
        f.y += 250.0;

        let hw = cx.sys.backend.with(|b| b.hardware()).ok();
        let mem = cx.sys.backend.with(|b| b.mem()).ok();
        let st = cx.sys.backend.with(|b| b.storage()).ok();
        let vault = cx.sys.backend.with(|b| b.vault()).ok();
        let tests = cx.sys.backend.with(|b| b.selftest()).ok();

        let proc_str = hw.as_ref().map(|h| format!("x86-64 · {} cores · {}", h.cpu_cores, if h.cpu_model.is_empty() { h.cpu_vendor.as_str() } else { h.cpu_model.as_str() })).unwrap_or_else(|| String::from("x86-64"));
        let mem_str = mem.as_ref().map(|m| format!("{} MiB total ({} MiB free)", m.total_kib / 1024, m.free_kib / 1024)).unwrap_or_else(|| String::from("Unavailable"));
        let disk_str = st.as_ref().filter(|s| s.disk_present && !s.disk_model.is_empty()).map(|s| format!("{} ({:.1} MB)", s.disk_model, s.total_bytes as f32 / 1e6)).unwrap_or_else(|| String::from("Live RAM Session"));
        let fb_str = hw.as_ref().filter(|h| h.fb_w > 0).map(|h| format!("{} × {} × {} bpp", h.fb_w, h.fb_h, h.fb_bpp)).unwrap_or_else(|| format!("{} × {}", cx.sys.screen.w as i32, cx.sys.screen.h as i32));
        let fp_str = hw.as_ref().map(|h| {
            let unp = |v: u64| -> String {
                let b = v.to_le_bytes();
                let end = b.iter().position(|&c| c == 0).unwrap_or(8);
                String::from(core::str::from_utf8(&b[..end]).unwrap_or(""))
            };
            format!("{}-{}-{}", unp(h.boot_fp[0]), unp(h.boot_fp[1]), unp(h.boot_fp[2]))
        }).unwrap_or_else(|| String::from("Unmeasured"));

        cx.heading(f, "Device");
        let mut g = cx.group_begin(f, 7, 40.0);
        cx.row_value(&mut g, "User", &cx.sys.users.cur().name.clone());
        cx.row_value(&mut g, "Processor", &proc_str);
        cx.row_value(&mut g, "Memory", &mem_str);
        cx.row_value(&mut g, "Startup disk", &disk_str);
        cx.row_value(&mut g, "Display", &fb_str);
        cx.row_value(&mut g, "Boot fingerprint", &fp_str);
        let up = cx.io.time as i64;
        cx.row_value(&mut g, "Uptime", &format!("{} min {} s", up / 60, up % 60));

        let test_str = tests.as_ref().map(|t| format!("{} / {} passed", t.iter().filter(|x| x.ok).count(), t.len())).unwrap_or_else(|| String::from("Unavailable"));
        let vault_str = vault.as_ref().map(|v| if v.sealed { "KashFS · L0 Ready (sealed)" } else { "KashFS · Unlocked" }).unwrap_or("Unknown");
        cx.heading(f, "System");
        let mut g = cx.group_begin(f, 5, 40.0);
        cx.row_value(&mut g, "Kernel", "seL4 17.0.0 Microkernel");
        cx.row_value(&mut g, "Capability self-tests", &test_str);
        cx.row_value(&mut g, "Encrypted storage", vault_str);
        let tot = cx.sys.reg.apps.len();
        cx.row_value(&mut g, "Registered software", &format!("{} items (apps, CLI tools, drivers)", tot));
        cx.row_value(&mut g, "Lockdown Mode", if cx.sys.reg.lockdown { "On" } else { "Off" });

        let s_hw = cx.sys.sec.hw.clone();
        fn feat_s<'a>(f: crate::security::Feat, on: &'a str, off: &'a str, abs: &'a str) -> &'a str {
            match f {
                crate::security::Feat::On => on,
                crate::security::Feat::Off => off,
                crate::security::Feat::Absent => abs,
            }
        }
        cx.heading(f, "Hardware Capabilities Audit");
        let mut g_caps = cx.group_begin(f, 7, 42.0);
        cx.row_value(&mut g_caps, "TPM2", feat_s(s_hw.measured_boot, "Hardware active", "Present (unconfigured)", "Absent — Software Root of Trust active"));
        cx.row_value(&mut g_caps, "NX / W^X", feat_s(s_hw.nx, "Hardware Enforced (XD bit)", "Disabled", "Absent"));
        cx.row_value(&mut g_caps, "IOMMU", feat_s(s_hw.iommu, "Hardware DMA Remapping active", "ACPI DMAR present (off)", "Absent — Bounded software DMA pool"));
        cx.row_value(&mut g_caps, "SMEP", feat_s(s_hw.smep, "Hardware Enforced (CR4.SMEP)", "Present (disabled)", "Absent"));
        cx.row_value(&mut g_caps, "SMAP", feat_s(s_hw.smap, "Hardware Enforced (CR4.SMAP)", "Present (disabled)", "Absent"));
        cx.row_value(&mut g_caps, "UMIP", feat_s(s_hw.umip, "Hardware Enforced (CR4.UMIP)", "Present (disabled)", "Absent"));
        cx.row_value(&mut g_caps, "Source", s_hw.source);
        cx.caption(f, "Audited live at boot against CPUID / CR4 / ACPI hardware registers.");

        cx.heading(f, "Kash UI");
        let mut g = cx.group_begin(f, 6, 40.0);
        cx.row_value(&mut g, "Version", "0.3.0");
        cx.row_value(&mut g, "Crate", "kash-ui-core · Rust · no_std + alloc");
        cx.row_value(&mut g, "Renderer", "Software · 0x00RRGGBB GOP compositor");
        cx.row_value(&mut g, "Effects", "Liquid Glass · spring animations");
        cx.row_value(&mut g, "Typefaces", "Inter · DejaVu Sans Mono");
        cx.row_value(&mut g, "License", "MIT");
        cx.caption(f, "KashOS and Kash UI are built in Rust on seL4.");
    }
}
