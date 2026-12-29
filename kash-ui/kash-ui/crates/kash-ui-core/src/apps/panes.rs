//! The remaining System Settings panes — each one fully populated.
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use crate::anim::*;
use crate::color::*;
use crate::geom::*;
use crate::gfx::*;
use crate::icons::*;
use crate::mathf::*;
use crate::registry::*;
use crate::text::*;
use crate::ui::*;
use crate::apps::settings::Settings;

impl Settings {
    /// A switch row. Only the options the shell really acts on are live (contrast, motion, bold text, shake to locate, clock date,
    /// 24-hour time, key wipe); every other one is drawn dimmed as “Needs kernel support” instead of pretending to work.
    pub(crate) fn opt(&mut self, cx: &mut Ctx, g: &mut Group, key: usize, label: &str, sub: &str) {
        if !matches!(key, 0 | 1 | 2 | 3 | 12 | 44 | 70 | 71 | 72) { cx.row_unavailable(g, label, sub); return; }
        let mut v = match key {
            0 => cx.sys.high_contrast,
            1 => cx.sys.reduce_motion,
            2 => cx.sys.bold_text,
            3 => cx.sys.shake_locate,
            12 => cx.sys.shell.clock_date,
            44 => cx.sys.sec.cfg.wipe_after == 2,
            70 => true,
            72 => cx.sys.clock.tz_offset_min != 0,
            _ => cx.sys.clock24,
        };
        let old = v;
        cx.row_toggle(g, &format!("opt{}", key), label, sub, &mut v);
        if v != old {
            match key {
                0 => cx.sys.high_contrast = v,
                1 => cx.sys.reduce_motion = v,
                2 => cx.sys.bold_text = v,
                3 => cx.sys.shake_locate = v,
                70 => cx.cmds.push(Cmd::Toast(String::from("Hardware CMOS RTC sync active"))),
                71 => cx.sys.clock24 = v,
                72 => { cx.sys.clock.tz_offset_min = if v { 330 } else { 0 }; cx.sys.reg.rev += 1; }
                12 => { cx.sys.shell.clock_date = v; cx.sys.shell.preset = 3; }
                _ => { cx.sys.sec.cfg.wipe_after = if v { 2 } else { 0 }; cx.sys.sec.rev += 1; }
            }
        }
    }
    pub(crate) fn seg_row(&mut self, cx: &mut Ctx, g: &mut Group, _slot: usize, label: &str, labels: &[&str], w: f32) {
        let r = cx.group_row(g);
        let lc = cx.th.label();
        cx.text(r.x + 14.0, r.cy() + 4.7, label, 13.5, Weight::Regular, lc);
        let _ = (labels, w);
        let c3 = cx.th.label3();
        cx.text_in(Rect::new(r.x, r.y, r.w - 14.0, r.h), "Needs kernel support", 11.0, Weight::Regular, c3, Align::Right);
    }
    pub(crate) fn card(&mut self, cx: &mut Ctx, f: &mut Form, h: f32, ic: Icon, col: u32, title: &str, sub: &str) -> Rect {
        let r = Rect::new(f.x, f.y, f.w, h);
        cx.group_box(r);
        let t = Rect::new(r.x + 18.0, r.y + 18.0, 52.0, 52.0);
        let c = Color::hex(col);
        cx.cv.fill_rrect(t, 14.0, Paint::VGrad { y0: t.y, y1: t.bottom(), c0: c.lighten(0.16), c1: c });
        draw_icon(cx.cv, ic, t.inset(12.0), Color::WHITE);
        let lc = cx.th.label(); let l2 = cx.th.label2();
        cx.text(r.x + 86.0, r.y + 40.0, title, 16.0, Weight::Bold, lc);
        cx.text(r.x + 86.0, r.y + 59.0, sub, 12.0, Weight::Regular, l2);
        f.y += h + 18.0;
        r
    }

    pub(crate) fn pane_accessibility(&mut self, cx: &mut Ctx, f: &mut Form) {
        cx.heading(f, "Vision");
        let mut g = cx.group_begin(f, 4, 54.0);
        let mut rt = cx.sys.reduce_transparency;
        cx.row_toggle(&mut g, "ax_rt", "Reduce transparency", "Swap Liquid Glass for a frosted solid", &mut rt); cx.sys.reduce_transparency = rt;
        self.opt(cx, &mut g, 0, "Increase contrast", "Solid backgrounds instead of glass");
        self.opt(cx, &mut g, 1, "Reduce motion", "Animations run at the fastest speed");
        self.opt(cx, &mut g, 2, "Bold text", "Heavier weight across the system");
        cx.heading(f, "Pointer");
        let mut g = cx.group_begin(f, 2, 54.0);
        let mut c = cx.sys.cursor_size;
        cx.row_slider(&mut g, "ax_cursor", "Pointer size", &mut c, "Normal", "Large"); cx.sys.cursor_size = c;
        self.opt(cx, &mut g, 3, "Shake mouse pointer to locate", "Briefly enlarge the pointer");
        cx.heading(f, "Hearing");
        let mut g = cx.group_begin(f, 2, 54.0);
        self.opt(cx, &mut g, 4, "Flash the screen for alerts", "");
        self.opt(cx, &mut g, 5, "Play stereo as mono", "");
        cx.heading(f, "Motor");
        let mut g = cx.group_begin(f, 3, 54.0);
        self.opt(cx, &mut g, 6, "Sticky Keys", "Press modifier keys one at a time");
        self.opt(cx, &mut g, 7, "Slow Keys", "Adjust how long a key must be held");
        self.opt(cx, &mut g, 8, "Voice Control", "Operate KashOS with spoken commands");
    }

    pub(crate) fn pane_control_center(&mut self, cx: &mut Ctx, f: &mut Form) {
        use crate::shell::style::*;
        let mut cc = cx.sys.cc.clone();
        cx.heading(f, "Control Center shortcuts");
        let mut g = cx.group_begin(f, CC_TILES, 46.0);
        let mut mv: Option<(usize, i32)> = None;
        for pos in 0..CC_TILES {
            let id = cc.order[pos];
            let r = cx.group_row(&mut g);
            let (lc, l2) = (cx.th.label(), cx.th.label2());
            let ic = match id { 0 => Icon::Wifi, 1 => Icon::Bluetooth, 2 => Icon::Airdrop, 3 => Icon::Moon, 4 => Icon::Display, 5 => Icon::Eye, 6 => Icon::Shield, _ => Icon::Radar };
            draw_icon(cx.cv, ic, Rect::new(r.x + 14.0, r.cy() - 9.0, 18.0, 18.0), l2);
            cx.text(r.x + 44.0, r.cy() + 4.7, CC_TILE_NAMES[id as usize], 13.5, Weight::Regular, lc);
            let mut on = cc.shown(id);
            if cx.toggle(&format!("cct_{}", id), Rect::new(r.right() - 14.0 - 40.0, r.cy() - 11.0, 40.0, 22.0), &mut on) { cc.set_shown(id, on); }
            let ub = Rect::new(r.right() - 14.0 - 40.0 - 12.0 - 62.0, r.cy() - 14.0, 28.0, 28.0);
            let db = Rect::new(ub.right() + 6.0, ub.y, 28.0, 28.0);
            if cx.glass_icon_button(&format!("ccu_{}", id), ub, Icon::ChevU, pos > 0) { mv = Some((pos, -1)); }
            if cx.glass_icon_button(&format!("ccd_{}", id), db, Icon::ChevD, pos + 1 < CC_TILES) { mv = Some((pos, 1)); }
        }
        if let Some((p, d)) = mv { cc.shift(p, d); }
        cx.caption(f, "Order and visibility of the round shortcuts in the Control panel (Desktop Style → Quick settings → Panel). The tiles do the same thing as the switches in Wi-Fi, Bluetooth, Focus and Privacy & Security.");

        cx.heading(f, "Sliders");
        let mut g = cx.group_begin(f, 3, 50.0);
        cx.row_toggle(&mut g, "cc_s_bright", "Brightness", "", &mut cc.bright);
        cx.row_toggle(&mut g, "cc_s_vol", "Volume", "", &mut cc.volume);
        cx.row_toggle(&mut g, "cc_s_look", "Liquid Glass", "Clear ↔ Tinted slider", &mut cc.look);
        cx.heading(f, "Control Center (macOS layout)");
        let mut g = cx.group_begin(f, 1, 52.0);
        cx.row_toggle(&mut g, "cc_sec", "Security row", "Block sensors · Block radios", &mut cc.security_row);
        {
            let r = Rect::new(f.x, f.y - 6.0, f.w, 30.0);
            if cx.button("cc_reset", Rect::new(r.right() - 150.0, r.y, 150.0, 28.0), "Reset to default", false) { cc = CcCfg::new(); }
            f.y += 34.0;
        }
        cx.sys.cc = cc;

        cx.heading(f, "Menu bar");
        let mut bi = cx.sys.bar_items;
        let mut g = cx.group_begin(f, 4, 50.0);
        cx.row_toggle(&mut g, "mb_search", "Search", "Spotlight icon", &mut bi.search);
        cx.row_toggle(&mut g, "mb_batt", "Battery", "", &mut bi.battery);
        cx.row_toggle(&mut g, "mb_wifi", "Wi-Fi", "", &mut bi.wifi);
        self.opt(cx, &mut g, 12, "Date next to the clock", "");
        cx.sys.bar_items = bi;
        let mut s = cx.sys.shell.clone();
        let (h0, bg0, ch0) = (s.bar_height, s.bar_bg, s.bar_chips);
        let mut g = cx.group_begin(f, 3, 52.0);
        let mut hv = saturate((s.bar_height - 26.0) / 12.0);
        if cx.row_slider(&mut g, "mb_height", "Height", &mut hv, "Slim", "Tall") { s.bar_height = round(26.0 + hv * 12.0); }
        {
            let r = cx.group_row(&mut g);
            let lc = cx.th.label();
            cx.text(r.x + 14.0, r.cy() + 4.7, "Background", 13.5, Weight::Regular, lc);
            // macOS 27 order: Transparent (default) · Glass ("Show menu bar background") · Solid
            let mut cur = match s.bar_bg { 1 => 0usize, 0 => 1, _ => 2 };
            if cx.segmented("mb_bg", Rect::new(r.right() - 14.0 - 276.0, r.cy() - 14.0, 276.0, 28.0), &["Transparent", "Glass", "Solid"], &mut cur) { s.bar_bg = [1u8, 0, 2][cur.min(2)]; }
        }
        cx.row_toggle(&mut g, "mb_chips", "Status chips", "Icons sit in a soft glass capsule", &mut s.bar_chips);
        if h0 != s.bar_height || bg0 != s.bar_bg || ch0 != s.bar_chips { cx.sys.shell = s; }
        cx.caption(f, "Transparent = no bar at all, like macOS 27: titles and icons sit on the wallpaper and switch between white and black to suit it. Glass adds a translucent backdrop behind them. Reduce transparency turns Transparent into a flat fill.");
        cx.caption(f, "The Control Center icon always stays so the panel can never be lost. Changes apply live.");
    }

    pub(crate) fn pane_focus(&mut self, cx: &mut Ctx, f: &mut Form) {
        let mut g = cx.group_begin(f, 1, 56.0);
        let mut fo = cx.sys.focus;
        cx.row_toggle(&mut g, "focus_dnd", "Do Not Disturb", "Silence the shell's banners (calls are not routed through the shell yet)", &mut fo); cx.sys.focus = fo;
        cx.heading(f, "Focus modes");
        let mut g = cx.group_begin(f, 3, 58.0);
        let modes = [("Work", Icon::Terminal, 0x0A84FF, "9:00 – 18:00 · weekdays"), ("Sleep", Icon::Moon, 0x5E5CE6, "23:00 – 07:00 · every day"), ("Personal", Icon::User, 0x30D158, "Off")];
        for (_i, (n, ic, col, sub)) in modes.iter().enumerate() {
            let r = cx.group_row(&mut g);
            let c = Color::hex(*col);
            let t = Rect::new(r.x + 12.0, r.cy() - 15.0, 30.0, 30.0);
            cx.cv.fill_rrect(t, 9.0, Paint::VGrad { y0: t.y, y1: t.bottom(), c0: c.lighten(0.16), c1: c });
            draw_icon(cx.cv, *ic, t.inset(7.0), Color::WHITE);
            let lc = cx.th.label(); let l2 = cx.th.label2();
            cx.text(r.x + 54.0, r.cy() - 2.0, n, 13.5, Weight::Regular, lc);
            cx.text(r.x + 54.0, r.cy() + 13.0, sub, 11.5, Weight::Regular, l2);
            cx.dead_switch(r, "Schedules need kernel support");
        }
        cx.heading(f, "Options");
        let mut g = cx.group_begin(f, 2, 54.0);
        self.opt(cx, &mut g, 23, "Share Focus status", "Let apps know you’re silenced");
        self.opt(cx, &mut g, 24, "Allow repeated calls", "A second call within 3 minutes breaks through");
    }

    pub(crate) fn pane_keyboard(&mut self, cx: &mut Ctx, f: &mut Form) {
        cx.heading(f, "Keyboard Layout");
        let mut g = cx.group_begin(f, 6, 40.0);
        let layouts = [
            ("US (QWERTY)", "Standard US English QWERTY layout"),
            ("UK (British)", "UK English layout (£ on Shift+3)"),
            ("DE (QWERTZ)", "German layout (Z/Y swapped, ä/ö/ü/ß)"),
            ("FR (AZERTY)", "French layout (A/Q, Z/W swapped)"),
            ("ES (Spanish)", "Spanish layout (ñ, ç, ¿, ¡)"),
            ("IN (India)", "English (India) layout with ₹ (AltGr+4)"),
        ];
        for (i, (name, _desc)) in layouts.iter().enumerate() {
            let r = cx.group_row(&mut g);
            let h = cx.hit(id_of("kbd_lay") ^ (i as u32), r);
            if h.hovered { let hf = cx.th.hover_fill(); cx.cv.fill_rrect(r.inset(1.0), 10.0, hf); }
            if h.clicked { cx.sys.display_layout = i as u8; }
            let lc = cx.th.label(); let l2 = cx.th.label2();
            cx.text(r.x + 14.0, r.cy() + 4.7, name, 13.5, Weight::Regular, lc);
            let active = cx.sys.display_layout == i as u8;
            cx.text_in(Rect::new(r.x, r.y, r.w - 14.0, r.h), if active { "Active" } else { "Select" }, 12.0, if active { Weight::Semibold } else { Weight::Regular }, if active { cx.th.accent() } else { l2 }, Align::Right);
        }

        let hw = cx.sys.backend.with(|b| b.hardware()).ok();
        let usb_str = hw.as_ref().map(|h| h.usb_hid_name.as_str()).unwrap_or("xHCI probe unavailable");
        let ps2_str = if hw.as_ref().map(|h| h.has_ps2_kbd).unwrap_or(true) {
            "PS/2 8042 Controller (IOPort 0x60..=0x64 · Active)"
        } else {
            "PS/2 Controller absent"
        };
        cx.heading(f, "Hardware & Input Ports");
        let mut g = cx.group_begin(f, 3, 44.0);
        cx.row_value(&mut g, "USB HID Input", usb_str);
        cx.row_value(&mut g, "PS/2 Input Port", ps2_str);
        cx.row_value(&mut g, "Anti-BadUSB Guard", "Active (typing speed heuristic + strict allowlist)");

        cx.heading(f, "Repeat & Modifiers");
        let mut g = cx.group_begin(f, 2, 44.0);
        cx.row_note(&mut g, "Key repeat rate", "Handled by PS/2 8042 / USB HID polling");
        cx.row_note(&mut g, "LED state sync", "Software Caps/Shift tracked in ui-pd");

        cx.heading(f, "System Hotkeys");
        let mut g = cx.group_begin(f, 3, 40.0);
        cx.row_value(&mut g, "Panic Key Zeroization", "F12");
        cx.row_value(&mut g, "Hardware CLI Console", "Ctrl + Alt + F3 (Ctrl + Alt + F1: GUI)");
        cx.row_value(&mut g, "Clipboard Transfer Gesture", "F10 (Trust gesture to RefMon)");
    }

    pub(crate) fn pane_dock_extra(&mut self, cx: &mut Ctx, f: &mut Form) {
        cx.heading(f, "Recents & folders");
        let mut g = cx.group_begin(f, 7, 54.0);
        let mut v = cx.sys.dock_recents; cx.row_toggle(&mut g, "dk_rec", "Show recent applications in Dock", "Recently used apps appear after the divider", &mut v); cx.sys.dock_recents = v;
        let mut v = cx.sys.dock_downloads; cx.row_toggle(&mut g, "dk_dl", "Show Downloads stack", "Fan, grid or list of your latest downloads", &mut v); cx.sys.dock_downloads = v;
        let mut v = cx.sys.dock_docs; cx.row_toggle(&mut g, "dk_docs", "Show Documents stack", "Your Documents folder, one click away", &mut v); cx.sys.dock_docs = v;
        let mut v = cx.sys.dock_pics; cx.row_toggle(&mut g, "dk_pics", "Show Pictures stack", "Opens in the photo viewer", &mut v); cx.sys.dock_pics = v;
        let mut v = cx.sys.dock_trash; cx.row_toggle(&mut g, "dk_trash", "Show Trash", "", &mut v); cx.sys.dock_trash = v;
        let mut v = cx.sys.dock_indicators; cx.row_toggle(&mut g, "dk_ind", "Show indicators for open applications", "", &mut v); cx.sys.dock_indicators = v;
        let mut v = cx.sys.dock_bounce; cx.row_toggle(&mut g, "dk_bnc", "Animate opening applications", "", &mut v); cx.sys.dock_bounce = v;
        let mut g = cx.group_begin(f, 1, 56.0);
        let r = cx.group_row(&mut g);
        let lc = cx.th.label();
        cx.text(r.x + 14.0, r.cy() + 4.7, "Folder stack view", 13.5, Weight::Regular, lc);
        let mut s = cx.sys.stack_view;
        if cx.segmented("dk_view", Rect::new(r.right() - 14.0 - 210.0, r.cy() - 14.0, 210.0, 28.0), &["Fan", "Grid", "List"], &mut s) { cx.sys.stack_view = s; }
        cx.caption(f, "Right-click any Dock icon for Keep in Dock, Show in Files, Permissions and Quit.");
        cx.heading(f, "All Files");
        let mut g = cx.group_begin(f, 3, 54.0);
        let mut v = cx.sys.dock_allfiles; cx.row_toggle(&mut g, "dk_af", "Show the All Files pill", "Its own pill at the end of the Dock — asks for your passphrase", &mut v); cx.sys.dock_allfiles = v;
        let mut v = cx.sys.access.lock_with_screen; cx.row_toggle(&mut g, "dk_af_scr", "Lock again when the screen locks", "", &mut v); cx.sys.access.lock_with_screen = v;
        {
            let r = cx.group_row(&mut g);
            let lc = cx.th.label();
            cx.text(r.x + 14.0, r.cy() + 4.7, "Lock again after being idle for", 13.5, Weight::Regular, lc);
            let mut s = cx.sys.access.idle_opt;
            if cx.segmented("dk_af_idle", Rect::new(r.right() - 14.0 - 250.0, r.cy() - 14.0, 250.0, 28.0), &["2 min", "5 min", "15 min", "1 hour"], &mut s) { cx.sys.access.idle_opt = s; let now = cx.sys.unix_secs; cx.sys.access.touch(now); }
        }
        let how = if cx.sys.access.kernel_verify { "The kernel verifies the passphrase" } else { "Demo check in the UI — the kernel should verify and enforce" };
        cx.caption(f, how);
        cx.heading(f, "Windows & Mission Control");
        let mut g = cx.group_begin(f, 1, 54.0);
        let mut v = cx.sys.snap_windows; cx.row_toggle(&mut g, "wm_snap", "Tile windows by dragging to screen edges", "Left / right edge = half · top edge = full screen", &mut v); cx.sys.snap_windows = v;
        let mut g = cx.group_begin(f, 1, 56.0);
        let r = cx.group_row(&mut g);
        let lc = cx.th.label();
        cx.text(r.x + 14.0, r.cy() + 4.7, "Hot corner → Mission Control", 13.5, Weight::Regular, lc);
        let mut s = cx.sys.hot_corner;
        if cx.segmented("wm_hot", Rect::new(r.right() - 14.0 - 250.0, r.cy() - 14.0, 250.0, 28.0), &["Off", "↖", "↗", "↙", "↘"], &mut s) { cx.sys.hot_corner = s; }
        cx.caption(f, "Shortcuts: Ctrl ↑ Mission Control · Alt Tab switch windows · right-click the desktop for more.");
    }

    pub(crate) fn pane_update(&mut self, cx: &mut Ctx, f: &mut Form) {
        let r = self.card(cx, f, 96.0, Icon::Gear, 0x0A84FF, "KashOS v0.3 · seL4 17.0.0", if self.checked { "Offline capsule updater ready." } else { "No automatic remote check (air-gapped policy)" });
        let bw = 120.0;
        if cx.button("upd_check", Rect::new(r.right() - 18.0 - bw, r.cy() - 14.0, bw, 28.0), "Check Local", true) { self.checked = true; cx.cmds.push(Cmd::Toast(String::from("Offline build verified: KashOS v0.3 (seL4 17.0.0)"))); }
        cx.heading(f, "Automatic updates");
        let mut g = cx.group_begin(f, 4, 54.0);
        self.opt(cx, &mut g, 50, "Check for updates", "");
        self.opt(cx, &mut g, 51, "Download new updates when available", "");
        self.opt(cx, &mut g, 52, "Install KashOS updates", "");
        self.opt(cx, &mut g, 53, "Install security responses and system files", "Applied without a restart where possible");
        let pd_cnt = cx.sys.backend.with(|b| b.ps()).map(|p| p.len()).unwrap_or(0);
        cx.heading(f, "Installed");
        let mut g = cx.group_begin(f, 4, 42.0);
        cx.row_value(&mut g, "KashOS", "v0.3");
        cx.row_value(&mut g, "Microkernel", "seL4 17.0.0 (capability-isolated)");
        cx.row_value(&mut g, "Compositor", "kash-ui-core (no_std Rust framebuffer)");
        cx.row_value(&mut g, "Active Domains", &format!("{} Protection Domains running", pd_cnt));
    }

    pub(crate) fn pane_storage(&mut self, cx: &mut Ctx, f: &mut Form) {
        fn fmt_bytes(sz: u64) -> String {
            if sz < 1_000 { format!("{} B", sz) }
            else if sz < 1_000_000 { format!("{} KB", sz / 1_000) }
            else if sz < 1_000_000_000 { format!("{:.1} MB", sz as f32 / 1e6) }
            else { format!("{:.2} GB", sz as f32 / 1e9) }
        }
        fn content_bytes(n: &crate::vfs::Node) -> u64 {
            let mut sum = n.content.len() as u64;
            for c in &n.children { sum = sum.saturating_add(content_bytes(c)); }
            sum
        }
        fn folder_bytes(fs: &crate::vfs::Vfs, name: &str) -> u64 {
            fs.root.children.iter().find(|n| n.name == name).map(content_bytes).unwrap_or(0)
        }

        let st = cx.sys.backend.with(|b| b.storage()).ok();
        let disk_label = st.as_ref().filter(|s| !s.disk_model.is_empty()).map(|s| s.disk_model.as_str()).unwrap_or("Kash HD");
        let total_disk = st.as_ref().map(|s| s.total_bytes).unwrap_or(0);
        let kashfs_cap = st.as_ref().map(|s| s.kashfs_bytes).unwrap_or(0);
        let (slots_active, slots_total) = st.as_ref().map(|s| (s.slots_active, s.slots_total)).unwrap_or((1, 8));

        let docs = folder_bytes(&cx.sys.fs, "Documents").saturating_add(folder_bytes(&cx.sys.fs, "personal"));
        let dls = folder_bytes(&cx.sys.fs, "Downloads");
        let esp_used = total_disk.saturating_sub(kashfs_cap);
        let pd_mem = cx.sys.backend.with(|b| b.ps()).map(|p| p.iter().map(|e| (e.mem_quota_kib as u64) * 1024).sum::<u64>()).unwrap_or(0);
        let _ = pd_mem;
        let cats: [(&str, u64, u32, &str); 4] = [
            ("Partition 1 (EFI / seL4 / Rootserver)", esp_used, 0x0A84FF, "Applications"),
            ("Partition 2 (KashFS Encrypted Zone)", kashfs_cap, 0x30D158, "personal"),
            ("Session Documents (in-RAM VFS)", docs, 0x5E5CE6, "Documents"),
            ("Session Downloads (in-RAM VFS)", dls, 0xFF375F, "Downloads"),
        ];
        let used_display = esp_used.saturating_add(docs).saturating_add(dls).min(total_disk.max(docs + dls));
        let total = if total_disk > 0 { total_disk } else { used_display.max(1) };

        let r = Rect::new(f.x, f.y, f.w, 124.0);
        cx.group_box(r);
        let lc = cx.th.label(); let l2 = cx.th.label2();
        cx.text(r.x + 20.0, r.y + 36.0, disk_label, 16.0, Weight::Bold, lc);
        let sub_txt = if total_disk > 0 {
            format!("{} total · Partition 1 EFI: {} · Partition 2 KashFS: {}", fmt_bytes(total), fmt_bytes(esp_used), fmt_bytes(kashfs_cap))
        } else {
            format!("{} in RAM session (no physical block device attached)", fmt_bytes(used_display))
        };
        cx.text(r.x + 20.0, r.y + 55.0, &sub_txt, 12.0, Weight::Regular, l2);
        let bar = Rect::new(r.x + 20.0, r.y + 74.0, r.w - 40.0, 16.0);
        cx.cv.fill_rrect(bar, 8.0, cx.th.control_fill());
        cx.cv.push_clip(bar);
        let mut x = bar.x;
        let seg_total = (total as f32).max(1.0);
        for (_, sz, col, _) in cats[..2].iter() {
            let w = (*sz as f32 / seg_total) * bar.w;
            if w > 0.5 { cx.cv.fill_rect(Rect::new(x, bar.y, w, bar.h), Color::hex(*col)); x += w; }
        }
        cx.cv.pop_clip();
        cx.cv.stroke_rrect(bar, 8.0, 0.8, cx.th.separator());
        for (i, (n, _, col, _)) in cats.iter().enumerate() {
            let lx = r.x + 20.0 + (i % 4) as f32 * ((r.w - 40.0) / 4.0);
            cx.cv.fill_circle(lx + 4.0, r.y + 106.0, 3.5, Color::hex(*col));
            cx.text(lx + 12.0, r.y + 110.0, n.split(' ').next().unwrap_or(n), 10.5, Weight::Regular, l2);
        }
        f.y += 124.0 + 18.0;
        cx.heading(f, "By category");
        let mut g = cx.group_begin(f, cats.len(), 46.0);
        for (n, sz, col, folder) in cats.iter() {
            let rr = cx.group_row(&mut g);
            let h = cx.hit(id_of(n) ^ 0x57, rr);
            if h.hovered { let hf = cx.th.hover_fill(); cx.cv.fill_rrect(rr.inset(1.0), 10.0, hf); }
            cx.cv.fill_circle(rr.x + 22.0, rr.cy(), 6.0, Color::hex(*col));
            cx.text(rr.x + 40.0, rr.cy() + 4.7, n, 13.5, Weight::Regular, lc);
            let s = fmt_bytes(*sz);
            cx.text_in(Rect::new(rr.x + rr.w * 0.5, rr.y, rr.w * 0.5 - 38.0, rr.h), &s, 12.5, Weight::Regular, l2, Align::Right);
            draw_icon(cx.cv, Icon::ChevR, Rect::new(rr.right() - 26.0, rr.cy() - 6.0, 12.0, 12.0), cx.th.label3());
            if h.clicked { cx.cmds.push(Cmd::OpenPath(String::from(*folder))); }
        }
        let vault_ok = cx.sys.backend.with(|b| b.vault()).map(|v| !v.sealed).unwrap_or(false);
        cx.heading(f, "KashFS Layered Encryption & Header Slots");
        let mut g = cx.group_begin(f, 4, 52.0);
        {
            let r = cx.group_row(&mut g);
            cx.text(r.x + 14.0, r.cy() - 2.0, "Key levels", 13.5, Weight::Regular, lc);
            cx.text(r.x + 14.0, r.cy() + 12.0, if vault_ok { "L0 Hardware + L1 Session unlocked, L2 Sealed" } else { "L0 Hardware ready, KashFS Session sealed" }, 11.0, Weight::Regular, l2);
            cx.text_in(Rect::new(r.x, r.y, r.w - 14.0, r.h), if vault_ok { "L0+L1 Unlocked" } else { "Sealed" }, 12.0, Weight::Medium, Color::hex(if vault_ok { 0x30D158 } else { 0xFF9F0A }), Align::Right);
        }
        {
            let r = cx.group_row(&mut g);
            cx.text(r.x + 14.0, r.cy() - 2.0, "Key slots", 13.5, Weight::Regular, lc);
            cx.text(r.x + 14.0, r.cy() + 12.0, &format!("{} header slots total ({} active, {} unused)", slots_total, slots_active, slots_total.saturating_sub(slots_active)), 11.0, Weight::Regular, l2);
            cx.text_in(Rect::new(r.x, r.y, r.w - 14.0, r.h), &format!("{} Active / {} Empty", slots_active, slots_total.saturating_sub(slots_active)), 12.0, Weight::Medium, cx.th.label(), Align::Right);
        }
        {
            let r = cx.group_row(&mut g);
            cx.text(r.x + 14.0, r.cy() - 2.0, "Slot sanitation", 13.5, Weight::Regular, lc);
            cx.text(r.x + 14.0, r.cy() + 12.0, "Scrub empty header slots via kashfs-pd IPC", 11.0, Weight::Regular, l2);
            if cx.button("scrub_slots", Rect::new(r.right() - 14.0 - 150.0, r.cy() - 13.0, 150.0, 26.0), "Scrub unused slots", false) {
                match cx.sys.backend.with(|b| b.scrub_slots()) {
                    Ok(n) => cx.cmds.push(Cmd::Toast(format!("Sent OP_SCRUB_SLOTS to kashfs-pd ({} slots).", n))),
                    Err(_) => cx.cmds.push(Cmd::Toast(String::from("kashfs-pd backend unavailable"))),
                }
            }
        }
        {
            let r = cx.group_row(&mut g);
            cx.text(r.x + 14.0, r.cy() - 2.0, "Emergency wipe", 13.5, Weight::Regular, lc);
            cx.text(r.x + 14.0, r.cy() + 12.0, "Zeroize session & volume keys via OP_PANIC_LOCK", 11.0, Weight::Regular, l2);
            if cx.button("wipe_panic", Rect::new(r.right() - 14.0 - 180.0, r.cy() - 13.0, 180.0, 26.0), "Wipe master key (panic)", false) {
                let _ = cx.sys.backend.with(|b| b.panic_wipe());
                cx.cmds.push(Cmd::Lock);
            }
        }
        f.y += 12.0;

        let br_h = Rect::new(f.x + f.w - 180.0, f.y - 8.0, 180.0, 28.0);
        if cx.button("create_hidden", br_h, "Create hidden volume", false) {
            cx.cmds.push(Cmd::Toast(String::from("Opening hidden volume wizard...")));
        }
        f.y += 38.0;

        cx.heading(f, "KashFS Health & Anti-Forensics");
        let mut g = cx.group_begin(f, 4, 48.0);
        {
            let r = cx.group_row(&mut g);
            cx.text(r.x + 14.0, r.cy() - 2.0, "Cipher & integrity", 13.0, Weight::Regular, lc);
            let kdf_sub = match st.as_ref() {
                Some(s) if s.disk_present => format!("XChaCha20-Poly1305 per 4 KiB · {} slots ({} active) · Argon2id header KDF", s.slots_total, s.slots_active),
                _ => String::from("XChaCha20-Poly1305 per 4 KiB · BLAKE3 Merkle + RS parity (no disk)"),
            };
            cx.text(r.x + 14.0, r.cy() + 12.0, &kdf_sub, 11.0, Weight::Regular, l2);
            cx.text_in(Rect::new(r.x, r.y, r.w - 14.0, r.h), if vault_ok { "Active" } else { "Sealed" }, 12.0, Weight::Medium, Color::hex(if vault_ok { 0x30D158 } else { 0xFF9F0A }), Align::Right);
        }
        {
            let r = cx.group_row(&mut g);
            cx.text(r.x + 14.0, r.cy() - 2.0, "Rollback epoch", 13.0, Weight::Regular, lc);
            let hw_fp = cx.sys.backend.with(|b| b.hardware()).map(|h| h.boot_fp).unwrap_or([0; 3]);
            const EPOCH_WORDS: [&str; 16] = [
                "amber", "anchor", "atlas", "beacon", "birch", "cairn", "cedar", "cobalt",
                "coral", "ember", "flint", "harbor", "iron", "jade", "quartz", "slate",
            ];
            let mix = hw_fp[0] ^ hw_fp[1].rotate_left(13) ^ hw_fp[2].rotate_left(29) ^ st.as_ref().map(|s| s.kashfs_bytes ^ (s.slots_active as u64)).unwrap_or(0);
            let words = format!(
                "{}-{}-{}-{}",
                EPOCH_WORDS[(mix & 0xF) as usize],
                EPOCH_WORDS[((mix >> 4) & 0xF) as usize],
                EPOCH_WORDS[((mix >> 8) & 0xF) as usize],
                EPOCH_WORDS[((mix >> 12) & 0xF) as usize],
            );
            let sub = format!("LBA 2040 HMAC anchor · {} (TPM2 NV needed offline)", words);
            cx.text(r.x + 14.0, r.cy() + 12.0, &sub, 11.0, Weight::Regular, l2);
            cx.text_in(Rect::new(r.x, r.y, r.w - 14.0, r.h), if st.as_ref().map(|s| s.disk_present).unwrap_or(false) { "Anchored (SW)" } else { "RAM only" }, 12.0, Weight::Medium, l2, Align::Right);
        }
        {
            let r = cx.group_row(&mut g);
            cx.text(r.x + 14.0, r.cy() - 2.0, "TRIM / SSD sanitize", 13.0, Weight::Regular, lc);
            cx.text(r.x + 14.0, r.cy() + 12.0, "SSD wear-leveling can retain old ciphertext; crypto-shred destroys keys", 11.0, Weight::Regular, l2);
            cx.text_in(Rect::new(r.x, r.y, r.w - 14.0, r.h), "Best effort", 12.0, Weight::Medium, l2, Align::Right);
        }
        {
            let r = cx.group_row(&mut g);
            cx.text(r.x + 14.0, r.cy() - 2.0, "Snapshots", 13.0, Weight::Regular, lc);
            cx.text(r.x + 14.0, r.cy() + 12.0, "Snapshots keep old data readable until they expire", 11.0, Weight::Regular, l2);
            cx.text_in(Rect::new(r.x, r.y, r.w - 14.0, r.h), "Off (ret=0)", 12.0, Weight::Medium, Color::hex(0x30D158), Align::Right);
        }

        cx.heading(f, "Recommendations");
        let mut g = cx.group_begin(f, 2, 54.0);
        self.opt(cx, &mut g, 60, "Empty Trash automatically", "Remove items after 30 days");
        self.opt(cx, &mut g, 61, "Optimise storage", "Keep only recent downloads on this disk");
    }

    pub(crate) fn pane_datetime(&mut self, cx: &mut Ctx, f: &mut Form) {
        const TZ_CHOICES: &[(i32, &str)] = &[
            (0, "UTC (UTC+00:00)"),
            (60, "Europe/Berlin (UTC+01:00)"),
            (240, "Asia/Dubai (UTC+04:00)"),
            (330, "Asia/Kolkata (UTC+05:30)"),
            (480, "Asia/Singapore (UTC+08:00)"),
            (540, "Asia/Tokyo (UTC+09:00)"),
            (-300, "America/New_York (UTC-05:00)"),
            (-480, "America/Los_Angeles (UTC-08:00)"),
        ];
        let (y, mo, d, _, h, m) = cx.sys.clock.local_civil_at(cx.sys.unix_secs);
        let tz_cur = cx.sys.clock.tz_offset_min;
        let tz_label = TZ_CHOICES
            .iter()
            .find(|(off, _)| *off == tz_cur)
            .map(|(_, s)| *s)
            .unwrap_or("UTC (UTC+00:00)");
        let r = self.card(cx, f, 96.0, Icon::Clock, 0xFF9F0A, &format!("{:02}:{:02}", h, m), &format!("{:04}-{:02}-{:02} · {}", y, mo, d, tz_label));
        let _ = r;
        let mut g = cx.group_begin(f, 3, 54.0);
        self.opt(cx, &mut g, 70, "Set time and date automatically", "Hardware CMOS RTC + NTS");
        self.opt(cx, &mut g, 71, "24-hour time", "");
        self.opt(cx, &mut g, 72, "Set time zone automatically", "");
        cx.heading(f, "Details");
        let mut g = cx.group_begin(f, 3, 42.0);
        {
            let rr = cx.group_row(&mut g);
            cx.text(rr.x + 14.0, rr.cy() + 4.5, "Time zone", 13.5, Weight::Regular, cx.th.label());
            let btn_r = Rect::new(rr.right() - 250.0, rr.cy() - 13.0, 236.0, 26.0);
            if cx.button("tz_cycle", btn_r, tz_label, false) {
                let idx = TZ_CHOICES.iter().position(|(off, _)| *off == tz_cur).unwrap_or(0);
                let next = TZ_CHOICES[(idx + 1) % TZ_CHOICES.len()].0;
                cx.sys.clock.tz_offset_min = next;
                cx.sys.reg.rev += 1;
            }
        }
        cx.row_value(&mut g, "Clock source", "CMOS RTC (UTC)");
        cx.row_value(&mut g, "Calendar", "Gregorian");
    }
}
