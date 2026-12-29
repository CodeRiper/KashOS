//! System Settings — edge-to-edge glass sidebar, grouped panes, live-wired controls.
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use crate::anim::*;
use crate::app::*;
use crate::color::*;
use crate::geom::*;
use crate::gfx::*;
use crate::icons::*;
use crate::mathf::*;
use crate::text::*;
use crate::theme::*;
use crate::ui::*;
use crate::wallpaper;

pub const PANES: [(&str, Icon, u32); 33] = [
    ("Wi-Fi", Icon::Wifi, 0x0A84FF), ("Bluetooth", Icon::Bluetooth, 0x0A84FF), ("Network", Icon::Globe, 0x0A84FF), ("Battery", Icon::Battery, 0x30D158),
    ("General", Icon::Gear, 0x8E8E93), ("Appearance", Icon::Palette, 0x1C1C1E), ("Accessibility", Icon::Accessibility, 0x0A84FF), ("Control Center", Icon::Sliders, 0x8E8E93),
    ("Desktop & Dock", Icon::Dock, 0x1C1C1E), ("Displays", Icon::Sun, 0x0A84FF), ("Wallpaper", Icon::Wallpaper, 0x32ADE6),
    ("Notifications", Icon::Bell, 0xFF453A), ("Sound", Icon::Sound, 0xFF375F), ("Focus", Icon::Moon, 0x5E5CE6),
    ("Privacy & Security", Icon::Shield, 0x0A84FF), ("Keyboard", Icon::Keyboard, 0x8E8E93), ("Mouse", Icon::Mouse, 0x8E8E93), ("Users & Groups", Icon::User, 0x0A84FF),
    ("Lock Screen", Icon::Lock, 0x1C1C1E), ("Software Update", Icon::Gear, 0x8E8E93), ("Storage", Icon::Disk, 0x8E8E93), ("Date & Time", Icon::Clock, 0x0A84FF), ("About", Icon::Info, 0x8E8E93),
    ("Security Center", Icon::Shield, 0x30D158), ("Exploit Protection", Icon::Cpu, 0xFF9F0A), ("Device Unlock", Icon::Key, 0xBF5AF2), ("Hardware & Ports", Icon::Usb, 0x636366), ("Network Privacy", Icon::Ghost, 0x5E5CE6), ("Data & Sensors", Icon::Tap, 0x32ADE6),
    ("Desktop Style", Icon::Desktop, 0xBF5AF2), ("Windows & Workspaces", Icon::Columns, 0x0A84FF), ("Sensor Kill Switches", Icon::Shield, 0x64D2FF), ("Widgets", Icon::Apps, 0xFF9F0A),
];
/// Sidebar order (indices into PANES) — the Security section sits right after Focus.
const ORDER: [usize; 33] = [0, 1, 2, 3, 4, 5, 29, 30, 32, 6, 7, 8, 9, 10, 11, 12, 13, 23, 24, 25, 26, 31, 27, 28, 14, 15, 16, 17, 18, 19, 20, 21, 22];
/// Extra search words so “usb”, “mac”, “dns”, “graphene” … find the right pane.
fn keywords(i: usize) -> &'static str { match i { 32 => "widgets cards flyout clock calendar timer stopwatch world clocks to-do todo note sticky quick launch search sensors system", 29 => "style theme windows 11 gnome harmonyos macos taskbar dock top bar start menu activities widgets captions buttons preset layout look", 31 => "sensor kill switch block all sensors camera microphone mic location gps motion accelerometer gyroscope radios wifi bluetooth nfc airplane graphene lockdown", 30 => "window manager tiling snap layouts assist workspaces virtual desktops gaps focus follows mouse animation shake maximise master stack grid spiral", 14 => "privacy permissions apps camera microphone location", 23 => "security score posture profile hardened graphene lockdown", 24 => "exploit memory tagging w^x aslr jit ptrace allocator", 25 => "unlock pin passphrase scramble reboot brute force wipe", 26 => "usb ports bluetooth wifi camera microphone dma iommu hardware", 27 => "network mac dns vpn gateway firewall hostname privacy", 28 => "sensors clipboard storage scopes screenshots exif data", 18 => "lock screen passphrase duress", _ => "" } }
/// Group breaks, as positions in ORDER.
const BREAKS: [usize; 5] = [4, 14, 17, 24, 28];

pub struct Settings {
    pub sel: usize,
    search: FieldState,
    scroll: Scroll,
    sb_scroll: Scroll,
    sb_total: f32,
    pane_t: Spring,
    /// +1 when the newly opened pane sits below the previous one in the sidebar, -1 above: the content slides in from that side
    pane_dir: f32,
    pub(crate) pane_age: f32,
    pub(crate) ring: Spring,
    pub(crate) pin_f: [FieldState; 2],
    pub(crate) pin_msg: (String, bool),
    pub(crate) pin_seed: u32,
    pub(crate) pin_shuf: f32,
    wifi_sel: usize,
    thumbs: Vec<Option<Canvas>>,
    bt_connected: [bool; 3],
    pub(crate) opts: [bool; 96],
    pub(crate) segs: [usize; 8],
    pub(crate) kb: [f32; 2],
    pub(crate) checked: bool,
    privacy: crate::apps::privacy::Privacy,
    pub(crate) pw_f: [FieldState; 4],
    pub(crate) usr: crate::apps::userpane::UserUi,
    pub(crate) dz_f: [FieldState; 3],
    pub(crate) pw_msg: (String, bool),
    pub(crate) dz_msg: (String, bool),
    pub(crate) notif_open: Option<usize>,
}

impl Settings {
    pub fn new() -> Settings {
        let mut s = Settings { sel: 5, search: FieldState::default(), scroll: Scroll::default(), sb_scroll: Scroll::default(), sb_total: 0.0, pane_t: Spring::new(1.0, 0.3, 1.0), pane_dir: 1.0, pane_age: 9.0, ring: Spring::new(0.0, 0.9, 0.82), pin_f: [FieldState { mask: true, ..FieldState::default() }, FieldState { mask: true, ..FieldState::default() }], pin_msg: (String::new(), true), pin_seed: 1, pin_shuf: 1.0, wifi_sel: 0, thumbs: Vec::new(), bt_connected: [true, false, false], opts: Settings::default_opts(), segs: [0, 1, 1, 2, 0, 0, 0, 0], kb: [0.6, 0.4], checked: false, privacy: crate::apps::privacy::Privacy::new(), pw_f: [FieldState { mask: true, ..FieldState::default() }, FieldState { mask: true, ..FieldState::default() }, FieldState { mask: true, ..FieldState::default() }, FieldState::default()], dz_f: [FieldState { mask: true, ..FieldState::default() }, FieldState { mask: true, ..FieldState::default() }, FieldState { mask: true, ..FieldState::default() }], pw_msg: (String::new(), true), dz_msg: (String::new(), true), usr: crate::apps::userpane::UserUi::new(), notif_open: None };
        s.pane_t.snap(1.0);
        for _ in 0..5 { s.thumbs.push(None); }
        s
    }
    fn default_opts() -> [bool; 96] { let mut o = [false; 96]; for i in 0..96 { o[i] = i % 3 != 1; } o }
    pub fn open_pane(&mut self, i: usize) { if i < PANES.len() && i != self.sel { let pos = |k: usize| ORDER.iter().position(|x| *x == k).unwrap_or(0); self.pane_dir = if pos(i) >= pos(self.sel) { 1.0 } else { -1.0 }; self.sel = i; self.scroll = Scroll::default(); self.pane_t.snap(0.0); self.pane_t.set(1.0); self.pane_age = 0.0; self.ring.snap(0.0); } }
}

const SB_W: f32 = 246.0;

impl App for Settings {
    fn kind(&self) -> AppKind { AppKind::Settings }
    fn title(&self) -> String { String::from(PANES[self.sel].0) }
    fn default_size(&self) -> (f32, f32) { (880.0, 640.0) }
    fn min_size(&self) -> (f32, f32) { (700.0, 420.0) }

    fn animating(&self) -> bool { !self.pane_t.settled() || self.pane_age < 1.6 || !self.ring.settled() || self.pin_shuf < 0.999 || self.privacy.animating() || self.scroll.moving() || self.sb_scroll.moving() }
    fn draw(&mut self, cx: &mut Ctx, area: Rect) {
        let th = *cx.th;
        if let Some(p) = cx.sys.settings_pane_request.take() { self.open_pane(p); }
        if !self.search.focused
            && self.sel != 17
            && self.sel != 18
            && self.sel != 25
            && self.pw_f.iter().all(|f| !f.focused)
            && self.dz_f.iter().all(|f| !f.focused)
            && self.pin_f.iter().all(|f| !f.focused)
        {
            for k in cx.io.keys.iter() {
                if !k.ctrl && !k.alt && k.key == Key::Char {
                    let target = match k.ch {
                        '1' => Some(23), // Security Center & Physical Security
                        '2' => Some(14), // Privacy & Security Logs
                        '3' => Some(26), // Hardware & Ports / USB
                        '4' => Some(22), // About & Capabilities
                        '5' => Some(20), // Storage
                        '6' => Some(27), // Network Privacy
                        _ => None,
                    };
                    if let Some(p) = target {
                        self.open_pane(p);
                    }
                }
            }
        }
        if let Some(n) = cx.sys.privacy_request.take() { self.open_pane(14); self.privacy.goto_app(&cx.sys.reg, &n); self.scroll = Scroll::default(); }
        if cx.sys.privacy_goto_log { cx.sys.privacy_goto_log = false; self.open_pane(14); self.privacy.goto_log(); self.scroll = Scroll::default(); }
        if self.privacy.nav_changed { self.privacy.nav_changed = false; self.scroll = Scroll::default(); }
        self.pane_t.update(cx.io.dt);
        self.pane_age = (self.pane_age + cx.io.dt.min(0.05)).min(9.0);
        self.pin_shuf = (self.pin_shuf + cx.io.dt.min(0.05) * 3.2).min(1.0);
        let content = Rect::new(SB_W, 0.0, area.w - SB_W, area.h);
        let sb = Rect::new(0.0, 0.0, SB_W, area.h);
        let mut st = th.glass(GlassKind::Sidebar, 0.0);
        st.bezel = 0.0; st.spec = 0.0; st.refraction = 0.0;
        cx.glass_style(sb, &st);
        cx.cv.fill_rect(content, th.window_bg());

        cx.cv.push_clip(content);
        let pw = (content.w - 56.0).min(580.0);
        let px = content.x + (content.w - pw) * 0.5;
        let tt = saturate(self.pane_t.x);
        let mut form = Form { x: px + self.pane_dir * 34.0 * (1.0 - tt) * (1.0 - tt), y: 72.0 - self.scroll.y + (1.0 - tt) * 10.0, w: pw };
        let y0 = form.y;
        let sel = self.sel;
        match sel {
            0 => self.pane_wifi(cx, &mut form),
            1 => self.pane_bluetooth(cx, &mut form),
            2 => self.pane_network(cx, &mut form),
            3 => self.pane_battery(cx, &mut form),
            4 => self.pane_general(cx, &mut form),
            5 => self.pane_appearance(cx, &mut form),
            6 => self.pane_accessibility(cx, &mut form),
            7 => self.pane_control_center(cx, &mut form),
            8 => self.pane_dock(cx, &mut form),
            9 => self.pane_displays(cx, &mut form),
            10 => self.pane_wallpaper(cx, &mut form),
            11 => self.pane_notifications(cx, &mut form),
            12 => self.pane_sound(cx, &mut form),
            13 => self.pane_focus(cx, &mut form),
            14 => self.privacy.draw(cx, &mut form),
            15 => self.pane_keyboard(cx, &mut form),
            18 => self.pane_lock(cx, &mut form),
            19 => self.pane_update(cx, &mut form),
            20 => self.pane_storage(cx, &mut form),
            21 => self.pane_datetime(cx, &mut form),
            22 => self.pane_about(cx, &mut form),
            23 => self.pane_sec_center(cx, &mut form),
            24 => self.pane_exploit(cx, &mut form),
            25 => self.pane_unlock(cx, &mut form),
            26 => self.pane_hardware(cx, &mut form),
            27 => self.pane_netpriv(cx, &mut form),
            28 => self.pane_data(cx, &mut form),
            29 => self.pane_style(cx, &mut form),
            30 => self.pane_wm(cx, &mut form),
            31 => self.pane_sensors(cx, &mut form),
            32 => self.pane_widgets(cx, &mut form),
            16 => self.pane_mouse(cx, &mut form),
            17 => self.pane_users(cx, &mut form),
            _ => self.pane_generic(cx, &mut form),
        }
        let total = form.y - y0 + 90.0;
        let hov = cx.hover(content);
        self.scroll.update(cx.io, hov, total - area.h);
        self.scroll.keys(cx.io, area.h - 80.0);
        let wb = th.window_bg();
        if tt < 0.999 { cx.cv.fill_rect(Rect::new(content.x, 54.0, content.w, (content.h - 54.0).max(0.0)), wb.fade((1.0 - tt) * 0.75)); }
        cx.cv.fill_rect(Rect::new(content.x, 0.0, content.w, 54.0), wb.fade(0.985));
        cx.cv.fill_rect(Rect::new(content.x, 54.0, content.w, 26.0), Paint::VGrad { y0: 54.0, y1: 80.0, c0: wb.fade(0.985), c1: wb.fade(0.0) });
        if sel == 14 && self.privacy.nav.len() > 1 {
            let pt = self.privacy.parent_title(&cx.sys.reg);
            let bw = cx.measure(&pt, 13.0, Weight::Medium) + 36.0;
            let br = Rect::new(content.x + 14.0, 16.0, bw, 28.0);
            let h = cx.hit(id_of("privback"), br);
            let hv = cx.anim(id2(id_of("privback"), 1), if h.hovered { 1.0 } else { 0.0 });
            cx.cv.fill_rrect(br, 14.0, th.hover_fill().fade(hv));
            draw_icon(cx.cv, Icon::ChevL, Rect::new(br.x + 8.0, br.cy() - 7.0, 14.0, 14.0), th.accent());
            cx.text(br.x + 26.0, br.cy() + 4.6, &pt, 13.0, Weight::Medium, th.accent());
            if h.clicked { self.privacy.back(); self.scroll = Scroll::default(); }
            let title = self.privacy.title(&cx.sys.reg);
            cx.text_in(Rect::new(content.x, 12.0, content.w, 36.0), &title, 15.0, Weight::Semibold, th.label(), Align::Center);
        } else { cx.text(content.x + 28.0, 38.0, PANES[sel].0, 20.0, Weight::Bold, th.label()); }
        self.scroll.bar(cx, "setscroll", Rect::new(content.x, 58.0, content.w - 1.0, area.h - 66.0));
        cx.cv.pop_clip();

        // sidebar
        cx.cv.fill_rect(Rect::new(SB_W - 1.0, 0.0, 1.0, area.h), th.separator());
        cx.text_field("ssearch", Rect::new(14.0, 50.0, SB_W - 28.0, 30.0), &mut self.search, "Search", Some(Icon::Search));
        let q = self.search.text.to_lowercase();
        let hov_sb = cx.hover(sb);
        self.sb_scroll.update(cx.io, hov_sb, self.sb_total + 16.0 - area.h);
        cx.cv.push_clip(Rect::new(0.0, 88.0, SB_W - 1.0, area.h - 88.0));
        let mut y = 92.0 - self.sb_scroll.y;
        if q.is_empty() {
            let pr = Rect::new(10.0, y, SB_W - 20.0, 58.0);
            let h = cx.hit(id_of("sprof"), pr);
            if h.hovered { cx.cv.fill_rrect(pr, 12.0, th.hover_fill()); }
            let me = cx.sys.users.cur().clone();
            crate::users::avatar(cx, Pt::new(pr.x + 30.0, pr.cy()), 20.0, &me, 1.0);
            let who = cx.sys.who();
            cx.text(pr.x + 60.0, pr.cy() - 3.0, &who, 14.0, Weight::Semibold, th.label());
            cx.text(pr.x + 60.0, pr.cy() + 13.0, if cx.sys.guest_session { "Guest session" } else if me.admin { "Administrator" } else { "Standard user" }, 11.5, Weight::Regular, th.label2());
            if h.clicked { self.open_pane(17); }
            y += 70.0;
        }
        for (pos, &i) in ORDER.iter().enumerate() {
            let (name, ic, col) = &PANES[i];
            if !q.is_empty() && !name.to_lowercase().contains(&q) && !keywords(i).contains(&q) { continue; }
            if q.is_empty() && BREAKS.contains(&pos) { y += 10.0; }
            let r = Rect::new(10.0, y, SB_W - 20.0, 32.0);
            let h = cx.hit(id_of(name) ^ 0x5E, r);
            let cur = i == self.sel;
            let t = cx.anim(id2(id_of(name), 0x5F), if cur { 1.0 } else { 0.0 });
            if t > 0.01 { cx.cv.fill_rrect(r, 11.0, th.accent().fade(t)); }
            else if h.hovered { cx.cv.fill_rrect(r, 11.0, th.hover_fill()); }
            let tile = Rect::new(r.x + 8.0, r.y + 5.0, 22.0, 22.0);
            let tcol = if *col == 0x1C1C1E && th.is_dark() { Color::hex(0x636366) } else { Color::hex(*col) };
            cx.cv.fill_rrect(tile, 6.0, Paint::VGrad { y0: tile.y, y1: tile.bottom(), c0: tcol.lighten(0.18), c1: tcol });
            draw_icon(cx.cv, *ic, tile.inset(3.5), Color::WHITE);
            let tc = th.label().mix(Color::WHITE, t);
            cx.text_in(Rect::new(r.x + 40.0, r.y, r.w - 44.0, r.h), name, 13.0, Weight::Regular, tc, Align::Left);
            if h.clicked { self.open_pane(i); }
            y += 33.0;
        }
        self.sb_total = y + self.sb_scroll.y;
        self.sb_scroll.bar(cx, "sbscroll", Rect::new(0.0, 90.0, SB_W - 3.0, area.h - 98.0));
        cx.cv.pop_clip();
    }
}

impl Settings {
    fn pane_wifi(&mut self, cx: &mut Ctx, f: &mut Form) {
        let mut g = cx.group_begin(f, 1, 48.0);
        let mut on = cx.sys.wifi;
        cx.row_toggle(&mut g, "wifi_on", "Wi-Fi Radio Policy", "Hardware radio blocked when disabled or kill-switched", &mut on);
        cx.sys.wifi = on;
        let has_wifi = cx.sys.backend.with(|b| b.hardware()).map(|h| h.has_wifi).unwrap_or(false);
        cx.heading(f, "Hardware Status");
        let mut g = cx.group_begin(f, 1, 48.0);
        if !has_wifi {
            cx.row_note(&mut g, "802.11 Controller", "No Wi-Fi hardware / wireless driver active (use wired Ethernet or Gateway)");
        } else if !on {
            cx.row_note(&mut g, "802.11 Controller", "Software radio switch is off");
        } else {
            cx.row_value(&mut g, "802.11 Controller", "Hardware present (managed by net-pd / gateway-pd)");
        }
    }

    fn pane_bluetooth(&mut self, cx: &mut Ctx, f: &mut Form) {
        let mut g = cx.group_begin(f, 1, 48.0);
        let mut on = cx.sys.bluetooth;
        cx.row_toggle(&mut g, "bt_on", "Bluetooth Radio Policy", "", &mut on);
        cx.sys.bluetooth = on;
        let has_bt = cx.sys.backend.with(|b| b.hardware()).map(|h| h.has_bt).unwrap_or(false);
        cx.heading(f, "Hardware Status");
        let mut g = cx.group_begin(f, 1, 48.0);
        if !has_bt {
            cx.row_note(&mut g, "Bluetooth HCI", "No Bluetooth hardware / HCI driver detected");
        } else {
            cx.row_value(&mut g, "Bluetooth HCI", if on { "Enabled" } else { "Disabled" });
        }
    }

    fn pane_network(&mut self, cx: &mut Ctx, f: &mut Form) {
        let mut g = cx.group_begin(f, 3, 48.0);
        let hw = cx.sys.backend.with(|b| b.hardware()).ok();
        let net = cx.sys.backend.with(|b| b.net()).ok();
        let nic_name = hw.as_ref().map(|h| h.nic_name.as_str()).unwrap_or("Unavailable");
        let link_str = match net.as_ref() {
            Some(n) if n.link_up => "Link Up (net-pd active)",
            Some(_) => "Link Down",
            None => "No NIC detected",
        };
        cx.row_value(&mut g, "Ethernet Controller", nic_name);
        let gw_active = cx.sys.anon_gateway && net.as_ref().map(|n| n.link_up && n.ip.is_some()).unwrap_or(false);
        cx.row_value(&mut g, "Network Gateway", if !cx.sys.anon_gateway { "Disabled" } else if gw_active { "Active · WireGuard / smoltcp" } else { "Standby (no active WireGuard peer)" });
        let ks = cx.sys.kill_switch;
        cx.row_value(&mut g, "Kill-switch", if ks { "Armed (capability revoke ready)" } else { "Off" });

        cx.heading(f, "Live Interface Telemetry");
        let mut g = cx.group_begin(f, 5, 44.0);
        cx.row_value(&mut g, "Link State", link_str);
        let ip_str = net.as_ref().and_then(|n| n.ip.as_deref()).unwrap_or("Unconfigured (no active DHCP/WG peer)");
        cx.row_value(&mut g, "IP Address", ip_str);
        let mac_str = net.as_ref().and_then(|n| n.mac.as_deref()).unwrap_or("Unprogrammed / Hardware Read Pending");
        cx.row_value(&mut g, "Hardware MAC (per-boot)", mac_str);
        let pkt_str = net.as_ref().map(|n| format!("TX {} pkts · RX {} pkts", n.tx_pkts, n.rx_pkts)).unwrap_or_else(|| String::from("0 TX · 0 RX"));
        cx.row_value(&mut g, "Packet Counters", &pkt_str);
        let pf = cx.sys.packet_filter;
        cx.row_value(&mut g, "Packet Filter", if pf { "Default-deny" } else { "Off" });
    }

    fn pane_battery(&mut self, cx: &mut Ctx, f: &mut Form) {
        let r = Rect::new(f.x, f.y, f.w, 120.0);
        cx.group_box(r);
        let lc = cx.th.label(); let l2 = cx.th.label2();
        let batt = cx.sys.host.and_then(|h| h.battery_pct.map(|p| (p, h.charging)));
        if let Some((pct, chg)) = batt {
            cx.text(r.x + 20.0, r.y + 42.0, &format!("{}%", pct), 34.0, Weight::Bold, lc);
            cx.text(r.x + 20.0, r.y + 64.0, if chg { "Charging on AC adapter" } else { "Running on battery" }, 12.5, Weight::Regular, l2);
        } else {
            cx.text(r.x + 20.0, r.y + 44.0, "AC Power", 26.0, Weight::Bold, lc);
            cx.text(r.x + 20.0, r.y + 72.0, "No ACPI battery detected on this hardware / VM", 12.5, Weight::Regular, l2);
        }
        f.y += 138.0;
        cx.heading(f, "Power Status");
        let mut g = cx.group_begin(f, 1, 48.0);
        cx.row_note(&mut g, "Power management", "Sleep & Shutdown execute ACPI / PS/2 reset commands via rootserver");
    }

    fn pane_general(&mut self, cx: &mut Ctx, f: &mut Form) {
        let r = Rect::new(f.x, f.y, f.w, 170.0);
        cx.group_box(r);
        cx.app_icon(AppKind::About, Rect::new(r.cx() - 44.0, r.y + 18.0, 88.0, 88.0));
        let lc = cx.th.label(); let l2 = cx.th.label2();
        cx.text_in(Rect::new(r.x, r.y + 112.0, r.w, 22.0), "KashOS", 18.0, Weight::Bold, lc, Align::Center);
        cx.text_in(Rect::new(r.x, r.y + 136.0, r.w, 18.0), "Version 0.3 · seL4 17.0.0 Microkernel", 12.0, Weight::Regular, l2, Align::Center);
        f.y += 188.0;
        let hw = cx.sys.backend.with(|b| b.hardware()).ok();
        let mem = cx.sys.backend.with(|b| b.mem()).ok();
        let tests = cx.sys.backend.with(|b| b.selftest()).ok();
        let vault = cx.sys.backend.with(|b| b.vault()).ok();
        let mem_str = mem.as_ref().map(|m| format!("{} MiB total ({} MiB free)", m.total_kib / 1024, m.free_kib / 1024)).unwrap_or_else(|| String::from("Probing..."));
        let cpu_str = hw.as_ref().map(|h| format!("x86-64 · {} cores · {}", h.cpu_cores, if h.cpu_model.is_empty() { h.cpu_vendor.as_str() } else { h.cpu_model.as_str() })).unwrap_or_else(|| String::from("x86-64"));
        let test_str = tests.as_ref().map(|t| format!("{} / {} passed", t.iter().filter(|x| x.ok).count(), t.len())).unwrap_or_else(|| String::from("Unavailable"));
        let vault_str = vault.as_ref().map(|v| if v.sealed { "KashFS · L0 Ready (Session sealed)" } else { "KashFS · Unlocked" }).unwrap_or("Unknown");
        cx.heading(f, "About");
        let mut g = cx.group_begin(f, 7, 40.0);
        cx.row_value(&mut g, "Kernel", "seL4 17.0.0 + local patches (debug, NOT verified)");
        cx.row_value(&mut g, "Processor", &cpu_str);
        cx.row_value(&mut g, "Memory", &mem_str);
        cx.row_value(&mut g, "Runtime self-tests", &test_str);
        cx.row_value(&mut g, "Encrypted storage", vault_str);
        cx.row_value(&mut g, "Display server", "kash-ui-core (unprivileged ui-pd GOP compositor)");
        cx.row_value(&mut g, "Assurance level", "research-grade, unaudited");
        if cx.button("gen_full_about", Rect::new(f.x + f.w - 190.0, f.y - 6.0, 190.0, 28.0), "Full Hardware Audit →", false) {
            cx.sys.settings_pane_request = Some(22);
        }
        f.y += 34.0;
        cx.heading(f, "Developer Mode");
        let mut g = cx.group_begin(f, 1, 52.0);
        let mut dm = cx.sys.dev_mode;
        cx.row_toggle(&mut g, "gen_dev_mode", "Allow unsigned .kapp bundles", "Shows a persistent banner while enabled; keep off for daily use", &mut dm);
        if dm != cx.sys.dev_mode {
            cx.sys.dev_mode = dm;
            cx.cmds.push(Cmd::Toast(String::from(if dm { "Developer Mode enabled (unsigned .kapp allowed)" } else { "Developer Mode disabled (Ed25519 signature required)" })));
        }
    }

    fn pane_appearance(&mut self, cx: &mut Ctx, f: &mut Form) {
        cx.heading(f, "Appearance");
        let cw = (f.w - 24.0) / 3.0;
        let names = ["Light", "Dark", "Auto"];
        for i in 0..3 {
            let r = Rect::new(f.x + i as f32 * (cw + 12.0), f.y, cw, 104.0);
            let sel = match (cx.sys.appearance, i) { (Appearance::Light, 0) | (Appearance::Dark, 1) | (Appearance::Auto, 2) => true, _ => false };
            let h = cx.hit(id_of(names[i]) ^ 0x41, r);
            if h.clicked { cx.sys.appearance = match i { 0 => Appearance::Light, 1 => Appearance::Dark, _ => Appearance::Auto }; }
            let t = cx.anim(id2(id_of(names[i]), 0x42), if sel { 1.0 } else { 0.0 });
            let box_r = Rect::new(r.x, r.y, r.w, 78.0);
            let acc = cx.th.accent();
            cx.cv.fill_rrect(box_r.inset(-3.0 * t), 12.0 + 3.0 * t, acc.fade(t));
            cx.cv.fill_rrect(box_r.inset(1.5), 10.0, Paint::Linear { p0: Pt::new(box_r.x, box_r.y), p1: Pt::new(box_r.right(), box_r.bottom()), c0: Color::hex(0x6BA7FF), c1: Color::hex(0xB48CFF) });
            let halves = if i == 2 { 2 } else { 1 };
            for half in 0..halves {
                let dark = if i == 2 { half == 1 } else { i == 1 };
                let wr = if i == 2 { Rect::new(box_r.x + 12.0 + half as f32 * (box_r.w / 2.0 - 10.0), box_r.y + 14.0, box_r.w / 2.0 - 14.0, 52.0) } else { Rect::new(box_r.x + 18.0, box_r.y + 14.0, box_r.w - 36.0, 52.0) };
                cx.cv.fill_rrect(wr, 6.0, if dark { Color::hex(0x2B2B30) } else { Color::hex(0xF7F7FA) });
                cx.cv.fill_rrect(Rect::new(wr.x, wr.y, wr.w * 0.28, wr.h), 6.0, if dark { Color::hex(0x3A3A42) } else { Color::hex(0xE4E6EE) });
                cx.cv.fill_rrect(Rect::new(wr.x + wr.w * 0.36, wr.y + 10.0, wr.w * 0.4, 5.0), 2.5, if dark { Color::hex(0x777782) } else { Color::hex(0xB8BBC8) });
                cx.cv.fill_rrect(Rect::new(wr.x + wr.w * 0.36, wr.y + 22.0, wr.w * 0.5, 5.0), 2.5, acc);
            }
            let lc = cx.th.label();
            cx.text_in(Rect::new(r.x, r.y + 80.0, r.w, 22.0), names[i], 12.5, if sel { Weight::Semibold } else { Weight::Regular }, lc, Align::Center);
        }
        f.y += 122.0;
        cx.heading(f, "Accent colour");
        let g = Rect::new(f.x, f.y, f.w, 60.0);
        cx.group_box(g);
        for (i, (name, l, d)) in ACCENTS.iter().enumerate() {
            let c = cx.th.pick(*l, *d);
            let cxp = g.x + 26.0 + i as f32 * ((g.w - 40.0) / 9.0);
            let r = Rect::new(cxp - 14.0, g.cy() - 14.0, 28.0, 28.0);
            let h = cx.hit(id_of(name) ^ 0x43, r.inset(-3.0));
            if h.clicked { cx.sys.accent = i; }
            let t = cx.anim(id2(id_of(name), 0x44), if cx.sys.accent == i { 1.0 } else { 0.0 });
            let hv = cx.anim(id2(id_of(name), 0x45), if h.hovered { 1.0 } else { 0.0 });
            cx.cv.fill_circle(r.cx(), r.cy(), 12.0 + hv * 1.5, c);
            if t > 0.01 { cx.cv.ring(r.cx(), r.cy(), 16.5, 2.0, c.fade(t)); draw_icon(cx.cv, Icon::Check, r.inset(7.0), Color::WHITE.fade(t)); }
        }
        f.y += 78.0;
        cx.heading(f, "Liquid Glass");
        let pr = Rect::new(f.x, f.y, f.w, 132.0);
        cx.cv.push_clip(pr);
        cx.cv.fill_rrect(pr, 14.0, Paint::Linear { p0: Pt::new(pr.x, pr.y), p1: Pt::new(pr.right(), pr.bottom()), c0: Color::hex(0xFF8A5C), c1: Color::hex(0x5C6BFF) });
        for (i, c) in [0xFFD60Au32, 0x30D158, 0xFF2D55, 0x64D2FF, 0xBF5AF2].iter().enumerate() {
            cx.cv.fill_circle(pr.x + 60.0 + i as f32 * 100.0, pr.cy() + if i % 2 == 0 { -22.0 } else { 20.0 }, 30.0, Color::hex(*c));
        }
        cx.cv.pop_clip();
        cx.cv.stroke_rrect(pr, 14.0, 0.8, cx.th.separator());
        let gp = Rect::new(pr.x + 60.0, pr.cy() - 30.0, pr.w - 120.0, 60.0);
        let sh = cx.th.shadow(0.25);
        cx.cv.shadow_rrect(gp.offset(0.0, 6.0), 30.0, 14.0, sh, false);
        cx.glass(gp, GlassKind::Dock, 30.0);
        let lc = cx.th.label();
        cx.text_in(gp, "KashOS · Liquid Glass", 15.0, Weight::Semibold, lc, Align::Center);
        f.y += 150.0;
        let mut g = cx.group_begin(f, 5, 52.0);
        let mut tint = 1.0 - cx.sys.clarity;
        if cx.row_slider(&mut g, "glass_slider", "Look", &mut tint, "Clear", "Tinted") { cx.sys.clarity = 1.0 - tint; }
        let mut v = cx.sys.glass_blur; if cx.row_slider(&mut g, "glass_blur", "Blur", &mut v, "Sharp", "Frosted") { cx.sys.glass_blur = v; }
        let mut v = cx.sys.glass_refract; if cx.row_slider(&mut g, "glass_refr", "Edge refraction", &mut v, "Flat", "Lens") { cx.sys.glass_refract = v; }
        let mut v = cx.sys.glass_shine; if cx.row_slider(&mut g, "glass_shine", "Highlights", &mut v, "Matte", "Glossy") { cx.sys.glass_shine = v; }
        let mut rt = cx.sys.reduce_transparency;
        cx.row_toggle(&mut g, "reduce_tr", "Reduce transparency", "Replaces glass with a frosted solid", &mut rt);
        cx.sys.reduce_transparency = rt;
        if cx.button("glass_reset", Rect::new(f.x + f.w - 150.0, f.y - 8.0, 150.0, 28.0), "Reset glass", false) { cx.sys.clarity = 0.55; cx.sys.glass_blur = 0.5; cx.sys.glass_refract = 0.5; cx.sys.glass_shine = 0.5; cx.sys.glass_surf = [0.5; 5]; }
        f.y += 30.0;
        cx.heading(f, "All glass at once");
        let mut g = cx.group_begin(f, 1, 56.0);
        let mut all = (cx.sys.glass_surf.iter().sum::<f32>() + cx.sys.dock_glass) / 6.0;
        if cx.row_slider(&mut g, "gs_all", "Glass transparency", &mut all, "Clear", "Opaque") { for i in 0..5 { cx.sys.glass_surf[i] = all; } cx.sys.dock_glass = all; }
        cx.caption(f, "One slider for every glass surface including the Dock, like macOS 27. The sliders below fine-tune each surface.");
        cx.heading(f, "Transparency by surface");
        let mut g = cx.group_begin(f, 5, 52.0);
        for (i, (id, label)) in [("gs0", "Menu bar"), ("gs1", "Windows & sidebars"), ("gs2", "Menus & popovers"), ("gs3", "Buttons & controls"), ("gs4", "Widgets & overview")].iter().enumerate() {
            let mut v = cx.sys.glass_surf[i];
            if cx.row_slider(&mut g, id, label, &mut v, "Clear", "Frosted") { cx.sys.glass_surf[i] = v; }
        }
        cx.caption(f, "Each slider changes only that kind of glass; the middle is the stock look. The Dock has its own transparency slider in Desktop & Dock.");
        cx.heading(f, "Motion");
        let mut g = cx.group_begin(f, 2, 54.0);
        let mut v = cx.sys.fx_hud; cx.row_toggle(&mut g, "fx_hud", "Volume & brightness HUD", "A glass pill above the Dock while they change · Ctrl Alt ↑ ↓ volume, add Shift for brightness", &mut v); cx.sys.fx_hud = v;
        let mut v = cx.sys.fx_morph; cx.row_toggle(&mut g, "fx_morph", "Morph popovers", "Dock stacks and menus grow out of the icon they belong to", &mut v); cx.sys.fx_morph = v;
        cx.caption(f, "Reduce motion (Accessibility) turns popover morphing off.");
    }

    /// Live picture of the Dock's zoom curve with the current amount and spread; the pointer follows the mouse while it is over the card.
    fn zoom_preview(&mut self, cx: &mut Ctx, f: &mut Form) {
        let mut g = cx.group_begin(f, 1, 112.0);
        let r = cx.group_row(&mut g);
        let on = cx.sys.dock_magnify_on;
        let (peak, spread) = (if on { crate::shell::dock::zoom_peak(cx.sys.dock_magnify) } else { 1.0 }, cx.sys.dock_zoom_spread);
        let n = 11usize; let base = 22.0f32; let gap = 5.0f32;
        let rest = n as f32 * base + (n as f32 - 1.0) * gap;
        let x0 = r.cx() - rest * 0.5;
        let hov = cx.hover(r);
        let tgt = if hov { cx.io.mouse.x.clamp(x0, x0 + rest) } else { r.cx() };
        let px = cx.anim(id_of("zp_x"), tgt);
        // scales on the at-rest centres, then lay out like the real Dock does (widths grow, neighbours are pushed apart)
        let mut sc = [1.0f32; 11];
        for i in 0..n { let c = x0 + base * 0.5 + i as f32 * (base + gap); sc[i] = crate::shell::dock::zoom_scale((px - c) / base, peak, spread); }
        let total: f32 = (0..n).map(|i| base * sc[i]).sum::<f32>() + gap * (n as f32 - 1.0);
        let mut x = r.cx() - total * 0.5;
        let by = r.bottom() - 14.0;
        let acc = cx.th.accent();
        cx.cv.fill_rrect(Rect::new(r.cx() - total * 0.5 - 10.0, by - base - 4.0, total + 20.0, base + 14.0), 12.0, cx.th.pick(Color::rgba(0, 0, 0, 18), Color::rgba(255, 255, 255, 22)));
        for i in 0..n {
            let w = base * sc[i];
            let ir = Rect::new(x, by - w, w, w);
            cx.cv.fill_rrect(ir, w * 0.225, Paint::VGrad { y0: ir.y, y1: ir.bottom(), c0: acc.lighten(0.3), c1: acc.darken(0.1) });
            if w > 14.0 { crate::shell::dock::glass_finish(cx.cv, ir, cx.th.is_dark()); }
            x += w + gap;
        }
        let lc = cx.th.label2();
        let txt = if on { format!("Peak ×{:.2}", peak) } else { String::from("Magnification is off") };
        cx.text(r.x + 14.0, r.y + 22.0, &txt, 12.5, Weight::Medium, lc);
        cx.cv.fill_circle(px, r.y + 16.0, 6.0, acc.fade(0.22)); cx.cv.fill_circle(px, r.y + 16.0, 3.0, acc);
    }

    fn pane_dock(&mut self, cx: &mut Ctx, f: &mut Form) {
        cx.heading(f, "Dock");
        let mut g = cx.group_begin(f, 5, 52.0);
        let mut s = cx.sys.dock_size;
        cx.row_slider(&mut g, "dock_size", "Size", &mut s, "Small", "Large"); cx.sys.dock_size = s;
        let mut m = cx.sys.dock_magnify_on;
        cx.row_toggle(&mut g, "dock_mag_on", "Magnification", "Icons swell under the pointer", &mut m); cx.sys.dock_magnify_on = m;
        let mut mv = cx.sys.dock_magnify;
        cx.row_slider(&mut g, "dock_mag", "Zoom amount", &mut mv, "Subtle", "Huge"); cx.sys.dock_magnify = mv;
        let mut zs = cx.sys.dock_zoom_spread;
        cx.row_slider(&mut g, "dock_zs", "Zoom spread", &mut zs, "Just one", "Wide swell"); cx.sys.dock_zoom_spread = zs;
        let mut ah = cx.sys.dock_autohide;
        cx.row_toggle(&mut g, "dock_ah", "Automatically hide and show the Dock", "", &mut ah); cx.sys.dock_autohide = ah;
        self.zoom_preview(cx, f);
        cx.caption(f, "Changes apply instantly — hover the Dock to feel the spring-driven magnification. Drag the pointer across the preview to see the curve.");
        cx.heading(f, "Layout");
        let split = cx.sys.dock_folder_pill;
        let mut g = cx.group_begin(f, if split { 6 } else { 5 }, 52.0);
        let mut v = split; cx.row_toggle(&mut g, "dk_fp", "Folders in their own pill", "Documents, Pictures, Downloads and Trash in a glass pill of their own", &mut v); cx.sys.dock_folder_pill = v;
        if split {
            let r = cx.group_row(&mut g);
            let lc = cx.th.label();
            cx.text(r.x + 14.0, r.cy() + 4.7, "Folder pill sits", 13.5, Weight::Regular, lc);
            let mut side = cx.sys.dock_folders_left as usize;
            if cx.segmented("dk_fside", Rect::new(r.right() - 14.0 - 220.0, r.cy() - 14.0, 220.0, 28.0), &["Right of apps", "Left of apps"], &mut side) { cx.sys.dock_folders_left = side == 1; }
        }
        let mut x = cx.sys.dock_pill_gap; cx.row_slider(&mut g, "dk_pg", "Space between pills", &mut x, "Tight", "Wide"); cx.sys.dock_pill_gap = x;
        let mut x = cx.sys.dock_spacing; cx.row_slider(&mut g, "dk_sp", "Space between icons", &mut x, "Tight", "Airy"); cx.sys.dock_spacing = x;
        let mut x = cx.sys.dock_round; cx.row_slider(&mut g, "dk_rd", "Corner roundness", &mut x, "Tight", "Capsule"); cx.sys.dock_round = x;
        let mut x = cx.sys.dock_margin; cx.row_slider(&mut g, "dk_mg", "Distance from the bottom", &mut x, "Close", "Floating"); cx.sys.dock_margin = x;
        cx.caption(f, "Pills share one baseline, height and magnification curve. Corner roundness at the middle matches the icon corners exactly (pill radius = icon radius + padding).");
        cx.heading(f, "Glass & motion");
        let mut g = cx.group_begin(f, 5, 52.0);
        let mut x = cx.sys.dock_glass; cx.row_slider(&mut g, "dk_gl", "Transparency", &mut x, "Clear", "Frosted"); cx.sys.dock_glass = x;
        let mut x = cx.sys.dock_shadow; cx.row_slider(&mut g, "dk_sh", "Shadow", &mut x, "None", "Deep"); cx.sys.dock_shadow = x;
        {
            let r = cx.group_row(&mut g);
            let lc = cx.th.label();
            cx.text(r.x + 14.0, r.cy() + 4.7, "Icon style", 13.5, Weight::Regular, lc);
            let mut a = cx.sys.dock_icon_style as usize;
            if cx.segmented("dk_istyle", Rect::new(r.right() - 14.0 - 230.0, r.cy() - 14.0, 230.0, 28.0), &["Default", "Glass", "Tinted"], &mut a) { cx.sys.dock_icon_style = a as u8; }
        }
        {
            let r = cx.group_row(&mut g);
            let lc = cx.th.label();
            cx.text(r.x + 14.0, r.cy() + 4.7, "Animation", 13.5, Weight::Regular, lc);
            let mut a = cx.sys.dock_anim;
            if cx.segmented("dk_anim", Rect::new(r.right() - 14.0 - 230.0, r.cy() - 14.0, 230.0, 28.0), &["Smooth", "Snappy", "Bouncy"], &mut a) { cx.sys.dock_anim = a; }
        }
        let mut v = cx.sys.dock_tips; cx.row_toggle(&mut g, "dk_tips", "Show names on hover", "", &mut v); cx.sys.dock_tips = v;
        cx.caption(f, "Drag a pinned app left or right to reorder it, or drag it up and out of the Dock to remove it. Glass adds layered bezels and sheen; Tinted recolours every icon in your accent.");
        if cx.button("dk_reset", Rect::new(f.x + f.w - 130.0, f.y - 4.0, 130.0, 28.0), "Reset Dock", false) { cx.sys.dock_reset(); }
        f.y += 34.0;
        self.pane_dock_extra(cx, f);
    }

    fn pane_displays(&mut self, cx: &mut Ctx, f: &mut Form) {
        let mut g = cx.group_begin(f, 3, 52.0);
        let mut b = cx.sys.brightness;
        cx.row_slider(&mut g, "brightness", "Brightness", &mut b, "", ""); cx.sys.brightness = b;
        let mut ns = cx.sys.night_shift;
        cx.row_toggle(&mut g, "night", "Night Shift", "Warmer colours after sunset", &mut ns); cx.sys.night_shift = ns;
        let mut tt = true;
        cx.row_toggle(&mut g, "truetone", "True Tone", "", &mut tt);

        cx.heading(f, "Resolution & Scaling");
        let mut g = cx.group_begin(f, 4, 44.0);
        let rw = cx.sys.screen.w as i32;
        let rh = cx.sys.screen.h as i32;
        let res_str = alloc::format!("{} × {}", rw, rh);
        cx.row_value(&mut g, "Resolution", &res_str);
        let dpi_str = alloc::format!("{:.1} DPI", cx.sys.display_dpi);
        cx.row_value(&mut g, "Display Density", &dpi_str);
        let scale_label = if cx.sys.display_scale <= 1.0 {
            "Standard (1.0x)"
        } else if cx.sys.display_scale <= 1.5 {
            "Medium (1.5x)"
        } else if cx.sys.display_scale <= 2.0 {
            "Retina (2.0x)"
        } else {
            "High DPI (3.0x)"
        };
        cx.row_value(&mut g, "UI Scale", scale_label);
        cx.row_value(&mut g, "Refresh Rate", "60 Hz");

        cx.heading(f, "Framebuffer Mode");
        let mut g = cx.group_begin(f, 2, 40.0);
        let fb_str = cx.sys.backend.with(|b| b.hardware()).ok().filter(|h| h.fb_w > 0).map(|h| format!("{} × {} × {} bpp", h.fb_w, h.fb_h, h.fb_bpp)).unwrap_or_else(|| format!("{} × {}", rw, rh));
        cx.row_value(&mut g, "Hardware GOP Mode", &fb_str);
        cx.row_value(&mut g, "Compositor Scaling", if rw < 700 { "2x Low-RAM Integer Upscale" } else { "1x Native" });

        cx.heading(f, "Display Driver Status");
        let mut g = cx.group_begin(f, 1, 48.0);
        cx.row_note(&mut g, "Runtime mode switching", "Virtual viewport scaling active; physical GOP mode switch requires reboot");

        cx.heading(f, "Resolution & UI Scale");
        let presets: &[(u32, u32, &str)] = &[
            (1024, 768, "1024×768"),
            (1280, 720, "1280×720"),
            (1280, 800, "1280×800"),
            (1440, 900, "1440×900"),
            (1920, 1080, "1920×1080"),
        ];
        let mut gr = cx.group_begin(f, 2, 52.0);
        {
            let r = cx.group_row(&mut gr);
            let lc = cx.th.label();
            cx.text(r.x + 14.0, r.cy() + 4.7, "Virtual Resolution", 13.5, Weight::Regular, lc);
            let mut cur = presets.iter().position(|&(w, h, _)| w as i32 == rw && h as i32 == rh).unwrap_or(0);
            let labels: [&str; 5] = ["1024×768", "1280×720", "1280×800", "1440×900", "1920×1080"];
            let sw = (r.w - 170.0).clamp(240.0, 380.0);
            if cx.segmented("disp_res_seg", Rect::new(r.right() - 14.0 - sw, r.cy() - 14.0, sw, 28.0), &labels, &mut cur) {
                let (nw, nh, lbl) = presets[cur.min(presets.len() - 1)];
                cx.sys.screen = Rect::new(0.0, 0.0, nw as f32, nh as f32);
                cx.cmds.push(Cmd::Toast(format!("Virtual resolution set to {} (GOP scaled)", lbl)));
            }
        }
        {
            let r = cx.group_row(&mut gr);
            let lc = cx.th.label();
            cx.text(r.x + 14.0, r.cy() + 4.7, "UI Scale Factor", 13.5, Weight::Regular, lc);
            let scales: [f32; 4] = [1.0, 1.25, 1.5, 2.0];
            let mut cur = scales.iter().position(|&s| (s - cx.sys.display_scale).abs() < 0.1).unwrap_or(0);
            if cx.segmented("disp_scale_seg", Rect::new(r.right() - 14.0 - 240.0, r.cy() - 14.0, 240.0, 28.0), &["1.0×", "1.25×", "1.5×", "2.0×"], &mut cur) {
                cx.sys.display_scale = scales[cur.min(3)];
                cx.sys.display_dpi = 96.0 * cx.sys.display_scale;
                cx.cmds.push(Cmd::Toast(format!("UI Scale set to {:.2}×", cx.sys.display_scale)));
            }
        }
        cx.caption(f, "Virtual desktop resolution scales cleanly inside the UEFI linear framebuffer. Changing physical display hardware timing requires a firmware/GOP reboot.");
    }

    fn pane_wallpaper(&mut self, cx: &mut Ctx, f: &mut Form) {
        cx.heading(f, "Wallpaper");
        let cols = 3usize;
        let gap = 12.0;
        let tw = (f.w - gap * (cols as f32 - 1.0)) / cols as f32;
        let th_ = tw * 0.625;
        for i in 0..wallpaper::WALLPAPERS.len() {
            let (c, r) = (i % cols, i / cols);
            let rect = Rect::new(f.x + c as f32 * (tw + gap), f.y + r as f32 * (th_ + 34.0), tw, th_);
            if self.thumbs[i].is_none() { let mut cv = Canvas::new(180, 112); wallpaper::paint(&mut cv, i); self.thumbs[i] = Some(cv); }
            let sel = cx.sys.wallpaper == i;
            let h = cx.hit(id_of(wallpaper::WALLPAPERS[i]) ^ 0x46, rect);
            if h.clicked { cx.sys.wallpaper = i; }
            let t = cx.anim(id2(id_of(wallpaper::WALLPAPERS[i]), 0x47), if sel { 1.0 } else { 0.0 });
            let hv = cx.anim(id2(id_of(wallpaper::WALLPAPERS[i]), 0x48), if h.hovered { 1.0 } else { 0.0 });
            let acc = cx.th.accent();
            if t > 0.01 { cx.cv.fill_rrect(rect.inset(-3.0), 13.0, acc.fade(t)); }
            let dr = rect.inset(-hv * 1.5);
            cx.cv.blit_scaled(self.thumbs[i].as_ref().unwrap(), dr, 10.0, 1.0);
            let lc = cx.th.label();
            cx.text_in(Rect::new(rect.x, rect.bottom() + 4.0, rect.w, 20.0), wallpaper::WALLPAPERS[i], 12.0, if sel { Weight::Semibold } else { Weight::Regular }, lc, Align::Center);
        }
        f.y += 2.0 * (th_ + 34.0);
    }

    fn pane_sound(&mut self, cx: &mut Ctx, f: &mut Form) {
        let mut g = cx.group_begin(f, 2, 52.0);
        let mut v = cx.sys.volume;
        cx.row_slider(&mut g, "volume", "Output volume", &mut v, "", ""); cx.sys.volume = v;
        let mut m = v < 0.01;
        if cx.row_toggle(&mut g, "mute", "Mute", "", &mut m) && m { cx.sys.volume = 0.0; }
        let has_audio = cx.sys.backend.with(|b| b.hardware()).map(|h| h.has_audio).unwrap_or(false);
        cx.heading(f, "Output Devices");
        let mut g = cx.group_begin(f, 1, 44.0);
        if has_audio {
            cx.row_note(&mut g, "PCI Multimedia Audio", "Hardware present (PCM driver not yet bound)");
        } else {
            cx.row_note(&mut g, "Audio Output", "No Audio Controller / Driver Active");
        }
    }

    fn pane_mouse(&mut self, cx: &mut Ctx, f: &mut Form) {
        cx.heading(f, "Pointer");
        let mut g = cx.group_begin(f, 4, 52.0);
        let mut t = cx.sys.tracking;
        cx.row_slider(&mut g, "tracking", "Tracking speed", &mut t, "Slow", "Fast"); cx.sys.tracking = t;
        let mut a = cx.sys.pointer_accel;
        cx.row_toggle(&mut g, "ptr_accel", "Pointer acceleration", "Faster flicks travel further", &mut a); cx.sys.pointer_accel = a;
        let mut c = cx.sys.cursor_size;
        cx.row_slider(&mut g, "cursor_size", "Pointer size", &mut c, "Normal", "Large"); cx.sys.cursor_size = c;
        let mut s = true;
        cx.row_toggle(&mut g, "shake", "Shake mouse pointer to locate", "", &mut s);
        cx.heading(f, "Scrolling");
        let mut g = cx.group_begin(f, 2, 52.0);
        let mut sp = cx.sys.scroll_speed;
        cx.row_slider(&mut g, "scroll_speed", "Scrolling speed", &mut sp, "Slow", "Fast"); cx.sys.scroll_speed = sp;
        let mut nat = cx.sys.natural_scroll;
        cx.row_toggle(&mut g, "natural", "Natural scrolling", "Content follows the direction you scroll", &mut nat); cx.sys.natural_scroll = nat;
        cx.caption(f, "Try it: scroll this pane with the wheel, drag the scrollbar at the right edge, or press Page Up / Page Down.");
        let hw = cx.sys.backend.with(|b| b.hardware()).ok();
        let ps2_txt = match hw.as_ref().map(|h| h.has_ps2_mouse) {
            Some(true) => "Active (8042 aux)",
            Some(false) => "Absent",
            None => "Probing...",
        };
        let usb_txt = match hw.as_ref() {
            Some(h) if !h.usb_hid_name.is_empty() => h.usb_hid_name.as_str(),
            Some(h) if h.has_xhci => "xHCI controller detected",
            Some(_) => "No xHCI/EHCI HID detected",
            None => "Probing...",
        };
        cx.heading(f, "Detected Controllers");
        let mut g = cx.group_begin(f, 3, 46.0);
        cx.row_value(&mut g, "PS/2 Mouse", ps2_txt);
        cx.row_value(&mut g, "USB HID (xHCI / EHCI)", usb_txt);
        cx.row_note(&mut g, "USB 1.1 (UHCI / OHCI)", "USB 1.1 pointer not supported; use PS/2, xHCI or EHCI");
    }

    fn pane_generic(&mut self, cx: &mut Ctx, f: &mut Form) {
        let mut g = cx.group_begin(f, 1, 52.0);
        cx.row_note(&mut g, "Subsystem status", "Needs dedicated kernel service");
    }
}

#[cfg(test)]
mod scroll_tests {
    use super::*;
    use crate::glass::GlassScratch;

    #[test]
    fn scroll_all_33_settings_panes() {
        let mut fonts = Fonts::new();
        let mut scratch = GlassScratch::default();
        let mut anims = Anims::default();
        let mut sys = SysState::new();
        let th = Theme::new();
        let area = Rect::new(0.0, 0.0, 900.0, 560.0);
        let mut cv = Canvas::new(900, 560);
        let mut overflowing = 0usize;
        let mut scrolled_ok = 0usize;

        for idx in 0..PANES.len() {
            let mut app = Settings::new();
            app.sel = idx;
            app.pane_t = Spring::snappy(1.0);
            let mut run_frame = |wheel_y: f32| {
                let io = Io {
                    mouse: Pt::new(560.0, 300.0),
                    down: false,
                    pressed: false,
                    released: false,
                    right_pressed: false,
                    click_count: 0,
                    wheel: Pt::new(0.0, wheel_y),
                    keys: Vec::new(),
                    dt: 0.05,
                    time: 1.0,
                    hot: true,
                    focused: true,
                };
                let mut cmds = Vec::new();
                let mut cursor = CursorShape::Arrow;
                let mut over = false;
                let mut cx = Ctx {
                    cv: &mut cv,
                    fonts: &mut fonts,
                    scratch: &mut scratch,
                    th: &th,
                    io: &io,
                    anims: &mut anims,
                    sys: &mut sys,
                    cmds: &mut cmds,
                    bounds: area,
                    cursor: &mut cursor,
                    over_widget: &mut over,
                };
                app.draw(&mut cx, area);
                app.scroll.y
            };
            // Initial layout pass (compute real content height)
            let _ = run_frame(0.0);
            let _ = run_frame(0.0);
            // Wheel down (+5.0 in kash-ui-core) then let inertia/rubber-band settle
            let mut y_down = 0.0f32;
            for _ in 0..6 {
                y_down = run_frame(5.0);
            }
            for _ in 0..30 {
                y_down = run_frame(0.0);
            }
            let is_ov = y_down > 1.0;
            // Wheel back up (-5.0) then let inertia/rubber-band settle
            let mut y_back = y_down;
            for _ in 0..10 {
                y_back = run_frame(-5.0);
            }
            for _ in 0..30 {
                y_back = run_frame(0.0);
            }
            let ok = if is_ov { y_back < y_down && y_back <= 1.0 } else { y_down.abs() <= 1.0 };
            if is_ov {
                overflowing += 1;
            }
            if ok {
                scrolled_ok += 1;
            }
            assert!(ok, "pane {} ({}) failed scroll check: y_down={} y_back={}", idx, PANES[idx].0, y_down, y_back);
            extern crate std;
            std::println!(
                "PANE_JSON:{{\"index\":{},\"name\":\"{}\",\"overflow\":{},\"y_down\":{:.2},\"y_back\":{:.2},\"ok\":{}}}",
                idx, PANES[idx].0, is_ov, y_down, y_back, ok
            );
        }
        assert_eq!(scrolled_ok, PANES.len());
        assert!(overflowing > 0, "expected at least one overflowing Settings pane");
    }
}
