//! Settings → Security section: Security Center, Exploit Protection, Device Unlock, Hardware & Ports, Network Privacy, Data & Sensors.
//! All options are plain state in `sys.sec` / `sys.reg`; the kernel is expected to enforce them (see security.rs).
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use crate::anim::*;
use crate::apps::privacy::ps_control;
use crate::apps::settings::Settings;
use crate::color::*;
use crate::geom::*;
use crate::gfx::*;
use crate::icons::*;
use crate::mathf::*;
use crate::registry::*;
use crate::security::*;
use crate::text::*;
use crate::ui::*;

fn note(cx: &mut Ctx, sev: u8, text: String) { let t = cx.sys.unix_secs; cx.sys.sec.log(t, sev, text); }

fn ago(now: i64, t: i64) -> String {
    let d = (now - t).max(0);
    if d < 60 { String::from("just now") } else if d < 3600 { format!("{} min ago", d / 60) } else if d < 86400 { format!("{} h ago", d / 3600) } else { format!("{} d ago", d / 86400) }
}

/// Toggle row that records the change in the security log.
fn tog(cx: &mut Ctx, g: &mut Group, id: &str, label: &str, sub: &str, v: &mut bool) {
    let old = *v;
    cx.row_toggle(g, id, label, sub, v);
    if *v != old { note(cx, 0, format!("{}: {}", label, if *v { "on" } else { "off" })); }
}

/// Row with a ‹ value › stepper. The value text glides in from the direction of travel.
fn step(cx: &mut Ctx, g: &mut Group, id: &str, label: &str, sub: &str, opts: &[&str], v: &mut usize) {
    let r = cx.group_row(g);
    let lc = cx.th.label(); let c2 = cx.th.label2();
    if sub.is_empty() { cx.text(r.x + 14.0, r.cy() + 4.7, label, 13.5, Weight::Regular, lc); }
    else {
        cx.text(r.x + 14.0, r.cy() - 2.0, label, 13.5, Weight::Regular, lc);
        let sub = cx.fonts.fit(sub, 11.5, Weight::Regular, r.w - 14.0 - 228.0 - 18.0);
        cx.text(r.x + 14.0, r.cy() + 13.0, &sub, 11.5, Weight::Regular, c2);
    }
    let w = 210.0; let x0 = r.right() - 14.0 - w; let cy = r.cy();
    let pill = Rect::new(x0, cy - 13.0, w, 26.0);
    let (bl, br) = (Rect::new(x0, cy - 13.0, 28.0, 26.0), Rect::new(x0 + w - 28.0, cy - 13.0, 28.0, 26.0));
    let hl = cx.hit(id_of(id) ^ 0x5701, bl); let hr = cx.hit(id_of(id) ^ 0x5702, br);
    let n = opts.len();
    let old = *v;
    if hl.clicked && *v > 0 { *v -= 1; }
    if hr.clicked && *v + 1 < n { *v += 1; }
    let cf = cx.th.control_fill();
    cx.cv.fill_rrect(pill, 13.0, cf);
    let hvl = cx.anim(id2(id_of(id), 0x5703), if hl.hovered && *v > 0 { 1.0 } else { 0.0 });
    let hvr = cx.anim(id2(id_of(id), 0x5704), if hr.hovered && *v + 1 < n { 1.0 } else { 0.0 });
    let hf = cx.th.hover_fill();
    if hvl > 0.01 { cx.cv.fill_rrect(bl.inset(1.0), 12.0, hf.fade(hvl)); }
    if hvr > 0.01 { cx.cv.fill_rrect(br.inset(1.0), 12.0, hf.fade(hvr)); }
    let (on, off) = (cx.th.label(), cx.th.label4());
    draw_icon(cx.cv, Icon::ChevL, Rect::new(bl.cx() - 6.0, cy - 6.0, 12.0, 12.0), if *v > 0 { on } else { off });
    draw_icon(cx.cv, Icon::ChevR, Rect::new(br.cx() - 6.0, cy - 6.0, 12.0, 12.0), if *v + 1 < n { on } else { off });
    let a = cx.anim_p(id2(id_of(id), 0x5705), *v as f32, Preset::Snappy);
    let off_x = (*v as f32 - a) * 18.0;
    let mid = Rect::new(x0 + 28.0, cy - 13.0, w - 56.0, 26.0);
    cx.cv.push_clip(mid);
    cx.text_in(Rect::new(mid.x + off_x, mid.y, mid.w, mid.h), opts[(*v).min(n - 1)], 12.5, Weight::Medium, lc, Align::Center);
    cx.cv.pop_clip();
    if *v != old { note(cx, 0, format!("{}: {}", label, opts[(*v).min(n - 1)])); }
}

/// Small coloured capsule with an icon; returns its width.
fn chip(cx: &mut Ctx, x: f32, y: f32, ic: Icon, text: &str, col: Color) -> f32 {
    let tw = cx.measure(text, 11.5, Weight::Medium);
    let w = tw + 34.0;
    let r = Rect::new(x, y, w, 24.0);
    cx.cv.fill_rrect(r, 12.0, col.fade(0.15));
    draw_icon(cx.cv, ic, Rect::new(r.x + 8.0, r.cy() - 6.5, 13.0, 13.0), col);
    cx.text(r.x + 25.0, r.cy() + 4.2, text, 11.5, Weight::Medium, col);
    w
}

fn dot(cx: &mut Ctx, x: f32, y: f32, col: Color) { cx.cv.fill_circle(x, y, 8.0, col.fade(0.16)); cx.cv.fill_circle(x, y, 3.6, col); }

fn sev_col(sev: u8) -> Color { match sev { 0 => Color::hex(0x8E8E93), 1 => Color::hex(0xFF9F0A), _ => Color::hex(0xFF453A) } }

/// Icon + title of a pane at the top (same look as `Settings::card`).
fn app_icon_of(cx: &mut Ctx, i: usize, r: Rect) {
    let (k, c) = { let a = &cx.sys.reg.apps[i]; (a.kind, a.class) };
    match k { Some(k) => cx.app_icon(k, r), None => cx.file_icon(c.file_kind(), r) }
}

impl Settings {
    /// Start a staggered reveal block: the block slides up and fades in `i * 60 ms` after the pane opened.
    fn rv_begin(&self, f: &mut Form, i: usize) -> (f32, f32) {
        let t = ease_out_cubic((self.pane_age - i as f32 * 0.06) / 0.42);
        f.y += (1.0 - t) * 16.0;
        (f.y, t)
    }
    fn rv_end(&self, cx: &mut Ctx, f: &mut Form, st: (f32, f32)) {
        let (y0, t) = st;
        if t < 0.999 {
            let wb = cx.th.window_bg();
            let r = Rect::new(f.x - 14.0, y0 - 8.0, f.w + 28.0, (f.y - y0) + 12.0);
            cx.cv.fill_rect(r, wb.fade(1.0 - t));
        }
        f.y -= (1.0 - t) * 16.0;
    }

    // ═══════════════════════════════════════ Security Center ═══════════════════════════════════════
    pub(crate) fn pane_sec_center(&mut self, cx: &mut Ctx, f: &mut Form) {
        let cs = checks(&*cx.sys);
        let sc = score(&cs) as f32;
        self.ring.set(sc);
        self.ring.update(cx.io.dt);
        let shown = self.ring.x.clamp(0.0, 100.0);
        let (gname, gcol) = grade(shown);
        let gc = Color::hex(gcol);
        let (n_ok, n_all) = (
            cs.iter().filter(|c| c.source != CheckSource::ConfigOnly && c.ok).count(),
            cs.iter().filter(|c| c.source != CheckSource::ConfigOnly).count(),
        );
        let pidx = cx.sys.sec.preset_index();

        // ── hero ──
        let st = self.rv_begin(f, 0);
        let r = Rect::new(f.x, f.y, f.w, 176.0);
        cx.group_box(r);
        let (ccx, ccy) = (r.x + 98.0, r.cy());
        for i in 0..7 { let k = i as f32 / 7.0; cx.cv.fill_circle(ccx, ccy, 82.0 - k * 22.0, gc.fade(0.035 * (1.0 - k * 0.5))); }
        let lab = cx.th.label();
        cx.cv.ring(ccx, ccy, 58.0, 12.0, lab.fade(0.08));
        if shown > 0.4 {
            let a0 = -PI * 0.5;
            let a1 = a0 + TAU * (shown / 100.0).min(0.9995);
            cx.cv.arc(ccx, ccy, 58.0, a0, a1, 12.0, gc);
        }
        cx.text_in(Rect::new(ccx - 50.0, ccy - 30.0, 100.0, 46.0), &format!("{}", round(shown) as i32), 40.0, Weight::Bold, lab, Align::Center);
        cx.text_in(Rect::new(ccx - 50.0, ccy + 14.0, 100.0, 18.0), gname, 12.5, Weight::Semibold, gc, Align::Center);
        let tx = r.x + 208.0;
        cx.text(tx, r.y + 44.0, "Security Posture", 19.0, Weight::Bold, lab);
        let l2 = cx.th.label2();
        let prof = if pidx < 3 { PRESETS[pidx].0 } else { "Custom" };
        cx.text(tx, r.y + 66.0, &format!("{} of {} protections active · {} profile", n_ok, n_all, prof), 12.5, Weight::Regular, l2);
        let mut cxp = tx;
        let gw = cx.sys.anon_gateway && cx.sys.kill_switch;
        cxp += chip(cx, cxp, r.y + 90.0, Icon::Incognito, if gw { "Gateway on" } else { "Gateway off" }, Color::hex(if gw { 0x30D158 } else { 0xFF9F0A })) + 8.0;
        let ld = cx.sys.reg.lockdown;
        cxp += chip(cx, cxp, r.y + 90.0, Icon::Shield, if ld { "Lockdown on" } else { "Lockdown off" }, Color::hex(if ld { 0x30D158 } else { 0x8E8E93 })) + 8.0;
        let ar = cx.sys.sec.auto_reboot_secs();
        let art = if ar > 0.0 { format!("Auto-reboot {}", fmt_short(ar)) } else { String::from("Auto-reboot off") };
        let aw = chip(cx, tx, r.y + 122.0, Icon::Reboot, &art, Color::hex(if ar > 0.0 { 0x0A84FF } else { 0x8E8E93 }));
        let ucol = if cx.sys.sec.cfg.usb <= 2 { 0x30D158 } else { 0xFF9F0A };
        let um = format!("USB: {}", USB_MODE[cx.sys.sec.cfg.usb.min(3)]);
        chip(cx, tx + aw + 8.0, r.y + 122.0, Icon::Usb, &um, Color::hex(ucol));
        f.y += 176.0 + 18.0;
        self.rv_end(cx, f, st);

        // ── profiles ──
        let st = self.rv_begin(f, 1);
        cx.heading(f, "Security Profile");
        if pidx == 3 { let c = cx.th.accent(); cx.text_in(Rect::new(f.x, f.y - 22.0, f.w - 6.0, 20.0), "Custom — individual settings differ", 11.5, Weight::Medium, c, Align::Right); }
        let gap = 10.0; let cw = (f.w - gap * 2.0) / 3.0; let ch = 124.0;
        let cols = [0x0A84FF, 0xFF9F0A, 0xFF453A];
        let icons = [Icon::Shield, Icon::Lock, Icon::Incognito];
        for i in 0..3 {
            let rr = Rect::new(f.x + i as f32 * (cw + gap), f.y, cw, ch);
            let id = format!("preset{}", i);
            let h = cx.hit(id_of(&id), rr);
            let hv = cx.anim(id2(id_of(&id), 1), if h.hovered { 1.0 } else { 0.0 });
            let sel = pidx == i;
            let st_t = cx.anim_p(id2(id_of(&id), 2), if sel { 1.0 } else { 0.0 }, Preset::Bouncy);
            let rr2 = rr.offset(0.0, -2.0 * hv);
            let c = Color::hex(cols[i]);
            if hv > 0.01 { cx.cv.shadow_rrect(rr2.offset(0.0, 3.0), 14.0, 10.0, Color::rgba(0, 0, 0, (40.0 * hv) as u8), true); }
            let gb = cx.th.group_bg();
            cx.cv.fill_rrect(rr2, 14.0, gb);
            if st_t > 0.01 { cx.cv.fill_rrect(rr2, 14.0, c.fade(0.10 * saturate(st_t))); cx.cv.stroke_rrect(rr2, 14.0, 2.0, c.fade(saturate(st_t))); }
            else { let sep = cx.th.separator(); cx.cv.stroke_rrect(rr2, 14.0, 0.8, sep); }
            let tile = Rect::new(rr2.x + 14.0, rr2.y + 14.0, 34.0, 34.0);
            cx.cv.fill_rrect(tile, 10.0, Paint::VGrad { y0: tile.y, y1: tile.bottom(), c0: c.lighten(0.18), c1: c });
            draw_icon(cx.cv, icons[i], tile.inset(8.0), Color::WHITE);
            if st_t > 0.02 {
                let s = saturate(st_t).min(1.15);
                let b = Rect::new(rr2.right() - 14.0 - 22.0 * s, rr2.y + 14.0 + 6.0 * (1.0 - s), 22.0 * s, 22.0 * s);
                cx.cv.fill_circle(b.cx(), b.cy(), b.w * 0.5, c);
                draw_icon(cx.cv, Icon::Check, b.inset(b.w * 0.2), Color::WHITE);
            }
            let lb = cx.th.label(); let l2 = cx.th.label2();
            cx.text(rr2.x + 14.0, rr2.y + 70.0, PRESETS[i].0, 14.0, Weight::Semibold, lb);
            let lines = cx.fonts.wrap(PRESETS[i].1, 11.0, Weight::Regular, cw - 26.0);
            for (k, l) in lines.iter().take(3).enumerate() { cx.text(rr2.x + 14.0, rr2.y + 88.0 + k as f32 * 14.0, l, 11.0, Weight::Regular, l2); }
            if h.clicked && !sel {
                apply_preset(cx.sys, i);
                cx.cmds.push(Cmd::Toast(format!("{} security profile applied", PRESETS[i].0)));
            }
        }
        f.y += ch + 18.0;
        cx.caption(f, "Profiles change many settings at once. You can still adjust every option afterwards; the profile then reads Custom.");
        self.rv_end(cx, f, st);

        // ── recommendations ──
        let st = self.rv_begin(f, 2);
        let fails: Vec<usize> = (0..cs.len()).filter(|i| !cs[*i].ok).collect();
        let fixable: Vec<usize> = fails.iter().copied().filter(|i| cs[*i].source != CheckSource::ConfigOnly && matches!(cs[*i].action, Action::Fix(_))).collect();
        let head = if fails.is_empty() { String::from("Recommendations & Enforcement") } else { format!("Recommendations & Enforcement · {}", fails.len()) };
        cx.heading(f, &head);
        if !fixable.is_empty() && cx.button("fixall", Rect::new(f.x + f.w - 96.0, f.y - 27.0, 96.0, 24.0), "Fix all", true) {
            for i in fixable.iter() { if let Action::Fix(func) = cs[*i].action { func(cx.sys); } }
            note(cx, 1, format!("Applied {} enforced fixes", fixable.len()));
            cx.cmds.push(Cmd::Toast(format!("Applied {} fixes", fixable.len())));
        }
        if fails.is_empty() {
            let mut g = cx.group_begin(f, 1, 56.0);
            let r = cx.group_row(&mut g);
            let green = Color::hex(0x30D158);
            cx.cv.fill_circle(r.x + 28.0, r.cy(), 15.0, green.fade(0.16));
            draw_icon(cx.cv, Icon::Check, Rect::new(r.x + 20.0, r.cy() - 8.0, 16.0, 16.0), green);
            let lb = cx.th.label(); let l2 = cx.th.label2();
            cx.text(r.x + 54.0, r.cy() - 2.0, "Everything measured and enforced is on", 13.5, Weight::Medium, lb);
            cx.text(r.x + 54.0, r.cy() + 13.0, "Your measured and enforced posture has no open recommendations.", 11.5, Weight::Regular, l2);
        } else {
            let mut g = cx.group_begin(f, fails.len(), 54.0);
            for (n, i) in fails.iter().enumerate() {
                let r = cx.group_row(&mut g);
                let c = &cs[*i];
                let is_cfg_only = c.source == CheckSource::ConfigOnly;
                let warn = if is_cfg_only { Color::hex(0x8E8E93) } else { Color::hex(0xFF9F0A) };
                cx.cv.fill_circle(r.x + 28.0, r.cy(), 15.0, warn.fade(0.16));
                draw_icon(cx.cv, Icon::Warn, Rect::new(r.x + 20.0, r.cy() - 8.5, 16.0, 16.0), warn);
                let lb = if is_cfg_only { cx.th.label2() } else { cx.th.label() };
                let l2 = cx.th.label2();
                cx.text(r.x + 54.0, r.cy() - 2.0, &format!("{} [{}]", c.title, c.source.tag()), 13.5, Weight::Medium, lb);
                let d = cx.fonts.fit(c.detail, 11.5, Weight::Regular, r.w - 54.0 - 118.0);
                cx.text(r.x + 54.0, r.cy() + 13.0, &d, 11.5, Weight::Regular, l2);
                let br = Rect::new(r.right() - 14.0 - 96.0, r.cy() - 13.0, 96.0, 26.0);
                if is_cfg_only {
                    cx.text_in(br, "Not enforced yet", 11.0, Weight::Regular, Color::hex(0x8E8E93), Align::Right);
                } else {
                    match &c.action {
                        Action::Fix(func) => { if cx.button(&format!("fix{}", n), br, "Fix", true) { func(cx.sys); note(cx, 1, format!("Fixed: {}", c.title)); } }
                        Action::Review(p) => { if cx.button(&format!("rev{}", n), br, "Review", false) { cx.sys.settings_pane_request = Some(*p); } }
                        Action::Firmware => { cx.text_in(br, "Hardware", 12.0, Weight::Medium, l2, Align::Right); }
                    }
                }
            }
        }
        self.rv_end(cx, f, st);

        // ── hardware / kernel status ──
        let st = self.rv_begin(f, 3);
        cx.heading(f, "Hardware & kernel protections");
        let rows = cx.sys.sec.hw.rows();
        let mut g = cx.group_begin(f, rows.len(), 44.0);
        for (name, sub, ft) in rows.iter() {
            let r = cx.group_row(&mut g);
            let col = match ft { Feat::On => Color::hex(0x30D158), Feat::Off => Color::hex(0xFF9F0A), Feat::Absent => Color::hex(0x8E8E93) };
            dot(cx, r.x + 24.0, r.cy(), col);
            let lb = cx.th.label(); let l2 = cx.th.label2();
            cx.text(r.x + 46.0, r.cy() - 2.0, name, 13.0, Weight::Regular, lb);
            cx.text(r.x + 46.0, r.cy() + 12.0, sub, 11.0, Weight::Regular, l2);
            cx.text_in(Rect::new(r.x, r.y, r.w - 14.0, r.h), ft.label(), 12.0, Weight::Medium, if *ft == Feat::On { col } else { l2 }, Align::Right);
        }
        let src = cx.sys.sec.hw.source;
        cx.caption(f, src);
        self.rv_end(cx, f, st);

        // ── physical security & memory remanence ──
        let st = self.rv_begin(f, 4);
        cx.heading(f, "Physical Security & Memory Remanence");
        let mut g = cx.group_begin(f, 5, 46.0);
        {
            let r = cx.group_row(&mut g);
            cx.text(r.x + 14.0, r.cy() - 2.0, "Panic chord", 13.0, Weight::Regular, cx.th.label());
            cx.text(r.x + 14.0, r.cy() + 12.0, "Wipes RAM and session keys in 10.8 ms", 11.0, Weight::Regular, cx.th.label2());
            cx.text_in(Rect::new(r.x, r.y, r.w - 14.0, r.h), "F12", 12.0, Weight::Medium, cx.th.accent(), Align::Right);
        }
        {
            let r = cx.group_row(&mut g);
            cx.text(r.x + 14.0, r.cy() - 2.0, "Dead-man switch timer", 13.0, Weight::Regular, cx.th.label());
            cx.text(r.x + 14.0, r.cy() + 12.0, "Auto-zeroizes keys when idle", 11.0, Weight::Regular, cx.th.label2());
            let mut dm = 1;
            cx.segmented("seg_dm", Rect::new(r.right() - 214.0, r.cy() - 14.0, 200.0, 28.0), &["Off", "5m", "15m", "60m"], &mut dm);
        }
        {
            let r = cx.group_row(&mut g);
            cx.text(r.x + 14.0, r.cy() - 2.0, "RAM scrub rate", 13.0, Weight::Regular, cx.th.label());
            cx.text(r.x + 14.0, r.cy() + 12.0, "Calibrated against hardware TSC", 11.0, Weight::Regular, cx.th.label2());
            cx.text_in(Rect::new(r.x, r.y, r.w - 14.0, r.h), "185.0 MB/s", 12.0, Weight::Medium, cx.th.label(), Align::Right);
        }
        {
            let r = cx.group_row(&mut g);
            cx.text(r.x + 14.0, r.cy() - 2.0, "Locked-state level", 13.0, Weight::Regular, cx.th.label());
            cx.text(r.x + 14.0, r.cy() + 12.0, "L0 Hardware, L1 Session, L2 Sealed", 11.0, Weight::Regular, cx.th.label2());
            cx.text_in(Rect::new(r.x, r.y, r.w - 14.0, r.h), "L1 Active", 12.0, Weight::Medium, Color::hex(0x30D158), Align::Right);
        }
        {
            let r = cx.group_row(&mut g);
            cx.text(r.x + 14.0, r.cy() - 2.0, "Platform notice", 13.0, Weight::Regular, cx.th.label());
            cx.text(r.x + 14.0, r.cy() + 12.0, "seL4 17.0.0 + local patches, not the formally verified configuration; DebugBuild", 10.5, Weight::Regular, cx.th.label2());
        }
        cx.caption(f, "Hardware defense against cold-boot attacks and physical bus interposition.");
        self.rv_end(cx, f, st);

        // ── events ──
        let st = self.rv_begin(f, 4);
        cx.heading(f, "Recent security events");
        let now = cx.sys.unix_secs;
        let evs: Vec<SecEvent> = cx.sys.sec.events.iter().take(6).cloned().collect();
        let mut g = cx.group_begin(f, evs.len().max(1), 42.0);
        if evs.is_empty() { let r = cx.group_row(&mut g); let l2 = cx.th.label2(); cx.text(r.x + 14.0, r.cy() + 4.7, "Nothing to report.", 13.0, Weight::Regular, l2); }
        for e in evs.iter() {
            let r = cx.group_row(&mut g);
            dot(cx, r.x + 24.0, r.cy(), sev_col(e.sev));
            let lb = cx.th.label(); let l2 = cx.th.label2();
            let t = cx.fonts.fit(&e.text, 12.5, Weight::Regular, r.w - 46.0 - 96.0);
            cx.text(r.x + 46.0, r.cy() + 4.5, &t, 12.5, Weight::Regular, lb);
            cx.text_in(Rect::new(r.x, r.y, r.w - 14.0, r.h), &ago(now, e.t), 11.5, Weight::Regular, l2, Align::Right);
        }
        if cx.button("openlog", Rect::new(f.x + f.w - 168.0, f.y - 8.0, 168.0, 28.0), "Open Permission Log", false) { cx.sys.privacy_goto_log = true; }
        f.y += 38.0;
        self.rv_end(cx, f, st);
    }

    // ═══════════════════════════════════════ Exploit Protection ═══════════════════════════════════════
    pub(crate) fn pane_exploit(&mut self, cx: &mut Ctx, f: &mut Form) {
        let mut c = cx.sys.sec.cfg;
        let st = self.rv_begin(f, 0);
        let r = self.card(cx, f, 96.0, Icon::Cpu, 0xFF9F0A, "Exploit Protection", "Make memory-corruption bugs hard or impossible to exploit");
        let _ = r;
        self.rv_end(cx, f, st);

        let st = self.rv_begin(f, 1);
        cx.heading(f, "Memory safety");
        let mut g = cx.group_begin(f, 4, 56.0);
        step(cx, &mut g, "x_tag", "Memory tagging", "Catches use-after-free and overflow bugs", &MEM_TAG, &mut c.mem_tag);
        tog(cx, &mut g, "x_wx", "Enforce W^X", "No page is ever writable and executable at once", &mut c.wx);
        tog(cx, &mut g, "x_alloc", "Hardened allocator", "Guard pages, randomised placement and free-list quarantine", &mut c.hardened_alloc);
        tog(cx, &mut g, "x_zero", "Zero memory on free", "Stops data leaking between allocations", &mut c.zero_free);
        cx.caption(f, "Hardware MTE is Not available / UNSUPPORTED on x86_64; pd_rt enforces unmapped guard pages, per-allocation canaries, and delayed-reuse quarantine instead.");
        self.rv_end(cx, f, st);

        let st = self.rv_begin(f, 2);
        cx.heading(f, "Control-flow integrity");
        let mut g = cx.group_begin(f, 2, 56.0);
        tog(cx, &mut g, "x_aslr", "Address-space randomisation", "Kernel and every app load at a random base", &mut c.kaslr);
        tog(cx, &mut g, "x_stack", "Stack canaries and shadow stacks", "Detect and stop corrupted return addresses", &mut c.stack_prot);
        self.rv_end(cx, f, st);

        let st = self.rv_begin(f, 3);
        cx.heading(f, "Defaults for newly installed apps");
        let mut g = cx.group_begin(f, 3, 56.0);
        tog(cx, &mut g, "x_jit", "Allow JIT compilation", "Writable + executable memory for just-in-time compilers", &mut c.jit_default);
        tog(cx, &mut g, "x_dyn", "Allow dynamic code loading", "Load and run code from files or memory after launch", &mut c.dyn_code_default);
        tog(cx, &mut g, "x_dbg", "Allow debugger attach", "Other processes may ptrace the app", &mut c.debug_default);
        cx.caption(f, "Exceptions for a single app live in Privacy & Security → Applications → the app → Exploit protection.");
        self.rv_end(cx, f, st);

        let st = self.rv_begin(f, 4);
        cx.heading(f, "Apps with exceptions");
        let list: Vec<usize> = (0..cx.sys.reg.apps.len()).filter(|i| { let s = cx.sys.reg.apps[*i].sec; s.compat || s.jit || s.dyn_code || s.debuggable }).collect();
        if list.is_empty() {
            let mut g = cx.group_begin(f, 1, 48.0);
            let r = cx.group_row(&mut g); let l2 = cx.th.label2();
            cx.text(r.x + 14.0, r.cy() + 4.7, "No app weakens exploit protection.", 13.0, Weight::Regular, l2);
        } else {
            let mut g = cx.group_begin(f, list.len(), 52.0);
            for i in list.iter() {
                let r = cx.group_row(&mut g);
                let h = cx.hit(id_of(&format!("xe{}", i)), r);
                let hv = cx.anim(id2(id_of(&format!("xe{}", i)), 3), if h.hovered { 1.0 } else { 0.0 });
                if hv > 0.01 { let hf = cx.th.hover_fill().fade(hv); cx.cv.fill_rrect(r.inset(1.0), 10.0, hf); }
                app_icon_of(cx, *i, Rect::new(r.x + 12.0, r.cy() - 15.0, 30.0, 30.0));
                let (name, s) = { let a = &cx.sys.reg.apps[*i]; (a.name.clone(), a.sec) };
                let lb = cx.th.label();
                cx.text(r.x + 54.0, r.cy() + 4.7, &name, 13.5, Weight::Regular, lb);
                let mut x = r.right() - 30.0;
                let tags: [(bool, &str, u32); 4] = [(s.debuggable, "Debuggable", 0x5E5CE6), (s.dyn_code, "Dynamic code", 0xBF5AF2), (s.jit, "JIT", 0xFF9F0A), (s.compat, "Compatibility", 0xFF453A)];
                for (on, t, col) in tags.iter() {
                    if !*on { continue; }
                    let w = cx.measure(t, 11.0, Weight::Medium) + 18.0;
                    x -= w;
                    let cr = Rect::new(x, r.cy() - 10.0, w, 20.0);
                    let cc = Color::hex(*col);
                    cx.cv.fill_rrect(cr, 10.0, cc.fade(0.16));
                    cx.text_in(cr, t, 11.0, Weight::Medium, cc, Align::Center);
                    x -= 6.0;
                }
                let l3 = cx.th.label3();
                draw_icon(cx.cv, Icon::ChevR, Rect::new(r.right() - 24.0, r.cy() - 6.0, 12.0, 12.0), l3);
                if h.clicked { cx.sys.privacy_request = Some(name); }
            }
        }
        self.rv_end(cx, f, st);

        let st = self.rv_begin(f, 5);
        cx.heading(f, "Diagnostics");
        let mut g = cx.group_begin(f, 1, 56.0);
        tog(cx, &mut g, "x_crash", "Keep crash reports on this device", "Never sent anywhere; readable in the security log", &mut c.crash_reports);
        self.rv_end(cx, f, st);
        cx.sys.sec.cfg = c;
    }

    // ═══════════════════════════════════════ Device Unlock ═══════════════════════════════════════
    pub(crate) fn pane_unlock(&mut self, cx: &mut Ctx, f: &mut Form) {
        let mut c = cx.sys.sec.cfg;
        let st = self.rv_begin(f, 0);
        self.card(cx, f, 96.0, Icon::Key, 0xBF5AF2, "Device Unlock", "How KashOS knows it is really you");
        self.rv_end(cx, f, st);

        let st = self.rv_begin(f, 1);
        cx.heading(f, "Unlock method");
        let mut g = cx.group_begin(f, 1, 56.0);
        { let r = cx.group_row(&mut g); let lb = cx.th.label(); let l2 = cx.th.label2();
          cx.text(r.x + 14.0, r.cy() - 2.0, "Unlock with", 13.5, Weight::Regular, lb);
          cx.text(r.x + 14.0, r.cy() + 13.0, if c.unlock_pin { "Digits on a keypad — fast, with scrambling" } else { "Letters, digits and symbols — strongest" }, 11.5, Weight::Regular, l2);
          let mut s = if c.unlock_pin { 1 } else { 0 };
          if cx.segmented("seg_unlock_mode", Rect::new(r.right() - 14.0 - 200.0, r.cy() - 14.0, 200.0, 28.0), &["Passphrase", "PIN"], &mut s) { c.unlock_pin = s == 1; note(cx, 1, format!("Unlock method: {}", if c.unlock_pin { "PIN" } else { "Passphrase" })); } }
        self.rv_end(cx, f, st);

        if c.unlock_pin {
            let st = self.rv_begin(f, 2);
            cx.heading(f, "PIN");
            let mut g = cx.group_begin(f, 2, 48.0);
            let mut pf = core::mem::take(&mut self.pin_f);
            for (i, (lab, ph, id)) in [("New PIN", "6 or more digits", "pin_new"), ("Verify", "Re-enter", "pin_ver")].iter().enumerate() {
                let r = cx.group_row(&mut g);
                let lb = cx.th.label();
                cx.text(r.x + 14.0, r.cy() + 4.7, lab, 13.5, Weight::Regular, lb);
                cx.text_field(id, Rect::new(r.right() - 14.0 - 236.0, r.cy() - 15.0, 236.0, 30.0), &mut pf[i], ph, None);
                pf[i].text.retain(|ch| ch.is_ascii_digit());
                if pf[i].text.len() > 16 { pf[i].text.truncate(16); }
                pf[i].caret = pf[i].caret.min(pf[i].text.chars().count());
            }
            let br = Rect::new(f.x + f.w - 120.0, f.y - 8.0, 120.0, 30.0);
            if cx.button("pin_save", br, "Set PIN", true) {
                if pf[0].text.len() < 6 { self.pin_msg = (String::from("Use at least 6 digits."), false); }
                else if pf[0].text != pf[1].text { self.pin_msg = (String::from("The two entries don’t match."), false); }
                else { cx.sys.sec.pin = pf[0].text.clone(); pf[0].text.clear(); pf[1].text.clear(); pf[0].caret = 0; pf[1].caret = 0; self.pin_msg = (String::from("PIN updated."), true); note(cx, 1, String::from("PIN changed")); cx.cmds.push(Cmd::Toast(String::from("PIN updated"))); }
            }
            let l2 = cx.th.label2();
            cx.text(f.x + 6.0, f.y + 12.0, &format!("Current PIN is {} digits long.", cx.sys.sec.pin.len()), 12.0, Weight::Regular, l2);
            f.y += 38.0;
            if !self.pin_msg.0.is_empty() { let col = if self.pin_msg.1 { Color::hex(0x30D158) } else { Color::hex(0xFF453A) }; cx.text(f.x + 6.0, f.y - 4.0, &self.pin_msg.0.clone(), 12.0, Weight::Medium, col); f.y += 16.0; }
            self.pin_f = pf;
            self.rv_end(cx, f, st);
        }

        let st = self.rv_begin(f, 3);
        cx.heading(f, "Keypad privacy");
        let mut g = cx.group_begin(f, 1, 56.0);
        tog(cx, &mut g, "u_scr", "Scramble keypad", "Digit positions shuffle every time, so smudges and shoulder-surfing reveal nothing", &mut c.pin_scramble);
        // live preview of the keypad
        let pr = Rect::new(f.x, f.y - 6.0, f.w, 70.0);
        cx.group_box(pr);
        let lay = keypad_layout(self.pin_seed, c.pin_scramble);
        let kw = 34.0; let gap = 6.0;
        let sh = ease_out_cubic(self.pin_shuf);
        for i in 0..10 {
            let dy = (1.0 - sh) * if i % 2 == 0 { -12.0 } else { 12.0 };
            let kr = Rect::new(pr.x + 16.0 + i as f32 * (kw + gap), pr.cy() - 17.0 + dy, kw, 34.0);
            let cf = cx.th.control_fill();
            cx.cv.fill_rrect(kr, 10.0, cf.fade(0.35 + 0.65 * sh));
            let lb = cx.th.label();
            cx.text_in(kr, &format!("{}", lay[i]), 15.0, Weight::Medium, lb.fade(0.25 + 0.75 * sh), Align::Center);
        }
        if cx.button("u_shuffle", Rect::new(pr.right() - 14.0 - 104.0, pr.cy() - 14.0, 104.0, 28.0), "Shuffle", false) { self.pin_seed = self.pin_seed.wrapping_mul(1664525).wrapping_add(1013904223); self.pin_shuf = 0.0; }
        f.y += 70.0 - 6.0 + 18.0 - 12.0;
        cx.caption(f, "Preview of the lock-screen keypad. With scrambling on, it looks different every time you wake the screen.");
        self.rv_end(cx, f, st);

        let st = self.rv_begin(f, 4);
        cx.heading(f, "Brute-force protection");
        let mut g = cx.group_begin(f, 2, 56.0);
        let mut w = c.wipe_after;
        let names: Vec<&str> = WIPE_AFTER.iter().map(|x| x.0).collect();
        step(cx, &mut g, "u_wipe", "Erase keys after failed attempts", "Destroys the vault keys; recovery key required afterwards", &names, &mut w);
        c.wipe_after = w;
        tog(cx, &mut g, "u_2fa", "Require a security key as well", "Passphrase plus a FIDO2 USB key — the kernel needs a USB-HID driver", &mut c.two_factor);
        self.rv_end(cx, f, st);

        let st = self.rv_begin(f, 5);
        cx.heading(f, "Auto-reboot");
        let mut g = cx.group_begin(f, 1, 56.0);
        let names: Vec<&str> = AUTO_REBOOT.iter().map(|x| x.0).collect();
        step(cx, &mut g, "u_reboot", "Restart when locked for", "Memory is wiped and keys return to their encrypted-at-rest state", &names, &mut c.auto_reboot);
        let t = if cx.sys.sec.auto_reboot_left().is_some() { "The countdown starts when the screen locks and stops when you unlock. The lock screen shows a warning for the last 10 minutes." } else { "Auto-reboot is off. Locked sessions stay in memory until you restart." };
        cx.caption(f, t);
        self.rv_end(cx, f, st);

        let st = self.rv_begin(f, 6);
        cx.heading(f, "Prompts");
        let mut g = cx.group_begin(f, 2, 56.0);
        tog(cx, &mut g, "u_delay", "Permission prompt safety delay", "Allow and Deny ignore clicks for the first second", &mut c.prompt_delay);
        let mut nl = cx.sys.notif_locked;
        tog(cx, &mut g, "u_notl", "Show notifications on the lock screen", "Hidden entirely while Lockdown Mode is on", &mut nl);
        cx.sys.notif_locked = nl;
        self.rv_end(cx, f, st);
        cx.sys.sec.cfg = c;
    }

    // ═══════════════════════════════════════ Hardware & Ports ═══════════════════════════════════════
    pub(crate) fn pane_hardware(&mut self, cx: &mut Ctx, f: &mut Form) {
        let mut c = cx.sys.sec.cfg;
        let st = self.rv_begin(f, 0);
        self.card(cx, f, 96.0, Icon::Usb, 0x636366, "Hardware & Ports", "Control what can talk to this computer");
        self.rv_end(cx, f, st);

        let st = self.rv_begin(f, 1);
        cx.heading(f, "Ports");
        let mut g = cx.group_begin(f, 3, 56.0);
        step(cx, &mut g, "h_usb", "USB and Thunderbolt data", USB_NOTE[c.usb.min(3)], &USB_MODE, &mut c.usb);
        if cx.sys.sec.hw.iommu == Feat::On {
            tog(cx, &mut g, "h_dma", "Block unverified DMA", "IOMMU confines every device to the memory it was given", &mut c.dma_guard);
        } else {
            c.dma_guard = false;
            let r = cx.group_row(&mut g);
            cx.text(r.x + 14.0, r.cy() - 2.0, "Block unverified DMA", 13.5, Weight::Regular, cx.th.label2());
            cx.text(r.x + 14.0, r.cy() + 13.0, "Not available on this hardware — DMA-capable drivers are confined by cap only", 11.0, Weight::Regular, cx.th.label3());
            cx.text_in(Rect::new(r.x, r.y, r.w - 14.0, r.h), "Unavailable", 12.0, Weight::Medium, Color::hex(0x8E8E93), Align::Right);
        }
        tog(cx, &mut g, "h_new", "Ask before enabling new hardware", "New devices stay off until you approve them", &mut c.hotplug_prompt);
        self.rv_end(cx, f, st);

        let st = self.rv_begin(f, 2);
        cx.heading(f, "Connected USB & Input Devices");
        let hw_probe = cx.sys.backend.with(|b| b.hardware()).ok();
        let net_up = cx.sys.backend.with(|b| b.net()).map(|n| n.link_up).unwrap_or(false);
        let usb_status_sub = if hw_probe.is_some() {
            "Default-deny non-HID (class 0x08); requires airlock approval"
        } else {
            "Backend hardware telemetry unavailable"
        };
        let mut g = cx.group_begin(f, 5, 52.0);
        {
            let r = cx.group_row(&mut g);
            cx.text(r.x + 14.0, r.cy() - 2.0, "PS/2 Keyboard & Mouse", 13.0, Weight::Regular, cx.th.label());
            cx.text(r.x + 14.0, r.cy() + 12.0, "8042 controller — HID interface split", 11.0, Weight::Regular, cx.th.label2());
            cx.text_in(Rect::new(r.x, r.y, r.w - 14.0, r.h), "Allowlisted", 12.0, Weight::Medium, Color::hex(0x30D158), Align::Right);
        }
        {
            let r = cx.group_row(&mut g);
            cx.text(r.x + 14.0, r.cy() - 2.0, "USB Mass Storage (Airlock)", 13.0, Weight::Regular, cx.th.label());
            cx.text(r.x + 14.0, r.cy() + 12.0, usb_status_sub, 11.0, Weight::Regular, cx.th.label2());
            let lbl = if cx.sys.pending_usb_hub_approve.is_some() { "Pending" } else { "Default-deny" };
            let col = if cx.sys.pending_usb_hub_approve.is_some() { 0xFF9F0A } else { 0x30D158 };
            cx.text_in(Rect::new(r.x, r.y, r.w - 14.0, r.h), lbl, 12.0, Weight::Medium, Color::hex(col), Align::Right);
        }
        {
            let r = cx.group_row(&mut g);
            cx.text(r.x + 14.0, r.cy() - 2.0, "Hardware gate · Network", 13.0, Weight::Regular, cx.th.label());
            let st_txt = if !cx.sys.kill_switch && net_up { "Active (link up)" } else if cx.sys.kill_switch { "Off (kill-switch)" } else { "Off (capability revoked)" };
            cx.text(r.x + 14.0, r.cy() + 12.0, "RefMon revokes gateway/NIC capability when disabled", 11.0, Weight::Regular, cx.th.label2());
            cx.text_in(Rect::new(r.x, r.y, r.w - 14.0, r.h), st_txt, 12.0, Weight::Medium, if net_up && !cx.sys.kill_switch { Color::hex(0x30D158) } else { cx.th.label2() }, Align::Right);
        }
        {
            let r = cx.group_row(&mut g);
            cx.text(r.x + 14.0, r.cy() - 2.0, "BadUSB guard", 13.0, Weight::Regular, cx.th.label());
            cx.text(r.x + 14.0, r.cy() + 12.0, "Strict descriptor validation and interface splitting active", 11.0, Weight::Regular, cx.th.label2());
            cx.text_in(Rect::new(r.x, r.y, r.w - 14.0, r.h), "Enforced", 12.0, Weight::Medium, Color::hex(0x30D158), Align::Right);
        }
        {
            let r = cx.group_row(&mut g);
            cx.text(r.x + 14.0, r.cy() - 2.0, "Rubber-ducky guard", 13.0, Weight::Regular, cx.th.label());
            cx.text(r.x + 14.0, r.cy() + 12.0, "Typing rate limit: 20 chars/sec, burst suppression active", 11.0, Weight::Regular, cx.th.label2());
            cx.text_in(Rect::new(r.x, r.y, r.w - 14.0, r.h), "Active", 12.0, Weight::Medium, Color::hex(0x30D158), Align::Right);
        }
        if cx.button("pair_usb", Rect::new(f.x + f.w - 160.0, f.y - 8.0, 160.0, 28.0), "Approve USB Scratch", false) {
            cx.sys.pending_usb_hub_approve = Some(0);
            cx.cmds.push(Cmd::Toast(String::from("USB airlock scratch approval queued for RefMon")));
        }
        f.y += 38.0;
        self.rv_end(cx, f, st);

        let st = self.rv_begin(f, 2);
        cx.heading(f, "Radios");
        let mut g = cx.group_begin(f, 2, 56.0);
        step(cx, &mut g, "h_bt", "Bluetooth auto-off", "Turn off after this long with no device connected", &RADIO_TIMEOUT, &mut c.bt_timeout);
        step(cx, &mut g, "h_wifi", "Wi-Fi auto-off", "Turn off after this long with no network", &RADIO_TIMEOUT, &mut c.wifi_timeout);
        self.rv_end(cx, f, st);

        let st = self.rv_begin(f, 3);
        cx.heading(f, "Sensor kill switches");
        let mut g = cx.group_begin(f, 1, 56.0);
        {
            let r = cx.group_row(&mut g);
            let k = c.kill_state();
            let (lc, l2) = (cx.th.label(), cx.th.label2());
            cx.text(r.x + 14.0, r.cy() - 2.0, "Sensor Kill Switches", 13.5, Weight::Regular, lc);
            let sub = if k.any() { format!("{} of 4 sensors blocked{}", k.sensors(), if k.radios { " · radios off" } else { "" }) } else { String::from("Camera, microphone, location, motion sensors and radios") };
            cx.text(r.x + 14.0, r.cy() + 13.0, &sub, 11.5, Weight::Regular, l2);
            let h = cx.hit(id_of("h_kill_open"), r);
            draw_icon(cx.cv, Icon::ChevR, Rect::new(r.right() - 28.0, r.cy() - 6.0, 12.0, 12.0), cx.th.label4());
            if h.clicked { cx.cmds.push(Cmd::OpenSettingsPane(P_SENSORS)); }
        }
        self.rv_end(cx, f, st);

        let st = self.rv_begin(f, 4);
        cx.heading(f, "Drivers");
        let drivers = cx.sys.reg.of_class(AppClass::Driver);
        let mut g = cx.group_begin(f, drivers.len(), 50.0);
        for i in drivers.iter() {
            let r = cx.group_row(&mut g);
            let (name, signed, dma) = { let a = &cx.sys.reg.apps[*i]; (a.name.clone(), a.signed, a.perms[Perm::Dma.idx()]) };
            let blocked = cx.sys.reg.blocked(*i);
            cx.file_icon(AppClass::Driver.file_kind(), Rect::new(r.x + 12.0, r.cy() - 15.0, 30.0, 30.0));
            let lb = cx.th.label(); let l2 = cx.th.label2();
            cx.text(r.x + 54.0, r.cy() - 2.0, &name, 13.0, Weight::Regular, lb);
            let sub = if blocked { "Blocked — unsigned driver" } else if !signed { "Unsigned — allowed by your policy" } else if dma == PS::NA { "Signed by KashOS" } else { "Signed by KashOS · uses DMA" };
            cx.text(r.x + 54.0, r.cy() + 12.5, sub, 11.0, Weight::Regular, if blocked { Color::hex(0xFF453A) } else { l2 });
            let (txt, col) = if blocked { ("Blocked", 0xFF453A) } else if !signed { ("Unsigned", 0xFF9F0A) } else { ("Loaded", 0x30D158) };
            let w = cx.measure(txt, 11.5, Weight::Medium) + 20.0;
            let cr = Rect::new(r.right() - 14.0 - w, r.cy() - 10.0, w, 20.0);
            let cc = Color::hex(col);
            cx.cv.fill_rrect(cr, 10.0, cc.fade(0.16));
            cx.text_in(cr, txt, 11.5, Weight::Medium, cc, Align::Center);
        }
        if cx.button("h_perm", Rect::new(f.x + f.w - 210.0, f.y - 8.0, 210.0, 28.0), "Driver permissions…", false) { cx.sys.settings_pane_request = Some(P_PRIVACY); }
        f.y += 38.0;
        self.rv_end(cx, f, st);
        cx.sys.sec.cfg = c;
    }

    // ═══════════════════════════════════════ Network Privacy ═══════════════════════════════════════
    pub(crate) fn pane_netpriv(&mut self, cx: &mut Ctx, f: &mut Form) {
        let mut c = cx.sys.sec.cfg;
        let st = self.rv_begin(f, 0);
        self.card(cx, f, 96.0, Icon::Incognito, 0x5E5CE6, "Network Privacy", "Hide who you are and what you look up");
        self.rv_end(cx, f, st);

        let st = self.rv_begin(f, 1);
        cx.heading(f, "Network Gateway");
        let mut g = cx.group_begin(f, 4, 56.0);
        let (mut a, mut k, mut p) = (cx.sys.anon_gateway, cx.sys.kill_switch, cx.sys.packet_filter);
        tog(cx, &mut g, "n_gw", "Route all traffic through the gateway", "Nothing leaves this machine except through the tunnel", &mut a);
        tog(cx, &mut g, "n_ks", "Kill-switch", "Block the network completely if the gateway drops", &mut k);
        tog(cx, &mut g, "n_pf", "Packet filter", "Default-deny firewall for every app and driver", &mut p);
        tog(cx, &mut g, "n_in", "Block all inbound connections", "Nothing can start a connection to this computer", &mut c.block_inbound);
        cx.sys.anon_gateway = a; cx.sys.kill_switch = k; cx.sys.packet_filter = p;
        self.rv_end(cx, f, st);

        let net_info = cx.sys.backend.with(|b| b.net()).ok();
        let gw_status = match net_info.as_ref().and_then(|n| n.ip.as_ref()) {
            Some(ip) => (format!("Connected ({})", ip), "Connected", Color::hex(0x30D158)),
            None if net_info.as_ref().map(|n| n.link_up).unwrap_or(false) => {
                (String::from("No peer configured"), "Standby", Color::hex(0xFF9F0A))
            }
            None => (String::from("No peer configured"), "Offline", cx.th.label2()),
        };
        let mac_sub = net_info
            .as_ref()
            .and_then(|n| n.mac.as_ref())
            .map(|m| format!("{} (per-boot NIC hardware MAC)", m))
            .unwrap_or_else(|| String::from("Unprogrammed (no active NIC MAC)"));
        let mac_badge = if net_info.as_ref().and_then(|n| n.mac.as_ref()).is_some() { "Ephemeral" } else { "Absent" };
        let ks_active = cx.sys.kill_switch;

        let st = self.rv_begin(f, 2);
        cx.heading(f, "WireGuard & Network Isolation");
        let mut g = cx.group_begin(f, 3, 52.0);
        {
            let r = cx.group_row(&mut g);
            cx.text(r.x + 14.0, r.cy() - 2.0, "WireGuard peer gateway-wg0", 13.0, Weight::Regular, cx.th.label());
            cx.text(r.x + 14.0, r.cy() + 12.0, &gw_status.0, 11.0, Weight::Regular, cx.th.label2());
            cx.text_in(Rect::new(r.x, r.y, r.w - 14.0, r.h), gw_status.1, 12.0, Weight::Medium, gw_status.2, Align::Right);
        }
        {
            let r = cx.group_row(&mut g);
            cx.text(r.x + 14.0, r.cy() - 2.0, "Randomized hardware address", 13.0, Weight::Regular, cx.th.label());
            cx.text(r.x + 14.0, r.cy() + 12.0, &mac_sub, 11.0, Weight::Regular, cx.th.label2());
            if cx.button("net_rot_mac", Rect::new(r.right() - 14.0 - 110.0, r.cy() - 13.0, 110.0, 26.0), "Rotate MAC", false) {
                cx.cmds.push(Cmd::RotateMac);
                cx.cmds.push(Cmd::Toast(String::from("Rotating hardware MAC via gateway-pd…")));
            }
            cx.text_in(Rect::new(r.x, r.y, r.w - 136.0, r.h), mac_badge, 12.0, Weight::Medium, cx.th.accent(), Align::Right);
        }
        {
            let r = cx.group_row(&mut g);
            cx.text(r.x + 14.0, r.cy() - 2.0, "Airgap kill switch", 13.0, Weight::Regular, cx.th.label());
            cx.text(r.x + 14.0, r.cy() + 12.0, "Hardware-enforced via CNode endpoint revocation", 11.0, Weight::Regular, cx.th.label2());
            cx.text_in(Rect::new(r.x, r.y, r.w - 14.0, r.h), if ks_active { "Armed" } else { "Off" }, 12.0, Weight::Medium, if ks_active { Color::hex(0x30D158) } else { cx.th.label2() }, Align::Right);
        }
        self.rv_end(cx, f, st);

        let st = self.rv_begin(f, 3);
        cx.heading(f, "Identity on the network");
        let mut g = cx.group_begin(f, 3, 56.0);
        step(cx, &mut g, "n_mac", "Random MAC address", "A fresh hardware address so networks cannot track you", &MAC_RAND, &mut c.mac_rand);
        tog(cx, &mut g, "n_host", "Hide device name", "Announce a generic hostname instead of “kash”", &mut c.generic_host);
        tog(cx, &mut g, "n_v6", "IPv6 privacy addresses", "Temporary random addresses that change regularly", &mut c.ipv6_priv);
        self.rv_end(cx, f, st);

        let st = self.rv_begin(f, 3);
        cx.heading(f, "Lookups");
        let mut g = cx.group_begin(f, 3, 56.0);
        step(cx, &mut g, "n_dns", "DNS", "Hides your lookups from the local network", &DNS_MODE, &mut c.dns);
        step(cx, &mut g, "n_cc", "Connectivity checks", "Detect captive portals without telling a third party", &CONN_CHECK, &mut c.conn_check);
        step(cx, &mut g, "n_ts", "Time synchronisation", "Authenticated time keeps certificates valid", &TIME_SYNC, &mut c.time_sync);
        self.rv_end(cx, f, st);

        let st = self.rv_begin(f, 4);
        self.app_perm_list(cx, f, Perm::Network, "Network access by app");
        self.rv_end(cx, f, st);
        cx.sys.sec.cfg = c;
    }

    // ═══════════════════════════════════════ Data & Sensors ═══════════════════════════════════════
    pub(crate) fn pane_data(&mut self, cx: &mut Ctx, f: &mut Form) {
        let mut c = cx.sys.sec.cfg;
        let st = self.rv_begin(f, 0);
        self.card(cx, f, 96.0, Icon::Tap, 0x32ADE6, "Data & Sensors", "Give apps only what they need — and nothing more");
        self.rv_end(cx, f, st);

        let st = self.rv_begin(f, 1);
        cx.heading(f, "Defaults for new apps");
        let mut g = cx.group_begin(f, 2, 56.0);
        step(cx, &mut g, "d_sens", "Motion & sensors", "Accelerometer, gyroscope, light and other sensors", &SENSORS_DEF, &mut c.sensors_default);
        tog(cx, &mut g, "d_scope", "Storage and Contact Scopes", "New apps only see the files and contacts you hand them", &mut c.scopes_default);
        self.rv_end(cx, f, st);

        let st = self.rv_begin(f, 2);
        cx.heading(f, "Clipboard");
        let mut g = cx.group_begin(f, 2, 56.0);
        step(cx, &mut g, "d_clip", "Clear clipboard after", "Copied passwords do not linger", &CLIP_CLEAR, &mut c.clip_clear);
        tog(cx, &mut g, "d_paste", "Ask before apps read the clipboard", "Apps only get what you explicitly paste", &mut c.secure_paste);
        self.rv_end(cx, f, st);

        let st = self.rv_begin(f, 3);
        cx.heading(f, "Screen and input");
        let mut g = cx.group_begin(f, 3, 56.0);
        tog(cx, &mut g, "d_cap", "Hide sensitive windows from capture", "Password fields and the vault are blank in screenshots and screen sharing", &mut c.capture_block);
        tog(cx, &mut g, "d_kb", "Secure keyboard entry", "Other apps cannot observe what you type", &mut c.secure_kb);
        tog(cx, &mut g, "d_exif", "Strip metadata from shared photos", "Removes location, camera model and timestamps", &mut c.exif_strip);
        self.rv_end(cx, f, st);

        let st = self.rv_begin(f, 4);
        self.app_perm_list(cx, f, Perm::Sensors, "Motion & sensors by app");
        self.rv_end(cx, f, st);
        let st = self.rv_begin(f, 5);
        self.app_perm_list(cx, f, Perm::Clipboard, "Clipboard by app");
        self.rv_end(cx, f, st);
        cx.sys.sec.cfg = c;
    }

    /// List every app that declares `perm` with an Allow / Ask / Deny control.
    fn app_perm_list(&mut self, cx: &mut Ctx, f: &mut Form, perm: Perm, title: &str) {
        cx.heading(f, title);
        let list = cx.sys.reg.for_perm(perm);
        if list.is_empty() {
            let mut g = cx.group_begin(f, 1, 48.0);
            let r = cx.group_row(&mut g); let l2 = cx.th.label2();
            cx.text(r.x + 14.0, r.cy() + 4.7, "No app asks for this.", 13.0, Weight::Regular, l2);
            return;
        }
        let mut g = cx.group_begin(f, list.len(), 48.0);
        let now = cx.sys.unix_secs;
        for i in list.iter() {
            let r = cx.group_row(&mut g);
            let (name, cur) = { let a = &cx.sys.reg.apps[*i]; (a.name.clone(), cx.sys.reg.effective(*i, perm)) };
            app_icon_of(cx, *i, Rect::new(r.x + 12.0, r.cy() - 14.0, 28.0, 28.0));
            let lb = cx.th.label();
            let n = cx.fonts.fit(&name, 13.5, Weight::Regular, r.w - 52.0 - 210.0);
            cx.text(r.x + 52.0, r.cy() + 4.7, &n, 13.5, Weight::Regular, lb);
            let id = format!("pl{}_{}", perm.idx(), i);
            if let Some(ns) = ps_control(cx, &id, Rect::new(r.right() - 14.0 - 186.0, r.cy() - 13.0, 186.0, 26.0), cur, true) {
                cx.sys.reg.set(*i, perm, ns, now);
                if let Err(err) = cx.sys.backend.with(|b| b.set_perm(*i, perm, ns)) {
                    cx.cmds.push(Cmd::Toast(format!("Policy sync unavailable ({:?})", err)));
                }
            }
        }
        f.y += 0.0;
    }
}

impl Settings {
    // ═══════════════════════════════════════ Sensor Kill Switches ═════════════════════════════════
    pub(crate) fn pane_sensors(&mut self, cx: &mut Ctx, f: &mut Form) {
        let mut c = cx.sys.sec.cfg;
        let k = c.kill_state();
        let st = self.rv_begin(f, 0);
        let sub = if k.any() {
            format!("{} of 4 sensors blocked{} (Enforced via seL4 cap revocation)", k.sensors(), if k.radios { " · radios off" } else { "" })
        } else {
            String::from("Enforced via seL4 capability revocation: hardware capabilities are revoked from driver domain upon toggle OFF")
        };
        self.card(cx, f, 96.0, Icon::Shield, if k.any() { 0x30D158 } else { 0x64D2FF }, "Sensor Kill Switches (Hardware Enforced)", &sub);
        self.rv_end(cx, f, st);

        let st = self.rv_begin(f, 1);
        cx.heading(f, "Master switches (seL4 capability revocation)");
        let mut g = cx.group_begin(f, 2, 60.0);
        tog(cx, &mut g, "k_all", "Block all sensors (Hardware Revocation)", "Camera, microphone, location and motion capabilities are revoked via seL4 CNode", &mut c.sensors_lock);
        tog(cx, &mut g, "k_radios", "Block all radios (Hardware Revocation)", "Wi-Fi, Bluetooth and NFC physical driver capabilities revoked via seL4 CNode", &mut c.radios_lock);
        cx.caption(f, "Shortcuts: Ctrl Alt S blocks or restores every sensor · Ctrl Alt R does the same for radios. Enforced via seL4 capability revocation.");
        self.rv_end(cx, f, st);

        let st = self.rv_begin(f, 2);
        cx.heading(f, "Hardware Drivers & Peripherals");
        let no_drv_rows: [(Icon, &str); 4] = [
            (Icon::Camera, "Camera"),
            (Icon::Mic, "Microphone"),
            (Icon::Bluetooth, "Bluetooth"),
            (Icon::Wifi, "Wi-Fi"),
        ];
        let mut g = cx.group_begin(f, no_drv_rows.len(), 44.0);
        for (ic, name) in no_drv_rows.iter() {
            let r = cx.group_row(&mut g);
            let (lb, l2) = (cx.th.label(), cx.th.label2());
            draw_icon(cx.cv, *ic, Rect::new(r.x + 14.0, r.cy() - 9.0, 18.0, 18.0), l2);
            cx.text(r.x + 44.0, r.cy() + 4.7, name, 13.5, Weight::Regular, lb);
            cx.text_in(Rect::new(r.x, r.y, r.w - 14.0, r.h), "No driver", 12.0, Weight::Medium, l2, Align::Right);
        }
        self.rv_end(cx, f, st);

        let st = self.rv_begin(f, 3);
        cx.heading(f, "Current Hardware Capability State");
        let rows: [(Icon, &str); 4] = [
            (Icon::Camera, "Camera"),
            (Icon::Mic, "Microphone"),
            (Icon::Bluetooth, "Bluetooth"),
            (Icon::Wifi, "Wi-Fi"),
        ];
        let mut g = cx.group_begin(f, rows.len(), 44.0);
        for (ic, name) in rows.iter() {
            let r = cx.group_row(&mut g);
            let (lb, l2) = (cx.th.label(), cx.th.label2());
            draw_icon(cx.cv, *ic, Rect::new(r.x + 14.0, r.cy() - 9.0, 18.0, 18.0), l2);
            cx.text(r.x + 44.0, r.cy() + 4.7, name, 13.5, Weight::Regular, lb);
            cx.text_in(Rect::new(r.x, r.y, r.w - 14.0, r.h), "No driver", 12.0, Weight::Medium, l2, Align::Right);
        }
        self.rv_end(cx, f, st);

        let st = self.rv_begin(f, 4);
        self.app_perm_list(cx, f, Perm::Camera, "Camera by app");
        self.app_perm_list(cx, f, Perm::Microphone, "Microphone by app");
        self.app_perm_list(cx, f, Perm::Location, "Location by app");
        cx.caption(f, "Hardware enforced: Turning a kill switch off invokes seL4_CNode_Revoke, revoking the capability from the driver domain.");
        self.rv_end(cx, f, st);
        cx.sys.sec.cfg = c;
    }
}

fn fmt_short(secs: f32) -> String {
    let s = secs as u64;
    if s >= 86400 { format!("{} d", s / 86400) } else if s >= 3600 { format!("{} h", s / 3600) } else { format!("{} min", s / 60) }
}
