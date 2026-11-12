//! Settings → “Desktop Style” (presets + every shell part on its own) and “Windows & Workspaces” (the window-manager options).
use alloc::format;
use crate::anim::*;
use crate::color::*;
use crate::geom::*;
use crate::gfx::*;
use crate::mathf::*;
use crate::shell::style::*;
use crate::text::*;
use crate::ui::*;
use crate::wm::TileMode;
use crate::apps::settings::Settings;

const PRESET_SUB: [&str; 3] = ["Kash menu bar · Harmony Dock · cards", "Menu bar · fisheye Dock · Control Center", "Status bar · floating Dock · cards"];

/// A tiny picture of a desktop laid out the way `cfg` describes it.
pub fn mini_desktop(cx: &mut Ctx, r: Rect, cfg: &ShellCfg, hot: f32) {
    let th = *cx.th;
    cx.cv.push_clip(r);
    cx.cv.fill_rrect(r, 9.0, Paint::Linear { p0: Pt::new(r.x, r.y), p1: Pt::new(r.right(), r.bottom()), c0: Color::hex(0x5B8DEF), c1: Color::hex(0xB07CFF) });
    let ink = Color::rgba(255, 255, 255, 215);
    let glass = Color::rgba(20, 22, 34, 120);
    let k = r.w / 168.0; // everything is drawn for a 168-wide card and scaled
    // top bar
    let bh = match cfg.bar { BarStyle::Mac => 6.0 * k, BarStyle::Harmony => 5.0 * k };
    cx.cv.fill_rect(Rect::new(r.x, r.y, r.w, bh), glass);
    match cfg.bar {
        BarStyle::Mac => { cx.cv.fill_circle(r.x + 6.0 * k, r.y + bh * 0.5, 1.4 * k, ink); cx.cv.fill_rrect(Rect::new(r.x + 12.0 * k, r.y + bh * 0.5 - 0.8 * k, 18.0 * k, 1.6 * k), 0.8 * k, ink.fade(0.6)); }
        BarStyle::Harmony => { cx.cv.fill_rrect(Rect::new(r.x + 5.0 * k, r.y + bh * 0.5 - 0.8 * k, 9.0 * k, 1.6 * k), 0.8 * k, ink); }
    }
    // status cluster (right): capsule when "status chips" is on
    let sw = 16.0 * k;
    if cfg.bar_chips { cx.cv.fill_rrect(Rect::new(r.right() - sw - 5.0 * k, r.y + 0.9 * k, sw + 2.0 * k, bh - 1.8 * k), (bh - 1.8 * k) * 0.5, ink.fade(0.28)); }
    cx.cv.fill_rrect(Rect::new(r.right() - sw - 4.0 * k, r.y + bh * 0.5 - 0.8 * k, sw, 1.6 * k), 0.8 * k, ink.fade(0.7));
    // the window
    let wr = Rect::new(r.x + r.w * 0.2, r.y + bh + 8.0 * k, r.w * 0.56, r.h * 0.5);
    let rad = (cfg.corner * 0.22 * k).clamp(1.5, 7.0);
    cx.cv.shadow_rrect(wr.offset(0.0, 2.0 * k), rad, 6.0 * k, Color::rgba(0, 0, 0, 70), false);
    cx.cv.fill_rrect(wr, rad, Color::rgba(248, 248, 252, 245));
    cx.cv.fill_rect(Rect::new(wr.x, wr.y + 5.0 * k, wr.w, 0.6), Color::rgba(0, 0, 0, 24));
    cx.cv.fill_rrect(Rect::new(wr.x + 5.0 * k, wr.y + 10.0 * k, wr.w * 0.5, 2.0 * k), 1.0 * k, Color::rgba(0, 0, 0, 40));
    cx.cv.fill_rrect(Rect::new(wr.x + 5.0 * k, wr.y + 15.0 * k, wr.w * 0.34, 2.0 * k), 1.0 * k, th.accent());
    let cy = wr.y + 2.6 * k;
    match cfg.caption {
        CaptionStyle::Classic => for i in 0..3 { cx.cv.fill_rrect(Rect::new(wr.right() - (4.0 + 5.0 * i as f32) * k - 3.0 * k, cy - 0.5 * k, 3.0 * k, 1.0 * k), 0.5 * k, Color::rgba(0, 0, 0, 120)); },
        CaptionStyle::Harmony => for i in 0..3 { cx.cv.fill_rrect(Rect::new(wr.right() - (7.0 + 6.0 * i as f32) * k, cy - 1.3 * k, 5.0 * k, 2.6 * k), 1.3 * k, Color::rgba(0, 0, 0, 36)); },
        CaptionStyle::Traffic => for (i, c) in [0xFF5F57u32, 0xFEBC2E, 0x28C840].iter().enumerate() { cx.cv.fill_circle(wr.x + (4.0 + 4.6 * i as f32) * k, cy, 1.5 * k, Color::hex(*c)); },
    }
    // service cards
    if cfg.widgets == WidgetStyle::Cards {
        for i in 0..2 { cx.cv.fill_rrect(Rect::new(r.right() - 24.0 * k, r.y + bh + (6.0 + 17.0 * i as f32) * k, 18.0 * k, 14.0 * k), 3.5 * k, Color::rgba(255, 255, 255, 120)); }
    }
    // dock / taskbar
    let n = 5;
    match cfg.dock {
        DockStyle::Mac => {
            let dw = 62.0 * k; let d = Rect::new(r.cx() - dw * 0.5, r.bottom() - 11.0 * k, dw, 8.5 * k);
            cx.cv.fill_rrect(d, 3.6 * k, Color::rgba(255, 255, 255, 80)); cx.cv.stroke_rrect(d, 3.6 * k, 0.5, Color::rgba(255, 255, 255, 120));
            for i in 0..n { cx.cv.fill_rrect(Rect::new(d.x + 3.0 * k + i as f32 * 11.4 * k, d.y + 1.6 * k, 5.4 * k, 5.4 * k), 1.5 * k, ink); }
        }
        DockStyle::Harmony => {
            let dw = 70.0 * k; let d = Rect::new(r.cx() - dw * 0.5, r.bottom() - 12.0 * k, dw, 9.0 * k);
            cx.cv.fill_rrect(d, d.h * 0.5, Color::rgba(255, 255, 255, 96));
            for i in 0..n { cx.cv.fill_circle(d.x + 6.0 * k + i as f32 * 11.5 * k, d.cy(), 2.7 * k, ink); }
        }
    }
    cx.cv.pop_clip();
    cx.cv.stroke_rrect(r, 9.0, 0.8, th.separator().mix(th.accent(), hot * 0.6));
}

impl Settings {
    fn seg_cfg(&mut self, cx: &mut Ctx, g: &mut Group, f: &Form, id: &str, label: &str, labels: &[&str], cur: usize) -> Option<usize> {
        let r = cx.group_row(g);
        let lc = cx.th.label();
        cx.text(r.x + 14.0, r.cy() + 4.7, label, 13.5, Weight::Regular, lc);
        let w = (f.w - 28.0 - 116.0).clamp(190.0, 340.0);
        let mut s = cur;
        if cx.segmented(id, Rect::new(r.right() - 14.0 - w, r.cy() - 14.0, w, 28.0), labels, &mut s) { Some(s) } else { None }
    }

    pub(crate) fn pane_style(&mut self, cx: &mut Ctx, f: &mut Form) {
        cx.heading(f, "Desktop style");
        let gap = 10.0;
        let cw = (f.w - gap * 2.0) / 3.0;
        let ch = 124.0;
        for i in 0..3usize {
            let card = Rect::new(f.x + i as f32 * (cw + gap), f.y, cw, ch);
            let sel = cx.sys.shell.preset == i;
            let h = cx.hit(id_of(PRESET_NAMES[i]) ^ 0x5171, card);
            let t = cx.anim(id2(id_of(PRESET_NAMES[i]), 0x5172), if sel { 1.0 } else { 0.0 });
            let hv = cx.anim(id2(id_of(PRESET_NAMES[i]), 0x5173), if h.hovered { 1.0 } else { 0.0 });
            let acc = cx.th.accent();
            if t > 0.01 { cx.cv.fill_rrect(card.inset(-2.5 * t), 14.0 + 2.5 * t, acc.fade(t)); }
            cx.group_box(card);
            let prev = Rect::new(card.x + 8.0, card.y + 8.0, card.w - 16.0, card.h - 46.0);
            let cfg = ShellCfg::preset(i);
            mini_desktop(cx, prev, &cfg, hv);
            let lc = cx.th.label(); let l2 = cx.th.label2();
            cx.text(card.x + 12.0, card.bottom() - 21.0, PRESET_NAMES[i], 13.0, Weight::Semibold, lc);
            let sub = cx.fonts.fit(PRESET_SUB[i], 10.5, Weight::Regular, card.w - 24.0);
            cx.text(card.x + 12.0, card.bottom() - 7.0, &sub, 10.5, Weight::Regular, l2);
            if sel { cx.cv.fill_circle(card.right() - 17.0, card.bottom() - 19.0, 7.0, acc); crate::icons::draw_icon(cx.cv, crate::icons::Icon::Check, Rect::new(card.right() - 22.0, card.bottom() - 24.0, 10.0, 10.0), Color::WHITE); }
            if h.clicked { cx.sys.apply_preset(i); }
        }
        f.y += ch + 16.0;
        cx.heading(f, "Your desktop right now");
        let cur = cx.sys.shell.clone();
        let pr = Rect::new(f.x, f.y, f.w, 150.0);
        cx.group_box(pr);
        let prev = Rect::new(pr.x + 10.0, pr.y + 10.0, 224.0, pr.h - 20.0);
        mini_desktop(cx, prev, &cur, 0.0);
        let lc = cx.th.label(); let l2 = cx.th.label2();
        let tx = prev.right() + 16.0;
        cx.text(tx, pr.y + 34.0, PRESET_NAMES[cur.preset.min(3)], 18.0, Weight::Bold, lc);
        let sub = if cur.preset == 3 { "Mixed — your own combination" } else { "A complete, matched set" };
        cx.text(tx, pr.y + 54.0, sub, 12.0, Weight::Regular, l2);
        let parts = format!("{} · {}", match cur.bar { BarStyle::Mac => "Menu bar", BarStyle::Harmony => "Status bar" }, match cur.dock { DockStyle::Mac => "Fisheye Dock", DockStyle::Harmony => "Floating Dock" });
        let parts = cx.fonts.fit(&parts, 12.0, Weight::Regular, pr.right() - tx - 12.0);
        cx.text(tx, pr.y + 84.0, &parts, 12.0, Weight::Regular, l2);
        let cap = format!("Corners {} px", cur.corner as i32);
        cx.text(tx, pr.y + 102.0, &cap, 12.0, Weight::Regular, l2);
        f.y += pr.h + 18.0;

        cx.heading(f, "Mix and match");
        let mut touched = false;
        let mut s = cx.sys.shell.clone();
        let mut g = cx.group_begin(f, 4, 48.0);
        let fc = Form { x: f.x, y: f.y, w: f.w };
        if let Some(v) = self.seg_cfg(cx, &mut g, &fc, "st_bar", "Top bar", &["Menu bar", "Status bar"], s.bar as usize) { s.bar = BarStyle::ALL[v]; touched = true; }
        if let Some(v) = self.seg_cfg(cx, &mut g, &fc, "st_dock", "Dock", &["Fisheye", "Floating"], s.dock as usize) { s.dock = DockStyle::ALL[v]; touched = true; }
        if let Some(v) = self.seg_cfg(cx, &mut g, &fc, "st_cap", "Window buttons", &["Classic", "Soft", "Dots"], s.caption as usize) { s.caption = CaptionStyle::ALL[v]; touched = true; }
        if let Some(v) = self.seg_cfg(cx, &mut g, &fc, "st_quick", "Quick settings", &["Control Center", "Panel"], s.quick as usize) { s.quick = QuickStyle::ALL[v]; touched = true; }
        let mut g = cx.group_begin(f, 1, 48.0);
        if let Some(v) = self.seg_cfg(cx, &mut g, &fc, "st_widg", "Widgets", &["Off", "Flyout", "Cards"], s.widgets as usize) { s.widgets = WidgetStyle::ALL[v]; touched = true; }
        cx.caption(f, "Every part is independent. Changing any of them switches the style to Custom; picking a preset above resets them all. Launchpad and Mission Control (type to search) are the shared launcher and overview.");

        cx.heading(f, "Details");
        let mut g = cx.group_begin(f, 4, 52.0);
        if cx.row_toggle(&mut g, "st_chips", "Status chips", "Top-bar icons sit in a soft glass capsule", &mut s.bar_chips) { touched = true; }
        if cx.row_toggle(&mut g, "st_edge", "Maximise edge to edge", "Square corners, no margin", &mut s.max_edge) { touched = true; }
        if cx.row_toggle(&mut g, "st_date", "Date next to the clock", "", &mut s.clock_date) { touched = true; }
        let mut cv = saturate((s.corner - 4.0) / 26.0);
        if cx.row_slider(&mut g, "st_corner", "Window corners", &mut cv, "Square", "Round") { s.corner = round(4.0 + cv * 26.0); touched = true; }
        if touched { s.preset = 3; cx.sys.shell = s; }
        cx.caption(f, "Applies live. Security options are unaffected — styles only change how the shell looks and behaves.");
    }

    pub(crate) fn pane_wm(&mut self, cx: &mut Ctx, f: &mut Form) {
        let ws = cx.sys.wm.ws_cur.min(7);
        let n = cx.sys.wm.ws_count.max(1);
        cx.heading(f, &format!("Tiling · workspace {} of {}", ws + 1, n));
        let mut w = cx.sys.wm.clone();
        let mut g = cx.group_begin(f, 1, 82.0);
        {
            let r = cx.group_row(&mut g);
            let lc = cx.th.label();
            cx.text(r.x + 14.0, r.y + 26.0, "Auto-tile this workspace", 13.5, Weight::Regular, lc);
            let labels: [&str; 6] = ["Off", "Master", "Columns", "Rows", "Grid", "Spiral"];
            let mut cur = (w.tile[ws] as usize).min(5);
            if cx.segmented("wm_tile", Rect::new(r.x + 14.0, r.y + 40.0, r.w - 28.0, 28.0), &labels, &mut cur) { w.tile[ws] = TileMode::ALL[cur.min(5)] as u8; }
        }
        f.y -= 4.0;
        let mut g = cx.group_begin(f, 3, 50.0);
        let mut mr = saturate((w.master_ratio - 0.2) / 0.6);
        if cx.row_slider(&mut g, "wm_ratio", "Master area", &mut mr, "20%", "80%") { w.master_ratio = 0.2 + mr * 0.6; }
        let mut gp = saturate(w.gap / 24.0);
        if cx.row_slider(&mut g, "wm_gap", "Gap between windows", &mut gp, "0", "24") { w.gap = round(gp * 24.0); }
        let mut og = saturate(w.outer_gap / 32.0);
        if cx.row_slider(&mut g, "wm_ogap", "Gap to screen edge", &mut og, "0", "32") { w.outer_gap = round(og * 32.0); }
        cx.caption(f, "Each workspace remembers its own layout. Ctrl Alt T cycles it, Ctrl Alt F floats or tiles the focused window.");

        cx.heading(f, "Snapping");
        let mut g = cx.group_begin(f, 4, 52.0);
        cx.row_toggle(&mut g, "wm_layouts", "Snap Layouts", "Hover the maximise button for zone layouts", &mut w.snap_layouts);
        cx.row_toggle(&mut g, "wm_assist", "Snap Assist", "Offer your other windows for the empty zones", &mut w.snap_assist);
        cx.row_toggle(&mut g, "wm_dbl", "Double-click title bar to maximise", "", &mut w.dbl_maximize);
        cx.row_toggle(&mut g, "wm_shake", "Shake a window to minimise the others", "", &mut w.shake_minimize);

        cx.heading(f, "Focus and placement");
        let mut g = cx.group_begin(f, 4, 52.0);
        cx.row_toggle(&mut g, "wm_ffm", "Focus follows mouse", "Hover a window to focus it", &mut w.focus_follows_mouse);
        cx.row_toggle(&mut g, "wm_center", "Open new windows in the centre", "", &mut w.center_new);
        let mut sh = saturate(w.shadow / 1.0);
        if cx.row_slider(&mut g, "wm_shadow", "Window shadow", &mut sh, "None", "Deep") { w.shadow = sh; }
        let mut dm = saturate(w.dim_inactive / 1.0);
        if cx.row_slider(&mut g, "wm_dim", "Dim inactive windows", &mut dm, "Off", "More") { w.dim_inactive = dm; }

        cx.heading(f, "Workspaces");
        let mut g = cx.group_begin(f, 4, 52.0);
        cx.row_toggle(&mut g, "wm_dyn", "Dynamic workspaces", "Always one spare at the end; empty ones vanish (GNOME)", &mut w.ws_dynamic);
        cx.row_toggle(&mut g, "wm_wrap", "Wrap around", "Past the last workspace goes back to the first", &mut w.ws_wrap);
        cx.row_toggle(&mut g, "wm_osd", "Show workspace name when switching", "", &mut w.ws_osd);
        cx.row_toggle(&mut g, "wm_all", "Overview shows every workspace's windows", "Off = only the current workspace", &mut w.overview_all);
        cx.caption(f, "Ctrl Alt ← → switch · Ctrl Alt 1–8 jump · add Shift to carry the focused window along.");

        cx.heading(f, "Motion");
        let mut g = cx.group_begin(f, 1, 52.0);
        let mut sp = saturate((w.anim_speed - 0.5) / 1.5);
        if cx.row_slider(&mut g, "wm_speed", "Animation speed", &mut sp, "Slow", "Fast") { w.anim_speed = round((0.5 + sp * 1.5) * 20.0) / 20.0; }
        cx.sys.wm = w;
    }
}
