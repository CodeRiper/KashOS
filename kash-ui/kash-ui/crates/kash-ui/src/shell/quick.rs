//! Quick-settings flyout for the Harmony / Fusion styles: the control panel (round shortcuts + big slider cards).
//! All of them drive the same switches the macOS Control Center does (Wi-Fi, Bluetooth, Focus, Dark, Clear glass, sliders) —
//! they are only a different way of laying them out.
use alloc::string::String;
use alloc::vec::Vec;
use crate::anim::*;
use crate::color::*;
use crate::geom::*;
use crate::icons::*;
use crate::shell::style::*;
use crate::text::*;
use crate::ui::*;

#[derive(Clone, Copy, PartialEq)]
enum Q { Wifi, Bt, Air, Focus, Dark, Clear, Block, Radios }
impl Q {
    /// tile id (index into `CC_TILE_NAMES`) → tile
    fn from_id(i: u8) -> Q { match i { 0 => Q::Wifi, 1 => Q::Bt, 2 => Q::Air, 3 => Q::Focus, 4 => Q::Dark, 5 => Q::Clear, 6 => Q::Block, _ => Q::Radios } }
}

fn on(cx: &Ctx, q: Q) -> bool {
    match q { Q::Wifi => cx.sys.wifi, Q::Bt => cx.sys.bluetooth, Q::Air => cx.sys.airdrop, Q::Focus => cx.sys.focus, Q::Dark => cx.th.is_dark(), Q::Clear => cx.sys.clarity > 0.7, Q::Block => cx.sys.sec.cfg.sensors_lock, Q::Radios => cx.sys.sec.cfg.radios_lock }
}
fn flip(cx: &mut Ctx, q: Q) {
    match q {
        Q::Wifi => cx.sys.wifi = !cx.sys.wifi,
        Q::Bt => cx.sys.bluetooth = !cx.sys.bluetooth,
        Q::Air => cx.sys.airdrop = !cx.sys.airdrop,
        Q::Focus => cx.sys.focus = !cx.sys.focus,
        Q::Dark => { let d = cx.th.is_dark(); cx.sys.appearance = if d { Appearance::Light } else { Appearance::Dark }; }
        Q::Clear => cx.sys.clarity = if cx.sys.clarity > 0.7 { 0.15 } else { 0.95 },
        Q::Block => cx.cmds.push(Cmd::BlockSensors),
        Q::Radios => cx.cmds.push(Cmd::BlockRadios),
    }
}
fn icon(q: Q) -> Icon { match q { Q::Wifi => Icon::Wifi, Q::Bt => Icon::Bluetooth, Q::Air => Icon::Airdrop, Q::Focus => Icon::Moon, Q::Dark => Icon::Display, Q::Clear => Icon::Eye, Q::Block => Icon::Shield, Q::Radios => Icon::Radar } }
fn name(q: Q, s: QuickStyle) -> &'static str {
    match (q, s) {
        (Q::Wifi, _) => "Wi-Fi", (Q::Bt, _) => "Bluetooth",
        (Q::Air, _) => "Kash Share", (Q::Focus, _) => "Focus", (Q::Dark, _) => "Dark mode", (Q::Clear, _) => "Clear glass",
        (Q::Block, _) => "Block sensors", (Q::Radios, _) => "Block radios",
    }
}
fn sub(cx: &Ctx, q: Q) -> String {
    let o = on(cx, q);
    let locked = cx.sys.sec.cfg.radios_lock;
    String::from(match q { Q::Wifi => if locked { "Blocked" } else if o { "Lezdo-Corp" } else { "Off" }, Q::Bt => if locked { "Blocked" } else if o { "On" } else { "Off" },
        Q::Block => if o { "All sensors off" } else { "Sensors active" }, Q::Radios => if o { "Wi-Fi · BT · NFC off" } else { "Allowed" }, _ => if o { "On" } else { "Off" } })
}

/// Panel size for a style.
pub fn size(s: QuickStyle) -> (f32, f32) {
    match s { QuickStyle::Mac => (344.0, quick_height(s)), QuickStyle::Panel => (352.0, quick_height(s)) }
}
/// Corner radius of the panel.
pub fn radius(s: QuickStyle) -> f32 { match s { QuickStyle::Mac => 28.0, QuickStyle::Panel => 30.0 } }

fn footer_btn(cx: &mut Ctx, id: u32, r: Rect, ic: Icon, round: bool, a: f32) -> bool {
    let th = *cx.th;
    let h = cx.hit(id, r);
    let k = cx.anim(id2(id, 7), if h.hovered { 1.0 } else { 0.0 });
    let fill = th.control_fill().mix(th.control_fill_hi(), k);
    cx.cv.fill_rrect(r, if round { r.h * 0.5 } else { 8.0 }, fill.fade(a));
    draw_icon(cx.cv, ic, Rect::new(r.cx() - 9.0, r.cy() - 9.0, 18.0, 18.0), th.label().fade(a));
    h.clicked
}

fn slider_row(cx: &mut Ctx, id: &str, r: Rect, ic: Icon, v: &mut f32, a: f32) -> bool {
    let th = *cx.th;
    draw_icon(cx.cv, ic, Rect::new(r.x, r.cy() - 10.0, 20.0, 20.0), th.label2().fade(a));
    let sr = Rect::new(r.x + 32.0, r.y, r.w - 32.0, r.h);
    cx.slider(id, sr, v)
}

/// Draw the panel contents inside `r`; returns true when the panel should close (a footer action was taken).
pub fn draw(cx: &mut Ctx, style: QuickStyle, r: Rect, a: f32) -> bool {
    let th = *cx.th;
    let (lc, l2) = (th.label().fade(a), th.label2().fade(a));
    let mut close = false;
    // HarmonyOS control panel: round shortcuts in the order Settings → Control Center gives, then big slider cards
    let pad = 16.0;
    let cc = cx.sys.cc.clone();
    let qs: Vec<Q> = cc.tiles().iter().map(|i| Q::from_id(*i)).collect();
    let cw = (r.w - pad * 2.0) / 4.0;
    for (i, q) in qs.iter().enumerate() {
        let (c, rw) = (i % 4, i / 4);
        let cell = Rect::new(r.x + pad + c as f32 * cw, r.y + 16.0 + rw as f32 * 94.0, cw, 90.0);
        let o = on(cx, *q);
        let cr = Rect::new(cell.cx() - 27.0, cell.y + 2.0, 54.0, 54.0);
        let h = cx.hit(id_of(name(*q, style)) ^ 0xA2B5, cr);
        if h.clicked { flip(cx, *q); }
        let t_on = cx.anim(id2(id_of(name(*q, style)), 0xA2B6), if o { 1.0 } else { 0.0 });
        let hv = cx.anim(id2(id_of(name(*q, style)), 0xA2B7), if h.hovered { 1.0 } else { 0.0 });
        let base = th.control_fill().mix(th.control_fill_hi(), hv);
        cx.cv.fill_circle(cr.cx(), cr.cy(), 27.0, base.mix(th.accent(), t_on).fade(a));
        draw_icon(cx.cv, icon(*q), Rect::new(cr.cx() - 11.0, cr.cy() - 11.0, 22.0, 22.0), th.label().mix(Color::WHITE, t_on).fade(a));
        cx.text_in(Rect::new(cell.x, cell.y + 62.0, cell.w, 18.0), name(*q, style), 11.0, Weight::Medium, l2, Align::Center);
    }
    if qs.is_empty() { cx.text_in(Rect::new(r.x, r.y + 14.0, r.w, 20.0), "No shortcuts — add some in Settings → Control Center", 11.5, Weight::Regular, l2, Align::Center); }
    // slider cards
    let rows = ((qs.len() + 3) / 4) as f32;
    let mut cy = r.y + 16.0 + rows.max(0.4) * 94.0 + 6.0;
    let card = th.pick(Color::rgba(255, 255, 255, 120), Color::rgba(255, 255, 255, 26)).fade(a);
    let cards: [(bool, &str, Icon, u8); 3] = [(cc.bright, "Brightness", Icon::Brightness, 0), (cc.volume, "Volume", Icon::Sound, 1), (cc.look, "Liquid Glass", Icon::Eye, 2)];
    for (show, title, ic, k) in cards.iter() {
        if !*show { continue; }
        let cr = Rect::new(r.x + pad, cy, r.w - pad * 2.0, 68.0);
        cx.cv.fill_rrect(cr, 24.0, card);
        draw_icon(cx.cv, *ic, Rect::new(cr.x + 16.0, cr.y + 12.0, 18.0, 18.0), th.label().fade(a));
        cx.text(cr.x + 42.0, cr.y + 26.0, title, 12.5, Weight::Semibold, lc);
        let sr = Rect::new(cr.x + 16.0, cr.y + 34.0, cr.w - 32.0, 26.0);
        match k {
            0 => { let mut b = cx.sys.brightness; if cx.slider("qh_bright", sr, &mut b) { cx.sys.brightness = b; } }
            1 => { let mut v = cx.sys.volume; if cx.slider("qh_vol", sr, &mut v) { cx.sys.volume = v; } }
            _ => { let mut v = 1.0 - cx.sys.clarity; if cx.slider("qh_look", sr, &mut v) { cx.sys.clarity = 1.0 - v; } cx.text_in(Rect::new(cr.x + 14.0, cr.y + 12.0, cr.w - 30.0, 16.0), "Clear  ↔  Tinted", 10.5, Weight::Regular, l2, Align::Right); }
        }
        cy += 76.0;
    }
    // footer shortcuts pinned to the bottom edge
    let bs = 34.0;
    let fy = r.bottom() - pad - bs;
    let mut bx = r.right() - pad - bs;
    if footer_btn(cx, id_of("qh_power"), Rect::new(bx, fy, bs, bs), Icon::Power, true, a) { cx.cmds.push(Cmd::Shutdown); close = true; }
    bx -= bs + 8.0;
    if footer_btn(cx, id_of("qh_lock"), Rect::new(bx, fy, bs, bs), Icon::Lock, true, a) { cx.cmds.push(Cmd::Lock); close = true; }
    bx -= bs + 8.0;
    if footer_btn(cx, id_of("qh_gear"), Rect::new(bx, fy, bs, bs), Icon::Gear, true, a) { cx.cmds.push(Cmd::Open(AppKind::Settings)); close = true; }
    let _ = style;
    close
}
