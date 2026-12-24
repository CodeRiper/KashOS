//! Activity Monitor and Calculator.
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use crate::app::*;
use crate::color::*;
use crate::geom::*;
use crate::anim::*;
use crate::mathf::*;
use crate::text::*;
use crate::ui::*;

fn bar(cx: &mut Ctx, area: Rect, title: &str) {
    let r = Rect::new(0.0, 0.0, area.w, 54.0);
    let mut st = cx.th.glass(crate::theme::GlassKind::Toolbar, 0.0);
    st.bezel = 0.0; st.spec = 0.0; st.refraction = 0.0;
    cx.glass_style(r, &st);
    let c = cx.th.label();
    cx.text(18.0, 33.0, title, 13.5, Weight::Semibold, c);
    let sc = cx.th.separator();
    cx.cv.fill_rect(Rect::new(0.0, 53.0, area.w, 1.0), sc);
}

// ───────── Activity Monitor ─────────
pub struct ActivityMonitor { t: f32, hist: Vec<f32>, acc: f32, tab: usize, scroll: Scroll }
impl ActivityMonitor { pub fn new() -> ActivityMonitor { ActivityMonitor { t: 0.0, hist: alloc::vec![0.0; 60], acc: 0.0, tab: 0, scroll: Scroll::default() } } }

impl App for ActivityMonitor {
    fn kind(&self) -> AppKind { AppKind::ActivityMonitor }
    fn default_size(&self) -> (f32, f32) { (760.0, 520.0) }
    fn min_size(&self) -> (f32, f32) { (600.0, 400.0) }
    fn draw(&mut self, cx: &mut Ctx, area: Rect) {
        let th = *cx.th;
        let dt = cx.io.dt.min(0.1);
        self.t += dt; self.acc += dt;
        let facts = cx.sys.backend.with(|b| b.facts()).ok();
        let mem_pct = facts.as_ref().map(|f| if f.mem.total_kib > 0 { (f.mem.used_kib as f32 / f.mem.total_kib as f32).clamp(0.0, 1.0) } else { 0.0 }).unwrap_or(0.0);
        if self.acc > 0.5 {
            self.acc = 0.0;
            self.hist.remove(0);
            self.hist.push(mem_pct);
        }
        cx.cv.fill_rect(area, th.content_bg());
        let mut sel = self.tab;
        cx.segmented("am_tab", Rect::new(area.w * 0.5 - 150.0, 12.0, 300.0, 30.0), &["Memory", "Domains", "Network", "IPC"], &mut sel);
        self.tab = sel;
        // graph (measured memory utilization history)
        let g = Rect::new(20.0, 70.0, area.w - 40.0, 110.0);
        cx.group_box(g);
        let acc = th.accent();
        let n = self.hist.len();
        let bw = (g.w - 24.0) / n as f32;
        for (i, v) in self.hist.iter().enumerate() {
            let h = v.clamp(0.02, 1.0) * (g.h - 24.0);
            cx.cv.fill_rrect(Rect::new(g.x + 12.0 + i as f32 * bw, g.bottom() - 12.0 - h, bw - 1.5, h), 1.5, acc.fade(0.35 + 0.65 * (i as f32 / n as f32)));
        }
        let l2 = th.label2(); let lc = th.label();
        let stat = |cx: &mut Ctx, x: f32, v: &str, l: &str| { cx.text(x, 214.0, v, 18.0, Weight::Bold, lc); cx.text(x, 232.0, l, 11.0, Weight::Regular, l2); };
        let (mem_str, pd_cnt_str, ipc_str) = if let Some(ref f) = facts {
            (
                format!("{} / {} MiB", f.mem.used_kib / 1024, f.mem.total_kib / 1024),
                format!("{}", f.pds.len()),
                format!("{}", cx.sys.sel4_invocations),
            )
        } else {
            (String::from("-- / -- MiB"), String::from("0"), format!("{}", cx.sys.sel4_invocations))
        };
        stat(cx, 24.0, &format!("{}%", (mem_pct * 100.0) as i32), "Memory usage");
        stat(cx, 150.0, &mem_str, "RAM allocated");
        stat(cx, 330.0, &pd_cnt_str, "Active PDs");
        stat(cx, 460.0, &ipc_str, "seL4 IPCs");
        // process / Protection Domain list from live SysFacts
        let head = Rect::new(20.0, 250.0, area.w - 40.0, 24.0);
        cx.text(head.x + 8.0, head.y + 16.0, "Protection Domain", 11.5, Weight::Semibold, l2);
        cx.text(head.x + head.w * 0.42, head.y + 16.0, "PID / Tier", 11.5, Weight::Semibold, l2);
        cx.text(head.x + head.w * 0.62, head.y + 16.0, "Memory Quota", 11.5, Weight::Semibold, l2);
        cx.text(head.x + head.w * 0.82, head.y + 16.0, "Caps / State", 11.5, Weight::Semibold, l2);
        cx.separator_h(head.x, head.right(), head.bottom());
        let list = Rect::new(20.0, 276.0, area.w - 40.0, area.h - 290.0);
        let pds = facts.map(|f| f.pds).unwrap_or_default();
        let rows = pds.len();
        self.scroll.update(cx.io, cx.hover(list), rows as f32 * 30.0 - list.h);
        cx.cv.push_clip(list);
        for (i, pd) in pds.iter().enumerate() {
            let y = list.y + i as f32 * 30.0 - self.scroll.y;
            if y > list.bottom() || y + 30.0 < list.y { continue; }
            if i % 2 == 0 { cx.cv.fill_rrect(Rect::new(list.x, y, list.w, 30.0), 8.0, th.hover_fill().fade(0.5)); }
            cx.text(list.x + 8.0, y + 20.0, &pd.name, 12.5, Weight::Regular, lc);
            cx.text(list.x + list.w * 0.42, y + 20.0, &format!("{} (Tier {})", pd.pid, pd.tier), 12.0, Weight::Regular, l2);
            cx.text(list.x + list.w * 0.62, y + 20.0, &format!("{} KiB", pd.mem_quota_kib), 12.0, Weight::Regular, lc);
            cx.text(list.x + list.w * 0.82, y + 20.0, &format!("{} ({})", pd.caps, pd.state), 12.0, Weight::Regular, l2);
        }
        cx.cv.pop_clip();
        self.scroll.bar(cx, "amscroll", Rect::new(list.x, list.y, list.w + 8.0, list.h));
        bar(cx, area, "Activity Monitor");
        let mut s2 = self.tab;
        cx.segmented("am_tab", Rect::new(area.w * 0.5 - 150.0, 12.0, 300.0, 30.0), &["Memory", "Domains", "Network", "IPC"], &mut s2);
        self.tab = s2;
    }
}

// ───────── Calculator ─────────
pub struct Calculator { disp: String, acc: f64, op: char, fresh: bool }
impl Calculator { pub fn new() -> Calculator { Calculator { disp: String::from("0"), acc: 0.0, op: ' ', fresh: true } } }
fn parse(s: &str) -> f64 {
    let (neg, body) = if let Some(b) = s.strip_prefix('-') { (true, b) } else { (false, s) };
    let mut it = body.split('.');
    let ip = it.next().unwrap_or("0"); let fp = it.next().unwrap_or("");
    let mut v = 0.0f64; for ch in ip.chars() { if let Some(d) = ch.to_digit(10) { v = v * 10.0 + d as f64; } }
    let mut sc = 0.1f64; for ch in fp.chars() { if let Some(d) = ch.to_digit(10) { v += d as f64 * sc; sc *= 0.1; } }
    if neg { -v } else { v }
}
fn fmt(v: f64) -> String {
    if v != v { return String::from("Error"); }
    let neg = v < 0.0; let a = if neg { -v } else { v };
    let scaled = (a * 1_000_000.0 + 0.5) as u128;
    let (ip, mut fp) = (scaled / 1_000_000, scaled % 1_000_000);
    let mut f = format!("{:06}", fp); while f.ends_with('0') { f.pop(); } fp = 0; let _ = fp;
    let mut s = String::new(); if neg && (ip > 0 || !f.is_empty()) { s.push('-'); }
    s.push_str(&format!("{}", ip)); if !f.is_empty() { s.push('.'); s.push_str(&f); }
    s
}
impl Calculator {
    fn press(&mut self, k: &str) {
        match k {
            "AC" => { self.disp = String::from("0"); self.acc = 0.0; self.op = ' '; self.fresh = true; }
            "±" => { if self.disp != "0" { if let Some(b) = self.disp.strip_prefix('-') { self.disp = String::from(b); } else { self.disp = format!("-{}", self.disp); } } }
            "%" => { let v = parse(&self.disp) / 100.0; self.disp = fmt(v); }
            "+" | "−" | "×" | "÷" => { self.eval(); self.op = k.chars().next().unwrap(); self.fresh = true; }
            "=" => { self.eval(); self.op = ' '; self.fresh = true; }
            "." => { if self.fresh { self.disp = String::from("0."); self.fresh = false; } else if !self.disp.contains('.') { self.disp.push('.'); } }
            d => { if self.fresh || self.disp == "0" { self.disp = String::from(d); } else if self.disp.len() < 14 { self.disp.push_str(d); } self.fresh = false; }
        }
    }
    fn eval(&mut self) {
        let v = parse(&self.disp);
        if self.op == ' ' { self.acc = v; } else {
            self.acc = match self.op { '+' => self.acc + v, '−' => self.acc - v, '×' => self.acc * v, _ => if v == 0.0 { f64::NAN } else { self.acc / v } };
            self.disp = fmt(self.acc);
        }
        if self.op == ' ' { self.acc = v; }
    }
}
impl App for Calculator {
    fn kind(&self) -> AppKind { AppKind::Calculator }
    fn default_size(&self) -> (f32, f32) { (330.0, 504.0) }
    fn min_size(&self) -> (f32, f32) { (330.0, 504.0) }
    fn animating(&self) -> bool { false }
    fn draw(&mut self, cx: &mut Ctx, area: Rect) {
        let th = *cx.th;
        cx.cv.fill_rect(area, th.pick(Color::hex(0x2B2D33), Color::hex(0x16171B)));
        let l = if self.disp.len() > 9 { 40.0 } else { 54.0 };
        cx.text_in(Rect::new(16.0, 58.0, area.w - 32.0, 96.0), &self.disp.clone(), l, Weight::Medium, Color::WHITE, Align::Right);
        let rows = [["AC", "±", "%", "÷"], ["7", "8", "9", "×"], ["4", "5", "6", "−"], ["1", "2", "3", "+"], ["0", "0", ".", "="]];
        let gap = 10.0; let bw = (area.w - 32.0 - gap * 3.0) / 4.0; let bh = 56.0;
        for (j, row) in rows.iter().enumerate() {
            for (i, k) in row.iter().enumerate() {
                if j == 4 && i == 1 { continue; }
                let wide = j == 4 && i == 0;
                let r = Rect::new(16.0 + i as f32 * (bw + gap), 164.0 + j as f32 * (bh + gap), if wide { bw * 2.0 + gap } else { bw }, bh);
                let op = i == 3; let top = j == 0 && i < 3;
                let base = if op { Color::hex(0xFF9F0A) } else if top { Color::hex(0xA5A8B1) } else { Color::hex(0x54575F) };
                let id = format!("calc{}{}", j, i);
                let h = cx.hit(id_of(&id), r);
                let hv = cx.anim(id2(id_of(&id), 1), if h.hovered { 1.0 } else { 0.0 });
                let pr = cx.anim(id2(id_of(&id), 2), if h.pressed { 1.0 } else { 0.0 });
                cx.cv.fill_rrect(r.inset(-pr * 1.5), bh * 0.5, base.lighten(hv * 0.08).lighten(pr * 0.25));
                let tc = if top { Color::BLACK } else { Color::WHITE };
                if wide { cx.text_in(Rect::new(r.x + 14.0, r.y, r.w - 14.0, r.h), k, 22.0, Weight::Medium, tc, Align::Left); } else { cx.text_in(r, k, 22.0, Weight::Medium, tc, Align::Center); }
                if h.clicked { self.press(k); }
            }
        }
        if cx.io.focused { for k in cx.io.keys.clone() { match k.key { Key::Char => { let s = String::from(k.ch); match k.ch { '0'..='9' | '.' | '%' => self.press(&s), '+' => self.press("+"), '-' => self.press("−"), '*' => self.press("×"), '/' => self.press("÷"), '=' => self.press("="), _ => {} } } Key::Enter => self.press("="), Key::Escape => self.press("AC"), Key::Backspace => self.press("AC"), _ => {} } } }
    }
}

#[cfg(test)]
mod scroll_tests {
    use super::*;
    use crate::gfx::Canvas;
    use crate::glass::GlassScratch;
    use crate::theme::Theme;

    #[test]
    fn scroll_activity_monitor_overflow_fixture() {
        use crate::backend::{BackendErr, CapInfo, MemInfo, NetInfo, PdInfo, SysBackend, TestRow, VaultInfo};
        struct OverflowPdFixture;
        impl SysBackend for OverflowPdFixture {
            fn ps(&mut self) -> Result<Vec<PdInfo>, BackendErr> {
                Ok((0..14)
                    .map(|i| PdInfo {
                        pid: i + 1,
                        name: format!("pd-fixture-{}", i),
                        tier: i % 3,
                        state: String::from("Running"),
                        mem_quota_kib: 512 + i * 64,
                        caps: 4 + (i % 5),
                    })
                    .collect())
            }
            fn mem(&mut self) -> Result<MemInfo, BackendErr> {
                Ok(MemInfo { total_kib: 524_288, free_kib: 300_000, used_kib: 224_288 })
            }
            fn caps(&mut self) -> Result<Vec<CapInfo>, BackendErr> { Ok(Vec::new()) }
            fn net(&mut self) -> Result<NetInfo, BackendErr> {
                Ok(NetInfo { ip: None, mac: None, link_up: false, tx_pkts: 0, rx_pkts: 0, tx_bytes: 0, rx_bytes: 0 })
            }
            fn vault(&mut self) -> Result<VaultInfo, BackendErr> { Ok(VaultInfo { sealed: true, active_handles: 0 }) }
            fn selftest(&mut self) -> Result<Vec<TestRow>, BackendErr> { Ok(Vec::new()) }
            fn time(&mut self) -> Option<i64> { Some(0) }
        }
        let mut fonts = Fonts::new();
        let mut scratch = GlassScratch::default();
        let mut anims = Anims::default();
        let mut sys = SysState::new();
        sys.backend.set(alloc::boxed::Box::new(OverflowPdFixture));
        // Normal default ActivityMonitor window height (520px) overflows on 14 PD rows (14 * 30 = 420px > 230px list).
        let th = Theme::new();
        let area = Rect::new(0.0, 0.0, 760.0, 520.0);
        let mut cv = Canvas::new(760, 520);
        let mut app = ActivityMonitor::new();
        let mut step = |wheel_y: f32| {
            let io = Io { mouse: Pt::new(380.0, 380.0), wheel: Pt::new(0.0, wheel_y), dt: 0.05, time: 1.0, hot: true, focused: true, ..Io::default() };
            let mut cmds = Vec::new();
            let mut cur = CursorShape::Arrow;
            let mut over = false;
            let mut cx = Ctx { cv: &mut cv, fonts: &mut fonts, scratch: &mut scratch, th: &th, io: &io, anims: &mut anims, sys: &mut sys, cmds: &mut cmds, bounds: area, cursor: &mut cur, over_widget: &mut over };
            app.draw(&mut cx, area);
            app.scroll.y
        };
        let _ = step(0.0);
        let mut y_down = 0.0f32;
        for _ in 0..8 { y_down = step(5.0); }
        for _ in 0..30 { y_down = step(0.0); }
        let mut y_back = y_down;
        for _ in 0..12 { y_back = step(-5.0); }
        for _ in 0..30 { y_back = step(0.0); }
        extern crate std;
        std::println!("APP_SCROLL_JSON:{{\"app\":\"ActivityMonitor\",\"y_down\":{:.2},\"y_back\":{:.2},\"ok\":{}}}", y_down, y_back, y_down > 50.0 && y_back <= 1.0);
        assert!(y_down > 50.0 && y_back <= 1.0, "expected scroll overflow y_down={}, y_back={}", y_down, y_back);
    }
}
