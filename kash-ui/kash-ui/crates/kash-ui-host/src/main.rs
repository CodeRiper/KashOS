//! Preview harness for Kash UI (host-only, NOT part of the kernel).
//!   preview video <out.mp4> [w h]     scripted demo → h264 video + key PNG frames
//!   preview shots <dir> [w h]         a few static screenshots
//!   preview window                    interactive window (feature "window")
mod bench2;
mod hostmedia;
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};
/// Counting allocator: lets `preview mem` report the real heap the UI needs (what a kernel with a small heap must provide).
struct Counting;
static CUR: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 { let p = System.alloc(l); if !p.is_null() { let c = CUR.fetch_add(l.size(), Ordering::Relaxed) + l.size(); PEAK.fetch_max(c, Ordering::Relaxed); } p }
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 { let p = System.alloc_zeroed(l); if !p.is_null() { let c = CUR.fetch_add(l.size(), Ordering::Relaxed) + l.size(); PEAK.fetch_max(c, Ordering::Relaxed); } p }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) { System.dealloc(p, l); CUR.fetch_sub(l.size(), Ordering::Relaxed); }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 { let q = System.realloc(p, l, n); if !q.is_null() { if n >= l.size() { let c = CUR.fetch_add(n - l.size(), Ordering::Relaxed) + (n - l.size()); PEAK.fetch_max(c, Ordering::Relaxed); } else { CUR.fetch_sub(l.size() - n, Ordering::Relaxed); } } q }
}
#[global_allocator]
static GLOBAL: Counting = Counting;
fn mib(b: usize) -> f32 { b as f32 / 1048576.0 }
use kash_ui_core::app::*;
use kash_ui_core::desktop::*;
use kash_ui_core::geom::*;
use kash_ui_core::gfx::Canvas;
use kash_ui_core::ui::*;
use std::io::Write;

fn save_png(path: &str, cv: &Canvas) {
    let tmp = format!("{}.{}.tmp", path, std::process::id());
    {
        let f = std::fs::File::create(&tmp).unwrap();
        let mut enc = png::Encoder::new(std::io::BufWriter::new(f), cv.w as u32, cv.h as u32);
        enc.set_color(png::ColorType::Rgb); enc.set_depth(png::BitDepth::Eight);
        let mut w = enc.write_header().unwrap();
        let mut data = Vec::with_capacity((cv.w * cv.h * 3) as usize);
        for p in &cv.px { data.push((p >> 16) as u8); data.push((p >> 8) as u8); data.push(*p as u8); }
        w.write_image_data(&data).unwrap();
    }
    let _ = std::fs::remove_file(path);
    for _ in 0..5 {
        if std::fs::rename(&tmp, path).is_ok() { return; }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let _ = std::fs::copy(&tmp, path);
    let _ = std::fs::remove_file(&tmp);
}

#[derive(Clone)]
enum Step {
    Wait(f32),
    MoveTo(f32, f32, f32),
    MoveDock(AppKind, f32),
    MoveWin(AppKind, f32, f32, f32),
    MoveWinR(AppKind, f32, f32, f32),
    Click, DClick, Down, Up, RClick,
    MoveDockId(u32, f32),
    Type(&'static str),
    Press(Key, bool),
    Scroll(f32),
    Shot(&'static str),
    Sweep(f32, f32, f32),
    Pane(usize),
    SetDuress(&'static str),
    LockNow,
    Hook(fn(&mut Desktop)),
    PressMods(Key, bool, bool, bool),
    PressCh(char, bool, bool, bool),
    Alt(Option<bool>),
    MoveFly(usize, usize, f32),
}

struct Runner { steps: Vec<Step>, i: usize, t: f32, from: Pt, to: Pt, pos: Pt, left: bool, right: bool, pending: Vec<KeyEv>, type_idx: usize, type_t: f32, click_phase: u8, wheel: f32, shots: Vec<&'static str>, ctrl_arc: f32, acts: Vec<Step>, alt: Option<bool> }

impl Runner {
    fn new(steps: Vec<Step>, start: Pt) -> Runner { Runner { steps, i: 0, t: 0.0, from: start, to: start, pos: start, left: false, right: false, pending: vec![], type_idx: 0, type_t: 0.0, click_phase: 0, wheel: 0.0, shots: vec![], ctrl_arc: 0.0, acts: vec![], alt: None } }
    fn done(&self) -> bool { self.i >= self.steps.len() }
    fn begin(&mut self, d: &Desktop) {
        self.t = 0.0; self.type_idx = 0; self.type_t = 0.0; self.click_phase = 0; self.from = self.pos;
        match self.steps[self.i].clone() {
            Step::MoveTo(x, y, _) => self.to = Pt::new(x, y),
            Step::MoveDockId(id, _) => { let c = d.dock_item_center(id); self.to = Pt::new(c.x, c.y); }
            Step::MoveDock(k, _) => { let c = d.dock_icon_center(k); self.to = Pt::new(c.x, c.y); }
            Step::MoveWin(k, dx, dy, _) => { if let Some(r) = d.window_rect(k) { self.to = Pt::new(r.x + dx, r.y + dy); } }
            Step::MoveFly(l, z, _) => { if let Some(p) = d.dbg_fly_zone(l, z) { self.to = p; } }
            Step::MoveWinR(k, dx, dy, _) => { if let Some(r) = d.window_rect(k) { self.to = Pt::new(r.right() - dx, r.y + dy); } }
            Step::Sweep(a, b, _) => { self.from = Pt::new(a, self.pos.y); self.to = Pt::new(b, self.pos.y); self.pos = self.from; }
            _ => {}
        }
    }
    fn tick(&mut self, d: &Desktop, dt: f32) -> Input {
        let mut keys = vec![]; let mut wheel = Pt::new(0.0, 0.0);
        if !self.done() {
            if self.t == 0.0 && self.type_idx == 0 && self.click_phase == 0 { self.begin(d); }
            self.t += dt;
            let step = self.steps[self.i].clone();
            let mut finished = false;
            match step {
                Step::Wait(s) => { if self.t >= s { finished = true; } }
                Step::MoveTo(_, _, dur) | Step::MoveDockId(_, dur) | Step::MoveDock(_, dur) | Step::MoveWin(_, _, _, dur) | Step::MoveFly(_, _, dur) | Step::MoveWinR(_, _, _, dur) | Step::Sweep(_, _, dur) => {
                    let u = (self.t / dur).min(1.0);
                    let e = u * u * u * (u * (u * 6.0 - 15.0) + 10.0); // smootherstep
                    // slight arc for human feel
                    let arc = (std::f32::consts::PI * u).sin() * 14.0 * if matches!(step, Step::Sweep(..)) { 0.0 } else { 1.0 };
                    self.pos = Pt::new(self.from.x + (self.to.x - self.from.x) * e, self.from.y + (self.to.y - self.from.y) * e - arc);
                    if u >= 1.0 { self.pos = self.to; finished = true; }
                }
                Step::Click => { match self.click_phase { 0 => { self.left = true; self.click_phase = 1; self.t = 0.0; } 1 => { if self.t > 0.09 { self.left = false; finished = true; } } _ => {} } }
                Step::DClick => { match self.click_phase { 0 => { self.left = true; self.click_phase = 1; self.t = 0.0; } 1 => { if self.t > 0.06 { self.left = false; self.click_phase = 2; self.t = 0.0; } } 2 => { if self.t > 0.08 { self.left = true; self.click_phase = 3; self.t = 0.0; } } _ => { if self.t > 0.07 { self.left = false; finished = true; } } } }
                Step::RClick => { match self.click_phase { 0 => { self.right = true; self.click_phase = 1; self.t = 0.0; } 1 => { if self.t > 0.09 { self.right = false; finished = true; } } _ => {} } }
                Step::Down => { self.left = true; finished = true; }
                Step::Up => { self.left = false; finished = true; }
                Step::Type(s) => {
                    self.type_t += dt;
                    let chars: Vec<char> = s.chars().collect();
                    while self.type_t > 0.075 && self.type_idx < chars.len() { self.type_t -= 0.075; let c = chars[self.type_idx]; self.type_idx += 1;
                        keys.push(if c == ' ' { KeyEv { key: Key::Space, ch: ' ', ctrl: false, shift: false, alt: false } } else { KeyEv { key: Key::Char, ch: c, ctrl: false, shift: false, alt: false } }); }
                    if self.type_idx >= chars.len() && self.type_t > 0.2 { finished = true; }
                }
                Step::Press(k, ctrl) => { keys.push(KeyEv { key: k, ch: if k == Key::Space { ' ' } else { '\0' }, ctrl, shift: false, alt: false }); finished = true; }
                Step::PressMods(k, ctrl, shift, alt) => { keys.push(KeyEv { key: k, ch: '\0', ctrl, shift, alt }); finished = true; }
                Step::PressCh(c, ctrl, shift, alt) => { keys.push(KeyEv { key: Key::Char, ch: c, ctrl, shift, alt }); finished = true; }
                Step::Alt(a) => { self.alt = a; finished = true; }
                Step::Scroll(dy) => { wheel = Pt::new(0.0, dy * (1.0 - (self.t / 0.5).min(1.0))); if self.t > 0.5 { finished = true; } }
                Step::Shot(n) => { self.shots.push(n); finished = true; }
                Step::Pane(_) | Step::SetDuress(_) | Step::LockNow | Step::Hook(_) => { self.acts.push(step.clone()); finished = true; }
            }
            if finished { self.i += 1; self.t = 0.0; self.type_idx = 0; self.type_t = 0.0; self.click_phase = 0; }
        }
        Input { mouse: self.pos, left: self.left, wheel, keys, dt, right: self.right, alt: self.alt }
    }
}

fn feature_steps() -> Vec<Step> {
    use Step::*;
    vec![
        Wait(2.0), Shot("f00-desktop"),
        // Launchpad + dock right-click + downloads stack
        MoveDockId(100, 0.8), Wait(0.3), Click, Wait(1.2), Shot("f01-launchpad"), Press(Key::Escape, false), Wait(0.8),
        MoveDock(AppKind::Browser, 0.8), Wait(0.3), RClick, Wait(0.7), Shot("f02-dock-menu"), MoveTo(640.0, 300.0, 0.4), Click, Wait(0.6),
        MoveDockId(101, 0.8), Wait(0.3), Click, Wait(1.1), Shot("f03-downloads-fan"), MoveTo(640.0, 300.0, 0.4), Click, Wait(0.7),
        // Settings → Privacy via Spotlight
        Press(Key::Space, true), Wait(0.5), Type("privacy"), Wait(0.5), Press(Key::Enter, false), Wait(1.6), Shot("f04-privacy-home"),
        MoveTo(700.0, 312.0, 0.6), Click, Wait(1.0), Shot("f05-apps-class"),
        MoveTo(700.0, 572.0, 0.5), Click, Wait(1.0), Shot("f06-app-detail"), MoveTo(950.0, 456.0, 0.5), Click, Wait(0.6), Shot("f06a-camera-denied"), MoveTo(700.0, 500.0, 0.3), Scroll(0.5), Wait(1.2), Shot("f06b-app-detail-2"),
        MoveDock(AppKind::Browser, 0.8), Wait(0.3), RClick, Wait(0.7), MoveTo(380.0, 605.0, 0.4), Click, Wait(1.4), Shot("f07-files-applications"),
        MoveDockId(100, 0.8), Wait(0.3), Click, Wait(1.0), MoveTo(340.0, 336.0, 0.6), Click, Wait(1.6), Shot("f08-activity-monitor"),
        MoveDockId(100, 0.8), Wait(0.3), Click, Wait(1.0), MoveTo(490.0, 478.0, 0.6), Click, Wait(1.4), Shot("f09-calculator"),
        Wait(0.5),
    ]
}

fn sec_steps() -> Vec<Step> {
    use Step::*;
    vec![
        Wait(1.5), Pane(23), Wait(0.3), Shot("s00-center-early"), Wait(1.7), Shot("s01-center"),
        MoveTo(700.0, 420.0, 0.4), Scroll(0.5), Wait(1.3), Shot("s01b-center-2"), Scroll(0.5), Wait(1.3), Shot("s01c-center-3"), Scroll(0.9), Wait(1.4), Shot("s01d-center-4"),
        Pane(24), Wait(1.8), Shot("s02-exploit"), MoveTo(700.0, 420.0, 0.3), Scroll(0.6), Wait(1.4), Shot("s02b-exploit-2"),
        Pane(25), Wait(1.8), Shot("s03-unlock"), MoveTo(700.0, 420.0, 0.3), Scroll(0.6), Wait(1.4), Shot("s03b-unlock-2"),
        Pane(26), Wait(1.8), Shot("s04-hardware"), MoveTo(700.0, 420.0, 0.3), Scroll(0.6), Wait(1.4), Shot("s04b-hardware-2"),
        Pane(27), Wait(1.8), Shot("s05-network"), MoveTo(700.0, 420.0, 0.3), Scroll(0.6), Wait(1.4), Shot("s05b-network-2"),
        Pane(28), Wait(1.8), Shot("s06-data"), MoveTo(700.0, 420.0, 0.3), Scroll(0.6), Wait(1.4), Shot("s06b-data-2"),
        Hook(|d| { d.sys.privacy_request = Some(String::from("Browser")); }), Pane(14), Wait(1.5), Shot("s07-app"),
        MoveTo(700.0, 420.0, 0.3), Scroll(1.2), Wait(1.5), Shot("s07b-app-hardening"),
        Pane(24), Wait(1.6), MoveTo(964.0, 286.0, 0.5), Click, Wait(0.15), Shot("s08-stepper-mid"), Wait(0.6),
        Pane(23), Wait(1.8), MoveTo(703.0, 398.0, 0.5), Click, Wait(0.5), Shot("s09-hardened-mid"), Wait(1.6), Shot("s09b-hardened"),
        Hook(|d| { use kash_ui_core::registry::{Perm, PS}; let n = d.sys.unix_secs; let i = d.sys.reg.find_name("Browser").unwrap(); d.sys.reg.set(i, Perm::Camera, PS::Allow, n); d.sys.reg.set(i, Perm::Microphone, PS::Allow, n);
            d.sys.reg.begin_use("Browser", Perm::Camera, n - 125); d.sys.reg.begin_use("Browser", Perm::Microphone, n - 125); d.sys.reg.end_use("Browser", Perm::Microphone); d.sys.reg.begin_use("Browser", Perm::Microphone, n - 40); d.sys.sec.cfg.cam_off = false; d.sys.sec.cfg.mic_off = true; }),
        Wait(0.5), Shot("s10-indicators"), MoveTo(985.0, 15.0, 0.5), Wait(0.2), Click, Wait(0.7), Shot("s11-privacy-report"),
        Wait(0.4),
    ]
}

fn lock_steps() -> Vec<Step> {
    use Step::*;
    vec![
        Wait(1.0),
        Hook(|d| { d.sys.sec.cfg.unlock_pin = true; d.sys.sec.cfg.pin_scramble = true; d.sys.sec.pin = String::from("2580"); d.sys.sec.cfg.auto_reboot = 6; }),
        LockNow, Wait(0.2), Hook(|d| { d.sys.sec.locked_secs = 64800.0 - 304.0; }), Wait(1.4), Shot("l01-pin-scrambled"),
        Type("11"), Wait(0.3), Shot("l02-pin-two"), Type("11"), Wait(0.25), Shot("l03-pin-wrong"), Wait(2.0), Shot("l04-pin-reshuffled"),
        Type("2580"), Wait(0.3), Shot("l05-unlocking"), Wait(1.4),
        Hook(|d| { d.sys.sec.cfg.unlock_pin = false; d.sys.sec.cfg.pin_scramble = false; d.sys.sec.locked_secs = 0.0; }),
        Wait(0.3),
        // permission prompt safety delay: open a first-run app and capture the prompt mid-delay and after it
        MoveDock(AppKind::Browser, 0.6), Click, Wait(0.55), Shot("l06-prompt-delay"), Wait(1.0), Shot("l07-prompt-ready"),
        Click, Wait(0.4),
        LockNow, Wait(0.3), Hook(|d| { d.sys.sec.locked_secs = 64800.0 - 1.0; }), Wait(1.8), Shot("l08-autoreboot"),
        Wait(0.4),
    ]
}

fn wm_steps() -> Vec<Step> {
    use Step::*;
    vec![
        Wait(1.0),
        Hook(|d| { d.open_app(AppKind::Files); }), Wait(0.7), Hook(|d| { d.open_app(AppKind::Terminal); }), Wait(0.3), Hook(|d| { d.sys.reg.pending.clear(); }), Wait(0.5), Hook(|d| { d.open_app(AppKind::Notes); }), Wait(0.3), Hook(|d| { d.sys.reg.pending.clear(); }), Wait(0.5),
        Hook(|d| { d.open_app(AppKind::Settings); }), Wait(1.2), Shot("w00-four-windows"),
        // Mission Control
        MoveTo(720.0, 600.0, 0.3), PressMods(Key::Up, true, false, false), Wait(0.12), Shot("w01-mc-opening"), Wait(0.28), Shot("w02-mc-mid"), Wait(0.9), Shot("w03-mc-open"),
        MoveTo(700.0, 250.0, 0.5), Wait(0.5), Shot("w04-mc-hover"),
        Click, Wait(1.0), Shot("w05-mc-picked"),
        // Alt+Tab
        Alt(Some(true)), PressMods(Key::Tab, false, false, true), Wait(0.5), Shot("w06-alttab-1"), PressMods(Key::Tab, false, false, true), Wait(0.5), Shot("w07-alttab-2"),
        PressMods(Key::Tab, false, false, true), Wait(0.5), Shot("w08-alttab-3"), Alt(Some(false)), Wait(0.9), Shot("w09-alttab-committed"), Alt(None),
        // desktop context menu
        MoveTo(1230.0, 360.0, 0.4), RClick, Wait(0.5), Shot("w10-desktop-menu"), MoveTo(1290.0, 408.0, 0.3), Wait(0.3), Shot("w11-desktop-menu-hover"),
        Press(Key::Escape, false), Wait(0.5),
        // window tiling
        MoveWin(AppKind::Files, 400.0, 20.0, 0.6), Down, MoveTo(2.0, 380.0, 0.7), Wait(0.5), Shot("w12-snap-left-preview"), Up, Wait(0.9), Shot("w13-snapped-left"),
        MoveWin(AppKind::Settings, 790.0, 38.0, 0.7), Down, MoveTo(1438.0, 380.0, 0.7), Wait(0.5), Shot("w14-snap-right-preview"), Up, Wait(0.9), Shot("w15-snapped-right"),
        MoveWin(AppKind::Settings, 200.0, 20.0, 0.6), Down, MoveTo(700.0, 8.0, 0.6), Wait(0.5), Shot("w16-snap-max-preview"), Up, Wait(1.0), Shot("w17-snapped-max"),
        // Notification Centre (click the clock)
        MoveTo(1330.0, 15.0, 0.5), Click, Wait(0.25), Shot("w19-nc-opening"), Wait(1.2), Shot("w20-nc-open"),
        Hook(|d| { d.sys.reg.pending.clear(); }),
        MoveTo(1230.0, 190.0, 0.4), Wait(0.3), Shot("w21-nc-hover"), MoveTo(1395.0, 185.0, 0.3), Wait(0.2), Click, Wait(0.2), Shot("w21b-nc-dismissing"), Wait(0.7), Shot("w21c-nc-dismissed"),
        Hook(|d| { for i in 0..7 { let t = d.sys.unix_secs - 300 - i * 1900; d.sys.notifs.push(Notif { t, title: String::from(["Files", "Terminal", "Messages", "Music", "Notes", "Photos", "Browser"][i as usize]), body: String::from("Download complete: ISO-image-and-signature-bundle.tar.zst"), app: AppKind::Files }); } }),
        Wait(0.4), MoveTo(1230.0, 400.0, 0.3), Scroll(0.8), Wait(1.4), Shot("w22-nc-scrolled"),
        Press(Key::Escape, false), Wait(0.7), Shot("w23-nc-closed"),
        PressMods(Key::Up, true, false, false), Wait(1.0), Shot("w18-mc-tiled"), Press(Key::Escape, false), Wait(0.6),
    ]
}

fn open_four() -> Vec<Step> {
    use Step::*;
    vec![Hook(|d| { d.open_app(AppKind::Files); }), Wait(0.7), Hook(|d| { d.open_app(AppKind::Terminal); }), Wait(0.3), Hook(|d| { d.sys.reg.pending.clear(); }), Wait(0.5), Hook(|d| { d.open_app(AppKind::Notes); }), Wait(0.3), Hook(|d| { d.sys.reg.pending.clear(); }), Wait(0.5),
        Hook(|d| { d.open_app(AppKind::Settings); }), Wait(1.2)]
}

fn ws_steps() -> Vec<Step> {
    use Step::*;
    let mut v = vec![Wait(1.0)];
    v.extend(open_four());
    v.extend(vec![Shot("a00-four"),
        Hook(|d| { d.sys.shell.caption = kash_ui_core::shell::style::CaptionStyle::Harmony; }), Wait(0.6), Shot("a03-cap-harmony"),
        Hook(|d| { d.sys.shell.caption = kash_ui_core::shell::style::CaptionStyle::Traffic; }), Wait(0.6), Shot("a04-cap-traffic"),
        Hook(|d| { d.sys.shell.caption = kash_ui_core::shell::style::CaptionStyle::Classic; }), Wait(0.4),
        // auto-tiling
        PressCh('t', true, false, true), Wait(0.15), Shot("a05-tile-mid"), Wait(0.9), Shot("a06-tile-master"),
        PressCh('t', true, false, true), Wait(1.0), Shot("a07-tile-columns"),
        PressCh('t', true, false, true), Wait(1.0), Shot("a08-tile-rows"),
        PressCh('t', true, false, true), Wait(1.0), Shot("a09-tile-grid"),
        PressCh('t', true, false, true), Wait(1.0), Shot("a10-tile-spiral"),
        PressCh('t', true, false, true), Wait(1.0), Shot("a11-tile-off"),
        // workspaces: move the focused window to the next workspace (creates it) and follow
        PressMods(Key::Right, true, true, true), Wait(0.2), Shot("a12-ws-slide-a"), Wait(0.12), Shot("a12b-ws-slide-b"), Wait(0.9), Shot("a13-ws2-empty"),
        Hook(|d| { d.open_app(AppKind::Calculator); }), Wait(1.0), Shot("a14-ws2-calc"),
        PressMods(Key::Left, true, false, true), Wait(0.18), Shot("a15-back-slide"), Wait(1.0), Shot("a16-ws1"),
        // title-bar menu
        MoveWin(AppKind::Files, 300.0, 16.0, 0.6), RClick, Wait(0.6), Shot("a17-window-menu"),
        Press(Key::Escape, false), Wait(0.4),
    ]);
    v
}

fn ov_steps() -> Vec<Step> {
    use Step::*;
    let mut v = vec![Wait(1.0)];
    v.extend(open_four());
    v.extend(vec![
        // park the Settings window on a second workspace, come back
        PressMods(Key::Right, true, true, true), Wait(1.4), PressMods(Key::Left, true, false, true), Wait(1.2),
        Press(Key::Up, true), Wait(0.12), Shot("o00-mission-mid"), Wait(0.9), Shot("o01-mission"),
        MoveWin(AppKind::Terminal, 0.0, 0.0, 0.5), Wait(0.5), Shot("o02-mission-hover"),
        Type("term"), Wait(0.5), Shot("o05-search"),
        Press(Key::Escape, false), Wait(0.5), Press(Key::Escape, false), Wait(0.8),
        Hook(|d| d.push_cmd(kash_ui_core::ui::Cmd::Launchpad)), Wait(1.0), Shot("o06-apps"),
        Press(Key::Escape, false), Wait(0.8),
    ]);
    v
}

/// Dock folder stacks + the All Files pill (passphrase gate): every state is asserted, not just photographed.
fn af_steps() -> Vec<Step> {
    use Step::*;
    use kash_ui_core::ui::Cmd;
    vec![
        Wait(2.6), Shot("g00-dock"),
        // folder stacks
        MoveDockId(103, 0.7), Wait(0.4), Shot("g01-hover-docs"), Click, Wait(1.1), Hook(|d| assert!(d.dock_popup_open(), "Documents stack should be open")), Shot("g02-docs-fan"),
        MoveTo(640.0, 200.0, 0.4), Click, Wait(0.7), Hook(|d| assert!(!d.dock_popup_open(), "click outside closes the stack")),
        Hook(|d| d.sys.stack_view = 1), MoveDockId(104, 0.7), Wait(0.3), Click, Wait(1.1), Shot("g03-pics-grid"),
        MoveTo(640.0, 200.0, 0.4), Click, Wait(0.6),
        Hook(|d| d.sys.stack_view = 2), MoveDockId(103, 0.6), Wait(0.3), Click, Wait(1.1), Shot("g04-docs-list"),
        MoveTo(640.0, 200.0, 0.4), Click, Wait(0.6),
        Hook(|d| d.sys.stack_view = 0),
        // a file/folder from a stack opens in the app for its kind
        Hook(|d| { let n = d.files_windows(); d.push_cmd(Cmd::OpenFile(String::from("Documents/Reports"))); d.sys.settings_pane_request = None; assert_eq!(n, 0); }), Wait(1.0),
        Hook(|d| assert_eq!(d.files_windows(), 1, "a folder opens in Files")), Shot("g05-open-folder"),
        // the gated folder is refused while locked and asks for the passphrase
        Hook(|d| { d.push_cmd(Cmd::OpenFile(String::from("System/kcore.cap"))); }), Wait(1.0),
        Hook(|d| { assert!(d.all_files_prompt_open(), "gated path asks for the passphrase"); assert!(!d.all_files_unlocked()); }), Shot("g10-prompt"),
        // wrong passphrase: shake + message, still locked
        Type("nope"), Press(Key::Enter, false), Wait(0.25), Shot("g11-wrong"),
        Hook(|d| { assert!(!d.all_files_unlocked()); assert!(d.all_files_prompt_open()); assert_eq!(d.all_files_fails(), 1); }),
        Wait(0.8),
        // right passphrase: gate opens, an All Files window appears
        Type("kash"), Press(Key::Enter, false), Wait(1.0),
        Hook(|d| { assert!(d.all_files_unlocked(), "correct passphrase opens the gate"); assert!(!d.all_files_prompt_open()); assert_eq!(d.files_windows(), 2, "All Files window opened"); }), Shot("g12-allfiles"),
        // inside the open gate System is reachable
        Hook(|d| d.push_cmd(Cmd::OpenFile(String::from("System/kcore.cap")))), Wait(0.9),
        Hook(|d| { assert!(!d.all_files_prompt_open(), "no prompt while open"); }),
        // lock from the Dock pill's menu action, windows fall back to the home view
        Hook(|d| d.push_cmd(Cmd::AllFilesLock)), Wait(0.8),
        Hook(|d| assert!(!d.all_files_unlocked())), Shot("g13-relocked"),
        // idle expiry
        Hook(|d| { d.push_cmd(Cmd::AllFiles); }), Wait(0.8), Type("kash"), Press(Key::Enter, false), Wait(0.9),
        Hook(|d| { assert!(d.all_files_unlocked()); d.sys.access.expires = d.sys.unix_secs + 1; }), Wait(2.6),
        Hook(|d| assert!(!d.all_files_unlocked(), "idle timeout shuts the gate")),
        // five wrong tries → lockout
        Hook(|d| d.push_cmd(Cmd::AllFiles)), Wait(0.8),
        Type("a"), Press(Key::Enter, false), Wait(0.15), Type("b"), Press(Key::Enter, false), Wait(0.15), Type("c"), Press(Key::Enter, false), Wait(0.15),
        Type("d"), Press(Key::Enter, false), Wait(0.15), Type("e"), Press(Key::Enter, false), Wait(0.4), Shot("g14-lockout"),
        Hook(|d| { assert_eq!(d.all_files_fails(), 5); assert!(d.sys.access.lockout_left(d.sys.unix_secs) > 20, "lockout engaged"); }),
        Type("kash"), Press(Key::Enter, false), Wait(0.4),
        Hook(|d| assert!(!d.all_files_unlocked(), "even the right passphrase is refused during a lockout")),
        Press(Key::Escape, false), Wait(0.6),
        Hook(|d| assert!(!d.all_files_prompt_open())),
        // kernel-verify mode: the UI waits for the kernel's verdict
        Hook(|d| { d.sys.access.locked_until = 0; d.set_all_files_kernel_verify(true); d.push_cmd(Cmd::AllFiles); }), Wait(0.8),
        Type("kash"), Press(Key::Enter, false), Wait(0.5), Shot("g15-verifying"),
        Hook(|d| { assert!(!d.all_files_unlocked(), "unlock waits for the kernel"); assert!(d.sys.access.pending); }),
        Hook(|d| d.all_files_result(true)), Wait(1.0),
        Hook(|d| assert!(d.all_files_unlocked(), "kernel said yes")),
    ]
}

fn preset_steps() -> Vec<Step> {
    use Step::*;
    use kash_ui_core::ui::Cmd;
    let mut v = vec![Wait(1.0)];
    v.extend(open_four());
    v.extend(vec![
        Hook(|d| d.apply_preset(0)), Wait(1.0), Shot("p00-fusion"),
        Hook(|d| d.push_cmd(Cmd::Launchpad)), Wait(0.9), Shot("p01-fusion-launchpad"),
        Press(Key::Escape, false), Wait(0.6),
        Hook(|d| d.push_cmd(Cmd::MissionControl)), Wait(1.0), Shot("p02-fusion-mission"),
        Press(Key::Escape, false), Wait(0.7),
        Hook(|d| d.open_control_center(true)), Wait(1.0), Shot("p03-fusion-quick"),
        Press(Key::Escape, false), Wait(0.5),
        Hook(|d| d.apply_preset(1)), Wait(1.0), Shot("p10-kash"),
        Hook(|d| d.open_control_center(true)), Wait(1.0), Shot("p11-kash-cc"),
        Press(Key::Escape, false), Wait(0.5),
        Hook(|d| d.apply_preset(2)), Wait(1.0), Shot("p20-harmony"),
        Hook(|d| d.open_control_center(true)), Wait(1.0), Shot("p21-harmony-quick"),
        Press(Key::Escape, false), Wait(0.5),
        Hook(|d| d.apply_preset(0)), Wait(1.0),
    ]);
    v
}

fn sty_steps() -> Vec<Step> {
    use Step::*;
    use kash_ui_core::ui::Cmd;
    let mut v = vec![Wait(1.0)];
    v.extend(open_four());
    v.extend(vec![
        Pane(29), Wait(1.2), MoveTo(870.0, 450.0, 0.3), Shot("y00-style-top"),
        Scroll(0.6), Wait(1.3), Shot("y01-style-mid"),
        Scroll(0.9), Wait(1.3), Shot("y02-style-bottom"),
        Pane(30), Wait(1.2), Shot("y03-wm-top"),
        Scroll(0.6), Wait(1.3), Shot("y04-wm-mid"),
        Scroll(0.9), Wait(1.3), Shot("y05-wm-bottom"),
        Hook(|d| { d.apply_preset(1); d.sys.shell.widgets = kash_ui_core::shell::style::WidgetStyle::Panel; }), Wait(1.0),
        Hook(|d| d.push_cmd(Cmd::Widgets)), Wait(1.2), Shot("y10-kash-widget-flyout"),
        Press(Key::Escape, false), Wait(0.6),
        Hook(|d| d.apply_preset(2)), Wait(1.2), Shot("y20-harmony-cards"),
        Hook(|d| d.apply_preset(0)), Wait(1.0),
        Pane(29), Wait(1.2), MoveTo(870.0, 450.0, 0.3), Scroll(0.6), Wait(1.3),
        MoveTo(1020.0, 344.0, 0.4), Click, Wait(0.5), MoveTo(1113.0, 488.0, 0.4), Click, Wait(1.2), Shot("y30-custom-mix"),
        MoveTo(870.0, 450.0, 0.3), Scroll(-1.5), Wait(1.3), Shot("y31-custom-label"),
        Pane(30), Wait(1.2), MoveTo(1010.0, 296.0, 0.4), Click, Wait(1.6), Shot("y40-tile-grid"),
    ]);
    v
}

fn sens_steps() -> Vec<Step> {
    use Step::*;
    use kash_ui_core::ui::Cmd;
    let mut v = vec![Wait(1.0)];
    v.extend(open_four());
    v.extend(vec![
        Pane(31), Wait(1.3), MoveTo(870.0, 450.0, 0.3), Shot("s00-pane-top"),
        Scroll(0.7), Wait(1.3), Shot("s01-pane-apps"),
        Hook(|d| d.push_cmd(Cmd::BlockSensors)), Wait(1.0), Scroll(-2.0), Wait(1.3), Shot("s02-all-blocked"),
        Hook(|d| { d.open_control_center(true); }), Wait(1.0), Shot("s03-control-center"),
        Hook(|d| { d.open_control_center(false); d.apply_preset(2); }), Wait(1.0), Hook(|d| d.push_cmd(Cmd::Widgets)), Wait(0.5), Press(Key::Escape, false), Wait(0.5), Shot("s04-harmony"),
        Hook(|d| { d.push_cmd(Cmd::BlockSensors); d.apply_preset(0); }), Wait(1.0),
        Hook(|d| { d.open_app(AppKind::Messages); }), Wait(1.0), Hook(|d| { d.sys.reg.pending.clear(); }), Wait(0.4),
        Hook(|d| d.push_cmd(Cmd::BlockSensors)), Wait(7.0), Shot("s05-messages"),
        MoveTo(860.0, 157.0, 0.4), Click, Wait(0.7), Shot("s06-mic-blocked"),
        Hook(|d| d.push_cmd(Cmd::BlockSensors)), Wait(1.0), MoveTo(860.0, 157.0, 0.2), Click, Wait(1.0), Shot("s07-mic-ask"),
        MoveTo(731.0, 441.0, 0.3), Click, Wait(2.2), Shot("s08-mic-recording"),
        Hook(|d| d.push_cmd(Cmd::BlockSensors)), Wait(1.0), Shot("s09-cut-mid-recording"),
    ]);
    v
}

fn usr_steps() -> Vec<Step> {
    use Step::*;
    let mut v = vec![Wait(1.0)];
    v.extend(open_four());
    v.extend(vec![
        Pane(17), Wait(1.3), MoveTo(870.0, 450.0, 0.3), Shot("u00-users"),
        MoveTo(1022.0, 245.0, 0.4), Click, Wait(1.0), MoveTo(870.0, 450.0, 0.2), Scroll(0.25), Wait(1.0), Shot("u01-form"),
        MoveTo(950.0, 194.0, 0.3), Click, Type("Asha Verma"), Wait(0.3), MoveTo(950.0, 294.0, 0.3), Click, Type("Tr0ub4dor&3x"), Wait(0.3),
        MoveTo(950.0, 394.0, 0.3), Click, Type("Tr0ub4dor&3x"), Wait(0.3), MoveTo(950.0, 444.0, 0.3), Click, Type("my usual one"), Wait(0.3), MoveTo(940.0, 544.0, 0.3), Click, Wait(0.5), Shot("u02-filled"),
        MoveTo(1006.0, 644.0, 0.3), Click, Wait(0.8), Shot("u03-wrong-auth"),
        MoveTo(950.0, 594.0, 0.3), Click, Type("kash"), Wait(0.3), MoveTo(1006.0, 644.0, 0.3), Click, Wait(1.5), Shot("u04-created"),
        LockNow, Wait(1.6), Shot("u05-lock-picker"),
        MoveTo(121.0, 750.0, 0.5), Click, Wait(0.6), Shot("u06-picked-asha"),
        Type("wrongpass"), Press(Key::Enter, false), Wait(0.7), Shot("u07-wrong"), Wait(1.5),
        Type("Tr0ub4dor&3x"), Press(Key::Enter, false), Wait(1.8), Shot("u08-asha-desktop"),
        Hook(|d| { d.sys.settings_pane_request = Some(17); d.open_app(AppKind::Settings); }), Wait(1.6), MoveTo(870.0, 450.0, 0.3), Shot("u09-asha-users"),
        LockNow, Wait(1.6), MoveTo(121.0, 702.0, 0.5), Click, Wait(0.5), Type("kash"), Press(Key::Enter, false), Wait(1.8), Shot("u10-akash-back"),
        Hook(|d| { d.sys.settings_pane_request = Some(17); d.open_app(AppKind::Settings); }), Wait(1.4), MoveTo(870.0, 450.0, 0.3), Shot("u11-akash-users"),
        MoveTo(588.0, 380.0, 0.4), Click, Wait(0.8), MoveTo(870.0, 600.0, 0.2), Shot("u12-pw-open"),
        MoveTo(950.0, 381.0, 0.3), Click, Type("kash"), MoveTo(950.0, 429.0, 0.2), Click, Type("NewPass#42"), MoveTo(950.0, 477.0, 0.2), Click, Type("NewPass#41"), MoveTo(1006.0, 526.0, 0.2), Click, Wait(0.6), Shot("u13-pw-mismatch"),
        MoveTo(950.0, 477.0, 0.2), Click, Press(Key::Backspace, false), Type("2"), MoveTo(1006.0, 526.0, 0.2), Click, Wait(1.0), Shot("u14-pw-set"),
        MoveTo(1016.0, 380.0, 0.4), Click, Wait(0.8), MoveTo(870.0, 600.0, 0.2), Shot("u15-del-open"),
        MoveTo(950.0, 432.0, 0.3), Click, Type("nope"), MoveTo(1006.0, 482.0, 0.2), Click, Wait(0.6), Shot("u16-del-wrong"),
        MoveTo(950.0, 432.0, 0.3), Click, Press(Key::Backspace, false), Press(Key::Backspace, false), Press(Key::Backspace, false), Press(Key::Backspace, false), Type("kash"), MoveTo(1006.0, 482.0, 0.2), Click, Wait(1.2), Shot("u17-deleted"),
        Hook(|d| { d.sys.sec.cfg.guest = true; d.sys.sec.rev += 1; }), Wait(0.4), LockNow, Wait(1.6), Shot("u18-lock-guest"),
        MoveTo(121.0, 750.0, 0.5), Click, Wait(0.6), Shot("u19-guest-picked"), Press(Key::Enter, false), Wait(1.8), Shot("u20-guest-desktop"),
    ]);
    v
}


/// What the host really knows about this machine, for the System widget (Linux /proc; the kernel does this job on KashOS).
fn host_stats_now() -> Option<kash_ui_core::ui::HostStats> {
    let mi = std::fs::read_to_string("/proc/meminfo").ok()?;
    let get = |k: &str| mi.lines().find(|l| l.starts_with(k)).and_then(|l| l.split_whitespace().nth(1)).and_then(|v| v.parse::<u64>().ok());
    let (tot, av) = (get("MemTotal:")?, get("MemAvailable:")?);
    Some(kash_ui_core::ui::HostStats { ram_used_kib: tot.saturating_sub(av), ram_total_kib: tot, cpu_pct: None, battery_pct: None, charging: false })
}

fn wid_steps() -> Vec<Step> {
    use Step::*;
    vec![Wait(0.6),
        Hook(|d| { d.apply_preset(1); d.sys.shell.widgets = kash_ui_core::shell::style::WidgetStyle::Panel; d.set_host_stats(host_stats_now()); d.sys.wid.panel = kash_ui_core::shell::widgetkit::WKind::ALL.to_vec(); d.push_cmd(kash_ui_core::ui::Cmd::Widgets); }), Wait(1.0), MoveTo(900.0, 300.0, 0.2), Shot("x00-flyout-top"),
        MoveTo(200.0, 400.0, 0.2), Scroll(0.85), Wait(1.2), Shot("x01-flyout-a"),
        Scroll(0.85), Wait(1.2), Shot("x02-flyout-b"),
        Scroll(0.85), Wait(1.2), Shot("x03-flyout-c"),
        Scroll(0.85), Wait(1.2), Shot("x04-flyout-d"),
        Scroll(0.85), Wait(1.2), Shot("x05-flyout-e"),
        Hook(|d| { d.sys.wid.panel = kash_ui_core::shell::widgetkit::WidgetSet::defaults(false); }), Scroll(-4.0), Wait(1.2),
        MoveTo(388.0, 78.0, 0.3), Click, Wait(0.7), Shot("x06-customize"),
        MoveTo(36.0, 124.0, 0.3), Click, Wait(0.6), Hook(|d| { use kash_ui_core::shell::widgetkit::WKind; assert!(!d.sys.wid.panel.contains(&WKind::Calendar) && d.sys.wid.panel.len() == 4, "remove badge: {:?}", d.sys.wid.panel); }), Shot("x07-removed"),
        MoveTo(205.0, 124.0, 0.3), Click, Wait(0.6), Hook(|d| { use kash_ui_core::shell::widgetkit::WKind; assert_eq!(d.sys.wid.panel[0], WKind::Privacy, "move later: {:?}", d.sys.wid.panel); }), Shot("x08-moved"),
        MoveTo(200.0, 400.0, 0.2), Scroll(1.2), Wait(1.2), Shot("x09-gallery"),
        MoveTo(407.0, 305.0, 0.3), Click, Wait(0.6), Hook(|d| { use kash_ui_core::shell::widgetkit::WKind; assert!(d.sys.wid.panel.contains(&WKind::Timer), "add from list: {:?}", d.sys.wid.panel); }),
        MoveTo(388.0, 78.0, 0.3), Click, Wait(0.6), Hook(|d| { assert!(!d.sys.wid.edit, "Done leaves customize mode"); }),
        Hook(|d| { use kash_ui_core::shell::widgetkit::WKind; d.sys.wid.panel = vec![WKind::Timer, WKind::Stopwatch, WKind::Todo, WKind::Note, WKind::Search]; }), MoveTo(200.0, 400.0, 0.2), Scroll(-5.0), Wait(1.0), Shot("x09b-lists"),
        MoveTo(184.0, 207.0, 0.3), Click, Wait(0.3), Hook(|d| { assert_eq!(d.sys.wid.timer_len, 600, "10m preset"); }),
        MoveTo(99.0, 244.0, 0.3), Click, Wait(0.3), Hook(|d| { assert!(d.sys.wid.timer_run, "timer started"); }),
        MoveTo(309.0, 244.0, 0.3), Click, Wait(1.6), Hook(|d| { let w = &d.sys.wid; assert!(w.sw_run && w.sw_acc > 1.0 && w.timer_left < 599.0, "ticking: sw {} timer {}", w.sw_acc, w.timer_left); }), Shot("x10-running"),
        MoveTo(232.0, 341.0, 0.3), Click, Type("buy milk"), Press(Key::Enter, false), Wait(0.3), Type("write the docs"), Press(Key::Enter, false), Wait(0.4),
        Hook(|d| { assert_eq!(d.sys.wid.todo.len(), 2, "to-do add: {:?}", d.sys.wid.todo); assert_eq!(d.sys.wid.todo[0].0, "buy milk"); }),
        MoveTo(54.0, 381.0, 0.3), Click, Wait(0.4), Hook(|d| { assert!(d.sys.wid.todo[0].1, "to-do tick"); }), Shot("x11-todo"),
        MoveTo(232.0, 678.0, 0.3), Click, Type("Remember to lock the screen"), Wait(0.4), Shot("x12-note"),
        Hook(|d| { assert_eq!(d.sys.wid.note[0].text, "Remember to lock the screen", "note text"); }),
        Press(Key::Escape, false), Wait(0.2), Press(Key::Escape, false), Wait(0.8),
        Hook(|d| { use kash_ui_core::shell::widgetkit::WKind; d.apply_preset(2); d.sys.wid.timer_run = false; d.sys.wid.timer_done = false; d.sys.wid.timer_len = 300; d.sys.wid.timer_left = 300.0; d.sys.wid.sw_run = false; d.sys.wid.sw_acc = 0.0;
            d.sys.wid.cards = vec![WKind::Clock, WKind::Timer, WKind::Stopwatch, WKind::Sensors, WKind::World]; }), MoveTo(700.0, 300.0, 0.3), Wait(1.0), Shot("x13-cards"),
        MoveTo(149.0, 323.0, 0.3), Click, Wait(0.3), Hook(|d| { assert_eq!(d.sys.wid.timer_len, 600, "card 10m preset"); }),
        MoveTo(78.0, 360.0, 0.3), Click, Wait(0.3), Hook(|d| { assert!(d.sys.wid.timer_run, "card timer started"); }),
        MoveTo(250.0, 360.0, 0.3), Click, Wait(1.6), Hook(|d| { let w = &d.sys.wid; assert!(w.sw_run && w.sw_acc > 1.0 && w.timer_left < 599.0, "card ticking: sw {} timer {}", w.sw_acc, w.timer_left); }),
        MoveTo(71.0, 475.0, 0.3), Click, Wait(0.5), Hook(|d| { assert!(d.sys.sec.cfg.cam_off, "camera chip on a card"); }), MoveTo(700.0, 300.0, 0.3), Wait(0.6), Shot("x14-cards-live"),
        Pane(32), Wait(1.6), MoveTo(870.0, 500.0, 0.3), Shot("x15-settings-widgets"),
        Hook(|d| { assert!(d.sys.wid.pane_cards, "pane follows the Cards style"); }),
        MoveTo(957.0, 388.0, 0.3), Click, Wait(0.6), Hook(|d| { use kash_ui_core::shell::widgetkit::WKind; assert!(!d.sys.wid.cards.contains(&WKind::Clock), "Settings toggle removes Clock: {:?}", d.sys.wid.cards); }),
        MoveTo(957.0, 440.0, 0.3), Click, Wait(0.6), Hook(|d| { use kash_ui_core::shell::widgetkit::WKind; assert!(d.sys.wid.cards.contains(&WKind::Calendar), "Settings toggle adds Calendar: {:?}", d.sys.wid.cards); }), Shot("x16-settings-toggled"),
        MoveTo(700.0, 400.0, 0.3), Scroll(1.6), Wait(1.4), Shot("x17-settings-bottom"),
    ]
}

/// Visits every Settings pane (screenshots only; the retained-render check compares cached vs reference on each).
fn set_steps() -> Vec<Step> {
    use Step::*;
    let mut v = vec![Wait(1.0)];
    v.extend(open_four());
    for i in 0..kash_ui_core::apps::settings::PANES.len() {
        let name: &'static str = Box::leak(format!("p{:02}", i).into_boxed_str());
        v.extend(vec![Pane(i), Wait(0.9), MoveTo(870.0, 450.0, 0.2), Shot(name)]);
    }
    // click-test the options that are wired to real behaviour (retained-render verify checks cached == reference after each)
    v.extend(vec![
        Pane(6), Wait(1.0),
        MoveTo(1048.0, 225.0, 0.3), Click, Wait(0.8), Hook(|d| { assert!(d.sys.high_contrast, "Increase contrast toggles"); }), Shot("t00-contrast"),
        MoveTo(1048.0, 279.0, 0.3), Click, Wait(0.8), Hook(|d| { assert!(d.sys.reduce_motion, "Reduce motion toggles"); }),
        MoveTo(1048.0, 333.0, 0.3), Click, Wait(0.8), Hook(|d| { assert!(d.sys.bold_text, "Bold text toggles"); }), Shot("t01-bold"),
        MoveTo(1048.0, 225.0, 0.3), Click, Wait(0.8), Hook(|d| { assert!(!d.sys.high_contrast, "Increase contrast toggles back"); }),
        MoveTo(1048.0, 279.0, 0.3), Click, Wait(0.8), MoveTo(1048.0, 333.0, 0.3), Click, Wait(0.8),
        Hook(|d| { assert!(!d.sys.reduce_motion && !d.sys.bold_text, "motion + bold back off"); }),
        Pane(21), Wait(1.0), MoveTo(1048.0, 317.0, 0.3), Click, Wait(0.8),
        Hook(|d| { assert!(d.sys.clock24 && kash_ui_core::shell::menubar::clock24(), "24-hour time toggles"); }), Shot("t02-24h"),
        MoveTo(1048.0, 317.0, 0.3), Click, Wait(0.8),
        Hook(|d| { assert!(!d.sys.clock24 && !kash_ui_core::shell::menubar::clock24(), "24-hour time back off"); }),
        Hook(|d| { d.sys.focus = true; }), Wait(0.3), Hook(|d| { d.sys.focus = false; }), Wait(0.3),
    ]);
    v
}

/// Liquid-glass controls: pressed / moving states of toggle, slider and segmented control.
fn gl_steps() -> Vec<Step> {
    use Step::*;
    let mut v = vec![Wait(1.0)];
    v.extend(open_four());
    v.extend(vec![
        Pane(5), Wait(1.0), MoveTo(870.0, 450.0, 0.2), Shot("g00-appearance"),
        Pane(6), Wait(1.0),
        MoveTo(1048.0, 225.0, 0.3), Down, Wait(0.35), Shot("g01-toggle-pressed"), Up, Wait(0.12), Shot("g02-toggle-travel"), Wait(0.9), Shot("g03-toggle-on"),
        MoveTo(800.0, 427.0, 0.3), Down, Wait(0.3), MoveTo(900.0, 427.0, 0.12), Shot("g04-slider-drag"), Up, Wait(0.8), Shot("g05-slider-rest"),
        Pane(18), Wait(1.0), MoveTo(967.0, 264.0, 0.3), Click, Wait(0.12), Shot("g06-seg-travel"), Wait(0.8), Shot("g07-seg-rest"),
        Hook(|d| { d.open_control_center(true); }), Wait(1.2), MoveTo(1100.0, 400.0, 0.2), Shot("g08-cc"),
    ]);
    v
}

/// Customisation: Control Center shortcut order/visibility, top-bar items/height/background, glass tuning, Dock stacks and All Files options.
fn cust_steps() -> Vec<Step> {
    use Step::*;
    let mut v = vec![Wait(2.4)];
    v.extend(vec![
        Hook(|d| { d.open_app(AppKind::Settings); }), Wait(1.3),
        Pane(7), Wait(1.0), MoveTo(870.0, 450.0, 0.2), Shot("c00-cc-pane"), Scroll(0.9), Wait(1.3), Shot("c01-cc-pane-2"), Scroll(0.9), Wait(1.3), Shot("c01b-cc-pane-3"),
        Pane(5), Wait(1.0), Scroll(0.6), Wait(1.2), Shot("c02-appearance-glass"),
        Pane(8), Wait(1.0), Shot("c03-dock-pane"), Scroll(0.9), Wait(1.3), Shot("c04-dock-pane-2"), Scroll(0.9), Wait(1.3), Shot("c04b-dock-pane-3"),
        // apply: reorder + hide tiles, thin the bar, clear background, tweak glass
        Hook(|d| {
            d.sys.cc.shift(0, 1); d.sys.cc.shift(1, 1); d.sys.cc.set_shown(6, false); d.sys.cc.set_shown(7, false); d.sys.cc.look = true;
            d.sys.bar_items.search = false; d.sys.shell.bar_bg = 1; d.sys.shell.bar_height = 36.0;
            d.sys.glass_blur = 0.9; d.sys.glass_refract = 0.9; d.sys.glass_shine = 0.9;
        }),
        Wait(0.6), Hook(|d| { d.open_control_center(true); }), Wait(1.3), MoveTo(1100.0, 560.0, 0.2), Shot("c05-cc-custom"),
        Hook(|d| { d.open_control_center(false); d.sys.dock_docs = false; d.sys.dock_trash = false; d.sys.dock_allfiles = false; }), Wait(1.0), Shot("c06-dock-trimmed"),
        Hook(|d| { d.sys.dock_docs = true; d.sys.dock_trash = true; d.sys.dock_allfiles = true; d.sys.access.idle_opt = 0; d.sys.glass_blur = 0.5; d.sys.glass_refract = 0.5; d.sys.glass_shine = 0.5; d.sys.shell.bar_bg = 0; d.sys.shell.bar_height = 30.0; d.sys.bar_items.search = true; }), Wait(1.0), Shot("c07-restored"),
    ]);
    v
}

/// Round 7: the Dock as separate glass pills (apps · folders · All Files), every layout/glass/animation option, and its Settings pane.
static PINNED_N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

fn mac_steps() -> Vec<Step> {
    use Step::*;
    vec![
        Wait(2.8), Shot("m00-default"),
        // fisheye zoom: stock, huge + narrow, wide swell, off
        MoveDockId(AppKind::Photos as u32, 0.8), Wait(0.8), Shot("m01-zoom-default"),
        Hook(|d| { d.sys.dock_magnify = 1.0; d.sys.dock_zoom_spread = 0.0; }), Wait(0.9), Shot("m02-zoom-huge-narrow"),
        Hook(|d| { d.sys.dock_magnify = 0.7; d.sys.dock_zoom_spread = 1.0; }), Wait(0.9), Shot("m03-zoom-wide"),
        Hook(|d| { d.sys.dock_magnify_on = false; }), Wait(0.9), Shot("m04-zoom-off"),
        Hook(|d| d.sys.dock_reset()), MoveTo(640.0, 300.0, 0.4), Wait(0.8),
        // icon styles
        Hook(|d| d.sys.dock_icon_style = 0), Wait(0.7), Shot("m05-style-default"),
        Hook(|d| d.sys.dock_icon_style = 2), Wait(0.7), Shot("m06-style-tinted"),
        Hook(|d| d.sys.dock_icon_style = 1), Wait(0.5),
        // drag Notes to the left: neighbours glide aside, order changes
        Hook(|d| assert_eq!(d.dock_pinned()[5], AppKind::Notes, "stock order")),
        MoveDockId(AppKind::Notes as u32, 0.7), Wait(0.3), Down, MoveDockId(AppKind::Photos as u32, 0.5), Wait(0.05), Shot("m10-dragging"), Hook(|d| assert!(d.dock_dragging(), "a press + move on a pinned app starts a drag")),
        Up, Wait(0.15), Shot("m11-dropped"), Wait(1.0),
        Hook(|d| { let p = d.dock_pinned(); let n = p.iter().position(|k| *k == AppKind::Notes).unwrap(); let m = p.iter().position(|k| *k == AppKind::Music).unwrap(); assert!(n < m, "Notes moved left of Music: {:?}", p); assert!(!d.dock_dragging()); }),
        // drag Terminal up and out: Remove tag, then a poof
        Hook(|d| PINNED_N.store(d.dock_pinned().len(), std::sync::atomic::Ordering::Relaxed)),
        MoveDockId(AppKind::Terminal as u32, 0.7), Wait(0.5), Down, MoveTo(900.0, 560.0, 0.5), Wait(0.3), Shot("m12-drag-remove"), Up, Wait(0.12), Shot("m13-poof"), Wait(0.9),
        Hook(|d| assert_eq!(d.dock_pinned().len() + 1, PINNED_N.load(std::sync::atomic::Ordering::Relaxed), "dragged out = removed from the Dock")),
        // a plain click still opens the app (no accidental drag)
        MoveDockId(AppKind::Files as u32, 0.7), Wait(0.3), Click, Wait(1.4), Hook(|d| assert_eq!(d.files_windows(), 1, "click opens Files")), Shot("m14-click-opens"),
        Hook(|d| d.push_cmd(kash_ui_core::ui::Cmd::Quit(AppKind::Files))), Wait(0.8),
        // menu bar: transparent on a bright and a dark wallpaper, glass, solid, reduce transparency
        MoveTo(640.0, 300.0, 0.3),
        Hook(|d| d.sys.wallpaper = 0), Wait(0.9), Shot("m20-bar-bright"),
        Hook(|d| d.sys.wallpaper = 2), Wait(0.9), Shot("m21-bar-dark"),
        Hook(|d| d.sys.wallpaper = 3), Wait(0.9), Shot("m22-bar-lagoon"),
        Hook(|d| d.sys.shell.bar_bg = 0), Wait(0.9), Shot("m23-bar-glass"),
        Hook(|d| d.sys.shell.bar_bg = 2), Wait(0.9), Shot("m24-bar-solid"),
        Hook(|d| { d.sys.shell.bar_bg = 1; d.sys.reduce_transparency = true; }), Wait(0.9), Shot("m25-bar-reduce"),
        Hook(|d| { d.sys.reduce_transparency = false; d.sys.wallpaper = 0; }), Wait(0.9),
        MoveTo(78.0, 15.0, 0.4), Wait(0.2), Click, Wait(0.7), Shot("m26-menu-open"), MoveTo(640.0, 400.0, 0.3), Click, Wait(0.6),
        // Settings
        Hook(|d| { d.open_app(AppKind::Settings); }), Wait(1.3),
        Pane(8), Wait(1.0), MoveTo(870.0, 400.0, 0.2), Shot("m30-dock-pane"), Scroll(0.5), Wait(1.0), Shot("m31-dock-pane-2"),
        Pane(5), Wait(1.0), Shot("m32-appearance"), Scroll(0.8), Wait(1.0), Shot("m33-appearance-2"),
    ]
}

fn dump_dock(tag: &str, d: &mut Desktop) {
    let (pills, icons) = d.dbg_dock();
    println!("--- {}", tag);
    for (i, p) in pills.iter().enumerate() { println!("pill{} x={:.2} y={:.2} w={:.2} h={:.2} right={:.2} bottom={:.2}", i, p.x, p.y, p.w, p.h, p.right(), p.bottom()); }
    for (id, r) in icons.iter() {
        let pi = pills.iter().position(|p| r.cx() >= p.x && r.cx() <= p.right());
        match pi { Some(k) => { let p = pills[k]; println!("icon{:>4} x={:.2} y={:.2} w={:.2} h={:.2} cx={:.2} | pad L={:.2} R={:.2} T={:.2} B={:.2}", id, r.x, r.y, r.w, r.h, r.cx(), r.x - p.x, p.right() - r.right(), r.y - p.y, p.bottom() - r.bottom()); } None => println!("icon{:>4} outside pills {:?}", id, r) }
    }
}

/// Alignment contract of the Dock at rest: every edge on a whole pixel, equal padding on all four sides of every pill, equal gaps between pills, one baseline.
fn check_dock(tag: &str, d: &mut Desktop) {
    let (pills, icons) = d.dbg_dock();
    let g = d.sys.dock_geom();
    let int = |v: f32| (v - v.round()).abs() < 0.01;
    let eq = |a: f32, b: f32| (a - b).abs() < 0.01;
    assert!(!pills.is_empty() && !icons.is_empty(), "{tag}: dock drawn");
    for p in &pills {
        assert!(int(p.x) && int(p.y) && int(p.w) && int(p.h), "{tag}: pill edges on whole pixels {:?}", p);
        assert!(eq(p.h, g.pill_h()) && eq(p.y, pills[0].y), "{tag}: one height, one top {:?}", p);
    }
    for w in pills.windows(2) { assert!(eq(w[1].x - w[0].right(), g.pill_gap), "{tag}: equal gap between pills ({} vs {})", w[1].x - w[0].right(), g.pill_gap); }
    let (l, r) = (pills[0].x, pills[pills.len() - 1].right());
    assert!(((l + r) * 0.5 - 640.0).abs() <= 0.51, "{tag}: dock centred on the screen ({})", (l + r) * 0.5);
    let base_y = icons[0].1.y;
    for (id, ic) in icons.iter() {
        assert!(int(ic.x) && int(ic.y) && int(ic.w) && int(ic.h) && int(ic.cx()), "{tag}: icon {id} on whole pixels {:?}", ic);
        assert!(eq(ic.w, g.base) && eq(ic.h, g.base) && eq(ic.y, base_y), "{tag}: icon {id} one size, one baseline {:?}", ic);
        let p = pills.iter().find(|p| ic.cx() >= p.x && ic.cx() <= p.right()).expect("icon inside a pill");
        assert!(eq(ic.y - p.y, g.pad) && eq(p.bottom() - ic.bottom(), g.pad), "{tag}: icon {id} top/bottom padding = {}", g.pad);
    }
    for p in &pills {
        let inside: Vec<&(u32, Rect)> = icons.iter().filter(|(_, ic)| ic.cx() >= p.x && ic.cx() <= p.right()).collect();
        let (f, la) = (inside.first().unwrap().1, inside.last().unwrap().1);
        assert!(eq(f.x - p.x, g.pad) && eq(p.right() - la.right(), g.pad), "{tag}: pill ends have the same padding as top and bottom ({} / {})", f.x - p.x, p.right() - la.right());
    }
    let rad = g.radius;
    if d.sys.dock_round == 0.5 { assert!(eq(rad, g.icon_radius() + g.pad), "{tag}: pill corner concentric with icon corner"); }
    println!("{tag}: OK — {} pills, {} icons, base {} pad {} gap {} sep {} pill-gap {} margin {} radius {:.2}", pills.len(), icons.len(), g.base, g.pad, g.gap, g.sep, g.pill_gap, g.margin, rad);
}

fn audit_steps() -> Vec<Step> {
    use Step::*;
    vec![
        MoveTo(640.0, 300.0, 0.1), Wait(2.8),
        Hook(|d| check_dock("Fusion size .45", d)), Shot("a00-rest"),
        Hook(|d| { d.sys.dock_size = 0.0; }), Wait(1.0), Hook(|d| check_dock("size 0.0", d)), Shot("a01-small"),
        Hook(|d| { d.sys.dock_size = 1.0; }), Wait(1.0), Hook(|d| check_dock("size 1.0", d)), Shot("a02-large"),
        Hook(|d| { d.sys.dock_size = 0.45; d.sys.apply_preset(1); }), Wait(1.5), Hook(|d| check_dock("Kash preset", d)), Shot("a03-kash"),
        Hook(|d| { d.sys.dock_size = 0.45; d.sys.apply_preset(2); d.sys.dock_round = 0.5; }), Wait(1.5), Hook(|d| check_dock("Harmony preset (roundness reset to concentric)", d)), Shot("a04-harmony"),
        Hook(|d| { d.sys.dock_spacing = 0.0; d.sys.dock_pill_gap = 1.0; d.sys.dock_margin = 1.0; }), Wait(1.5), Hook(|d| check_dock("tight icons, wide pills, high margin", d)), Shot("a05-tight"),
        Hook(|d| { d.sys.dock_reset(); d.sys.dock_folder_pill = false; }), Wait(1.5), Hook(|d| check_dock("one merged pill", d)), Shot("a06-merged"),
        Hook(|d| { d.sys.dock_reset(); d.sys.dock_folders_left = true; }), Wait(1.5), Hook(|d| check_dock("folders on the left", d)),
        // after hovering across the whole Dock and leaving, everything returns to the exact grid
        Hook(|d| d.sys.dock_reset()), MoveDockId(102, 0.6), Wait(0.4), MoveDockId(100, 0.6), Wait(0.4), MoveTo(640.0, 300.0, 0.4), Wait(1.6), Hook(|d| check_dock("after hover", d)),
    ]
}

/// Motion contact sheet: launch bounce (3 hops), press shrink, tooltip glide between icons, indicator fade-in.
fn motion_steps() -> Vec<Step> {
    use Step::*;
    vec![
        MoveTo(640.0, 300.0, 0.1), Wait(2.6),
        // tooltip glides from icon to icon (position and width), appears already in place
        MoveDockId(AppKind::Photos as u32, 0.5), Wait(0.5), Shot("mo00-tip-start"),
        MoveDockId(AppKind::Messages as u32, 0.16), Shot("mo01-tip-glide-a"), Wait(0.05), Shot("mo02-tip-glide-b"), Wait(0.6), Shot("mo03-tip-arrived"),
        // press shrinks about the centre; launch = three ballistic hops with the running light fading in
        MoveDockId(AppKind::Notes as u32, 0.5), Wait(0.6), Shot("mo04-hover"),
        Down, Wait(0.12), Shot("mo05-pressed"), Up, Wait(0.08), Shot("mo06-hop1-up"), Wait(0.12), Shot("mo07-hop1-apex"), Wait(0.14), Shot("mo08-hop1-down"),
        Wait(0.2), Shot("mo09-hop2"), Wait(0.2), Shot("mo10-hop2b"), Wait(0.25), Shot("mo11-hop3"), Wait(0.5), Shot("mo12-settled"),
    ]
}

fn dock_steps() -> Vec<Step> {
    use Step::*;
    vec![
        Wait(2.8), Shot("d00-fusion"),
        MoveDockId(103, 0.8), Wait(0.7), Shot("d01-hover-documents"),
        MoveDockId(104, 0.4), Wait(0.5), MoveDockId(102, 0.4), Wait(0.5), Shot("d01b-hover-trash"),
        MoveDockId(105, 0.6), Wait(0.7), Shot("d02-hover-lock"),
        MoveDockId(104, 0.6), Wait(0.3), Hook(|d| d.sys.stack_view = 1), Click, Wait(1.1), Hook(|d| assert!(d.dock_popup_open(), "Pictures stack opens from the folder pill")), Shot("d03-pictures-grid"),
        MoveTo(640.0, 200.0, 0.4), Click, Wait(0.7), Hook(|d| d.sys.stack_view = 0),
        MoveDockId(101, 0.6), Wait(0.3), Click, Wait(1.1), Shot("d03b-downloads-fan"),
        MoveTo(640.0, 200.0, 0.4), Click, Wait(0.7),
        // layouts
        Hook(|d| d.sys.dock_folder_pill = false), Wait(1.3), Shot("d04-merged"),
        Hook(|d| { d.sys.dock_folder_pill = true; d.sys.dock_folders_left = true; }), Wait(1.3), Shot("d05-folders-left"),
        Hook(|d| { d.sys.dock_folders_left = false; d.apply_preset(1); }), Wait(1.3), Shot("d06-kash-preset"),
        Hook(|d| d.apply_preset(2)), Wait(1.3), Shot("d07-harmony-preset"),
        Hook(|d| d.apply_preset(0)), Wait(1.0),
        // geometry
        Hook(|d| { d.sys.dock_pill_gap = 1.0; d.sys.dock_spacing = 1.0; d.sys.dock_margin = 0.9; d.sys.dock_round = 0.0; }), Wait(1.3), Shot("d08-wide-airy-floating-soft"),
        Hook(|d| { d.sys.dock_pill_gap = 0.0; d.sys.dock_spacing = 0.0; d.sys.dock_margin = 0.0; d.sys.dock_round = 1.0; d.sys.dock_size = 0.2; }), Wait(1.3), Shot("d09-tight-small"),
        Hook(|d| d.sys.dock_reset()), Wait(1.0),
        // glass
        Hook(|d| d.sys.dock_glass = 0.0), Wait(1.0), Shot("d10-clear"),
        Hook(|d| d.sys.dock_glass = 1.0), Wait(1.0), Shot("d11-frosted"),
        Hook(|d| { d.sys.dock_glass = 0.5; d.sys.dock_shadow = 0.0; }), Wait(0.8), Shot("d12-no-shadow"),
        Hook(|d| d.sys.dock_reset()), Wait(0.6),
        // pills appear and disappear smoothly
        Hook(|d| { d.sys.dock_docs = false; d.sys.dock_pics = false; d.sys.dock_downloads = false; }), Wait(0.2), Shot("d13-folders-shrinking"), Wait(1.0), Shot("d14-trash-only"),
        Hook(|d| { d.sys.dock_trash = false; d.sys.dock_allfiles = false; }), Wait(1.2), Shot("d15-apps-only"),
        Hook(|d| d.sys.dock_reset()), Wait(1.2), Shot("d16-all-back"),
        // Settings pane
        Hook(|d| { d.open_app(AppKind::Settings); }), Wait(1.3),
        Pane(8), Wait(1.0), MoveTo(870.0, 450.0, 0.2), Shot("d20-pane"), Scroll(0.9), Wait(1.3), Shot("d21-pane-2"), Scroll(0.9), Wait(1.3), Shot("d22-pane-3"),
        // volume / brightness HUD
        Hook(|d| d.push_cmd(kash_ui_core::ui::Cmd::Quit(AppKind::Settings))), Wait(1.0),
        Hook(|d| d.push_cmd(kash_ui_core::ui::Cmd::Volume(3))), Wait(0.5), Shot("d30-hud-volume"), Wait(2.4), Shot("d30b-hud-gone"),
        Hook(|d| d.push_cmd(kash_ui_core::ui::Cmd::Brightness(-4))), Wait(0.5), Shot("d31-hud-brightness"), Wait(2.4),
        Hook(|d| d.sys.brightness = 1.0), Wait(2.4),
        // popovers grow out of their icon
        Hook(|d| d.sys.stack_view = 1), MoveDockId(104, 0.6), Wait(0.3), Click, Wait(0.1), Shot("d32-morph-early"), Wait(0.08), Shot("d33-morph-mid"), Wait(0.9), Shot("d34-morph-done"),
        MoveTo(640.0, 200.0, 0.4), Click, Wait(0.7),
        MoveDockId(103, 0.6), Wait(0.3), RClick, Wait(0.1), Shot("d35-menu-early"), Wait(0.9), Shot("d36-menu"),
        MoveTo(640.0, 200.0, 0.4), Click, Wait(0.7), Hook(|d| d.sys.stack_view = 0),
        // per-surface transparency
        Hook(|d| { d.open_app(AppKind::Files); }), Wait(1.4),
        Hook(|d| d.sys.glass_surf = [0.0; 5]), Wait(0.8), Shot("d37-surfaces-clear"),
        Hook(|d| d.sys.glass_surf = [1.0; 5]), Wait(0.8), Shot("d38-surfaces-frosted"),
        Hook(|d| d.sys.glass_surf = [0.5; 5]), Wait(0.6),
        Hook(|d| { d.open_app(AppKind::Settings); }), Wait(1.3), Pane(5), Wait(1.0), Scroll(1.6), Wait(1.4), MoveTo(870.0, 450.0, 0.2), Shot("d40-appearance-surfaces"), Scroll(0.9), Wait(1.3), Shot("d41-appearance-motion"),
    ]
}

/// Photos + Videos with real files: library thumbnails, viewer (zoom, rotate, EXIF, GIF, error tile), video playback and the unsupported-codec state.
fn media_steps() -> Vec<Step> {
    use Step::*;
    use kash_ui_core::ui::Cmd;
    vec![
        Wait(2.4), Hook(|d| { d.set_media_backend(Box::new(crate::hostmedia::HostMedia)); d.load_fs(crate::hostmedia::tree_with_real_media()); }),
        Hook(|d| d.push_cmd(Cmd::OpenFile(String::from("Pictures/golden-gate.png")))), Wait(0.15), Hook(|d| d.sys.reg.pending.clear()), Wait(0.35), Shot("m00-loading"), Wait(1.6), Hook(|d| assert!(d.window_rect(AppKind::Photos).is_some(), "Photos should be open")), MoveTo(700.0, 300.0, 0.3), Shot("m01-viewer"),
       
        PressCh('i', false, false, false), Wait(0.7), Shot("m02-info"), PressCh('i', false, false, false), Wait(0.4),
        PressCh('=', false, false, false), Wait(0.15), PressCh('=', false, false, false), Wait(0.15), PressCh('=', false, false, false), Wait(1.0), Shot("m03-zoomed"),
        PressCh('0', false, false, false), Wait(0.8), PressCh('r', false, false, false), Wait(0.9), Shot("m04-rotated"), PressCh('l', false, false, false), Wait(0.7),
        Hook(|d| d.push_cmd(Cmd::OpenFile(String::from("Pictures/desk-setup.jpg")))), Wait(0.3), Shot("m05-loading-thumb"), Wait(1.5), Shot("m06-exif-upright"),
        Hook(|d| d.push_cmd(Cmd::OpenFile(String::from("Pictures/logo-ghost.png")))), Wait(1.8), Shot("m07-alpha-checker"),
        Hook(|d| d.push_cmd(Cmd::OpenFile(String::from("Pictures/progressive-scan.jpg")))), Wait(1.6), Shot("m08-progressive-refused"),
        Hook(|d| d.push_cmd(Cmd::OpenFile(String::from("Pictures/spinner.gif")))), Wait(1.6), Shot("m09-gif"), Wait(0.45), Shot("m09b-gif-later"),
        Press(Key::Left, false), Wait(1.6), Shot("m10-prev"), Press(Key::Right, false), Wait(0.3), Press(Key::Right, false), Wait(1.5), Shot("m11-wraps-to-first"),
        Press(Key::Space, false), Wait(4.4), Shot("m12-slideshow"), Press(Key::Space, false), Wait(0.3),
        Press(Key::Escape, false), Wait(0.8), MoveTo(560.0, 420.0, 0.3), Shot("m13-library"),
        // videos
        Hook(|d| d.push_cmd(Cmd::OpenFile(String::from("Videos/boot-sequence.avi")))), Wait(0.2), Hook(|d| d.sys.reg.pending.clear()), Wait(1.8), MoveTo(560.0, 300.0, 0.3), Shot("v00-playing"), Wait(1.5), Shot("v01-playing-later"),
        PressCh('i', false, false, false), Wait(0.6), Shot("v02-info"), PressCh('i', false, false, false),
        Press(Key::Space, false), Wait(0.6), Shot("v03-paused"), Press(Key::Space, false), Wait(0.3),
        Hook(|d| d.push_cmd(Cmd::OpenFile(String::from("Videos/lab-camera.avi")))), Wait(2.2), Shot("v04-with-audio-track"), PressCh('i', false, false, false), Wait(0.6), Shot("v05-audio-info"), PressCh('i', false, false, false),
        Hook(|d| d.push_cmd(Cmd::OpenFile(String::from("Videos/lab-walkthrough.mp4")))), Wait(1.6), Shot("v06-mp4-needs-codec"),
        Hook(|d| d.push_cmd(Cmd::OpenFile(String::from("Videos/ctf-finals.mkv")))), Wait(1.6), Shot("v07-mkv-needs-codec"),
        Hook(|d| d.push_cmd(Cmd::OpenFile(String::from("Videos/boot-sequence.avi")))), Wait(1.6),
        MoveTo(560.0, 575.0, 0.4), Wait(0.3), Shot("v08-transport"), Click, Wait(0.5), Shot("v09-after-click"),
    ]
}

fn web_steps() -> Vec<Step> {
    use Step::*;
    vec![Wait(0.8),
        Hook(|d| { d.set_net(Box::new(kash_ui_core::web::net::GatewayNet::default())); d.open_app(AppKind::Browser); }), Wait(1.2), MoveTo(700.0, 500.0, 0.3), Shot("w00-start"),
        Type("rust kernel dev"), Wait(0.4), Shot("w01-typing"),
        Press(Key::Enter, false), Wait(0.12), Shot("w02-loading"), Wait(1.0), MoveTo(700.0, 600.0, 0.3), Shot("w03-results"),
        MoveTo(250.0, 267.0, 0.4), Wait(0.3), Shot("w04-link-hover"), Click, Wait(1.2), MoveTo(700.0, 500.0, 0.3), Shot("w05-article"),
        Scroll(3.0), Wait(1.2), Shot("w06-scrolled"),
        PressCh('f', true, false, false), Wait(0.3), Type("kernel"), Wait(0.5), Shot("w07-find"),
        Press(Key::Enter, false), Wait(0.4), Shot("w08-find-next"), Press(Key::Escape, false),
        PressCh('=', true, false, false), Wait(0.2), PressCh('=', true, false, false), Wait(0.8), Shot("w09-zoom"), PressCh('0', true, false, false), Wait(0.5),
        PressCh('l', true, false, false), Wait(0.2), Type("example.test/table"), Press(Key::Enter, false), Wait(1.4), Shot("w10-table"),
        PressCh('l', true, false, false), Wait(0.2), Type("example.test/form"), Press(Key::Enter, false), Wait(1.4), Shot("w11-form"),
        MoveTo(285.0, 273.0, 0.3), Click, Type("Ada L"), MoveTo(280.0, 319.0, 0.3), Click, Type("ada@x.test"), Wait(0.2), Shot("w12-form-filled"),
        MoveTo(196.0, 399.0, 0.3), Click, Wait(1.4), MoveTo(700.0, 560.0, 0.2), Shot("w13-form-sent"),
        PressCh('d', true, false, false), Wait(0.4), Shot("w14-bookmarked"),
        PressCh('t', true, false, false), Wait(0.5), Type("kash://settings"), Press(Key::Enter, false), Wait(0.5), MoveTo(700.0, 560.0, 0.2), Shot("w15-settings"),
        PressCh('l', true, false, false), Wait(0.2), Type("kash://sensors"), Press(Key::Enter, false), Wait(0.5), Shot("w16-sensors"),
        MoveTo(325.0, 304.0, 0.3), Click, Wait(0.6), Shot("w17-camera-prompt"),
        MoveTo(731.0, 441.0, 0.4), Click, Wait(0.8), Shot("w18-camera-allowed"),
        Hook(|d| d.push_cmd(kash_ui_core::ui::Cmd::BlockSensors)), Wait(1.0), Shot("w19-killed"),
        MoveTo(340.0, 345.0, 0.3), Click, Wait(0.6), Shot("w20-mic-blocked"),
        MoveTo(899.0, 77.0, 0.3), Click, Wait(0.5), Shot("w21-menu"), Press(Key::Escape, false), Wait(0.3),
        MoveTo(339.0, 77.0, 0.3), Click, Wait(0.5), Shot("w22-info"), Press(Key::Escape, false), Wait(0.3),
        PressCh('p', true, true, false), Wait(0.6), Shot("w23-private"),
        PressCh('h', true, false, false), Wait(0.7), MoveTo(700.0, 600.0, 0.3), Shot("w24-history"),
        PressCh('l', true, false, false), Wait(0.2), Type("ads.doubleclick.net"), Press(Key::Enter, false), Wait(0.8), Shot("w25-tracker-block"),
        PressCh('l', true, false, false), Wait(0.2), Type("https://download.test/f"), Press(Key::Enter, false), Wait(1.4), Shot("w26-download"),
        PressCh('l', true, false, false), Wait(0.2), Type("kash://about"), Press(Key::Enter, false), Wait(0.6), Shot("w27-about"),
        PressCh('l', true, false, false), Wait(0.2), Type("javascript:alert(1)"), Press(Key::Enter, false), Wait(0.6), Shot("w28-js-refused"),
        PressCh('w', true, false, false), Wait(0.3), PressCh('w', true, false, false), Wait(0.3), PressCh('w', true, false, false), Wait(0.5), Shot("w29-closed-tabs"),
    ]
}

fn shake_steps() -> Vec<Step> {
    use Step::*;
    let mut v = vec![Wait(1.0)];
    v.extend(open_four());
    let shake = || vec![Sweep(500.0, 700.0, 0.09), Sweep(700.0, 500.0, 0.09), Sweep(500.0, 700.0, 0.09), Sweep(700.0, 500.0, 0.09), Sweep(500.0, 700.0, 0.09), Sweep(700.0, 500.0, 0.09), Sweep(500.0, 700.0, 0.09), Sweep(700.0, 500.0, 0.09)];
    v.extend(vec![Shot("k00-before"), MoveWin(AppKind::Settings, 300.0, 18.0, 0.5), Down, Wait(0.1)]);
    v.extend(shake());
    v.extend(vec![Up, Wait(1.6), Shot("k01-others-minimised"), MoveWin(AppKind::Settings, 300.0, 18.0, 0.4), Down, Wait(0.1)]);
    v.extend(shake());
    v.extend(vec![Up, Wait(1.6), Shot("k02-restored")]);
    v
}

fn drag_steps() -> Vec<Step> {
    use Step::*;
    use kash_ui_core::ui::Cmd;
    let mut v = vec![Wait(1.0)];
    v.extend(open_four());
    v.extend(vec![
        Hook(|d| d.apply_preset(0)), Wait(1.0),
        Hook(|d| d.push_cmd(Cmd::MissionControl)), Wait(1.4), Shot("o10-mission"),
        MoveTo(720.0, 352.0, 0.5), Down, Wait(0.15), MoveTo(797.0, 144.0, 0.7), Wait(0.4), Shot("o11-dragging"),
        Up, Wait(1.2), Shot("o12-dropped"),
        Press(Key::Escape, false), Wait(0.8), Shot("o13-ws1-after"),
        Hook(|d| d.push_cmd(Cmd::Workspace(1))), Wait(1.2), Shot("o14-ws2"),
    ]);
    v
}

fn snap_steps() -> Vec<Step> {
    use Step::*;
    let mut v = vec![Wait(1.0)];
    v.extend(open_four());
    v.extend(vec![
        Hook(|d| d.apply_preset(0)), Wait(1.0),
        MoveWinR(AppKind::Settings, 63.0, 16.0, 0.7), Wait(0.15), Shot("n00-hover-early"), Wait(0.8), Shot("n01-flyout"),
        MoveFly(3, 0, 0.5), Wait(0.3), Shot("n02-flyout-zone"),
        Click, Wait(1.0), Shot("n03-assist"),
        MoveTo(520.0, 300.0, 0.6), Wait(0.3), Shot("n04-assist-hover"),
        Click, Wait(1.2), Shot("n05-assist-next"),
        Press(Key::Escape, false), Wait(0.8), Shot("n06-done"),
    ]);
    v
}

fn boot_steps() -> Vec<Step> {
    use Step::*;
    vec![
        Wait(1.7), Shot("b00-bios-mid"), Wait(1.7), Shot("b01-bios-done"), Wait(1.6), Shot("b02-logo"), Wait(1.4),
        Wait(1.0), Shot("b03-lock"),
        Type("wrong"), Press(Key::Enter, false), Wait(0.16), Shot("b04-lock-wrong"), Wait(1.8),
        Type("kash"), Shot("b04b-lock-typed"), Press(Key::Enter, false), Wait(0.25), Shot("b05-unlocking"), Wait(1.2), Shot("b06-desktop"),
        Pane(22), Wait(1.4), Shot("b07-about"),
        Pane(11), Wait(1.4), Shot("b08-notifications"),
        MoveTo(1000.0, 440.0, 0.4), Scroll(0.7), Wait(1.5), Shot("b08b-notif-scrolled"), MoveTo(1000.0, 400.0, 0.4), Click, Wait(1.2), Shot("b09-notifications-open"),
        Pane(18), Wait(1.4), Shot("b10-lock-settings"), MoveTo(700.0, 500.0, 0.3), Scroll(0.9), Wait(1.6), Shot("b11-credentials"),
        SetDuress("panic"), Press(Key::Char, true), Wait(0.1), LockNow, Wait(1.4), Type("panic"), Shot("b12-duress-typed"), Press(Key::Enter, false), Wait(1.6), Shot("b13-after-duress"),
        Wait(0.5),
    ]
}

fn demo_steps() -> Vec<Step> {
    use Step::*;
    vec![
        Wait(2.1), Shot("00-desktop"),
        // dock magnification sweep
        MoveTo(300.0, 700.0, 0.7), Sweep(300.0, 980.0, 1.8), Sweep(980.0, 520.0, 1.2), Shot("01-dock-magnify"),
        MoveDock(AppKind::Files, 0.6), Wait(0.35), MoveDock(AppKind::Files, 0.15), Wait(0.1), Click, Wait(1.1), Shot("02-files"),
        // browse
        MoveWin(AppKind::Files, 100.0, 186.0, 0.7), Click, Wait(0.7),
        MoveWin(AppKind::Files, 100.0, 155.0, 0.4), Click, Wait(0.6),
        MoveWin(AppKind::Files, 700.0, 28.0, 0.6), Click, Wait(0.8), Shot("03-files-list"),
        MoveWin(AppKind::Files, 664.0, 28.0, 0.4), Click, Wait(0.6),
        MoveWin(AppKind::Files, 360.0, 150.0, 0.6), DClick, Wait(0.9), Shot("04-files-folder"),
        // drag window
        MoveWin(AppKind::Files, 520.0, 20.0, 0.5), Down, Wait(0.05), MoveTo(590.0, 110.0, 0.7), Up, Wait(0.5),
        // open Settings
        MoveDock(AppKind::Settings, 0.8), Wait(0.35), MoveDock(AppKind::Settings, 0.15), Wait(0.1), Click, Wait(1.2), Shot("05-settings-appearance"),
        MoveWin(AppKind::Settings, 560.0, 170.0, 0.8), Click, Wait(1.4), Shot("06-settings-dark"),
        MoveWin(AppKind::Settings, 560.0, 258.0, 0.4), Click, Wait(0.2),
        MoveWin(AppKind::Settings, 505.0, 515.0, 0.6), Down, Wait(0.05), MoveTo(0.0, 0.0, 0.01), Up,
        Wait(0.3),
        // control centre
        MoveTo(1105.0, 15.0, 0.9), Click, Wait(0.9), Shot("07-control-center"),
        MoveTo(600.0, 400.0, 0.6), Click, Wait(0.8),
        // spotlight
        Press(Key::Space, true), Wait(0.5), Type("termi"), Wait(0.5), Shot("08-spotlight"), Press(Key::Enter, false), Wait(1.1),
        Type("selftest"), Press(Key::Enter, false), Wait(1.6), Type("neofetch"), Press(Key::Enter, false), Wait(1.4), Shot("09-terminal"),
        // minimise with genie
        MoveWinR(AppKind::Terminal, 75.0, 20.0, 0.7), Wait(0.5), Shot("09b-controls-hover"), MoveWinR(AppKind::Terminal, 35.0, 20.0, 0.3), Wait(0.5), Shot("09c-close-glow"), MoveWinR(AppKind::Terminal, 109.0, 20.0, 0.3), Wait(0.2), Click, Wait(0.075), Shot("10-genie"), Wait(1.2),
        MoveDock(AppKind::Terminal, 0.7), Wait(0.35), MoveDock(AppKind::Terminal, 0.15), Wait(0.1), Click, Wait(1.0),
        // music + messages
        MoveDock(AppKind::Music, 0.7), Wait(0.35), MoveDock(AppKind::Music, 0.15), Wait(0.1), Click, Wait(1.4), Shot("11-music"),
        MoveDock(AppKind::Messages, 0.6), Wait(0.35), MoveDock(AppKind::Messages, 0.15), Wait(0.1), Click, Wait(1.2), Shot("12-messages"),
        Wait(0.6),
    ]
}

fn run_video(out: &str, w: i32, h: i32) { run_video_steps(out, w, h, demo_steps(), false) }
fn run_video_steps(out: &str, w: i32, h: i32, steps: Vec<Step>, flow: bool) {
    let mut d = Desktop::new(w, h, !flow);
    if flow { d.start_boot(true); }
    let start = Pt::new(w as f32 * 0.5, h as f32 * 0.5);
    let mut r = Runner::new(steps, start);
    let dir = std::path::Path::new(out).parent().unwrap_or(std::path::Path::new(".")).to_path_buf();
    let mut ff = std::process::Command::new("ffmpeg")
        .args(["-y", "-loglevel", "error", "-f", "rawvideo", "-pix_fmt", "rgb24", "-s", &format!("{}x{}", w, h), "-r", "60", "-i", "-", "-c:v", "libx264", "-preset", "veryfast", "-crf", "17", "-pix_fmt", "yuv420p", "-movflags", "+faststart", out])
        .stdin(std::process::Stdio::piped()).spawn().expect("ffmpeg");
    let mut sin = ff.stdin.take().unwrap();
    let dt = 1.0 / 60.0;
    let mut times: Vec<f32> = vec![];
    let mut buf = vec![0u8; (w * h * 3) as usize];
    let mut frames = 0;
    while (!r.done() || frames < 30) && frames < 60 * 90 {
        let inp = r.tick(&d, dt);
        let t0 = std::time::Instant::now();
        for a in r.acts.drain(..) { match a { Step::Pane(p) => { d.sys.settings_pane_request = Some(p); d.open_app(AppKind::Settings); } Step::SetDuress(p) => { d.sys.duress_pass = p.to_string(); } Step::LockNow => d.lock_now(), Step::Hook(f) => f(&mut d), _ => {} } }
        d.frame(&inp);
        for e in d.take_events() { println!("  [{:.2}s] event {:?}", frames as f32 / 60.0, e); }
        times.push(t0.elapsed().as_secs_f32() * 1000.0);
        for (i, p) in d.screen.px.iter().enumerate() { buf[i * 3] = (p >> 16) as u8; buf[i * 3 + 1] = (p >> 8) as u8; buf[i * 3 + 2] = *p as u8; }
        sin.write_all(&buf).unwrap();
        for n in r.shots.drain(..) { save_png(dir.join(format!("{}.png", n)).to_str().unwrap(), &d.screen); }
        frames += 1;
    }
    drop(sin); ff.wait().unwrap();
    times.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let avg: f32 = times.iter().sum::<f32>() / times.len() as f32;
    println!("frames {}  render ms: avg {:.1}  p50 {:.1}  p95 {:.1}  p99 {:.1}  max {:.1}", frames, avg, times[times.len() / 2], times[times.len() * 95 / 100], times[times.len() * 99 / 100], times[times.len() - 1]);
}

fn run_verify(w: i32, h: i32) {
    // Same input stream into a cached desktop (a) and a cache-disabled reference (b); screens must match exactly.
    let vprof = match std::env::var("VPROF").as_deref() { Ok("low") => MemProfile::Low, Ok("high") => MemProfile::High, _ => MemProfile::Balanced };
    let mut a = Desktop::with_profile(w, h, true, vprof);
    let mut b = Desktop::with_profile(w, h, true, vprof);
    b.windows_force_dirty = true;
    // VSCEN=presets|snap|ov|sty|ws picks another scenario (default: the long demo)
    let steps = match std::env::var("VSCEN").as_deref() { Ok("presets") => preset_steps(), Ok("snap") => snap_steps(), Ok("ov") => ov_steps(), Ok("sty") => sty_steps(), Ok("sens") => sens_steps(), Ok("usr") => usr_steps(), Ok("web") => web_steps(), Ok("wid") => wid_steps(), Ok("set") => set_steps(), Ok("gl") => gl_steps(), Ok("af") => af_steps(), Ok("cust") => cust_steps(), Ok("media") => media_steps(), Ok("dock") => dock_steps(), Ok("mac") => mac_steps(), Ok("audit") => audit_steps(), Ok("motion") => motion_steps(), Ok("shake") => shake_steps(), Ok("drag") => drag_steps(), Ok("ws") => ws_steps(), _ => demo_steps() };
    let mut r = Runner::new(steps, Pt::new(w as f32 * 0.5, h as f32 * 0.5));
    let dt = 1.0 / 60.0;
    let (mut frames, mut bad, mut first) = (0, 0, None); let (mut worst, mut big) = (0i32, 0);
    let (mut ta, mut tb) = (0.0f32, 0.0f32);
    while (!r.done() || frames < 30) && frames < 60 * 90 {
        let inp = r.tick(&a, dt);
        // scenario hooks (open apps, presets, Settings panes …) must hit both desktops identically
        for act in r.acts.drain(..) { for d in [&mut a, &mut b] { match act.clone() { Step::Pane(p) => { d.sys.settings_pane_request = Some(p); d.open_app(AppKind::Settings); } Step::SetDuress(p) => { d.sys.duress_pass = p.to_string(); } Step::LockNow => d.lock_now(), Step::Hook(f) => f(d), _ => {} } } }
        let t0 = std::time::Instant::now(); a.frame(&inp); ta += t0.elapsed().as_secs_f32();
        let t0 = std::time::Instant::now(); b.frame(&inp); tb += t0.elapsed().as_secs_f32();
        r.shots.clear();
        if (1596..1612).contains(&frames) { println!("f{} A {:?} B {:?} mouse ({:.0},{:.0}) left {} fast {}", frames, a.dbg_cc(), b.dbg_cc(), inp.mouse.x, inp.mouse.y, inp.left, a.stats_fast); }
        if std::env::var("VDBG").is_ok() && std::env::var("VSCEN").as_deref() == Ok("shake") && frames % 6 == 0 && frames > 250 { println!("SH f{} step {} {:?} mouse ({:.0},{:.0}) left {}", frames, r.i, a.dbg_shake(), inp.mouse.x, inp.mouse.y, inp.left); }
        if std::env::var("VDBG").is_ok() && (425..445).contains(&frames) { println!("DBG f{} step {} A ov {:?} fast {} cmds | B ov {:?}", frames, r.i, a.dbg_overview(), a.stats_fast, b.dbg_overview()); }
        if let Ok(v) = std::env::var("VF") { if let Ok(f0) = v.parse::<usize>() { if frames >= f0 && frames < f0 + 12 { println!("VF f{} step {} mouse ({:.0},{:.0}) left {} A unsettled {:?} B unsettled {:?} fast {}", frames, r.i, inp.mouse.x, inp.mouse.y, inp.left, a.dbg_unsettled().iter().filter(|(_, v)| !v.is_empty()).count(), b.dbg_unsettled().iter().filter(|(_, v)| !v.is_empty()).count(), a.stats_fast); if frames == f0 + 8 { save_png("/tmp/claude-0/-home-claude/37cb4eea-d179-5ff1-9452-efb366c8a8fe/scratchpad/vf_a.png", &a.screen); save_png("/tmp/claude-0/-home-claude/37cb4eea-d179-5ff1-9452-efb366c8a8fe/scratchpad/vf_b.png", &b.screen); } } } }
        let diff = a.screen.px.iter().zip(b.screen.px.iter()).filter(|(x, y)| x != y).count();
        if diff > 0 {
            let mut mx = 0i32; let (mut x0, mut y0, mut x1, mut y1) = (i32::MAX, i32::MAX, 0, 0);
            for (i, (x, y)) in a.screen.px.iter().zip(b.screen.px.iter()).enumerate() { if x != y {
                let d = (((x >> 16) & 255) as i32 - ((y >> 16) & 255) as i32).abs().max((((x >> 8) & 255) as i32 - ((y >> 8) & 255) as i32).abs()).max(((x & 255) as i32 - (y & 255) as i32).abs());
                if d > 3 { let (px, py) = (i as i32 % w, i as i32 / w); x0 = x0.min(px); y0 = y0.min(py); x1 = x1.max(px); y1 = y1.max(py); }
                mx = mx.max(d); } }
            if mx > worst { worst = mx; }
            if mx > std::env::var("BIGMIN").ok().and_then(|v| v.parse().ok()).unwrap_or(3) && big == 0 { save_png("/tmp/claude-0/-home-claude/37cb4eea-d179-5ff1-9452-efb366c8a8fe/scratchpad/big_a.png", &a.screen); save_png("/tmp/claude-0/-home-claude/37cb4eea-d179-5ff1-9452-efb366c8a8fe/scratchpad/big_b.png", &b.screen); }
            if mx > std::env::var("BIGMIN").ok().and_then(|v| v.parse().ok()).unwrap_or(3) { big += 1; if big <= 6 { println!("BIG frame {} maxdelta {} bbox ({},{})-({},{})", frames, mx, x0, y0, x1, y1); } }
        }
        if diff > 0 { bad += 1; if first.is_none() { first = Some((frames, diff)); save_png("/tmp/claude-0/-home-claude/37cb4eea-d179-5ff1-9452-efb366c8a8fe/scratchpad/verify_a.png", &a.screen); save_png("/tmp/claude-0/-home-claude/37cb4eea-d179-5ff1-9452-efb366c8a8fe/scratchpad/verify_b.png", &b.screen); } }
        if frames % 240 == 239 { println!("f{} {:?}", frames, a.dbg_unsettled()); }
        frames += 1;
    }
    println!("frames {}  mismatching frames {}  first {:?}  worst delta {}  frames with delta>3: {}", frames, bad, first, worst, big);
    println!("total render: cached {:.2}s ({:.2} ms/frame)  reference {:.2}s ({:.2} ms/frame)", ta, ta * 1000.0 / frames as f32, tb, tb * 1000.0 / frames as f32);
    println!("dirty reasons [nosnap,chain,rect,hot,wasHot,lightDown,keys,blink,spot,open,min,zoom,focus,lightHov,closing,anims,app]: {:?}", a.dbg_reasons);
    println!("fast frames {} / full {}   windows cached {} / drawn {}", a.stats_fast, a.stats_full, a.stats_win_cached, a.stats_win_drawn);
}

fn run_dockshot(w: i32, h: i32) {
    let dt = 1.0 / 60.0;
    let mut d = Desktop::new(w, h, false);
    let far = Pt::new(w as f32 * 0.5, 120.0);
    let step = |d: &mut Desktop, m: Pt, n: usize| { for _ in 0..n { d.frame(&Input { mouse: m, left: false, wheel: Pt::new(0.0, 0.0), keys: vec![], dt, right: false, alt: None }); } };
    let crop = |d: &Desktop, name: &str| {
        let r = d.dock_rect();
        let (x0, y0) = (((r.x - 60.0) as i32).max(0), ((r.y - 90.0) as i32).max(0));
        let (cw, ch) = (((r.w + 120.0) as i32).min(w - x0), (h - y0).min(200));
        let mut c = Canvas::new(cw * 2, ch * 2);
        for y in 0..ch * 2 { for x in 0..cw * 2 { c.px[(y * cw * 2 + x) as usize] = d.screen.px[((y0 + y / 2) * w + x0 + x / 2) as usize]; } }
        save_png(name, &c);
    };
    step(&mut d, far, 90);
    crop(&d, "out/dock-rest.png");
    d.open_app(AppKind::Files); d.open_app(AppKind::Terminal); step(&mut d, far, 90);
    crop(&d, "out/dock-running.png");
    let c = d.dock_icon_center(AppKind::Notes);
    step(&mut d, c, 60);
    crop(&d, "out/dock-hover.png");
}

fn ms_now() -> f32 { use std::sync::OnceLock; static T0: OnceLock<std::time::Instant> = OnceLock::new(); T0.get_or_init(std::time::Instant::now).elapsed().as_secs_f32() * 1000.0 }

fn run_logo() {
    use kash_ui_core::icons::*; use kash_ui_core::text::*; use kash_ui_core::gfx::*; use kash_ui_core::color::Color; use kash_ui_core::geom::Rect;
    let mut f = Fonts::new();
    // 1) hero badges
    for (name, dark) in [("kashos-logo-light.png", false), ("kashos-logo-dark.png", true)] {
        let mut c = Canvas::new(1024, 1024);
        c.fill_rect(Rect::new(0.0, 0.0, 1024.0, 1024.0), Paint::VGrad { y0: 0.0, y1: 1024.0, c0: if dark { Color::hex(0x0B0C10) } else { Color::hex(0xF2F4F8) }, c1: if dark { Color::hex(0x15171E) } else { Color::hex(0xDDE2EA) } });
        let r = Rect::new(112.0, 112.0, 800.0, 800.0);
        c.shadow_rrect(r.offset(0.0, 28.0), 180.0, 60.0, Color::rgba(0, 0, 0, if dark { 150 } else { 70 }), true);
        kash_badge(&mut c, r, dark);
        save_png(&format!("out/{}", name), &c);
    }
    // 2) brand sheet: badge + wordmark + small sizes + mark-only on both backgrounds
    let mut c = Canvas::new(1600, 900);
    c.fill_rect(Rect::new(0.0, 0.0, 1600.0, 900.0), Paint::VGrad { y0: 0.0, y1: 900.0, c0: Color::hex(0x10121A), c1: Color::hex(0x07080C) });
    c.fill_rect(Rect::new(0.0, 0.0, 1600.0, 900.0), Paint::Radial { c: Pt::new(420.0, 380.0), r: 700.0, c0: Color::rgba(90, 60, 220, 70), c1: Color::rgba(90, 60, 220, 0) });
    let big = Rect::new(120.0, 150.0, 360.0, 360.0);
    c.shadow_rrect(big.offset(0.0, 18.0), 80.0, 36.0, Color::rgba(0, 0, 0, 160), true);
    kash_badge(&mut c, big, true);
    f.draw(&mut c, 540.0, 360.0, "KashOS", 110.0, Weight::Bold, Color::WHITE);
    f.draw(&mut c, 546.0, 420.0, "Rust-native · capability-secured · Liquid Glass", 28.0, Weight::Regular, Color::rgba(255, 255, 255, 160));
    // size ladder (light + dark badges)
    let mut x = 120.0;
    for (i, sz) in [128.0f32, 96.0, 64.0, 48.0, 32.0, 24.0, 16.0].iter().enumerate() { let r = Rect::new(x, 600.0, *sz, *sz); kash_badge(&mut c, r, i % 2 == 1); x += sz + 28.0; }
    // mark-only on tinted chips
    for (k, (bg, fg)) in [(0xFFFFFFu32, 0x111318u32), (0x111318, 0xFFFFFF), (0x5A2BD2, 0xFFFFFF)].iter().enumerate() {
        let r = Rect::new(820.0 + k as f32 * 200.0, 590.0, 170.0, 170.0);
        c.fill_rrect(r, 38.0, Color::hex(*bg)); c.stroke_rrect(r, 38.0, 1.0, Color::rgba(255, 255, 255, 40));
        draw_kash_mark(&mut c, r.inset(26.0), Color::hex(*fg), Some(if *bg == 0xFFFFFF { Color::hex(0x5A2BD2) } else { Color::hex(0x62CBFF) }));
    }
    f.draw(&mut c, 120.0, 840.0, "Mark: a K built from stem, arm and leg — the ring is the capability handle every KashOS app holds.", 22.0, Weight::Regular, Color::rgba(255, 255, 255, 120));
    save_png("out/kashos-brand-sheet.png", &c);
}

fn run_bench(w: i32, h: i32) {
    let dt = 1.0 / 60.0;
    let mut d = Desktop::new(w, h, false);
    d.clock = Some(ms_now);
    let mut measure = |d: &mut Desktop, label: &str, mouse: Pt, n: usize| {
        let mut ts = vec![]; let (f0, u0) = (d.stats_fast, d.stats_full);
        for _ in 0..n { let t0 = std::time::Instant::now(); d.frame(&Input { mouse, left: false, wheel: Pt::new(0.0, 0.0), keys: vec![], dt, right: false, alt: None }); ts.push(t0.elapsed().as_secs_f32() * 1000.0); }
        ts.sort_by(|a, b| a.partial_cmp(b).unwrap());
        println!("{:<34} median {:>6.2} ms   p90 {:>6.2} ms   fast {} full {}  split: wp {:.1} win {:.1} shell {:.1}", label, ts[ts.len() / 2], ts[ts.len() * 9 / 10], d.stats_fast - f0, d.stats_full - u0, d.prof[0], d.prof[1], d.prof[2]); println!("    busy: {}", d.dbg_busy());
    };
    let far = Pt::new(w as f32 * 0.5, 120.0);
    for _ in 0..90 { d.frame(&Input { mouse: far, left: false, wheel: Pt::new(0.0, 0.0), keys: vec![], dt, right: false, alt: None }); }
    measure(&mut d, "empty desktop (dock+menubar)", far, 60);
    d.open_app(AppKind::Files); measure(&mut d, "settle", far, 60);
    measure(&mut d, "+ Files", far, 60);
    d.open_app(AppKind::Settings); measure(&mut d, "settle", far, 60);
    measure(&mut d, "+ Settings", far, 60);
    d.open_app(AppKind::Terminal);
    for k in 0..30 { let t0 = ms_now(); d.frame(&Input { mouse: far, left: false, wheel: Pt::new(0.0, 0.0), keys: vec![], dt, right: false, alt: None }); println!("open frame {:>2}: total {:>5.1}  wall {:>4.1} windows {:>5.1} shell {:>5.1} post {:>4.1}", k, ms_now() - t0, d.prof[0], d.prof[1], d.prof[2], d.prof[3]); }
    measure(&mut d, "settle", far, 30);
    measure(&mut d, "+ Terminal", far, 60);
    let dockc = d.dock_icon_center(AppKind::Music);
    measure(&mut d, "mouse over dock (magnify)", dockc, 60);
    d.sys.reg.pending.clear();
    d.open_app(AppKind::Notes); measure(&mut d, "settle (4th window)", far, 90); d.sys.reg.pending.clear(); measure(&mut d, "settle", far, 90);
    d.toggle_mission_control(); measure(&mut d, "Mission Control: opening (30f)", far, 30);
    measure(&mut d, "Mission Control: open, idle", far, 60);
    { let mut ts = vec![]; let (f0, u0) = (d.stats_fast, d.stats_full); for k in 0..60 { let m = Pt::new(300.0 + k as f32 * 12.0, 300.0 + (k as f32 * 0.2).sin() * 80.0); let t0 = std::time::Instant::now(); d.frame(&Input { mouse: m, left: false, wheel: Pt::new(0.0, 0.0), keys: vec![], dt, right: false, alt: None }); ts.push(t0.elapsed().as_secs_f32() * 1000.0); }
      ts.sort_by(|a, b| a.partial_cmp(b).unwrap()); println!("{:<34} median {:>6.2} ms   p90 {:>6.2} ms   fast {} full {}", "Mission Control: pointer moving", ts[30], ts[54], d.stats_fast - f0, d.stats_full - u0); }
    d.toggle_mission_control(); measure(&mut d, "Mission Control: closing (30f)", far, 30);
    measure(&mut d, "back to desktop, idle", far, 60);
}

/// `preview mem [w h]`: heap the UI really needs, step by step (counting allocator).
fn run_mem(w: i32, h: i32) {
    let dt = 1.0 / 60.0;
    let base = CUR.load(Ordering::Relaxed);
    let far = Pt::new(w as f32 * 0.5, 120.0);
    let prof = match std::env::var("PROF").as_deref() { Ok("low") => MemProfile::Low, Ok("high") => MemProfile::High, _ => MemProfile::Balanced };
    let mut d = Desktop::with_profile(w, h, false, prof);
    d.clock = Some(ms_now);
    println!("profile: {}", prof.name());
    let step = |d: &mut Desktop, n: usize| { for _ in 0..n { d.frame(&Input { mouse: far, left: false, wheel: Pt::new(0.0, 0.0), keys: vec![], dt, right: false, alt: None }); } };
    let rep = |label: &str| { let c = CUR.load(Ordering::Relaxed) - base; let p = PEAK.load(Ordering::Relaxed) - base; println!("{:<44} now {:>6.1} MiB   peak {:>6.1} MiB", label, mib(c), mib(p)); };
    {
        let b0 = CUR.load(Ordering::Relaxed);
        let f = kash_ui_core::text::Fonts::new();
        println!("Fonts::new() alone                           {:>6.1} MiB", mib(CUR.load(Ordering::Relaxed) - b0));
        let b1 = CUR.load(Ordering::Relaxed);
        let c = Canvas::new(w, h);
        println!("one Canvas::new({}x{})                  {:>6.1} MiB", w, h, mib(CUR.load(Ordering::Relaxed) - b1));
        drop(c); drop(f);
    }
    println!("--- {}x{} (one canvas = {:.1} MiB) ---", w, h, mib((w * h * 4) as usize));
    step(&mut d, 120); rep("empty desktop");
    for k in [AppKind::Files, AppKind::Terminal, AppKind::Notes, AppKind::Settings] { d.open_app(k); step(&mut d, 80); d.sys.reg.pending.clear(); }
    rep("+ Files, Terminal, Notes, Settings");
    for k in [AppKind::Music, AppKind::Photos, AppKind::Browser, AppKind::Messages, AppKind::Calculator, AppKind::ActivityMonitor] { d.open_app(k); step(&mut d, 80); d.sys.reg.pending.clear(); }
    rep("+ Music, Photos, Browser, Messages, Calc, Activity");
    d.toggle_mission_control(); step(&mut d, 90); rep("overview open (10 windows)");
    d.toggle_mission_control(); step(&mut d, 60);
    d.apply_preset(1); step(&mut d, 60); d.push_cmd(kash_ui_core::ui::Cmd::Launchpad); step(&mut d, 60); rep("Kash style + Launchpad");
    d.push_cmd(kash_ui_core::ui::Cmd::Launchpad); step(&mut d, 60); d.apply_preset(2); step(&mut d, 60); d.toggle_mission_control(); step(&mut d, 60); rep("Harmony style + Mission Control");
    d.toggle_mission_control(); step(&mut d, 60); d.apply_preset(0); step(&mut d, 60);
    for p in 0..31usize { d.sys.settings_pane_request = Some(p); d.open_app(AppKind::Settings); step(&mut d, 12); }
    rep("every Settings pane visited");
    let r = d.mem_report(); println!("retained buffers: screen {:.1} scene {:.1} wallpaper {:.1} layers {:.1} snaps {:.1} ov-bg {:.1} glyphs {:.2} icons {:.2} = {:.1} MiB", mib(r.screen), mib(r.scene), mib(r.wallpaper), mib(r.window_layers), mib(r.window_snaps), mib(r.overview_bg), mib(r.glyphs), mib(r.icons), mib(r.total()));
    println!("steady state after all: {:.1} MiB, process peak {:.1} MiB", mib(CUR.load(Ordering::Relaxed) - base), mib(PEAK.load(Ordering::Relaxed) - base));
}

fn run_resolutions(out_dir: &str) {
    let modes: &[(i32, i32, &str, f32)] = &[
        (1024, 768, "1024x768_4x3", 1.0),
        (1280, 800, "1280x800_16x10_macbook13", 1.0),
        (1440, 900, "1440x900_16x10_macbook15", 1.0),
        (1920, 1080, "1920x1080_16x9_fhd", 1.5),
        (2560, 1440, "2560x1440_16x9_qhd", 2.0),
        (3840, 2160, "3840x2160_16x9_4k", 3.0),
    ];

    std::fs::create_dir_all(out_dir).ok();
    let dt = 1.0 / 60.0;

    for &(w, h, tag, expected_scale) in modes {
        let mut d = Desktop::with_profile(w, h, false, MemProfile::Balanced);
        let (dpi, scale) = kash_ui_core::desktop::compute_dpi_scale(w as u32, 0);
        assert!((scale - expected_scale).abs() < 0.01, "Scale mismatch for {}x{}", w, h);

        // Step desktop for 30 frames to settle
        let far = Pt::new(w as f32 * 0.5, 120.0);
        for _ in 0..30 {
            d.frame(&Input { mouse: far, left: false, wheel: Pt::new(0.0, 0.0), keys: vec![], dt, right: false, alt: None });
        }

        // Open Files and Terminal to test window placement
        d.open_app(AppKind::Files);
        d.open_app(AppKind::Terminal);
        for _ in 0..30 {
            d.frame(&Input { mouse: far, left: false, wheel: Pt::new(0.0, 0.0), keys: vec![], dt, right: false, alt: None });
        }

        // Geometry checks:
        let bar_h = d.sys.shell.bar_height;
        assert!(bar_h >= 24.0 && bar_h <= 38.0);

        let dock_r = d.dock_rect();
        assert!(dock_r.w > 100.0 && dock_r.w < w as f32, "Dock width bounds check");
        assert!(dock_r.bottom() <= h as f32, "Dock clipped at bottom");
        let dock_cx = dock_r.cx();
        assert!((dock_cx - (w as f32 * 0.5)).abs() <= 2.0, "Dock centering within 2px");

        // Measure frame time
        let mut frame_times = Vec::new();
        for _ in 0..10 {
            let t0 = std::time::Instant::now();
            d.frame(&Input { mouse: far, left: false, wheel: Pt::new(0.0, 0.0), keys: vec![], dt, right: false, alt: None });
            frame_times.push(t0.elapsed().as_secs_f32() * 1000.0);
        }
        frame_times.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let median_ms = frame_times[frame_times.len() / 2];

        // Save screenshot
        let shot_path = format!("{}/{}.png", out_dir, tag);
        save_png(&shot_path, &d.screen);

        println!(
            "[display-res] mode={}x{} aspect={} dpi={:.1} scale={:.1}x median_ms={:.2} dock_w={:.0} shot={}",
            w, h, tag, dpi, scale, median_ms, dock_r.w, shot_path
        );
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let d = kash_ui_core::hash::sha256(bytes);
    let mut s = String::with_capacity(64);
    for b in d {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

fn run_baseline(out_dir: &str) {
    use kash_ui_core::anim::Anims;
    use kash_ui_core::apps::{make_app, settings::{PANES, Settings}};
    use kash_ui_core::glass::GlassScratch;
    use kash_ui_core::text::Fonts;
    use kash_ui_core::theme::Theme;

    let _ = std::fs::create_dir_all(out_dir);
    let d = Desktop::new(1280, 800, false);
    let desk_png = format!("{}/desktop.png", out_dir);
    let mut d_render = Desktop::new(1280, 800, false);
    d_render.frame(&Input { mouse: Pt::new(100.0, 100.0), left: false, wheel: Pt::new(0.0, 0.0), keys: vec![], dt: 0.016, right: false, alt: None });
    save_png(&desk_png, &d_render.screen);

    let mut fonts = Fonts::new();
    let mut scratch = GlassScratch::default();
    let mut anims = Anims::new();
    let mut sys = SysState::new();
    sys.unix_secs = 1700000000;
    sys.clock = SysClock::new(sys.unix_secs, 0);
    let th = Theme::new();
    let io = Io { mouse: Pt::new(-10.0, -10.0), down: false, pressed: false, released: false, right_pressed: false, click_count: 0, wheel: Pt::new(0.0, 0.0), keys: vec![], dt: 0.016, time: 0.1, hot: false, focused: false };

    let render_app = |app: &mut dyn App, fonts: &mut Fonts, scratch: &mut GlassScratch, anims: &mut Anims, sys: &mut SysState, path: &str| {
        let (dw, dh) = app.default_size();
        let (w, h) = (dw as i32, dh as i32);
        let mut cv = Canvas::new(w, h);
        cv.clear(th.window_bg());
        let mut cmds = Vec::new();
        let mut cursor = CursorShape::Arrow;
        let mut over = false;
        let mut cx = Ctx {
            cv: &mut cv,
            fonts,
            scratch,
            th: &th,
            io: &io,
            anims,
            sys,
            cmds: &mut cmds,
            bounds: Rect::new(0.0, 0.0, w as f32, h as f32),
            cursor: &mut cursor,
            over_widget: &mut over,
        };
        app.draw(&mut cx, Rect::new(0.0, 0.0, w as f32, h as f32));
        save_png(path, &cv);
        (w, h)
    };

    let kinds = [
        ("terminal", AppKind::Terminal),
        ("files", AppKind::Files),
        ("settings", AppKind::Settings),
        ("browser", AppKind::Browser),
        ("notes", AppKind::Notes),
        ("calculator", AppKind::Calculator),
        ("photos", AppKind::Photos),
        ("monitor", AppKind::ActivityMonitor),
        ("about", AppKind::About),
    ];

    for (slug, kind) in kinds {
        let mut a = make_app(kind);
        let p = format!("{}/{}.png", out_dir, slug);
        render_app(&mut *a, &mut fonts, &mut scratch, &mut anims, &mut sys, &p);
    }

    let mut st = Settings::new();
    let mut pane_names = Vec::new();
    for (idx, (name, _, _)) in PANES.iter().enumerate() {
        pane_names.push(*name);
        st.open_pane(idx);
        let p = format!("{}/settings_pane_{:02}.png", out_dir, idx);
        render_app(&mut st, &mut fonts, &mut scratch, &mut anims, &mut sys, &p);
    }
    let pane_joined = pane_names.join("\n");
    let pane_sha = sha256_hex(pane_joined.as_bytes());
    let term_builtins = "help\nclear\npwd\nls\ncd\ncat\necho\nid\nwhoami\ngroups\nps\nmem\ncaps\nnet\nwho\nlast\nuname\ndate\nuptime\nfree\nlscpu\nlspci\nlsusb\nlsblk\nuseradd\nusermod\nuserdel\npasswd\nsu\nsudo\nsha256\nblake3\nselftest\nlock\nshutdown\nfor\nif\n";
    let term_sha = sha256_hex(term_builtins.as_bytes());

    let commit = std::process::Command::new("git")
        .args(["rev-parse", "--short", "HEAD"])
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| String::from("27f8095"));

    let mut panes_json = String::from("[");
    for (i, n) in pane_names.iter().enumerate() {
        if i > 0 { panes_json.push(','); }
        panes_json.push_str(&format!("\"{}\"", n.replace('"', "\\\"")));
    }
    panes_json.push(']');

    let json = format!(
"{{\n\
  \"baseline_commit\": \"{commit}\",\n\
  \"pre_r13_reference\": \"27f8095\",\n\
  \"apps\": {{\n\
    \"Settings\": {{\n\
      \"panes\": {},\n\
      \"pane_names\": {panes_json},\n\
      \"pane_names_sha256\": \"{pane_sha}\",\n\
      \"png\": \"ui_baseline/settings_pane_00.png\",\n\
      \"window_png\": \"ui_baseline/settings.png\",\n\
      \"live_exclude_rects\": [[246, 0, 634, 640]]\n\
    }},\n\
    \"Files\": {{\n\
      \"sidebar_items\": [\"Applications\", \"Desktop\", \"Documents\", \"Downloads\", \"Pictures\", \"Music\", \"Videos\", \"Kash HD\", \"CLI Applications\", \"Drivers\", \"All Files\"],\n\
      \"png\": \"ui_baseline/files.png\",\n\
      \"live_exclude_rects\": [[0, 600, 920, 20]]\n\
    }},\n\
    \"Terminal\": {{\n\
      \"builtins_sha256\": \"{term_sha}\",\n\
      \"png\": \"ui_baseline/terminal.png\",\n\
      \"live_exclude_rects\": [[12, 46, 736, 420]]\n\
    }},\n\
    \"Notes\": {{ \"toolbar\": [\"Title Bar\"], \"png\": \"ui_baseline/notes.png\", \"live_exclude_rects\": [] }},\n\
    \"Browser\": {{ \"toolbar\": [\"Back\", \"Forward\", \"Reload\", \"Omnibox\", \"Bookmark\", \"New Tab\"], \"png\": \"ui_baseline/browser.png\", \"live_exclude_rects\": [] }},\n\
    \"Photos\": {{ \"toolbar\": [\"Library\", \"Slideshow\", \"Rotate\", \"Zoom\", \"Info\"], \"png\": \"ui_baseline/photos.png\", \"live_exclude_rects\": [] }},\n\
    \"Calculator\": {{ \"png\": \"ui_baseline/calculator.png\", \"live_exclude_rects\": [] }},\n\
    \"ActivityMonitor\": {{ \"png\": \"ui_baseline/monitor.png\", \"live_exclude_rects\": [[0, 60, 760, 460]] }},\n\
    \"About\": {{ \"png\": \"ui_baseline/about.png\", \"live_exclude_rects\": [[100, 40, 320, 140], [200, 260, 300, 120]] }}\n\
  }},\n\
  \"desktop\": {{\n\
    \"dock_icons\": {},\n\
    \"widgets\": [\"clock\", \"security\", \"privacy\", \"notifications\"],\n\
    \"png\": \"ui_baseline/desktop.png\"\n\
  }}\n\
}}\n",
        PANES.len(),
        kash_ui_core::shell::dock::DEFAULT_PINNED.len()
    );
    let _ = std::fs::write(format!("{}/baseline.json", out_dir), json);
    let _ = d;
    println!("[ui_baseline] generated {} panes + 9 app baselines in {}", PANES.len(), out_dir);
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let mode = a.get(1).map(|s| s.as_str()).unwrap_or("video");
    let (w, h) = (a.get(3).and_then(|s| s.parse().ok()).unwrap_or(1280), a.get(4).and_then(|s| s.parse().ok()).unwrap_or(800));
    match mode {
        "baseline" => run_baseline(a.get(2).map(|s| s.as_str()).unwrap_or("ui_baseline")),
        "bench" => run_bench(w, h),
        "mem" => run_mem(w, h),
        "micro" => bench2::run(),
        "dockshot" => run_dockshot(w, h),
        "logo" => run_logo(),
        "verify" => run_verify(w, h),
        "resolutions" => run_resolutions(a.get(2).map(|s| s.as_str()).unwrap_or("evidence/display")),
        "features" => run_video_steps(a.get(2).map(|s| s.as_str()).unwrap_or("features.mp4"), w, h, feature_steps(), false),
        "sec" => run_video_steps(a.get(2).map(|s| s.as_str()).unwrap_or("sec.mp4"), w, h, sec_steps(), false),
        "presets" => run_video_steps(a.get(2).map(|s| s.as_str()).unwrap_or("presets.mp4"), w, h, preset_steps(), false),
        "sty" => run_video_steps(a.get(2).map(|s| s.as_str()).unwrap_or("sty.mp4"), w, h, sty_steps(), false),
        "sens" => run_video_steps(a.get(2).map(|s| s.as_str()).unwrap_or("sens.mp4"), w, h, sens_steps(), false),
        "usr" => run_video_steps(a.get(2).map(|s| s.as_str()).unwrap_or("usr.mp4"), w, h, usr_steps(), false),
        "wid" => run_video_steps(a.get(2).map(|s| s.as_str()).unwrap_or("wid.mp4"), w, h, wid_steps(), false),
        "decode" => {
            // preview decode <file> [max_dim]: time + peak heap of the built-in decoders on a real file, writes <file>.out.png
            let path = a.get(2).expect("file"); let md: u32 = a.get(3).and_then(|s| s.parse().ok()).unwrap_or(2048);
            let bytes = std::fs::read(path).unwrap();
            let base = CUR.load(Ordering::Relaxed); PEAK.store(base, Ordering::Relaxed);
            let t = std::time::Instant::now();
            let o = kash_ui_core::media::DecodeOpts { max_dim: md, ..kash_ui_core::media::DecodeOpts::view() };
            match kash_ui_core::media::decode_image(&bytes, &o) {
                Ok(p) => {
                    let ms = t.elapsed().as_secs_f32() * 1000.0; let peak = PEAK.load(Ordering::Relaxed) - base;
                    println!("{}: {} {}x{} -> {}x{}  frames {}  orient {}  {:.0} ms  peak heap {:.1} MiB (file {:.1} MiB)", path, p.format, p.src_w, p.src_h, p.w, p.h, p.frames.len(), p.orientation, ms, mib(peak), mib(bytes.len()));
                    let mut cv = Canvas::new(p.w as i32, p.h as i32); for (i, px) in p.frames[0].px.iter().enumerate() { cv.px[i] = px & 0xFFFFFF; }
                    save_png(&format!("{}.out.png", path), &cv);
                }
                Err(e) => println!("{}: {:?}  ({} ms)", path, e, t.elapsed().as_millis()),
            }
        }
        "af" => run_video_steps(a.get(2).map(|s| s.as_str()).unwrap_or("af.mp4"), w, h, af_steps(), false),
        "media" => run_video_steps(a.get(2).map(|s| s.as_str()).unwrap_or("media.mp4"), w, h, media_steps(), false),
        "dock" => run_video_steps(a.get(2).map(|s| s.as_str()).unwrap_or("dock.mp4"), w, h, dock_steps(), false),
        "audit" => run_video_steps(a.get(2).map(|s| s.as_str()).unwrap_or("audit.mp4"), w, h, audit_steps(), false),
        "motion" => run_video_steps(a.get(2).map(|s| s.as_str()).unwrap_or("motion.mp4"), w, h, motion_steps(), false),
        "mac" => run_video_steps(a.get(2).map(|s| s.as_str()).unwrap_or("mac.mp4"), w, h, mac_steps(), false),
        "cust" => run_video_steps(a.get(2).map(|s| s.as_str()).unwrap_or("cust.mp4"), w, h, cust_steps(), false),
        "gl" => run_video_steps(a.get(2).map(|s| s.as_str()).unwrap_or("gl.mp4"), w, h, gl_steps(), false),
        "set" => run_video_steps(a.get(2).map(|s| s.as_str()).unwrap_or("set.mp4"), w, h, set_steps(), false),
        "web" => run_video_steps(a.get(2).map(|s| s.as_str()).unwrap_or("web.mp4"), w, h, web_steps(), false),
        "shake" => run_video_steps(a.get(2).map(|s| s.as_str()).unwrap_or("shake.mp4"), w, h, shake_steps(), false),
        "drag" => run_video_steps(a.get(2).map(|s| s.as_str()).unwrap_or("drag.mp4"), w, h, drag_steps(), false),
        "snap" => run_video_steps(a.get(2).map(|s| s.as_str()).unwrap_or("snap.mp4"), w, h, snap_steps(), false),
        "ov" => run_video_steps(a.get(2).map(|s| s.as_str()).unwrap_or("ov.mp4"), w, h, ov_steps(), false),
        "ws" => run_video_steps(a.get(2).map(|s| s.as_str()).unwrap_or("ws.mp4"), w, h, ws_steps(), false),
        "wm" => run_video_steps(a.get(2).map(|s| s.as_str()).unwrap_or("wm.mp4"), w, h, wm_steps(), false),
        "lock" => run_video_steps(a.get(2).map(|s| s.as_str()).unwrap_or("lock.mp4"), w, h, lock_steps(), false),
        "boot" => run_video_steps(a.get(2).map(|s| s.as_str()).unwrap_or("boot.mp4"), w, h, boot_steps(), true),
        "video" => run_video(a.get(2).map(|s| s.as_str()).unwrap_or("demo.mp4"), w, h),
        "window" => run_window(w, h),
        _ => eprintln!("usage: preview window [w h] | preview video <out.mp4> [w h] | preview mem [w h]"),
    }
}

#[cfg(feature = "window")]
fn run_window(w: i32, h: i32) {
    use minifb::{Key as MKey, KeyRepeat, MouseButton, MouseMode, Window, WindowOptions};
    let width = w as usize;
    let height = h as usize;
    let mut window = Window::new(
        "KashOS - Liquid Glass Desktop Preview (Esc: quit | Default PIN/Pass: kash)",
        width,
        height,
        WindowOptions {
            resize: false,
            scale: minifb::Scale::X1,
            ..WindowOptions::default()
        },
    ).expect("failed to create preview window");

    window.limit_update_rate(Some(std::time::Duration::from_micros(16600)));
    let mut d = Desktop::new(w, h, true);

    let mut last_instant = std::time::Instant::now();

    while window.is_open() && !window.is_key_down(MKey::Escape) {
        let now = std::time::Instant::now();
        let dt = now.duration_since(last_instant).as_secs_f32().clamp(0.001, 0.1);
        last_instant = now;

        let mouse_pos = window.get_mouse_pos(MouseMode::Pass).unwrap_or((0.0, 0.0));
        let left = window.get_mouse_down(MouseButton::Left);
        let right = window.get_mouse_down(MouseButton::Right);

        let wheel_delta = window.get_scroll_wheel().map(|(_x, y)| y).unwrap_or(0.0);
        let wheel = Pt::new(0.0, -wheel_delta * 24.0);

        let is_ctrl = window.is_key_down(MKey::LeftCtrl) || window.is_key_down(MKey::RightCtrl);
        let is_shift = window.is_key_down(MKey::LeftShift) || window.is_key_down(MKey::RightShift);
        let alt_down = window.is_key_down(MKey::LeftAlt) || window.is_key_down(MKey::RightAlt);

        let mut keys = Vec::new();
        for k in window.get_keys_pressed(KeyRepeat::Yes) {
                let (key, ch) = match k {
                    MKey::Enter => (Key::Enter, '\n'),
                    MKey::Backspace => (Key::Backspace, '\x08'),
                    MKey::Delete => (Key::Delete, '\x7f'),
                    MKey::Left => (Key::Left, '\0'),
                    MKey::Right => (Key::Right, '\0'),
                    MKey::Up => (Key::Up, '\0'),
                    MKey::Down => (Key::Down, '\0'),
                    MKey::Home => (Key::Home, '\0'),
                    MKey::End => (Key::End, '\0'),
                    MKey::Tab => (Key::Tab, '\t'),
                    MKey::Space => (Key::Space, ' '),
                    MKey::PageUp => (Key::PageUp, '\0'),
                    MKey::PageDown => (Key::PageDown, '\0'),
                    MKey::A => (Key::Char, if is_shift { 'A' } else { 'a' }),
                    MKey::B => (Key::Char, if is_shift { 'B' } else { 'b' }),
                    MKey::C => (Key::Char, if is_shift { 'C' } else { 'c' }),
                    MKey::D => (Key::Char, if is_shift { 'D' } else { 'd' }),
                    MKey::E => (Key::Char, if is_shift { 'E' } else { 'e' }),
                    MKey::F => (Key::Char, if is_shift { 'F' } else { 'f' }),
                    MKey::G => (Key::Char, if is_shift { 'G' } else { 'g' }),
                    MKey::H => (Key::Char, if is_shift { 'H' } else { 'h' }),
                    MKey::I => (Key::Char, if is_shift { 'I' } else { 'i' }),
                    MKey::J => (Key::Char, if is_shift { 'J' } else { 'j' }),
                    MKey::K => (Key::Char, if is_shift { 'K' } else { 'k' }),
                    MKey::L => (Key::Char, if is_shift { 'L' } else { 'l' }),
                    MKey::M => (Key::Char, if is_shift { 'M' } else { 'm' }),
                    MKey::N => (Key::Char, if is_shift { 'N' } else { 'n' }),
                    MKey::O => (Key::Char, if is_shift { 'O' } else { 'o' }),
                    MKey::P => (Key::Char, if is_shift { 'P' } else { 'p' }),
                    MKey::Q => (Key::Char, if is_shift { 'Q' } else { 'q' }),
                    MKey::R => (Key::Char, if is_shift { 'R' } else { 'r' }),
                    MKey::S => (Key::Char, if is_shift { 'S' } else { 's' }),
                    MKey::T => (Key::Char, if is_shift { 'T' } else { 't' }),
                    MKey::U => (Key::Char, if is_shift { 'U' } else { 'u' }),
                    MKey::V => (Key::Char, if is_shift { 'V' } else { 'v' }),
                    MKey::W => (Key::Char, if is_shift { 'W' } else { 'w' }),
                    MKey::X => (Key::Char, if is_shift { 'X' } else { 'x' }),
                    MKey::Y => (Key::Char, if is_shift { 'Y' } else { 'y' }),
                    MKey::Z => (Key::Char, if is_shift { 'Z' } else { 'z' }),
                    MKey::Key0 => (Key::Char, if is_shift { ')' } else { '0' }),
                    MKey::Key1 => (Key::Char, if is_shift { '!' } else { '1' }),
                    MKey::Key2 => (Key::Char, if is_shift { '@' } else { '2' }),
                    MKey::Key3 => (Key::Char, if is_shift { '#' } else { '3' }),
                    MKey::Key4 => (Key::Char, if is_shift { '$' } else { '4' }),
                    MKey::Key5 => (Key::Char, if is_shift { '%' } else { '5' }),
                    MKey::Key6 => (Key::Char, if is_shift { '^' } else { '6' }),
                    MKey::Key7 => (Key::Char, if is_shift { '&' } else { '7' }),
                    MKey::Key8 => (Key::Char, if is_shift { '*' } else { '8' }),
                    MKey::Key9 => (Key::Char, if is_shift { '(' } else { '9' }),
                    _ => continue,
                };
                keys.push(KeyEv {
                    key,
                    ch,
                    ctrl: is_ctrl,
                    shift: is_shift,
                    alt: alt_down,
                });
            }

        let input = Input {
            mouse: Pt::new(mouse_pos.0, mouse_pos.1),
            left,
            right,
            wheel,
            keys,
            dt,
            alt: Some(alt_down),
        };

        d.frame(&input);
        window.update_with_buffer(&d.screen.px, width, height).unwrap();
    }
}

#[cfg(not(feature = "window"))]
fn run_window(_w: i32, _h: i32) {
    eprintln!("Interactive window requires `--features window`");
}
