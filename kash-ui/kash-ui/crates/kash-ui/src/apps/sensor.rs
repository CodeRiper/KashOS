//! In-app sensor use: the bit every app shares when it wants the camera, microphone, location or motion sensors.
//! It asks the registry (so the permission prompt, the menu-bar indicator and the Sensor Kill Switches all apply),
//! shows what is running, and explains plainly when something is blocked. No real capture happens here — the kernel owns the devices.
use alloc::format;
use alloc::string::String;
use crate::color::*;
use crate::geom::*;
use crate::icons::*;
use crate::registry::*;
use crate::text::*;
use crate::ui::*;

pub struct SensorUse { pub perm: Option<Perm>, pub t: f32, notice: Option<(Perm, bool, f32)>, waiting: Option<Perm> }

impl SensorUse {
    pub fn new() -> SensorUse { SensorUse { perm: None, t: 0.0, notice: None, waiting: None } }
    pub fn active(&self) -> bool { self.perm.is_some() || self.notice.is_some() || self.waiting.is_some() }
    pub fn using(&self, p: Perm) -> bool { self.perm == Some(p) }

    /// The user pressed a sensor button. Starts the use, queues the permission prompt, or explains the refusal.
    pub fn start(&mut self, cx: &mut Ctx, app: AppKind, p: Perm) {
        if let Some(cur) = self.perm.take() { cx.sys.reg.end_use_kind(app, cur); }
        self.notice = None; self.waiting = None;
        if cx.sys.reg.killed(p) { self.notice = Some((p, true, 0.0)); return; }
        let now = cx.sys.unix_secs;
        match cx.sys.reg.request(app, p) {
            PS::Allow => { cx.sys.reg.begin_use_kind(app, p, now); self.perm = Some(p); self.t = 0.0; }
            PS::Ask => self.waiting = Some(p),   // the permission prompt is up; carry on when it is answered
            _ => self.notice = Some((p, false, 0.0)),
        }
    }
    pub fn stop(&mut self, cx: &mut Ctx, app: AppKind) { if let Some(cur) = self.perm.take() { cx.sys.reg.end_use_kind(app, cur); } }

    /// Per-frame housekeeping: the timer, and noticing that a kill switch (or a revoked permission) cut the sensor under us.
    pub fn tick(&mut self, cx: &mut Ctx, app: AppKind) {
        if let Some(p) = self.waiting {
            let st = match cx.sys.reg.find_kind(app) { Some(i) => cx.sys.reg.effective(i, p), None => PS::Allow };
            match st {
                PS::Allow => { self.waiting = None; let now = cx.sys.unix_secs; cx.sys.reg.begin_use_kind(app, p, now); self.perm = Some(p); self.t = 0.0; }
                PS::Ask => {}
                _ => { self.waiting = None; self.notice = Some((p, cx.sys.reg.killed(p), 0.0)); }
            }
        }
        if let Some(p) = self.perm {
            self.t += cx.io.dt;
            if !cx.sys.reg.using_kind(app, p) {
                let killed = cx.sys.reg.killed(p);
                self.perm = None; self.notice = Some((p, killed, 0.0));
            }
        }
        if let Some(n) = self.notice.as_mut() { n.2 += cx.io.dt; if n.2 > 9.0 { self.notice = None; } }
    }

    fn verb(p: Perm) -> &'static str { match p { Perm::Microphone => "Recording audio", Perm::Camera => "Camera on", Perm::Location => "Sharing approximate location", Perm::Sensors => "Reading motion sensors", _ => "In use" } }
    fn col(p: Perm) -> u32 { match p { Perm::Microphone => 0xFF9F0A, Perm::Camera => 0x30D158, Perm::Location => 0x0A84FF, _ => 0x64D2FF } }

    /// A 34 px strip drawn at `r` (only when something is running or was refused). Returns the height it took (0 when hidden).
    pub fn strip(&mut self, cx: &mut Ctx, app: AppKind, r: Rect) -> f32 {
        let th = *cx.th;
        let (lb, l2) = (th.label(), th.label2());
        if self.perm.is_some() || self.notice.is_some() { cx.cv.fill_rect(r, th.content_bg()); }
        if let Some(p) = self.perm {
            let bar = Rect::new(r.x + 12.0, r.y + 4.0, r.w - 24.0, 28.0);
            cx.cv.fill_rrect(bar, 14.0, th.pick(Color::rgba(0, 0, 0, 14), Color::rgba(255, 255, 255, 20)));
            let c = Color::hex(Self::col(p));
            let pulse = 0.5 + 0.5 * crate::mathf::sin(self.t * 5.0);
            cx.cv.fill_circle(bar.x + 16.0, bar.cy(), 7.0, c.fade(0.25 + 0.2 * pulse)); cx.cv.fill_circle(bar.x + 16.0, bar.cy(), 4.0, c);
            let s = self.t as u32;
            cx.text(bar.x + 32.0, bar.cy() + 4.5, &format!("{} · {}:{:02}", Self::verb(p), s / 60, s % 60), 12.0, Weight::Medium, lb);
            if cx.button("su_stop", Rect::new(bar.right() - 70.0, bar.y + 2.0, 64.0, 24.0), "Stop", false) { self.stop(cx, app); }
            return 34.0;
        }
        if let Some((p, killed, _)) = self.notice {
            let bar = Rect::new(r.x + 12.0, r.y + 4.0, r.w - 24.0, 28.0);
            cx.cv.fill_rrect(bar, 14.0, Color::hex(0xFF453A).fade(0.16));
            draw_icon(cx.cv, Icon::Shield, Rect::new(bar.x + 9.0, bar.cy() - 7.0, 14.0, 14.0), Color::hex(0xFF453A));
            let msg: String = if killed { format!("{} is blocked by a kill switch", p.name()) } else { format!("{} isn’t allowed to use {}", app.name(), p.name()) };
            let msg = cx.fonts.fit(&msg, 12.0, Weight::Medium, bar.w - 150.0);
            cx.text(bar.x + 30.0, bar.cy() + 4.5, &msg, 12.0, Weight::Medium, lb);
            let _ = l2;
            if cx.button("su_fix", Rect::new(bar.right() - 94.0, bar.y + 2.0, 88.0, 24.0), "Settings", false) {
                if killed { cx.cmds.push(Cmd::OpenSettingsPane(crate::security::P_SENSORS)); } else { let n = String::from(app.name()); cx.cmds.push(Cmd::OpenPermissions(if n == "Settings" { String::from("System Settings") } else { n })); }
                self.notice = None;
            }
            return 34.0;
        }
        0.0
    }
}
