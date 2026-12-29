//! The All Files gate dialog: the Dock's second pill asks for the account passphrase before the whole filesystem
//! (System, Vault, other users' folders) becomes browsable. State lives in `sys.access` (see `vfs::Access`);
//! this is only the dialog. In demo mode the passphrase is compared in the UI, exactly like the lock screen does;
//! with `access.kernel_verify` the UI hands the attempt to the kernel (`UiEvent::AllFilesAuth`) and waits for
//! `Desktop::all_files_result`.
use alloc::format;
use alloc::string::String;
use crate::anim::*;
use crate::color::*;
use crate::geom::*;
use crate::gfx::Paint;
use crate::icons::*;
use crate::mathf::*;
use crate::text::*;
use crate::theme::*;
use crate::ui::*;
use crate::vfs::AccessEvent;

pub struct AuthPrompt {
    open: bool,
    t: Spring,
    pass: String,
    shake: f32,
    shake_t: f32,
    err: Option<&'static str>,
    seen_fails: u32,
}

const BAD: u32 = 0xFF453A;

impl AuthPrompt {
    pub fn new() -> AuthPrompt { AuthPrompt { open: false, t: Spring::new(0.0, 0.34, 0.8), pass: String::new(), shake: 0.0, shake_t: 0.0, err: None, seen_fails: 0 } }
    pub fn show(&mut self) { self.open = true; self.pass.clear(); self.err = None; }
    pub fn close(&mut self) { self.open = false; self.pass.clear(); }
    pub fn is_open(&self) -> bool { self.open }
    pub fn visible(&self) -> bool { self.open || self.t.x.abs() > 0.01 }
    pub fn busy(&self) -> bool { !self.t.settled() || self.shake > 0.01 }

    fn submit(&mut self, cx: &mut Ctx) {
        let now = cx.sys.unix_secs;
        if cx.sys.access.pending { return; }
        if cx.sys.access.lockout_left(now) > 0 { return; }
        if self.pass.is_empty() { return; }
        let (login, real) = { let u = cx.sys.users.cur(); (u.login.clone(), u.pass.clone()) };
        if cx.sys.access.kernel_verify {
            cx.sys.access.events.push(AccessEvent::AuthRequest { login, passphrase: core::mem::take(&mut self.pass) });
            cx.sys.access.pending = true;
            self.err = None;
            return;
        }
        let duress = !cx.sys.duress_pass.is_empty() && self.pass == cx.sys.duress_pass;
        if duress { cx.sys.access.grant(now); cx.sys.access.events.push(AccessEvent::Duress); self.pass.clear(); return; }
        if !real.is_empty() && self.pass == real { cx.sys.access.grant(now); self.pass.clear(); return; }
        cx.sys.access.deny(now);
        self.pass.clear();
    }

    pub fn update_draw(&mut self, cx: &mut Ctx, screen: Rect) {
        let dt = cx.io.dt;
        self.t.set(if self.open { 1.0 } else { 0.0 }); self.t.update(dt);
        if self.shake > 0.0 { self.shake = (self.shake - dt * 1.8).max(0.0); self.shake_t += dt; }
        if !self.visible() { return; }
        let now = cx.sys.unix_secs;
        // the gate opened (locally or by the kernel's verdict): hand over to the All Files window
        if self.open && cx.sys.access.unlocked { self.close(); cx.cmds.push(Cmd::AllFiles); }
        // a wrong attempt (ours or the kernel's)
        if cx.sys.access.fails > self.seen_fails { self.err = Some("Incorrect passphrase"); self.shake = 1.0; self.shake_t = 0.0; }
        self.seen_fails = cx.sys.access.fails;
        if cx.sys.access.fails == 0 && !cx.sys.access.pending && self.err == Some("Incorrect passphrase") && self.pass.is_empty() && !self.open { self.err = None; }

        let (login_name, has_pass, guest) = {
            let u = cx.sys.users.cur();
            (u.name.clone(), cx.sys.access.kernel_verify || !u.pass.is_empty(), cx.sys.guest_session)
        };
        let blocked = guest || !has_pass;
        let left = cx.sys.access.lockout_left(now);
        let pending = cx.sys.access.pending;

        // keys (only while the dialog is up; the desktop routes the keyboard here)
        if self.open && cx.io.focused {
            let keys = cx.io.keys.clone();
            for k in keys {
                match k.key {
                    Key::Escape => { self.close(); }
                    Key::Enter if !blocked => { self.submit(cx); }
                    Key::Backspace => { self.pass.pop(); self.err = None; }
                    Key::Space if !blocked && !k.ctrl && !k.alt => { if self.pass.chars().count() < 64 { self.pass.push(' '); self.err = None; } }
                    Key::Char if !blocked && !k.ctrl && !k.alt => { if self.pass.chars().count() < 64 { self.pass.push(k.ch); self.err = None; } }
                    _ => {}
                }
            }
        }

        let th = *cx.th;
        let t = saturate(self.t.x);
        cx.cv.fill_rect(screen, Color::rgba(0, 0, 0, (t * 70.0) as u8));
        let s = 0.92 + 0.08 * self.t.x.min(1.04);
        let w = 390.0 * s; let h = 296.0 * s;
        let sx = sin(self.shake_t * 42.0) * self.shake * 11.0;
        let r = Rect::new(screen.cx() - w * 0.5 + sx, screen.cy() - h * 0.5 - 40.0 + (1.0 - t) * 12.0, w, h);
        cx.cv.shadow_rrect(r.offset(0.0, 14.0), 26.0, 34.0, th.shadow(0.34 * t), true);
        let mut st = th.glass(GlassKind::Popover, 26.0);
        st.tint.a = (st.tint.a as f32 * (0.6 + 0.4 * t)) as u8;
        cx.glass_style(r, &st);
        if r.contains(cx.io.mouse.x, cx.io.mouse.y) { *cx.over_widget = true; }
        // badge: a violet tile with a lock (turns green once open)
        let ir = Rect::new(r.cx() - 27.0, r.y + 20.0, 54.0, 54.0);
        cx.cv.shadow_rrect(ir.offset(0.0, 3.0), 13.0, 8.0, Color::rgba(40, 20, 90, (80.0 * t) as u8), false);
        cx.cv.fill_rrect(ir, 13.0, Paint::VGrad { y0: ir.y, y1: ir.bottom(), c0: Color::hex(0xC77DFF), c1: Color::hex(0x5E5CE6) });
        cx.cv.stroke_rrect(ir, 13.0, 1.0, Color::rgba(255, 255, 255, 110));
        draw_icon(cx.cv, Icon::Lock, Rect::new(ir.cx() - 14.0, ir.cy() - 14.0, 28.0, 28.0), Color::WHITE.fade(t));
        cx.text_in(Rect::new(r.x, r.y + 84.0, r.w, 22.0), "Unlock All Files", 16.0, Weight::Bold, th.label().fade(t), Align::Center);
        let sub = if guest { String::from("Guest sessions cannot browse the whole device.") }
            else if !has_pass { String::from("This account has no passphrase. Set one in Users & Groups first.") }
            else { format!("Enter the passphrase for {} to browse every file, including System and other users.", login_name) };
        let lines = cx.fonts.wrap(&sub, 12.0, Weight::Regular, r.w - 56.0);
        let mut y = r.y + 124.0;
        for l in lines.iter().take(3) { cx.text_in(Rect::new(r.x, y - 12.0, r.w, 16.0), l, 12.0, Weight::Regular, th.label2().fade(t), Align::Center); y += 15.0; }

        // passphrase field: dots, a focus ring and a short caret
        let fr = Rect::new(r.x + 28.0, r.y + 164.0, r.w - 56.0, 38.0);
        cx.cv.fill_rrect(fr, 11.0, th.control_fill().fade(t));
        cx.cv.stroke_rrect(fr, 11.0, if self.err.is_some() { 1.6 } else { 1.2 }, if self.err.is_some() { Color::hex(BAD).fade(t) } else { th.accent().fade(0.85 * t) });
        let n = self.pass.chars().count();
        if n == 0 && !blocked { cx.text(fr.x + 14.0, fr.cy() + 4.7, "Passphrase", 13.5, Weight::Regular, th.label3().fade(t)); }
        let maxdots = ((fr.w - 28.0) / 12.0) as usize;
        let shown = n.min(maxdots);
        for i in 0..shown { cx.cv.fill_circle(fr.x + 20.0 + i as f32 * 12.0, fr.cy(), 3.4, th.label().fade(t)); }
        if self.open && !blocked && !pending && ((cx.io.time * 1.8) as i32) % 2 == 0 { cx.sys.blink_req = true; cx.cv.fill_rect(Rect::new(fr.x + 16.0 + shown as f32 * 12.0, fr.cy() - 8.0, 1.5, 16.0), th.accent().fade(t)); }
        else if self.open && !blocked && !pending { cx.sys.blink_req = true; }

        // status line
        let (msg, col): (String, Color) = if pending { (String::from("Verifying with the kernel…"), th.label2()) }
            else if left > 0 { (format!("Too many attempts. Try again in {}s.", left), Color::hex(BAD)) }
            else if let Some(e) = self.err { (String::from(e), Color::hex(BAD)) }
            else { (String::new(), th.label2()) };
        if !msg.is_empty() { cx.text_in(Rect::new(r.x, fr.bottom() + 6.0, r.w, 18.0), &msg, 12.0, Weight::Medium, col.fade(t), Align::Center); }

        // buttons
        let by = r.bottom() - 54.0;
        let bw = (r.w - 56.0 - 12.0) * 0.5;
        if blocked && !guest {
            if cx.button("af_users", Rect::new(r.x + 28.0, by, r.w - 56.0 - bw - 12.0, 34.0), "Open Users & Groups", true) { cx.cmds.push(Cmd::OpenSettingsPane(17)); self.close(); }
            if cx.button("af_cancel", Rect::new(r.right() - 28.0 - bw, by, bw, 34.0), "Close", false) { self.close(); }
        } else {
            if cx.button("af_cancel", Rect::new(r.x + 28.0, by, bw, 34.0), "Cancel", false) { self.close(); }
            if cx.button("af_ok", Rect::new(r.right() - 28.0 - bw, by, bw, 34.0), "Unlock", true) && !blocked { self.submit(cx); }
        }
        cx.text_in(Rect::new(r.x, r.bottom() - 17.0, r.w, 14.0), "Locks again after a few minutes idle", 10.5, Weight::Regular, th.label3().fade(t), Align::Center);
    }
}
