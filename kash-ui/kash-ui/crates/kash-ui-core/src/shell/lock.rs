//! Boot sequence (firmware POST → logo) and the lock screen (passphrase, duress passphrase, lockout).
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use crate::anim::*;
use crate::color::*;
use crate::geom::*;
use crate::glass::*;
use crate::gfx::*;
use crate::icons::*;
use crate::mathf::*;
use crate::text::*;
use crate::theme::*;
use crate::ui::*;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Phase { Bios, Logo, Locked, Run }

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LockResult {
    Ok,
    Duress,
    Fail { attempts: u32, backoff_s: u32 },
}

/// Type-level proof that authentication was verified by the kernel / kashfs-pd.
///
/// Cannot be constructed without `KernelVerified::new_verified()`, which is reserved
/// for `ui_pd` after receiving a verified `UI_CMD_DESKTOP_START` response from `kashfs_pd`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KernelVerified(());

impl KernelVerified {
    #[inline]
    pub const fn new_verified() -> Self {
        Self(())
    }
}

/// Type-level guard preventing unauthorized or unverified transitions into `Phase::Run`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnlockProof {
    Kernel(KernelVerified),
    #[cfg(feature = "test-bypass")]
    TestBypass,
}

/// Events the host OS can poll with `Desktop::take_events()`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UiEvent {
    /// Regular passphrase accepted.
    Unlocked,
    /// Duress passphrase accepted: the UI unlocks normally; the host should mount the decoy volume / raise the silent alarm.
    DuressUnlock,
    /// Wrong passphrase (running count since last success).
    FailedAttempts(u32),
    Locked,
    /// Passphrase submitted on lock screen when kernel verification is active.
    UnlockAuth { login: String, passphrase: String },
    /// Failed unlock attempts reached the wipe threshold chosen in Settings → Device Unlock. The host should destroy the vault keys.
    WipeRequested,
    SleepRequested,
    RestartRequested,
    ShutdownRequested,
    /// Account changes made in Settings → Users & Groups or by the lock-screen picker (create, delete, passphrase, role, switch).
    User(crate::users::UserEvent),
    /// The lock screen's Guest tile was used: start a temporary session with no access to the owner's files, keys or apps.
    GuestSession,
    /// The sensor / radio kill switches changed (Settings → Sensor Kill Switches, quick settings, a shortcut). The kernel must cut or restore
    /// power to the camera, microphone, GPS, motion sensors and radios to match, and refuse their syscalls while killed.
    KillSwitches(crate::security::KillState),
    /// All Files (the Dock's second pill): the user typed a passphrase to unlock the whole filesystem view. Only sent when
    /// `Desktop::set_all_files_kernel_verify(true)`; answer with `Desktop::all_files_result(ok)`. The kernel — not the UI — decides.
    AllFilesAuth { login: String, passphrase: String },
    /// The All Files gate opened: expose the full namespace to this session.
    AllFilesUnlocked,
    /// The gate shut (button, idle timeout, screen lock): withdraw the full namespace again.
    AllFilesLocked,
    /// Wrong All Files passphrase (consecutive failures). The UI refuses further tries for a while after 5.
    AllFilesDenied(u32),
    /// User launched an isolated `.kapp` app PD (`badge` 10..=19).
    AppLaunchRequested { badge: usize },
    /// Window closed — supervisor must zeroize 2 MiB surface & `seL4_CNode_Revoke` child untyped.
    AppCloseRequested { badge: usize },
    /// Forward mouse/keyboard event ONLY to the focused app's `InputRing`.
    AppInput { badge: usize, slot_idx: usize, kind: u8, flags: u8, x: i32, y: i32, key_code: u16, ch: u32 },
    /// Trusted permission modal decision (`Allow` / `Deny`).
    AppPermDecision { badge: usize, perm_id: u8, allow: bool },
    /// Trusted cross-zone Share/Picker transfer decision.
    AppShareDecision { src_badge: usize, dst_badge: usize, slot: usize },
    /// Paste RAM clipboard strictly into focused app slot (`Ctrl+V`).
    AppPasteRequested { badge: usize, slot_idx: usize },
    /// Developer Mode toggled (`true` permits unsigned `.kapp`s with persistent top banner).
    SetDevMode(bool),
}

pub const BIOS_SECS: f32 = 3.9;
pub const LOGO_SECS: f32 = 3.2;

pub struct Lock {
    pub phase: Phase,
    pub t: f32,
    pub show: Spring,
    /// Fixed inline passphrase buffer (never heap-reallocated) wiped volatile on clear/submit/drop (H-10).
    pass_buf: [u8; 128],
    pass_len: usize,
    fail_t: f32,
    pub fails: u32,
    lockout: f32,
    bg: Option<Canvas>,
    bg_key: (usize, i32, i32),
    pub layer: Option<Canvas>,
    pub events: Vec<UiEvent>,
    pub idle: f32,
    pad: [u8; 10],
    pad_dirty: bool,
    pad_age: f32,
    wipe_note: bool,
    pub kernel_verify: bool,
    pub pending_auth: bool,
    /// account selected on the lock screen (0 = the signed-in one) and whether the Guest tile is selected
    pick: u32,
    guest_pick: bool,
    pub first_run_pending: bool,
    pub setup_login: String,
    pub setup_name: String,
    pub setup_keyfile: String,
    pub setup_focus: u8,
    pub setup_err: Option<&'static str>,
    pub notice: Option<(String, f32)>,
    pub show_pass: bool,
}

impl Drop for Lock {
    fn drop(&mut self) {
        self.clear_pass();
    }
}

impl Lock {
    pub fn new() -> Lock {
        Lock {
            phase: Phase::Run,
            t: 0.0,
            show: Spring::new(0.0, 0.16, 1.0),
            pass_buf: [0u8; 128],
            pass_len: 0,
            fail_t: -1.0,
            fails: 0,
            lockout: 0.0,
            bg: None,
            bg_key: (usize::MAX, 0, 0),
            layer: None,
            events: Vec::new(),
            idle: 0.0,
            pick: 0,
            guest_pick: false,
            pad: [1, 2, 3, 4, 5, 6, 7, 8, 9, 0],
            pad_dirty: true,
            pad_age: 0.0,
            wipe_note: false,
            kernel_verify: false,
            pending_auth: false,
            first_run_pending: false,
            setup_login: String::new(),
            setup_name: String::new(),
            setup_keyfile: String::new(),
            setup_focus: 1,
            setup_err: None,
            notice: None,
            show_pass: false,
        }
    }
    pub fn is_first_run(&self, users: &crate::users::Users) -> bool {
        self.first_run_pending || !users.has_admin()
    }
    #[inline]
    fn pass_str(&self) -> &str {
        core::str::from_utf8(&self.pass_buf[..self.pass_len]).unwrap_or("")
    }
    fn clear_pass(&mut self) {
        for slot in self.pass_buf.iter_mut() {
            // SAFETY: Valid mutable reference into owned fixed array; volatile write prevents dead-store elision.
            unsafe { core::ptr::write_volatile(slot, 0) };
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        self.pass_len = 0;
        self.show_pass = false;
    }
    fn push_pass_char(&mut self, ch: char) {
        let mut enc = [0u8; 4];
        let s = ch.encode_utf8(&mut enc).as_bytes();
        if self.pass_len + s.len() <= self.pass_buf.len() {
            self.pass_buf[self.pass_len..self.pass_len + s.len()].copy_from_slice(s);
            self.pass_len += s.len();
        }
        for slot in enc.iter_mut() {
            // SAFETY: Valid stack array; volatile wipe removes transient UTF-8 char bytes.
            unsafe { core::ptr::write_volatile(slot, 0) };
        }
    }
    fn pop_pass_char(&mut self) {
        if self.pass_len == 0 {
            return;
        }
        let mut idx = self.pass_len - 1;
        while idx > 0 && (self.pass_buf[idx] & 0xC0) == 0x80 {
            idx -= 1;
        }
        for slot in self.pass_buf[idx..self.pass_len].iter_mut() {
            // SAFETY: Valid owned slice; volatile wipe clears popped passphrase bytes.
            unsafe { core::ptr::write_volatile(slot, 0) };
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        self.pass_len = idx;
    }
    pub fn start_boot(&mut self, bios: bool) {
        self.phase = if bios { Phase::Bios } else { Phase::Logo };
        self.t = 0.0; self.show.snap(1.0); self.clear_pass(); self.fail_t = -1.0; self.pad_dirty = true; self.wipe_note = false;
    }
    pub fn lock_now(&mut self) {
        if self.phase != Phase::Run { return; }
        self.phase = Phase::Locked; self.t = 0.0; self.clear_pass(); self.fail_t = -1.0; self.pad_dirty = true; self.wipe_note = false; self.pick = 0; self.guest_pick = false;
        self.show.snap(0.0); self.show.set(1.0);
        self.events.push(UiEvent::Locked);
    }
    pub fn is_locked(&self) -> bool { self.phase != Phase::Run }
    pub fn is_backoff_active(&self) -> bool { self.lockout > 0.0 || self.fail_t >= 0.0 }
    pub fn tick_lockout_extra(&mut self, extra_dt: f32) {
        if extra_dt > 0.0 {
            if self.lockout > 0.0 {
                self.lockout = (self.lockout - extra_dt).max(0.0);
            }
            if self.fail_t >= 0.0 {
                self.fail_t += extra_dt;
                if self.fail_t > 0.55 {
                    self.fail_t = -1.0;
                }
            }
        }
    }
    pub fn reset_for_next_input(&mut self) {
        self.clear_pass();
        self.pending_auth = false;
        self.fail_t = -1.0;
    }
    /// Fully covering the desktop → the desktop itself need not be drawn.
    pub fn opaque(&self) -> bool { match self.phase { Phase::Bios | Phase::Logo => true, Phase::Locked => self.show.x > 0.995, Phase::Run => false } }
    pub fn visible(&self) -> bool { self.phase != Phase::Run || self.show.x > 0.003 }
    pub fn advance(&mut self, dt: f32) {
        self.t += dt;
        self.pad_age += dt;
        self.show.update(dt);
        if self.lockout > 0.0 { self.lockout = (self.lockout - dt).max(0.0); }
        if self.fail_t >= 0.0 { self.fail_t += dt; if self.fail_t > 0.35 { self.clear_pass(); } if self.fail_t > 1.6 { self.fail_t = -1.0; } }
        if let Some((_, ref mut left)) = self.notice {
            *left -= dt;
            if *left <= 0.0 {
                self.notice = None;
            }
        }
        match self.phase {
            Phase::Bios => if self.t >= BIOS_SECS { self.phase = Phase::Logo; self.t = 0.0; },
            Phase::Logo => if self.t >= LOGO_SECS { self.phase = Phase::Locked; self.t = 0.0; },
            _ => {}
        }
    }
    pub fn skip_bios(&mut self) { if self.phase == Phase::Bios { self.phase = Phase::Logo; self.t = 0.0; } }
    pub fn skip_logo(&mut self) { if self.phase == Phase::Logo && self.t > 0.4 { self.t = LOGO_SECS - 0.5; } }
    /// Snap lock animation directly to settled locked state (used on instant panic-lock).
    pub fn snap_settled(&mut self) {
        self.t = 1.0;
        self.pad_age = 1.0;
        self.show.snap(1.0);
    }

    /// Pre-blurred wallpaper used as the lock backdrop (downsampled 2x for 8x faster blur and low RAM).
    pub fn ensure_bg(&mut self, wp: &Canvas, scratch: &mut GlassScratch, key: usize) {
        if self.bg.is_some() && self.bg_key == (key, wp.w, wp.h) { return; }
        let (w, h) = (wp.w, wp.h);
        if w <= 2 || h <= 2 {
            // Low-RAM mode: wp is 1x1 sentinel; generate a lightweight 16x16 gradient backdrop
            let mut c = Canvas::new(64, 64);
            c.fill_rect(Rect::new(0.0, 0.0, 64.0, 64.0), Paint::VGrad {
                y0: 0.0,
                y1: 64.0,
                c0: Color::hex(0x0D1B36),
                c1: Color::hex(0x05070A),
            });
            self.bg = Some(c); self.bg_key = (key, w, h);
            return;
        }
        let (sw, sh) = ((w / 2).max(1), (h / 2).max(1));
        let mut small = Canvas::new(sw, sh);
        for y in 0..sh {
            let sy = (y * 2).min(h - 1) as usize * w as usize;
            let dy = y as usize * sw as usize;
            for x in 0..sw {
                small.px[dy + x as usize] = wp.px[sy + (x * 2).min(w - 1) as usize];
            }
        }
        let mut st = GlassStyle::new(0.0);
        st.blur = 15.0; st.bezel = 0.0; st.refraction = 0.0; st.spec = 0.0; st.saturation = 1.18; st.tint = Color::rgba(6, 8, 22, 88); st.dark = true;
        small.glass(Rect::new(0.0, 0.0, sw as f32, sh as f32), &st, scratch);
        let mut c = Canvas::new(w, h);
        c.blit_scaled(&small, Rect::new(0.0, 0.0, w as f32, h as f32), 0.0, 1.0);
        self.bg = Some(c); self.bg_key = (key, w, h);
    }
    pub fn take_bg(&mut self) -> Option<Canvas> { self.bg.take() }
    pub fn put_bg(&mut self, c: Option<Canvas>) { self.bg = c; }

    fn submit_first_run(&mut self, sys: &mut SysState) {
        if self.pass_len == 0 {
            self.setup_err = Some("Passphrase required to initialize administrator.");
            self.fail_t = 0.0;
            return;
        }
        let login = self.setup_login.trim().to_ascii_lowercase();
        let name = if self.setup_name.trim().is_empty() {
            login.clone()
        } else {
            self.setup_name.clone()
        };
        let mut pass_copy = String::with_capacity(self.pass_len);
        pass_copy.push_str(self.pass_str());
        let kf_opt = if self.setup_keyfile.trim().is_empty() {
            None
        } else {
            Some(self.setup_keyfile.as_bytes().to_vec())
        };
        let now = sys.unix_secs;
        match sys.users.create_first_admin(
            &login,
            &name,
            &pass_copy,
            kf_opt.as_deref(),
            now,
        ) {
            Ok(id) => {
                sys.fs.sync_users(&sys.users);
                self.first_run_pending = false;
                self.setup_err = None;
                self.setup_keyfile.clear();
                self.pick = id;
                self.fails = 0;
                self.fail_t = -1.0;
                self.clear_pass();
                if self.kernel_verify {
                    self.pending_auth = true;
                    self.events.push(UiEvent::UnlockAuth { login, passphrase: pass_copy });
                } else {
                    self.phase = Phase::Run;
                    self.show.set(0.0);
                    self.events.push(UiEvent::Unlocked);
                }
            }
            Err(msg) => {
                self.setup_err = Some(msg);
                self.fail_t = 0.0;
            }
        }
    }

    fn draw_first_run_setup(&mut self, cx: &mut Ctx, w: f32, h: f32, live: bool, ent: f32) {
        let cxm = w * 0.5;
        let card_w = (w - 40.0).min(420.0);
        let card_h = 310.0;
        let card = Rect::new(cxm - card_w * 0.5, (h - card_h) * 0.5 + (1.0 - ent) * 18.0, card_w, card_h);
        cx.glass(card, GlassKind::Popover, 20.0);
        cx.text_in(Rect::new(card.x + 20.0, card.y + 18.0, card.w - 40.0, 26.0), "First-Run Admin Setup", 19.0, Weight::Semibold, Color::WHITE, Align::Center);
        cx.text_in(Rect::new(card.x + 20.0, card.y + 44.0, card.w - 40.0, 18.0), "Create the primary administrator before entering desktop", 12.0, Weight::Regular, Color::rgba(255, 255, 255, 175), Align::Center);

        let fw = card.w - 48.0;
        let fx = card.x + 24.0;
        let r_login = Rect::new(fx, card.y + 78.0, fw, 36.0);
        let h0 = if live { cx.hit(id_of("fr_login"), r_login) } else { WidgetResp::none() };
        if h0.clicked { self.setup_focus = 0; }
        cx.glass(r_login, GlassKind::Control, 10.0);
        if self.setup_focus == 0 { cx.cv.stroke_rrect(r_login, 10.0, 1.5, Color::hex(0x62CBFF)); }
        let ltxt = if self.setup_login.is_empty() { "Admin login (e.g. alice)" } else { self.setup_login.as_str() };
        cx.text(r_login.x + 12.0, r_login.cy() + 5.0, ltxt, 13.5, Weight::Medium, if self.setup_login.is_empty() { Color::rgba(255, 255, 255, 120) } else { Color::WHITE });

        let r_pass = Rect::new(fx, card.y + 126.0, fw, 36.0);
        let h1 = if live { cx.hit(id_of("fr_pass"), r_pass) } else { WidgetResp::none() };
        if h1.clicked { self.setup_focus = 1; }
        cx.glass(r_pass, GlassKind::Control, 10.0);
        if self.setup_focus == 1 { cx.cv.stroke_rrect(r_pass, 10.0, 1.5, Color::hex(0x62CBFF)); }
        let n = self.pass_str().chars().count();
        if n == 0 {
            cx.text(r_pass.x + 12.0, r_pass.cy() + 5.0, "Admin passphrase (min 6 chars)", 13.5, Weight::Regular, Color::rgba(255, 255, 255, 120));
        } else {
            let sp = 11.0;
            for i in 0..n.min(26) {
                cx.cv.fill_circle(r_pass.x + 16.0 + i as f32 * sp, r_pass.cy(), 3.2, Color::WHITE);
            }
        }
        let sc = crate::users::strength(self.pass_str());
        let bar_bg = Rect::new(fx, card.y + 168.0, fw - 72.0, 5.0);
        cx.cv.fill_rrect(bar_bg, 2.5, Color::rgba(255, 255, 255, 40));
        if n > 0 {
            let frac = ((sc + 1) as f32 / 5.0).clamp(0.12, 1.0);
            cx.cv.fill_rrect(Rect::new(bar_bg.x, bar_bg.y, bar_bg.w * frac, 5.0), 2.5, Color::hex(crate::users::STRENGTH_COLOR[sc]));
        }
        cx.text_in(Rect::new(bar_bg.right() + 6.0, card.y + 162.0, 66.0, 16.0), crate::users::STRENGTH_LABEL[sc], 11.0, Weight::Medium, Color::hex(crate::users::STRENGTH_COLOR[sc]), Align::Right);

        let r_kf = Rect::new(fx, card.y + 188.0, fw, 36.0);
        let h2 = if live { cx.hit(id_of("fr_keyfile"), r_kf) } else { WidgetResp::none() };
        if h2.clicked { self.setup_focus = 2; }
        cx.glass(r_kf, GlassKind::Control, 10.0);
        if self.setup_focus == 2 { cx.cv.stroke_rrect(r_kf, 10.0, 1.5, Color::hex(0x62CBFF)); }
        let ktxt = if self.setup_keyfile.is_empty() { "Optional 2FA keyfile secret (blank = none)" } else { "Keyfile 2FA token set (masked)" };
        cx.text(r_kf.x + 12.0, r_kf.cy() + 5.0, ktxt, 12.5, Weight::Regular, Color::rgba(255, 255, 255, if self.setup_keyfile.is_empty() { 120 } else { 230 }));

        if let Some(err) = self.setup_err {
            cx.text_in(Rect::new(fx, card.y + 230.0, fw, 18.0), err, 11.5, Weight::Medium, Color::rgb(255, 130, 120), Align::Center);
        }

        let r_btn = Rect::new(cxm - 120.0, card.y + 254.0, 240.0, 36.0);
        let hb = if live { cx.hit(id_of("fr_submit"), r_btn) } else { WidgetResp::none() };
        cx.cv.fill_rrect(r_btn, 18.0, Color::hex(0x0A84FF).fade(if hb.hovered { 0.95 } else { 0.82 }));
        cx.text_in(r_btn, "Create Admin & Enter", 13.5, Weight::Semibold, Color::WHITE, Align::Center);
        if hb.clicked {
            self.submit_first_run(cx.sys);
        }

        if live && cx.io.focused {
            let keys: Vec<KeyEv> = cx.io.keys.clone();
            for k in keys {
                match k.key {
                    Key::Tab => {
                        self.setup_focus = (self.setup_focus + 1) % 3;
                    }
                    Key::Backspace => match self.setup_focus {
                        0 => { self.setup_login.pop(); }
                        1 => { self.pop_pass_char(); }
                        _ => { self.setup_keyfile.pop(); }
                    },
                    Key::Char | Key::Space if !k.ctrl => {
                        let ch = if k.key == Key::Space { ' ' } else { k.ch };
                        match self.setup_focus {
                            0 if self.setup_login.chars().count() < 24 && !ch.is_whitespace() => {
                                self.setup_login.push(ch.to_ascii_lowercase());
                            }
                            1 if self.pass_str().chars().count() < 64 => {
                                self.push_pass_char(ch);
                            }
                            2 if self.setup_keyfile.chars().count() < 64 => {
                                self.setup_keyfile.push(ch);
                            }
                            _ => {}
                        }
                    }
                    Key::Enter => self.submit_first_run(cx.sys),
                    _ => {}
                }
            }
        }
    }

    fn submit(&mut self, sys: &mut SysState) {
        if self.is_first_run(&sys.users) {
            self.submit_first_run(sys);
            return;
        }
        if self.lockout > 0.0 || self.fail_t >= 0.0 || self.pending_auth { return; }
        if self.pass_len == 0 {
            #[cfg(feature = "test-bypass")]
            {
                self.phase = Phase::Run;
                self.show.set(0.0);
                self.events.push(UiEvent::Unlocked);
                return;
            }
            // AUTH-NO-EMPTY-UNLOCK: Empty passphrases are strictly rejected immediately.
            self.fail_t = 0.0;
            return;
        }
        // Guest tile: temporary session (if enabled in settings)
        if self.guest_pick && sys.sec.cfg.guest {
            sys.guest_session = true; sys.duress_active = false; sys.users.rev += 1;
            self.events.push(UiEvent::GuestSession);
            self.fails = 0; self.clear_pass(); self.phase = Phase::Run; self.show.set(0.0);
            return;
        }
        if self.kernel_verify {
            let ti = sys.users.find(self.pick).unwrap_or(sys.users.cur);
            let login = sys.users.list[ti].name.clone();
            let mut passphrase = String::with_capacity(self.pass_len);
            passphrase.push_str(self.pass_str());
            self.clear_pass();
            self.pending_auth = true;
            self.events.push(UiEvent::UnlockAuth { login, passphrase });
            return;
        }
        let ti = sys.users.find(self.pick).unwrap_or(sys.users.cur);
        let target = sys.users.list[ti].pass.clone();
        let entered = self.pass_str();
        let duress = !sys.duress_pass.is_empty() && entered == sys.duress_pass;
        let pin_mode = sys.sec.cfg.unlock_pin;
        let real = if pin_mode { sys.sec.pin_ok(entered) } else { !target.is_empty() && entered == target };
        if real || duress {
            sys.duress_active = duress && !real;
            self.events.push(if sys.duress_active { UiEvent::DuressUnlock } else { UiEvent::Unlocked });
            if sys.guest_session { sys.users.rev += 1; }
            sys.guest_session = false;
            let (id, now) = (sys.users.list[ti].id, sys.unix_secs);
            sys.users.switch_to(id, now);
            self.fails = 0; self.clear_pass(); self.phase = Phase::Run; self.show.set(0.0);
        } else {
            self.fails += 1; self.fail_t = 0.0; self.pad_dirty = true;
            self.events.push(UiEvent::FailedAttempts(self.fails));
            let th = crate::security::WIPE_AFTER[sys.sec.cfg.wipe_after.min(3)].1;
            if th > 0 && self.fails >= th { self.events.push(UiEvent::WipeRequested); self.wipe_note = true; let t = sys.unix_secs; sys.sec.log(t, 2, alloc::format!("{} failed unlock attempts — wipe requested", self.fails)); }
            if self.fails >= 5 { self.lockout = 10.0 * (1u32 << (self.fails - 5).min(4)) as f32; }
        }
    }

    pub fn handle_result(&mut self, res: LockResult, sys: &mut SysState) {
        self.pending_auth = false;
        match res {
            LockResult::Ok => {
                sys.duress_active = false;
                if sys.guest_session { sys.users.rev += 1; }
                sys.guest_session = false;
                let ti = sys.users.find(self.pick).unwrap_or(sys.users.cur);
                let (id, now) = (sys.users.list[ti].id, sys.unix_secs);
                sys.users.switch_to(id, now);
                self.fails = 0;
                self.clear_pass();
                self.phase = Phase::Run;
                self.show.set(0.0);
                self.events.push(UiEvent::Unlocked);
            }
            LockResult::Duress => {
                sys.duress_active = true;
                let ti = sys.users.find(self.pick).unwrap_or(sys.users.cur);
                let (id, now) = (sys.users.list[ti].id, sys.unix_secs);
                sys.users.switch_to(id, now);
                self.fails = 0;
                self.clear_pass();
                self.phase = Phase::Run;
                self.show.set(0.0);
                self.events.push(UiEvent::DuressUnlock);
            }
            LockResult::Fail { attempts, backoff_s } => {
                self.fails = attempts;
                self.fail_t = 0.0;
                self.pad_dirty = true;
                self.clear_pass();
                self.events.push(UiEvent::FailedAttempts(self.fails));
                if backoff_s > 0 {
                    self.lockout = backoff_s as f32;
                } else if self.fails >= 5 {
                    self.lockout = 10.0 * (1u32 << (self.fails - 5).min(4)) as f32;
                }
            }
        }
    }

    /// Draw (and, when `live`, drive) the lock screen into `cx.cv` (a full-screen layer).
    pub fn update_draw(&mut self, cx: &mut Ctx, bg: &Canvas, live: bool) {
        let area = cx.bounds;
        let (w, h) = (area.w, area.h);
        if cx.cv.px.len() == bg.px.len() { cx.cv.px.copy_from_slice(&bg.px); } else { cx.cv.blit_scaled(bg, area, 0.0, 1.0); }
        let ent = ease_out_cubic(saturate(self.t / 0.7));
        let white = Color::WHITE;
        let dim = Color::rgba(255, 255, 255, 170);

        // ── brand header (top-left) & status icons (top-right) ──
        draw_kash_mark(cx.cv, Rect::new(16.0, 12.0, 20.0, 20.0), Color::rgba(238, 244, 247, 220), Some(Color::hex(0x96bad4)));
        cx.text(42.0, 26.5, "KashOS", 13.0, Weight::Semibold, Color::rgba(238, 244, 247, 195));
        let wifi = cx.sys.wifi;
        if wifi { draw_icon(cx.cv, Icon::Wifi, Rect::new(w - 76.0, 17.0, 18.0, 18.0), Color::rgba(255, 255, 255, 215)); }
        draw_icon(cx.cv, Icon::Battery, Rect::new(w - 44.0, 17.0, 20.0, 18.0), Color::rgba(255, 255, 255, 215));

        let compact = h < 520.0;
        if self.is_first_run(&cx.sys.users) {
            self.draw_first_run_setup(cx, w, h, live, ent);
            return;
        }
        // ── date & clock ──
        if cx.sys.lock_clock {
            let cy_top = if compact { (h * 0.06).clamp(22.0, 42.0) } else { (h * 0.08).clamp(36.0, 88.0) };
            let clock_sz = (h * 0.115).clamp(44.0, 104.0);
            let date_gap = if compact { 24.0 } else { 32.0 };
            let date_sz = if compact { 15.0 } else { 20.0 };
            if cx.sys.unix_secs <= 0 {
                let off = (1.0 - ent) * -18.0;
                cx.text_in(Rect::new(0.0, cy_top + off, w, 24.0), "KashOS Secure Enclave", if compact { 14.5 } else { 18.0 }, Weight::Semibold, Color::rgba(215, 228, 242, (200.0 * ent) as u8), Align::Center);
                cx.text_in(Rect::new(0.0, cy_top + date_gap + off, w, clock_sz + 12.0), "--:--", clock_sz, Weight::Bold, Color::rgba(255, 255, 255, (235.0 * ent) as u8), Align::Center);
            } else {
                const WD: [&str; 7] = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];
                const MO: [&str; 12] = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];
                let (_, m, d, wd, hh, mi) = cx.sys.clock.local_civil_at(cx.sys.unix_secs);
                let date = format!("{}, {} {}", WD[wd as usize], d, MO[(m - 1) as usize]);
                let time = if crate::shell::menubar::clock24() { format!("{:02}:{:02}", hh, mi) } else { format!("{}:{:02}", if hh % 12 == 0 { 12 } else { hh % 12 }, mi) };
                let off = (1.0 - ent) * -18.0;
                cx.text_in(Rect::new(0.0, cy_top + off, w, 24.0), &date, date_sz, Weight::Semibold, Color::rgba(255, 255, 255, (205.0 * ent) as u8), Align::Center);
                cx.text_in(Rect::new(0.0, cy_top + date_gap + off, w, clock_sz + 12.0), &time, clock_sz, Weight::Bold, Color::rgba(255, 255, 255, (240.0 * ent) as u8), Align::Center);
            }
        }

        // ── avatar, name, field ──
        let pin_mode = cx.sys.sec.cfg.unlock_pin;
        if pin_mode && self.pad_dirty {
            let seed = (cx.sys.unix_secs as u32).wrapping_mul(2_654_435_761) ^ ((cx.io.time * 1000.0) as u32) ^ self.fails.wrapping_mul(0x9E37);
            self.pad = crate::security::keypad_layout(seed, cx.sys.sec.cfg.pin_scramble);
            self.pad_dirty = false; self.pad_age = 0.0;
        }
        let cxm = w * 0.5;
        let av_r = if compact { 26.0 } else { 38.0 };
        let ay = h * if compact { if pin_mode { 0.30 } else { 0.35 } } else if pin_mode { 0.355 } else { 0.45 } + (1.0 - ent) * 20.0;
        let show_user = cx.sys.lock_user;
        // which account is on screen: the signed-in one unless the picker says otherwise
        if self.pick == 0 || cx.sys.users.find(self.pick).is_none() || !cx.sys.users.list[cx.sys.users.find(self.pick).unwrap()].enabled { self.pick = cx.sys.users.cur().id; }
        let guest_on = self.guest_pick && cx.sys.sec.cfg.guest;
        if !cx.sys.sec.cfg.guest { self.guest_pick = false; }
        let shown = cx.sys.users.list[cx.sys.users.find(self.pick).unwrap_or(0)].clone();
        if show_user {
            cx.cv.shadow_rrect(Rect::new(cxm - av_r, ay - av_r, av_r * 2.0, av_r * 2.0).offset(0.0, 5.0), av_r, 14.0, Color::rgba(0, 0, 0, 90), false);
            if guest_on {
                cx.cv.fill_circle(cxm, ay, av_r, Paint::Linear { p0: Pt::new(cxm - av_r, ay - av_r), p1: Pt::new(cxm + av_r, ay + av_r), c0: Color::hex(0x8E8E93), c1: Color::hex(0x48484A) });
                draw_icon(cx.cv, Icon::User, Rect::new(cxm - av_r * 0.58, ay - av_r * 0.58, av_r * 1.16, av_r * 1.16), Color::WHITE);
            } else { crate::users::avatar(cx, Pt::new(cxm, ay), av_r, &shown, 1.0); }
            cx.text_in(Rect::new(cxm - 150.0, ay + av_r + if compact { 6.0 } else { 10.0 }, 300.0, 22.0), if guest_on { "Guest" } else { shown.name.as_str() }, if compact { 14.5 } else { 17.0 }, Weight::Semibold, white, Align::Center);
        }
        let fy = ay + if show_user { if compact { 58.0 } else { 86.0 } } else { 0.0 };
        let failing = self.fail_t >= 0.0;
        let shake = if failing { sin(self.fail_t * 46.0) * exp(-self.fail_t * 7.0) * 16.0 } else { 0.0 };
        // status line text (shared by both unlock modes)
        let secret = if pin_mode { "PIN" } else { "passphrase" };
        let (msg, col) = if self.pending_auth { (String::from("Verifying passphrase with KashFS..."), Color::rgb(250, 204, 21)) }
            else if self.wipe_note { (String::from("Wipe threshold reached — the host has been told to erase the keys"), Color::rgb(255, 120, 110)) }
            else if self.lockout > 0.0 { (format!("Too many attempts — try again in {} s", ceil(self.lockout) as i32), Color::rgb(255, 140, 130)) }
            else if failing { (format!("Incorrect {}", secret), Color::rgb(255, 140, 130)) }
            else if guest_on { (String::from("Guest session — nothing is kept when you sign out"), Color::rgba(255, 255, 255, 120)) }
            else if self.fails > 0 && !shown.hint.is_empty() && !pin_mode { (format!("Hint: {}", shown.hint), dim) }
            else if pin_mode { (String::from("Enter your PIN to unlock"), Color::rgba(255, 255, 255, 120)) }
            else { (String::from("Enter your passphrase to unlock"), Color::rgba(255, 255, 255, 120)) };
        if pin_mode {
            self.draw_pin(cx, cxm, fy, shake, live, ent, &msg, col);
        } else {
            let (fw, fh) = if compact { (220.0, 32.0) } else { (256.0, 40.0) };
            let fr = Rect::new(cxm - fw * 0.5 + shake, fy, fw, fh);
            // field (clickable so clicking shows active focus highlight & feedback)
            let fhv = if live { cx.hit(id_of("lock_pass_field"), fr) } else { WidgetResp::none() };
            cx.glass(fr, GlassKind::Control, fh * 0.5);
            if fhv.hovered { *cx.cursor = CursorShape::IBeam; }
            if fhv.clicked {
                self.notice = Some((String::from("Passphrase field active — type your passphrase and press Enter"), 3.0));
            }
            if failing { let a = (0.6 * (1.0 - saturate(self.fail_t / 1.4)) * 255.0) as u8; cx.cv.stroke_rrect(fr, fh * 0.5, 1.6, Color::rgba(255, 90, 80, a)); }
            else if fhv.hovered || fhv.pressed { cx.cv.stroke_rrect(fr, fh * 0.5, 1.2, Color::rgba(255, 255, 255, 110)); }
            let n = self.pass_str().chars().count();
            let sub_btn = Rect::new(fr.right() - 34.0, fr.cy() - 14.0, 28.0, 28.0);
            let eye_btn = if n > 0 {
                Rect::new(sub_btn.x - 30.0, fr.cy() - 14.0, 28.0, 28.0)
            } else {
                Rect::new(fr.right() - 34.0, fr.cy() - 14.0, 28.0, 28.0)
            };
            if n == 0 {
                let msg = if guest_on { "Press Return to unlock Guest session" } else if pin_mode { "Enter PIN" } else { "Enter Passphrase" };
                cx.text_in(fr, msg, 14.0, Weight::Regular, Color::rgba(255, 255, 255, 140), Align::Center);
            } else if self.show_pass {
                let clip_r = Rect::new(fr.x + 14.0, fr.y, (eye_btn.x - fr.x - 18.0).max(40.0), fr.h);
                cx.cv.push_clip(clip_r);
                cx.text_in(clip_r, self.pass_str(), 14.0, Weight::Medium, white, Align::Center);
                cx.cv.pop_clip();
            } else {
                let sp = 12.0; let tot = (n as f32 - 1.0) * sp;
                for i in 0..n { cx.cv.fill_circle(fr.cx() - tot * 0.5 + i as f32 * sp, fr.cy(), 3.4, white); }
            }
            if live {
                let ehv = cx.hit(id_of("lock_eye"), eye_btn);
                let et = cx.anim(id2(id_of("lock_eye"), 1), if ehv.hovered { 1.0 } else { 0.0 });
                if et > 0.01 || self.show_pass {
                    cx.cv.fill_circle(eye_btn.cx(), eye_btn.cy(), 11.5, Color::rgba(255, 255, 255, (28.0 + 38.0 * et) as u8));
                }
                draw_icon(cx.cv, if self.show_pass { Icon::EyeOff } else { Icon::Eye }, Rect::new(eye_btn.cx() - 8.0, eye_btn.cy() - 8.0, 16.0, 16.0), Color::rgba(255, 255, 255, if ehv.hovered || self.show_pass { 240 } else { 155 }));
                if ehv.clicked {
                    self.show_pass = !self.show_pass;
                }
            }
            if n > 0 && live {
                let hv = cx.hit(id_of("lock_go"), sub_btn);
                let t = cx.anim(id2(id_of("lock_go"), 1), if hv.hovered { 1.0 } else { 0.0 });
                cx.cv.fill_circle(sub_btn.cx(), sub_btn.cy(), 12.5, Color::rgba(255, 255, 255, (60.0 + 60.0 * t) as u8));
                draw_icon(cx.cv, Icon::ChevR, Rect::new(sub_btn.cx() - 7.0, sub_btn.cy() - 7.0, 14.0, 14.0), white);
                if hv.clicked { self.submit(cx.sys); }
            } else if n > 0 {
                cx.cv.fill_circle(sub_btn.cx(), sub_btn.cy(), 12.5, Color::rgba(255, 255, 255, 60));
                draw_icon(cx.cv, Icon::ChevR, Rect::new(sub_btn.cx() - 7.0, sub_btn.cy() - 7.0, 14.0, 14.0), white);
            }
            cx.text_in(Rect::new(cxm - 220.0, fr.bottom() + 8.0, 440.0, 20.0), &msg, 12.5, Weight::Regular, col, Align::Center);
        }

        // ── user picker (bottom-left): shown when more than one account can sign in, or the Guest session is on ──
        {
            let ids = cx.sys.users.enabled();
            let guest = cx.sys.sec.cfg.guest;
            if ids.len() + guest as usize > 1 && show_user {
                let n = ids.len() + guest as usize;
                let (rw, rh) = (190.0, 48.0);
                let x0 = 26.0; let y0 = h - 24.0 - n as f32 * rh;
                for k in 0..n {
                    let r = Rect::new(x0, y0 + k as f32 * rh, rw, rh - 4.0);
                    let is_guest = k >= ids.len();
                    let sel = if is_guest { guest_on } else { !guest_on && cx.sys.users.list[ids[k]].id == self.pick };
                    let hv = if live && self.phase == Phase::Locked { cx.hit(id_of("lock_pick") ^ (k as u32 * 0x9E37), r) } else { WidgetResp::none() };
                    let t = cx.anim(id2(id_of("lock_pick"), k as u32), if sel { 1.0 } else if hv.hovered { 0.5 } else { 0.0 });
                    if t > 0.01 { cx.cv.fill_rrect(r, 12.0, Color::rgba(255, 255, 255, (56.0 * t) as u8)); }
                    if is_guest {
                        cx.cv.fill_circle(r.x + 22.0, r.cy(), 16.0, Color::rgba(142, 142, 147, 230));
                        draw_icon(cx.cv, Icon::User, Rect::new(r.x + 11.0, r.cy() - 11.0, 22.0, 22.0), Color::WHITE);
                        cx.text(r.x + 46.0, r.cy() + 4.6, "Guest", 13.0, Weight::Medium, white);
                    } else {
                        let u = cx.sys.users.list[ids[k]].clone();
                        crate::users::avatar(cx, Pt::new(r.x + 22.0, r.cy()), 16.0, &u, 1.0);
                        let nm = cx.fonts.fit(&u.name, 13.0, Weight::Medium, rw - 56.0);
                        cx.text(r.x + 46.0, r.cy() + 4.6, &nm, 13.0, Weight::Medium, white);
                    }
                    if hv.clicked { if is_guest { self.guest_pick = true; } else { self.guest_pick = false; self.pick = cx.sys.users.list[ids[k]].id; } self.clear_pass(); self.fail_t = -1.0; }
                }
            }
        }

        // ── auto-reboot warning (last 10 minutes of the countdown) ──
        if let Some(left) = cx.sys.sec.auto_reboot_left() {
            if left < 600.0 && self.phase == Phase::Locked {
                let txt = format!("Restarting in {}:{:02}", (left as u32) / 60, (left as u32) % 60);
                let tw = cx.measure(&txt, 11.5, Weight::Medium) + 36.0;
                let r = Rect::new(cxm - tw * 0.5, 14.0, tw, 26.0);
                cx.cv.fill_rrect(r, 13.0, Color::rgba(255, 159, 10, 70));
                draw_icon(cx.cv, Icon::Reboot, Rect::new(r.x + 9.0, r.cy() - 6.5, 13.0, 13.0), Color::rgb(255, 214, 140));
                cx.text(r.x + 27.0, r.cy() + 4.2, &txt, 11.5, Weight::Medium, Color::rgb(255, 224, 170));
            }
        }

        // ── gateway chip (backed strictly by measured backend NetState) ──
        let btn_cy = h - if compact { 48.0 } else { (h * 0.125).clamp(84.0, 108.0) };
        if cx.sys.lock_gateway {
            let gw = match cx.sys.backend.with(|b| b.net()) {
                Ok(n) if n.link_up && n.ip.is_some() => "Network on · Gateway active",
                Ok(n) if n.link_up => "Network on · No peer configured",
                Ok(_) => "Network off",
                Err(_) if cx.sys.wifi || cx.sys.anon_gateway => "Network on · No peer configured",
                Err(_) => "Network off",
            };
            let tw = cx.measure(gw, 11.5, Weight::Medium) + 34.0;
            let r = Rect::new(cxm - tw * 0.5, btn_cy - if compact { 44.0 } else { 56.0 }, tw, 24.0);
            let ghv = if live { cx.hit(id_of("lock_gw_chip"), r) } else { WidgetResp::none() };
            cx.cv.fill_rrect(r, 12.0, Color::rgba(255, 255, 255, if ghv.hovered { 56 } else { 34 }));
            draw_icon(cx.cv, Icon::Shield, Rect::new(r.x + 8.0, r.cy() - 6.5, 13.0, 13.0), Color::rgba(255, 255, 255, 220));
            cx.text(r.x + 26.0, r.cy() + 4.2, gw, 11.5, Weight::Medium, Color::rgba(255, 255, 255, 215));
            if ghv.clicked {
                self.notice = Some((format!("{} — sign in to adjust Settings → Network", gw), 3.5));
            }
        }
        if let Some((ref nmsg, _)) = self.notice {
            cx.text_in(Rect::new(cxm - 260.0, btn_cy - if compact { 70.0 } else { 86.0 }, 520.0, 20.0), nmsg, 11.5, Weight::Medium, Color::rgb(255, 224, 150), Align::Center);
        }
        // ── power buttons ──
        if cx.sys.lock_buttons {
            let items = [("Sleep", Icon::Moon), ("Restart", Icon::Bolt), ("Shut Down", Icon::Power)];
            let br = if compact { 16.0 } else { 21.0 };
            let bsp = if compact { 82.0 } else { 100.0 };
            for (i, (lb, ic)) in items.iter().enumerate() {
                let c = Pt::new(cxm + (i as f32 - 1.0) * bsp, btn_cy);
                // Cover both circular button and text label so clicks on the label always register.
                let hit_r = Rect::new(c.x - 42.0, c.y - br - 2.0, 84.0, br * 2.0 + 24.0);
                let hv = if live { cx.hit(id_of(lb) ^ 0x10C4, hit_r) } else { WidgetResp::none() };
                let t = cx.anim(id2(id_of(lb), 0x10C5), if hv.hovered { 1.0 } else { 0.0 });
                cx.cv.fill_circle(c.x, c.y, br + t * 1.5, Color::rgba(255, 255, 255, (36.0 + 40.0 * t) as u8));
                let isz = if compact { 15.0 } else { 19.0 };
                draw_icon(cx.cv, *ic, Rect::new(c.x - isz * 0.5, c.y - isz * 0.5, isz, isz), white);
                cx.text_in(Rect::new(c.x - 48.0, c.y + br + 4.0, 96.0, 15.0), lb, if compact { 10.5 } else { 11.5 }, Weight::Regular, Color::rgba(255, 255, 255, if hv.hovered { 255 } else { 195 }), Align::Center);
                if hv.clicked {
                    match i {
                        0 => {
                            self.notice = Some((String::from("Sleep is unsupported (no ACPI S3 power driver)"), 3.5));
                            self.events.push(UiEvent::SleepRequested);
                        }
                        1 => {
                            self.notice = Some((String::from("Restarting KashOS…"), 3.0));
                            self.events.push(UiEvent::RestartRequested);
                            cx.cmds.push(Cmd::Restart);
                        }
                        _ => {
                            self.notice = Some((String::from("Shutting down KashOS…"), 3.0));
                            self.events.push(UiEvent::ShutdownRequested);
                            cx.cmds.push(Cmd::Shutdown);
                        }
                    }
                }
            }
        }

        // ── keyboard ──
        if live && cx.io.focused {
            let keys: Vec<KeyEv> = cx.io.keys.clone();
            let plen = cx.sys.sec.pin.chars().count();
            for k in keys {
                match k.key {
                    Key::Char | Key::Space if !k.ctrl && self.fail_t < 0.0 && self.lockout <= 0.0 => {
                        if pin_mode {
                            if k.key == Key::Char && k.ch.is_ascii_digit() && self.pass_str().chars().count() < 12 { self.push_pass_char(k.ch); if plen > 0 && self.pass_str().chars().count() == plen { self.submit(cx.sys); } }
                        } else if self.pass_str().chars().count() < 64 { self.push_pass_char(if k.key == Key::Space { ' ' } else { k.ch }); }
                    }
                    Key::Backspace => { if self.fail_t < 0.0 { self.pop_pass_char(); } }
                    Key::Escape => { if self.fail_t < 0.0 { self.clear_pass(); } }
                    Key::Enter => self.submit(cx.sys),
                    _ => {}
                }
            }
        }
    }

    /// PIN mode: outlined digit slots that fill with a bounce, a (optionally scrambled) 3×4 keypad, status text.
    fn draw_pin(&mut self, cx: &mut Ctx, cxm: f32, fy: f32, shake: f32, live: bool, ent: f32, msg: &str, col: Color) {
        let white = Color::WHITE;
        let plen = cx.sys.sec.pin.chars().count().clamp(4, 12);
        let n = self.pass_str().chars().count();
        let failing = self.fail_t >= 0.0;
        let red = Color::rgb(255, 110, 100);
        // slots
        let sp = 22.0; let tot = (plen as f32 - 1.0) * sp;
        for i in 0..12usize {
            let s = cx.anim_p(id2(id_of("pin_dot"), i as u32), if i < n { 1.0 } else { 0.0 }, Preset::Bouncy);
            if i >= plen { continue; }
            let x = cxm - tot * 0.5 + i as f32 * sp + shake; let y = fy + 4.0;
            cx.cv.ring(x, y, 6.0, 1.5, if failing { red.fade(0.8) } else { Color::rgba(255, 255, 255, 150) });
            if s > 0.02 { cx.cv.fill_circle(x, y, 6.0 * s.min(1.25), if failing { red } else { white }); }
        }
        cx.text_in(Rect::new(cxm - 230.0, fy + 18.0, 460.0, 20.0), msg, 12.5, Weight::Regular, col, Align::Center);
        // keypad
        let d = 44.0; let gap = 9.0; let pitch = d + gap;
        let x0 = cxm - (3.0 * d + 2.0 * gap) * 0.5; let y0 = fy + 46.0;
        for pos in 0..12usize {
            let (row, colm) = (pos / 3, pos % 3);
            let centre = Pt::new(x0 + colm as f32 * pitch + d * 0.5 + shake, y0 + row as f32 * pitch + d * 0.5);
            let appear = ease_out_cubic((self.pad_age - pos as f32 * 0.022) / 0.30) * ent;
            let digit: Option<u8> = match pos { 0..=8 => Some(self.pad[pos]), 10 => Some(self.pad[9]), _ => None };
            let is_back = pos == 11;
            if digit.is_none() && !(is_back && n > 0) { continue; }
            let r = Rect::new(centre.x - d * 0.5, centre.y - d * 0.5, d, d);
            let id = id_of(&format!("padk{}", pos));
            let hv = if live && appear > 0.8 && self.fail_t < 0.0 && self.lockout <= 0.0 { cx.hit(id, r) } else { WidgetResp::none() };
            let t = cx.anim(id2(id, 1), if hv.hovered { 1.0 } else { 0.0 });
            let pr = cx.anim(id2(id, 2), if hv.pressed { 1.0 } else { 0.0 });
            let sc = (0.86 + 0.14 * appear) * (1.0 - 0.06 * pr);
            let rr = d * 0.5 * sc;
            let a = (if digit.is_some() { 36.0 + 36.0 * t + 70.0 * pr } else { 0.0 }) * appear;
            if digit.is_some() { cx.cv.fill_circle(centre.x, centre.y, rr + t * 1.0, Color::rgba(255, 255, 255, a as u8)); }
            match digit {
                Some(dg) => cx.text_in(Rect::new(centre.x - 24.0, centre.y - 14.0, 48.0, 28.0), &format!("{}", dg), 22.0, Weight::Medium, Color::rgba(255, 255, 255, (240.0 * appear) as u8), Align::Center),
                None => { draw_icon(cx.cv, Icon::Back, Rect::new(centre.x - 10.0, centre.y - 10.0, 20.0, 20.0), Color::rgba(255, 255, 255, (200.0 + 40.0 * t) as u8)); }
            }
            if hv.clicked {
                if let Some(dg) = digit {
                    if n < 12 {
                        self.push_pass_char((b'0' + dg) as char);
                        let plen_real = cx.sys.sec.pin.chars().count();
                        if plen_real > 0 && self.pass_str().chars().count() == plen_real { self.submit(cx.sys); }
                    }
                } else { self.pop_pass_char(); }
            }
        }
    }

    pub fn animating(&self) -> bool {
        match self.phase {
            Phase::Bios | Phase::Logo => true,
            Phase::Locked => !self.show.settled() || self.t < 0.78 || self.fail_t >= 0.0 || self.lockout > 0.0 || self.pad_age < 0.6 || self.notice.is_some(),
            Phase::Run => self.show.x > 0.003,
        }
    }
}

// ───────────────────────── boot screens ─────────────────────────

const POST: [(f32, &str, &str); 11] = [
    (0.35, "CPU    x86-64 · 4 cores · NX · SMEP · SMAP", "OK"),
    (0.55, "Memory", "MEM"),
    (1.55, "Measured boot (TPM 2.0)", "OK"),
    (1.75, "IOMMU / DMA protection", "enabled"),
    (1.95, "seL4 17.0.0 Microkernel", "loaded"),
    (2.15, "Capability core self-test", "7 / 7 passed"),
    (2.35, "kvault · AEAD sealed storage", "ready"),
    (2.55, "Network Gateway", "armed · direct tunnel"),
    (2.75, "Packet filter", "default-deny"),
    (2.8, "Drivers", "8 found · 1 unsigned blocked"),
    (3.0, "Starting kash-ui compositor", "OK"),
];

/// Firmware POST screen.
pub fn draw_bios(cv: &mut Canvas, fonts: &mut Fonts, t: f32) {
    let (w, h) = (cv.w as f32, cv.h as f32);
    cv.clear(Color::rgb(3, 4, 8));
    let mono = Weight::Mono;
    let x0 = (w * 0.06).max(40.0);
    let dest = Rect::new(x0, 42.0, 40.0, 40.0);
    fonts.icons.draw(cv, 900, dest, 1.0, &|c, rr| draw_kash_mark(c, rr, Color::WHITE, Some(Color::hex(0x7BE3FF))));
    fonts.draw(cv, x0 + 54.0, 60.0, "KashOS Firmware 1.0", 20.0, Weight::Semibold, Color::rgb(235, 240, 250));
    fonts.draw(cv, x0 + 54.0, 80.0, "KashOS UEFI Bootloader · seL4 17.0.0", 12.5, Weight::Regular, Color::rgb(120, 130, 150));
    let size = 13.5;
    let cw = fonts.measure("M", size, mono);
    let cols = ((w - x0 * 2.0) / cw).min(74.0) as usize;
    let lh = 24.0;
    let mut y = 126.0;
    for (ts, label, status) in POST.iter() {
        if t < *ts { break; }
        let el = t - ts;
        let nch = label.chars().count();
        let shown = ((el * 110.0) as usize).min(nch);
        let lab: String = label.chars().take(shown).collect();
        fonts.draw(cv, x0, y, &lab, size, mono, Color::rgb(200, 208, 222));
        if shown >= nch {
            let st = if *status == "MEM" { let mib = ((el / 0.95).min(1.0) * 512.0) as u32; if el / 0.95 >= 1.0 { String::from("512 MiB OK") } else { format!("{} MiB", mib) } } else { String::from(*status) };
            let done = *status != "MEM" || el >= 0.95;
            let dots = cols.saturating_sub(nch + st.chars().count() + 2);
            let mut ds = String::new(); for _ in 0..dots { ds.push('.'); }
            let ex = x0 + nch as f32 * cw;
            fonts.draw(cv, ex + cw, y, &ds, size, mono, Color::rgb(70, 78, 96));
            fonts.draw(cv, x0 + (cols - st.chars().count()) as f32 * cw, y, &st, size, mono, if done { Color::rgb(110, 240, 170) } else { Color::rgb(240, 200, 110) });
        }
        y += lh;
    }
    if t > 3.3 { fonts.draw(cv, x0, y + 8.0, "Handing over to KashOS …", size, mono, Color::rgb(255, 255, 255)); }
    // blinking block cursor
    if ((t * 2.2) as i32) % 2 == 0 && t < BIOS_SECS - 0.2 { cv.fill_rect(Rect::new(x0, y + 8.0 - 12.0 + if t > 3.3 { 24.0 } else { 0.0 }, cw * 0.8, 15.0), Color::rgba(200, 208, 222, 200)); }
    fonts.draw(cv, x0, h - 34.0, "Esc — skip     F2 — firmware setup", 12.0, mono, Color::rgb(90, 98, 118));
    // closing fade
    if t > BIOS_SECS - 0.25 { let a = saturate((t - (BIOS_SECS - 0.25)) / 0.25); cv.fill_rect(Rect::new(0.0, 0.0, w, h), Color::rgba(0, 0, 0, (a * 255.0) as u8)); }
}

/// Boot screen matching user's Aperture "A" -> morph-bridge -> "kashOS" wordmark -> progress bar animation (`App.tsx`/`index.css`).
/// Drawn over whatever is already in `cv` (#05070a obsidian until the final 0.5s, then crossfading into the Lock Screen).
pub fn draw_logo(cv: &mut Canvas, fonts: &mut Fonts, t: f32, over_lock: bool) {
    let (w, h) = (cv.w as f32, cv.h as f32);
    let fade_out = saturate((t - (LOGO_SECS - 0.5)) / 0.5);
    let a = 1.0 - ease_in_out(fade_out);
    if !over_lock {
        cv.clear(Color::rgb(5, 7, 10)); // #05070a
    } else {
        cv.fill_rect(Rect::new(0.0, 0.0, w, h), Color::rgba(5, 7, 10, (a * 255.0) as u8));
    }
    if a <= 0.001 { return; }

    // Map boot sequence (0 .. LOGO_SECS - 0.5) onto 0%..84% of the CSS animation curve
    let p = saturate(t / (LOGO_SECS - 0.5));
    let u = p * 0.84;

    let c = Pt::new(w * 0.5, h * 0.48);
    let mark_sz = (h * 0.22).clamp(112.0, 176.0);

    // 1. Aperture "A" wings fold inward + scale horizontally -> disappear at u = 0.35
    let wing_dx = if u < 0.09 {
        14.0
    } else if u < 0.23 {
        let k = ease_in_out((u - 0.09) / 0.14);
        14.0 + (-9.0 - 14.0) * k
    } else if u < 0.33 {
        let k = ease_in_out((u - 0.23) / 0.10);
        -9.0 + (-34.0 - (-9.0)) * k
    } else {
        -34.0
    };

    let (mark_alpha, mark_sx) = if u < 0.24 {
        (1.0, 1.0)
    } else if u < 0.35 {
        let k = ease_in_out((u - 0.24) / 0.11);
        (1.0 - k, 1.0 - 0.88 * k)
    } else {
        (0.0, 0.12)
    };

    // 2. Horizon crossbar condenses inward and fades out
    let (hor_sx, hor_sy, hor_alpha) = if u < 0.20 {
        (1.0, 1.0, 1.0)
    } else if u < 0.31 {
        let k = ease_in_out((u - 0.20) / 0.11);
        (1.0 - 0.78 * k, 1.0 - 0.84 * k, 1.0)
    } else if u < 0.36 {
        let k = ease_in_out((u - 0.31) / 0.05);
        (0.22 - 0.14 * k, 0.16 - 0.06 * k, 1.0 - k)
    } else {
        (0.08, 0.10, 0.0)
    };

    if mark_alpha > 0.005 {
        let mark_r = Rect::new(c.x - mark_sz * 0.5, c.y - mark_sz * 0.5, mark_sz, mark_sz);
        crate::icons::draw_kash_aperture_anim(
            cv,
            mark_r,
            mark_alpha * a,
            wing_dx,
            mark_sx,
            hor_sx,
            hor_sy,
            hor_alpha,
            None,
        );
    }

    // 3. Morph bridge horizontal beam (#c4d7e2, 174px wide, 2px tall)
    let (beam_alpha, beam_sx) = if u >= 0.27 && u < 0.32 {
        let k = (u - 0.27) / 0.05;
        (0.9 * k, 0.04)
    } else if u >= 0.32 && u < 0.39 {
        let k = ease_in_out((u - 0.32) / 0.07);
        (0.9 - 0.18 * k, 0.04 + 0.96 * k)
    } else if u >= 0.39 && u < 0.44 {
        let k = (u - 0.39) / 0.05;
        (0.72 * (1.0 - k), 1.0)
    } else {
        (0.0, 0.0)
    };
    if beam_alpha > 0.01 {
        let bw = 174.0 * beam_sx;
        cv.fill_rrect(
            Rect::new(c.x - bw * 0.5, c.y - 1.0, bw, 2.2),
            1.1,
            Color::hex(0xc4d7e2).fade(beam_alpha * a),
        );
    }

    // 4. "kashOS" wordmark center wipe-reveal (#eef4f7 "kash", #a8c2d2 "OS")
    if u >= 0.30 {
        let k = ease_out_cubic(saturate((u - 0.30) / 0.12));
        let wm_alpha = if u < 0.42 { k } else { 1.0 } * a;
        let clip_frac = k.max(0.01);
        let fsz = (h * 0.068).clamp(36.0, 54.0);
        let w1 = fonts.measure("kash", fsz, Weight::Semibold);
        let w2 = fonts.measure("OS", fsz, Weight::Regular);
        let gap = 2.5;
        let tot_w = w1 + gap + w2;
        let x0 = c.x - tot_w * 0.5;
        let baseline_y = c.y + fsz * 0.32;
        let half_clip = (tot_w * 0.5 + 8.0) * clip_frac;
        cv.push_clip(Rect::new(c.x - half_clip, c.y - fsz, half_clip * 2.0, fsz * 2.0));
        fonts.draw(cv, x0, baseline_y, "kash", fsz, Weight::Semibold, Color::hex(0xeef4f7).fade(wm_alpha));
        fonts.draw(cv, x0 + w1 + gap, baseline_y, "OS", fsz, Weight::Regular, Color::hex(0xa8c2d2).fade(wm_alpha));
        cv.pop_clip();
    }

    // 5. Slim progress bar (#a9c8db fill on rgb(155, 184, 202, 14%) track)
    if u >= 0.35 {
        let p_vis = saturate((u - 0.35) / 0.08) * a;
        let p_fill = ease_out_cubic(saturate((u - 0.39) / 0.41));
        let bw = (w * 0.42).clamp(200.0, 320.0);
        let by = c.y + mark_sz * 0.5 + 28.0;
        cv.fill_rrect(
            Rect::new(c.x - bw * 0.5, by, bw, 3.0),
            1.5,
            Color::rgba(155, 184, 202, (36.0 * p_vis) as u8),
        );
        if p_fill > 0.004 {
            cv.fill_rrect(
                Rect::new(c.x - bw * 0.5, by, bw * p_fill, 3.0),
                1.5,
                Color::hex(0xa9c8db).fade(p_vis),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::SysState;

    #[test]
    fn lock_empty_password_rejected() {
        let mut lock = Lock::new();
        let mut sys = SysState::new();
        lock.start_boot(false);
        lock.advance(LOGO_SECS + 0.1);
        assert!(lock.is_locked(), "Must be locked after boot");
        assert_eq!(lock.phase, Phase::Locked);
        assert!(lock.pass_str().is_empty(), "Passphrase must start empty");

        // Press Return on empty field -> submit()
        lock.submit(&mut sys);

        assert!(lock.is_locked(), "AUTH-NO-EMPTY-UNLOCK: Empty passphrase must remain locked");
        assert_eq!(lock.phase, Phase::Locked);
        assert!(lock.events.is_empty(), "No unlock events should be emitted for empty passphrase");
    }

    #[test]
    fn lock_wrong_password_throttled() {
        let mut lock = Lock::new();
        let mut sys = SysState::new();
        sys.users.list[0].pass = String::from("correct_horse_battery");
        lock.start_boot(false);
        lock.advance(LOGO_SECS + 0.1);

        for attempt in 1..=5 {
            lock.clear_pass();
            for ch in format!("wrong_pass_{}", attempt).chars() {
                lock.push_pass_char(ch);
            }
            lock.fail_t = -1.0;
            lock.lockout = 0.0;
            lock.submit(&mut sys);
            assert!(lock.is_locked(), "Wrong password attempt {} must not unlock", attempt);
            assert_eq!(lock.fails, attempt as u32);
        }

        // At 5 failures, lockout penalty delay must be triggered
        assert!(lock.lockout >= 10.0, "5 wrong tries must trigger throttle delay >= 10s (got {})", lock.lockout);
    }

    #[test]
    fn lock_correct_password_unlocks() {
        let mut lock = Lock::new();
        let mut sys = SysState::new();
        let secret = "valid_secure_passphrase";
        sys.users.list[0].pass = String::from(secret);
        lock.start_boot(false);
        lock.advance(LOGO_SECS + 0.1);
        assert!(lock.is_locked());

        for ch in secret.chars() {
            lock.push_pass_char(ch);
        }
        lock.submit(&mut sys);

        assert!(!lock.is_locked(), "Correct passphrase must transition out of Locked");
        assert_eq!(lock.phase, Phase::Run);
        assert!(lock.events.contains(&UiEvent::Unlocked));
    }

    #[test]
    fn lock_no_volume_goes_to_setup() {
        let mut lock = Lock::new();
        let mut sys = SysState::new();
        sys.users.list.clear(); // No volume / no users provisioned
        lock.start_boot(false);
        lock.advance(LOGO_SECS + 0.1);
        assert!(lock.is_locked());

        // Press Return on empty field
        lock.submit(&mut sys);
        assert!(lock.is_locked(), "Empty volume/user state must never unlock into desktop");
    }

    #[test]
    fn type_level_proof_guards_desktop_enter() {
        let mut desktop = crate::desktop::Desktop::new(1024, 768, false);
        desktop.lock_now();
        assert!(desktop.lock.is_locked());

        let proof = UnlockProof::Kernel(KernelVerified::new_verified());
        desktop.enter(proof);
        assert!(!desktop.lock.is_locked(), "Valid UnlockProof must unlock desktop");
    }

    #[test]
    fn first_run_blocks_desktop_until_admin_created() {
        let mut desktop = crate::desktop::Desktop::new(1024, 768, false);
        desktop.set_first_run_required(true);
        assert!(desktop.first_run_blocked());
        assert!(desktop.lock.is_locked());

        let proof = UnlockProof::Kernel(KernelVerified::new_verified());
        desktop.enter(proof);
        #[cfg(not(feature = "test-bypass"))]
        assert!(desktop.lock.is_locked(), "No desktop ever without an account!");

        desktop.lock.setup_login = String::from("sysadmin1");
        desktop.lock.setup_keyfile = String::from("yubikey-token-77");
        for ch in "CorrectHorseBattery9!".chars() {
            desktop.lock.push_pass_char(ch);
        }
        desktop.lock.submit(&mut desktop.sys);
        assert!(!desktop.first_run_blocked());
        assert!(!desktop.lock.is_locked());
        assert_eq!(desktop.sys.users.cur().login, "sysadmin1");
        assert!(desktop.sys.users.verify_keyfile(desktop.sys.users.cur().id, Some(b"yubikey-token-77")));
        assert!(!desktop.sys.users.verify_keyfile(desktop.sys.users.cur().id, None));
    }

    #[test]
    fn lock_retry_after_fail_respects_real_backoff_duration() {
        let mut lock = Lock::new();
        let mut sys = SysState::new();
        lock.kernel_verify = true;
        lock.start_boot(false);
        lock.advance(LOGO_SECS + 0.1);
        for ch in "wrong".chars() {
            lock.push_pass_char(ch);
        }
        lock.submit(&mut sys);
        assert!(lock.pending_auth);
        lock.handle_result(LockResult::Fail { attempts: 2, backoff_s: 4 }, &mut sys);
        assert!(!lock.pending_auth);
        // Blocked while backoff active
        for ch in "retry".chars() {
            lock.push_pass_char(ch);
        }
        lock.submit(&mut sys);
        assert!(!lock.pending_auth, "Submit must remain blocked during 4s backoff");
        // After 4.2 real seconds (even via slow-frame extra dt), retry must submit
        lock.tick_lockout_extra(4.2);
        lock.submit(&mut sys);
        assert!(lock.pending_auth, "Submit must succeed after real backoff expires");
    }

    #[test]
    fn lock_eye_icon_resets_on_clear() {
        let mut lock = Lock::new();
        assert!(!lock.show_pass);
        lock.push_pass_char('k');
        lock.show_pass = true;
        assert!(lock.show_pass);
        lock.clear_pass();
        assert!(!lock.show_pass, "clear_pass must reset show_pass to false");
        assert!(lock.pass_str().is_empty());
    }
}
