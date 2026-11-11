//! Settings → Users & Groups: the account list, “Add User…”, per-user editing, delete. Account rules live in `users.rs`;
//! everything here is UI. Only administrators can add or change other accounts, and every change asks for the signed-in
//! administrator's passphrase first.
use alloc::format;
use alloc::string::String;
use crate::anim::*;
use crate::apps::settings::Settings;
use crate::color::*;
use crate::geom::*;
use crate::gfx::*;
use crate::icons::*;
use crate::text::*;
use crate::ui::*;
use crate::users::*;

pub struct UserUi {
    /// account being edited
    pub sel: Option<u32>,
    pub add: bool,
    /// name, account name, passphrase, verify, hint
    pub f: [FieldState; 5],
    auto_login: String,
    pub admin: usize,
    pub color: u8,
    /// signed-in admin's passphrase (authorises create / change / delete)
    pub auth: FieldState,
    pub msg: (String, bool),
    pw_open: bool,
    /// new passphrase, verify
    pw: [FieldState; 2],
    del: bool,
}

impl UserUi {
    pub fn new() -> UserUi {
        let m = FieldState { mask: true, ..FieldState::default() };
        UserUi { sel: None, add: false, f: [FieldState::default(), FieldState::default(), m.clone(), m.clone(), FieldState::default()], auto_login: String::new(), admin: 0, color: 1, auth: m.clone(), msg: (String::new(), true), pw_open: false, pw: [m.clone(), m], del: false }
    }
    fn reset_form(&mut self) {
        let m = FieldState { mask: true, ..FieldState::default() };
        self.f = [FieldState::default(), FieldState::default(), m.clone(), m.clone(), FieldState::default()];
        self.auto_login.clear(); self.admin = 0; self.auth = m.clone(); self.pw = [m.clone(), m]; self.pw_open = false; self.del = false;
    }
}

fn row_field(cx: &mut Ctx, g: &mut Group, id: &str, label: &str, st: &mut FieldState, ph: &str) {
    let r = cx.group_row(g);
    let lc = cx.th.label();
    cx.text(r.x + 14.0, r.cy() + 4.7, label, 13.5, Weight::Regular, lc);
    cx.text_field(id, Rect::new(r.right() - 14.0 - 236.0, r.cy() - 15.0, 236.0, 30.0), st, ph, None);
}

fn msg(cx: &mut Ctx, f: &mut Form, m: &(String, bool)) {
    if m.0.is_empty() { return; }
    let c = if m.1 { Color::hex(0x30D158) } else { Color::hex(0xFF453A) };
    cx.text(f.x + 6.0, f.y - 4.0, &m.0, 12.0, Weight::Medium, c);
    f.y += 16.0;
}

fn ago(now: i64, t: i64) -> String {
    if t <= 0 { return String::from("Never signed in"); }
    let d = (now - t).max(0);
    if d < 3600 { String::from("Signed in recently") } else if d < 86400 { format!("Last sign-in {} h ago", d / 3600) } else { format!("Last sign-in {} d ago", d / 86400) }
}

impl Settings {
    pub(crate) fn pane_users(&mut self, cx: &mut Ctx, f: &mut Form) {
        let mut ui = core::mem::replace(&mut self.usr, UserUi::new());
        let me = cx.sys.users.cur().clone();
        let is_admin = me.admin && !cx.sys.guest_session;
        let now = cx.sys.unix_secs;
        let (lc, l2) = (cx.th.label(), cx.th.label2());

        // ── who is signed in ──
        let r = Rect::new(f.x, f.y, f.w, 100.0);
        cx.group_box(r);
        avatar(cx, Pt::new(r.x + 56.0, r.cy()), 32.0, &me, 1.0);
        let who = cx.sys.who();
        cx.text(r.x + 108.0, r.cy() - 4.0, &who, 17.0, Weight::Semibold, lc);
        let role = if cx.sys.guest_session { String::from("Guest session · nothing is kept") } else { format!("{} · {}", me.role(), me.home()) };
        cx.text(r.x + 108.0, r.cy() + 16.0, &role, 12.0, Weight::Regular, l2);
        f.y += 118.0;

        // ── account list ──
        cx.heading(f, "Users");
        let n = cx.sys.users.list.len();
        if cx.sys.users.can_add() && is_admin && !ui.add {
            if cx.button("usr_add", Rect::new(f.x + f.w - 118.0, f.y - 30.0, 118.0, 26.0), "Add User…", true) { ui.reset_form(); ui.add = true; ui.msg = (String::new(), true); ui.sel = None; }
        }
        let mut g = cx.group_begin(f, n, 58.0);
        for i in 0..n {
            let r = cx.group_row(&mut g);
            let u = cx.sys.users.list[i].clone();
            let h = cx.hit(id_of(&u.login) ^ 0x05E4, r);
            let sel = ui.sel == Some(u.id);
            if sel { let a = cx.th.accent(); cx.cv.fill_rrect(r.inset(3.0), 10.0, a.fade(0.14)); } else if h.hovered && is_admin { let hf = cx.th.hover_fill(); cx.cv.fill_rrect(r.inset(3.0), 10.0, hf); }
            avatar(cx, Pt::new(r.x + 34.0, r.cy()), 18.0, &u, if u.enabled { 1.0 } else { 0.45 });
            cx.text(r.x + 64.0, r.cy() - 3.0, &u.name, 13.5, Weight::Medium, if u.enabled { lc } else { l2 });
            let you = if i == cx.sys.users.cur { " · You" } else { "" };
            let dis = if u.enabled { "" } else { " · Disabled" };
            let sub = format!("{} · {}{}{}", u.login, u.role(), you, dis);
            cx.text(r.x + 64.0, r.cy() + 13.0, &sub, 11.5, Weight::Regular, l2);
            cx.text_in(Rect::new(r.x, r.y, r.w - 34.0, r.h), &ago(now, u.last_login), 11.5, Weight::Regular, l2, Align::Right);
            if is_admin { draw_icon(cx.cv, if sel { Icon::ChevD } else { Icon::ChevR }, Rect::new(r.right() - 26.0, r.cy() - 6.0, 12.0, 12.0), cx.th.label4()); }
            if h.clicked && is_admin { ui.sel = if sel { None } else { Some(u.id) }; ui.pw_open = false; ui.del = false; ui.msg = (String::new(), true); ui.add = false; }
        }
        if !is_admin { cx.caption(f, "Only administrators can add or change accounts. Change your own passphrase below."); }

        // ── add user ──
        if ui.add && is_admin {
            cx.heading(f, "New user");
            let mut g = cx.group_begin(f, 9, 50.0);
            row_field(cx, &mut g, "nu_name", "Full name", &mut ui.f[0], "e.g. Asha Verma");
            // the account name follows the full name until the person edits it themselves
            if ui.f[1].text == ui.auto_login { let s = if ui.f[0].text.trim().is_empty() { String::new() } else { cx.sys.users.suggest_login(&ui.f[0].text) }; ui.f[1].text = s.clone(); ui.f[1].caret = s.chars().count(); ui.auto_login = s; }
            row_field(cx, &mut g, "nu_login", "Account name", &mut ui.f[1], "a–z, 0–9, - and _");
            row_field(cx, &mut g, "nu_pass", "Passphrase", &mut ui.f[2], "At least 6 characters");
            {   // strength meter
                let r = cx.group_row(&mut g);
                let st = strength(&ui.f[2].text);
                cx.text(r.x + 14.0, r.cy() + 4.7, "Strength", 13.5, Weight::Regular, lc);
                let col = Color::hex(STRENGTH_COLOR[st]);
                let x0 = r.right() - 14.0 - 236.0;
                for k in 0..4 { let seg = Rect::new(x0 + k as f32 * 58.0, r.cy() - 3.0, 52.0, 6.0); cx.cv.fill_rrect(seg, 3.0, if !ui.f[2].text.is_empty() && k < st.max(1) { col } else { cx.th.control_fill() }); }
                if !ui.f[2].text.is_empty() { cx.text_in(Rect::new(x0, r.cy() - 22.0, 236.0, 16.0), STRENGTH_LABEL[st], 11.0, Weight::Medium, col, Align::Right); }
            }
            row_field(cx, &mut g, "nu_ver", "Verify", &mut ui.f[3], "Re-enter");
            row_field(cx, &mut g, "nu_hint", "Hint (optional)", &mut ui.f[4], "Shown after a failed attempt");
            {   let r = cx.group_row(&mut g);
                cx.text(r.x + 14.0, r.cy() + 4.7, "Account type", 13.5, Weight::Regular, lc);
                let mut a = ui.admin; cx.segmented("nu_type", Rect::new(r.right() - 14.0 - 236.0, r.cy() - 14.0, 236.0, 28.0), &["Standard", "Administrator"], &mut a); ui.admin = a;
            }
            {   let r = cx.group_row(&mut g);
                cx.text(r.x + 14.0, r.cy() + 4.7, "Picture", 13.5, Weight::Regular, lc);
                let x0 = r.right() - 14.0 - 8.0 * 29.0 + 5.0;
                for k in 0..8u8 {
                    let c = Pt::new(x0 + k as f32 * 29.0 + 12.0, r.cy());
                    let h = cx.hit(id_of("nu_col") ^ (k as u32 * 0x3F1), Rect::new(c.x - 13.0, c.y - 13.0, 26.0, 26.0));
                    let (c0, c1) = AVATARS[k as usize];
                    if ui.color == k { cx.cv.ring(c.x, c.y, 13.0, 2.0, cx.th.accent()); }
                    cx.cv.fill_circle(c.x, c.y, 10.0 + if h.hovered { 1.0 } else { 0.0 }, Paint::Linear { p0: Pt::new(c.x - 10.0, c.y - 10.0), p1: Pt::new(c.x + 10.0, c.y + 10.0), c0: Color::hex(c0), c1: Color::hex(c1) });
                    if h.clicked { ui.color = k; }
                }
            }
            row_field(cx, &mut g, "nu_auth", "Your passphrase", &mut ui.auth, "Confirms it is you");
            let y = f.y - 8.0;
            if cx.button("nu_cancel", Rect::new(f.x + f.w - 262.0, y, 100.0, 30.0), "Cancel", false) { ui.add = false; ui.reset_form(); ui.msg = (String::new(), true); }
            if cx.button("nu_create", Rect::new(f.x + f.w - 152.0, y, 152.0, 30.0), "Create User", true) {
                let (name, login, pass, ver, hint) = (ui.f[0].text.clone(), ui.f[1].text.clone(), ui.f[2].text.clone(), ui.f[3].text.clone(), ui.f[4].text.clone());
                let auth_ok = cx.sys.pass().is_empty() || ui.auth.text == cx.sys.pass();
                if !auth_ok { ui.msg = (String::from("Your passphrase is incorrect."), false); }
                else if pass != ver { ui.msg = (String::from("The two passphrases don’t match."), false); }
                else if !cx.sys.duress_pass.is_empty() && pass == cx.sys.duress_pass { ui.msg = (String::from("Must differ from the duress passphrase."), false); }
                else {
                    match cx.sys.users.create(NewUser { login: &login, name: &name, pass: &pass, hint: &hint, admin: ui.admin == 1, color: ui.color }, now) {
                        Ok(id) => { cx.cmds.push(Cmd::Toast(format!("User “{}” created", name.trim()))); cx.sys.sec.log(now, 0, format!("User created: {} ({})", login, if ui.admin == 1 { "administrator" } else { "standard" })); ui.add = false; ui.reset_form(); ui.sel = Some(id); ui.msg = (format!("{} can now sign in from the lock screen.", name.trim()), true); }
                        Err(e) => ui.msg = (String::from(e), false),
                    }
                }
            }
            f.y += 38.0;
            let m = ui.msg.clone(); msg(cx, f, &m);
            cx.caption(f, "A home folder is created for the new account and it appears on the lock screen. Administrators can change system settings, install software and manage other accounts.");
        } else if !ui.msg.0.is_empty() && ui.sel.is_none() { let m = ui.msg.clone(); msg(cx, f, &m); }

        // ── edit the selected user ──
        if let (Some(id), true) = (ui.sel, is_admin) {
            if let Some(i) = cx.sys.users.find(id) {
                let u = cx.sys.users.list[i].clone();
                let is_me = i == cx.sys.users.cur;
                cx.heading(f, &format!("Edit {}", u.name));
                let mut g = cx.group_begin(f, 2, 56.0);
                let mut a = u.admin;
                if cx.row_toggle(&mut g, "ue_admin", "Administrator", "Can change system settings, install software and manage accounts", &mut a) {
                    match cx.sys.users.set_admin(id, a) { Ok(()) => { cx.sys.sec.log(now, 1, format!("{} is {} an administrator", u.login, if a { "now" } else { "no longer" })); ui.msg = (String::new(), true); } Err(e) => ui.msg = (String::from(e), false) }
                }
                let mut en = u.enabled;
                if cx.row_toggle(&mut g, "ue_en", "Account enabled", if is_me { "You are signed in to this account" } else { "A disabled account cannot sign in or appear on the lock screen" }, &mut en) {
                    match cx.sys.users.set_enabled(id, en) { Ok(()) => { cx.sys.sec.log(now, 0, format!("{} {}", u.login, if en { "enabled" } else { "disabled" })); ui.msg = (String::new(), true); } Err(e) => ui.msg = (String::from(e), false) }
                }
                if !(ui.pw_open || ui.del) { let m = ui.msg.clone(); msg(cx, f, &m); }
                // passphrase
                if ui.pw_open {
                    let mut g = cx.group_begin(f, 3, 48.0);
                    row_field(cx, &mut g, "ue_auth", "Your passphrase", &mut ui.auth, "Confirms it is you");
                    row_field(cx, &mut g, "ue_new", "New passphrase for this user", &mut ui.pw[0], "At least 6 characters");
                    row_field(cx, &mut g, "ue_ver", "Verify", &mut ui.pw[1], "Re-enter");
                    let y = f.y - 8.0;
                    if cx.button("ue_pcancel", Rect::new(f.x + f.w - 262.0, y, 100.0, 30.0), "Cancel", false) { ui.pw_open = false; }
                    if cx.button("ue_psave", Rect::new(f.x + f.w - 152.0, y, 152.0, 30.0), "Set Passphrase", true) {
                        let auth_ok = cx.sys.pass().is_empty() || ui.auth.text == cx.sys.pass();
                        if !auth_ok { ui.msg = (String::from("Your passphrase is incorrect."), false); }
                        else if ui.pw[0].text != ui.pw[1].text { ui.msg = (String::from("The two passphrases don’t match."), false); }
                        else if !cx.sys.duress_pass.is_empty() && ui.pw[0].text == cx.sys.duress_pass { ui.msg = (String::from("Must differ from the duress passphrase."), false); }
                        else { let np = ui.pw[0].text.clone(); match cx.sys.users.set_pass(id, &np, None) { Ok(()) => { cx.sys.sec.log(now, 1, format!("Passphrase changed for {}", u.login)); cx.cmds.push(Cmd::Toast(format!("Passphrase set for {}", u.name))); ui.pw_open = false; ui.reset_form(); ui.msg = (String::from("Passphrase updated."), true); } Err(e) => ui.msg = (String::from(e), false) } }
                    }
                    f.y += 38.0;
                } else if ui.del {
                    let mut g = cx.group_begin(f, 2, 50.0);
                    { let r = cx.group_row(&mut g); let red = Color::hex(0xFF453A);
                      let t = cx.fonts.fit(&format!("Delete {} and everything in {}?", u.name, u.home()), 13.0, Weight::Medium, r.w - 28.0);
                      cx.text(r.x + 14.0, r.cy() + 4.7, &t, 13.0, Weight::Medium, red); }
                    row_field(cx, &mut g, "ud_auth", "Your passphrase", &mut ui.auth, "Confirms it is you");
                    let y = f.y - 8.0;
                    if cx.button("ud_cancel", Rect::new(f.x + f.w - 262.0, y, 100.0, 30.0), "Cancel", false) { ui.del = false; }
                    if cx.button("ud_go", Rect::new(f.x + f.w - 152.0, y, 152.0, 30.0), "Delete User", true) {
                        let auth_ok = cx.sys.pass().is_empty() || ui.auth.text == cx.sys.pass();
                        if !auth_ok { ui.msg = (String::from("Your passphrase is incorrect."), false); }
                        else { match cx.sys.users.delete(id) { Ok(d) => { cx.sys.sec.log(now, 1, format!("User deleted: {}", d.login)); cx.cmds.push(Cmd::Toast(format!("User “{}” deleted", d.name))); ui.sel = None; ui.del = false; ui.reset_form(); ui.msg = (String::new(), true); } Err(e) => { ui.msg = (String::from(e), false); ui.del = false; } } }
                    }
                    f.y += 38.0;
                } else {
                    let y = f.y - 8.0;
                    if cx.button("ue_pw", Rect::new(f.x, y, 170.0, 30.0), "Change Passphrase…", false) { ui.reset_form(); ui.pw_open = true; ui.msg = (String::new(), true); }
                    if !is_me && cx.button("ue_del", Rect::new(f.x + f.w - 130.0, y, 130.0, 30.0), "Delete User…", false) { ui.reset_form(); ui.del = true; ui.msg = (String::new(), true); }
                    f.y += 40.0;
                }
                let m = ui.msg.clone(); if ui.pw_open || ui.del { msg(cx, f, &m); }
            } else { ui.sel = None; }
        }

        // ── sign-in options ──
        let mut g = cx.group_begin(f, 2, 44.0);
        cx.row_value(&mut g, "Login options", "Passphrase + hardware key");
        let dz = if cx.sys.duress_pass.is_empty() { "Not set" } else { "Armed" };
        cx.row_value(&mut g, "Duress passphrase", dz);

        cx.heading(f, "Sessions");
        let mut c = cx.sys.sec.cfg;
        let mut g = cx.group_begin(f, 3, 56.0);
        let (o_guest, o_wipe, o_inst) = (c.guest, c.guest_wipe, c.block_install);
        cx.row_toggle(&mut g, "ss_guest", "Guest session", "A Guest tile on the lock screen — a temporary desktop with no access to your files", &mut c.guest);
        cx.row_toggle(&mut g, "ss_wipe", "Erase guest data on sign-out", "Everything the guest did disappears when they leave", &mut c.guest_wipe);
        cx.row_toggle(&mut g, "ss_inst", "Block installing software", "No new apps, tools or drivers can be added until you turn this off", &mut c.block_install);
        if c.guest != o_guest { cx.sys.sec.log(now, 0, format!("Guest session: {}", if c.guest { "on" } else { "off" })); }
        if c.guest_wipe != o_wipe { cx.sys.sec.log(now, 0, format!("Erase guest data: {}", if c.guest_wipe { "on" } else { "off" })); }
        if c.block_install != o_inst { cx.sys.sec.log(now, 1, format!("Software installation: {}", if c.block_install { "blocked" } else { "allowed" })); }
        cx.sys.sec.cfg = c;
        if cx.button("ss_signout", Rect::new(f.x + f.w - 150.0, f.y - 8.0, 150.0, 30.0), "Sign Out…", false) { cx.cmds.push(Cmd::Lock); }
        f.y += 40.0;

        self.usr = ui;
        self.pane_credentials(cx, f);
    }
}
