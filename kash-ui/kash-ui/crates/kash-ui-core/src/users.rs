//! User accounts: the model behind Settings → Users & Groups, the lock-screen user picker and the “who am I” strings in the shell.
//!
//! This is *UI state*. The kernel owns real accounts: it seeds the list at boot (`Desktop::load_users`) and reacts to the
//! [`UserEvent`]s the UI queues (`UiEvent::User`). Passphrases are held here only so the lock screen can be demonstrated;
//! a production kernel should verify unlocks itself (Argon2id in the key manager) and keep nothing in the UI — see README.
use alloc::string::String;
use alloc::vec::Vec;
use crate::color::*;
use crate::geom::*;
use crate::gfx::*;
use crate::mathf::*;
use crate::text::*;
use crate::ui::*;

pub const MAX_USERS: usize = 8;
pub const MIN_PASS: usize = 6;
/// Names the system keeps for itself.
const RESERVED: [&str; 12] = ["root", "admin", "administrator", "system", "guest", "nobody", "daemon", "kernel", "phantom", "kash", "wheel", "sudo"];
/// Avatar gradients (top-left → bottom-right).
pub const AVATARS: [(u32, u32); 8] = [(0x62CBFF, 0x5A2BD2), (0xFFB340, 0xFF453A), (0x66E08A, 0x0A84FF), (0xFF7AB8, 0xBF5AF2), (0x64D2FF, 0x30D158), (0xFFD60A, 0xFF9F0A), (0xAC8E68, 0x636366), (0xFF6B6B, 0x5E5CE6)];

#[derive(Clone, Debug)]
pub struct User {
    pub id: u32,
    /// short account name (`alice`) — becomes the home folder name
    pub login: String,
    /// display name (`Alice`)
    pub name: String,
    pub admin: bool,
    pub pass: String,
    pub hint: String,
    /// index into `AVATARS`
    pub color: u8,
    pub created: i64,
    pub last_login: i64,
    /// a disabled account stays on disk but cannot sign in
    pub enabled: bool,
    pub groups: Vec<String>,
    pub keyfile_hash: Option<[u8; 32]>,
}

impl User {
    pub fn role(&self) -> &'static str { if self.admin { "Administrator" } else { "Standard" } }
    pub fn initials(&self) -> String {
        let mut s = String::new();
        for w in self.name.split_whitespace().take(2) { if let Some(c) = w.chars().next() { for u in c.to_uppercase() { s.push(u); } } }
        if s.is_empty() { s.push('?'); }
        s
    }
    pub fn home(&self) -> String { alloc::format!("/Users/{}", self.login) }
}

/// What the kernel needs to know. Queued by [`Users`], forwarded as `UiEvent::User` by the desktop.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UserEvent {
    /// Create the account and its home folder (`/Users/<login>`). A `PassphraseSet` for the same login follows immediately.
    Created { login: String, name: String, admin: bool },
    /// Remove the account. The kernel decides whether to keep or wipe the home folder and key slot.
    Deleted { login: String },
    /// Derive and store a key from this passphrase (Argon2id), then forget the plaintext.
    PassphraseSet { login: String, passphrase: String },
    AdminChanged { login: String, admin: bool },
    EnabledChanged { login: String, enabled: bool },
    /// The signed-in user changed (lock-screen picker). The kernel should swap sessions.
    Switched { login: String },
    /// Encrypted `last` audit toggle or clear.
    LastAuditToggled { enabled: bool },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoginRecord {
    pub login: String,
    pub uid: u32,
    pub tty: String,
    pub time_s: i64,
    pub success: bool,
}

pub struct NewUser<'a> { pub login: &'a str, pub name: &'a str, pub pass: &'a str, pub hint: &'a str, pub admin: bool, pub color: u8 }

#[derive(Clone, Debug)]
pub struct Users {
    pub list: Vec<User>,
    /// index of the signed-in user in `list`
    pub cur: usize,
    next_id: u32,
    pub events: Vec<UserEvent>,
    pub rev: u32,
    pub last_log: Vec<LoginRecord>,
    pub last_enabled: bool,
    fallback_empty: User,
}

fn empty_user() -> User {
    User {
        id: 0,
        login: String::new(),
        name: String::new(),
        admin: false,
        pass: String::new(),
        hint: String::new(),
        color: 0,
        created: 0,
        last_login: 0,
        enabled: false,
        groups: Vec::new(),
        keyfile_hash: None,
    }
}

pub fn hash_keyfile(login: &str, bytes: &[u8]) -> [u8; 32] {
    let mut data = Vec::with_capacity(login.len() + 12 + bytes.len());
    data.extend_from_slice(b"kashfs-kf1:");
    data.extend_from_slice(login.as_bytes());
    data.push(0);
    data.extend_from_slice(bytes);
    crate::hash::sha256(&data)
}

impl Users {
    pub fn new() -> Users {
        let me = User {
            id: 1,
            login: String::from("user"),
            name: String::from("Primary User"),
            admin: true,
            pass: String::new(),
            hint: String::new(),
            color: 0,
            created: 0,
            last_login: 0,
            enabled: true,
            groups: alloc::vec![String::from("wheel"), String::from("users")],
            keyfile_hash: None,
        };
        Users {
            list: alloc::vec![me],
            cur: 0,
            next_id: 2,
            events: Vec::new(),
            rev: 1,
            last_log: Vec::new(),
            last_enabled: true,
            fallback_empty: empty_user(),
        }
    }
    /// Empty account database for First-Run Setup (no desktop until an Admin is created).
    pub fn empty() -> Users {
        Users {
            list: Vec::new(),
            cur: 0,
            next_id: 1,
            events: Vec::new(),
            rev: 1,
            last_log: Vec::new(),
            last_enabled: true,
            fallback_empty: empty_user(),
        }
    }
    /// Seed from the kernel's account database (call before the first frame; ids must be unique).
    pub fn from_records(list: Vec<User>, cur_login: &str) -> Users {
        let next_id = list.iter().map(|u| u.id).max().unwrap_or(0) + 1;
        let cur = list.iter().position(|u| u.login == cur_login).unwrap_or(0);
        Users {
            list,
            cur,
            next_id,
            events: Vec::new(),
            rev: 1,
            last_log: Vec::new(),
            last_enabled: true,
            fallback_empty: empty_user(),
        }
    }
    pub fn has_admin(&self) -> bool {
        self.list.iter().any(|u| u.admin && u.enabled)
    }
    pub fn cur(&self) -> &User {
        if self.list.is_empty() {
            &self.fallback_empty
        } else {
            &self.list[self.cur.min(self.list.len() - 1)]
        }
    }
    pub fn cur_mut(&mut self) -> &mut User {
        if self.list.is_empty() {
            &mut self.fallback_empty
        } else {
            let i = self.cur.min(self.list.len() - 1);
            &mut self.list[i]
        }
    }
    pub fn find(&self, id: u32) -> Option<usize> { self.list.iter().position(|u| u.id == id) }
    pub fn admin_count(&self) -> usize { self.list.iter().filter(|u| u.admin && u.enabled).count() }
    pub fn is_admin(&self) -> bool { self.cur().admin }
    pub fn can_add(&self) -> bool { self.list.len() < MAX_USERS }
    /// Accounts that can appear on the lock screen.
    pub fn enabled(&self) -> Vec<usize> { (0..self.list.len()).filter(|i| self.list[*i].enabled).collect() }

    pub fn check_login(&self, login: &str) -> Result<(), &'static str> {
        let n = login.chars().count();
        if n < 2 { return Err("Account name needs at least 2 characters."); }
        if n > 24 { return Err("Account name can be at most 24 characters."); }
        let mut ch = login.chars();
        if !ch.next().map(|c| c.is_ascii_lowercase()).unwrap_or(false) { return Err("Account name must start with a lowercase letter."); }
        if !login.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-') { return Err("Use only a–z, 0–9, “-” and “_” in the account name."); }
        if RESERVED.contains(&login) { return Err("That account name is reserved by the system."); }
        if self.list.iter().any(|u| u.login == login) { return Err("An account with that name already exists."); }
        Ok(())
    }

    /// Suggest an account name from a display name (“Asha Verma” → “asha”), made unique.
    pub fn suggest_login(&self, name: &str) -> String {
        let mut s = String::new();
        for c in name.trim().chars() { if c.is_ascii_alphanumeric() { s.push(c.to_ascii_lowercase()); } else if (c == ' ' || c == '-' || c == '_') && !s.is_empty() { break; } }
        if s.chars().next().map(|c| !c.is_ascii_lowercase()).unwrap_or(true) { s.insert(0, 'u'); }
        s.truncate(20);
        if s.chars().count() < 2 { s.push('1'); }
        let base = s.clone(); let mut k = 2;
        while self.check_login(&s).is_err() && k < 99 { s = alloc::format!("{}{}", base, k); k += 1; }
        s
    }

    pub fn create(&mut self, u: NewUser, now: i64) -> Result<u32, &'static str> {
        if !self.can_add() { return Err("The user limit has been reached."); }
        let name = u.name.trim();
        if name.is_empty() { return Err("Enter the person’s full name."); }
        if name.chars().count() > 40 { return Err("The full name is too long (40 characters at most)."); }
        self.check_login(u.login)?;
        if u.pass.chars().count() < MIN_PASS { return Err("Use at least 6 characters for the passphrase."); }
        let id = self.next_id; self.next_id += 1;
        let groups = if u.admin {
            alloc::vec![String::from("wheel"), String::from("users")]
        } else {
            alloc::vec![String::from("users")]
        };
        self.list.push(User {
            id,
            login: String::from(u.login),
            name: String::from(name),
            admin: u.admin,
            pass: String::from(u.pass),
            hint: String::from(u.hint),
            color: u.color % 8,
            created: now,
            last_login: 0,
            enabled: true,
            groups,
            keyfile_hash: None,
        });
        self.events.push(UserEvent::Created { login: String::from(u.login), name: String::from(name), admin: u.admin });
        self.events.push(UserEvent::PassphraseSet { login: String::from(u.login), passphrase: String::from(u.pass) });
        self.rev += 1;
        Ok(id)
    }

    /// Create the mandatory first Admin during First-Run Setup (with optional 2FA keyfile).
    pub fn create_first_admin(
        &mut self,
        login: &str,
        name: &str,
        pass: &str,
        keyfile: Option<&[u8]>,
        now: i64,
    ) -> Result<u32, &'static str> {
        if self.has_admin() {
            return Err("An administrator already exists.");
        }
        let mut id = self.create(NewUser { login, name, pass, hint: "", admin: true, color: 0 }, now)?;
        if let Some(i) = self.find(id) {
            if let Some(kf) = keyfile.filter(|b| !b.is_empty()) {
                self.list[i].keyfile_hash = Some(hash_keyfile(login, kf));
            }
            self.cur = i;
            self.list[i].last_login = now;
            id = self.list[i].id;
        }
        self.record_login(login, id, "tty0", now, true);
        Ok(id)
    }

    pub fn verify_keyfile(&self, id: u32, provided: Option<&[u8]>) -> bool {
        let Some(i) = self.find(id) else { return false };
        match self.list[i].keyfile_hash {
            None => true,
            Some(expected) => match provided {
                Some(bytes) if !bytes.is_empty() => hash_keyfile(&self.list[i].login, bytes) == expected,
                _ => false,
            },
        }
    }

    pub fn usermod_groups(&mut self, id: u32, add_group: &str) -> Result<(), &'static str> {
        let i = self.find(id).ok_or("No such user.")?;
        let g = add_group.trim();
        if g.is_empty() {
            return Err("Invalid group name.");
        }
        if !self.list[i].groups.iter().any(|x| x == g) {
            self.list[i].groups.push(String::from(g));
            if g == "wheel" || g == "sudo" {
                self.list[i].admin = true;
                self.events.push(UserEvent::AdminChanged { login: self.list[i].login.clone(), admin: true });
            }
            self.rev += 1;
        }
        Ok(())
    }

    pub fn record_login(&mut self, login: &str, uid: u32, tty: &str, time_s: i64, success: bool) {
        if !self.last_enabled {
            return;
        }
        if self.last_log.len() >= 64 {
            self.last_log.remove(0);
        }
        self.last_log.push(LoginRecord {
            login: String::from(login),
            uid,
            tty: String::from(tty),
            time_s,
            success,
        });
    }

    pub fn set_last_enabled(&mut self, enabled: bool) {
        self.last_enabled = enabled;
        if !enabled {
            self.last_log.clear();
        }
        self.events.push(UserEvent::LastAuditToggled { enabled });
        self.rev += 1;
    }

    pub fn delete(&mut self, id: u32) -> Result<User, &'static str> {
        let i = self.find(id).ok_or("No such user.")?;
        if i == self.cur { return Err("You can’t delete the account you are signed in to."); }
        if self.list[i].admin && self.admin_count() <= 1 { return Err("The last administrator can’t be deleted."); }
        let u = self.list.remove(i);
        if i < self.cur { self.cur -= 1; }
        self.events.push(UserEvent::Deleted { login: u.login.clone() });
        self.rev += 1;
        Ok(u)
    }

    pub fn set_admin(&mut self, id: u32, admin: bool) -> Result<(), &'static str> {
        let i = self.find(id).ok_or("No such user.")?;
        if self.list[i].admin == admin { return Ok(()); }
        if !admin && self.admin_count() <= 1 { return Err("There must always be one administrator."); }
        self.list[i].admin = admin;
        self.events.push(UserEvent::AdminChanged { login: self.list[i].login.clone(), admin });
        self.rev += 1;
        Ok(())
    }

    pub fn set_enabled(&mut self, id: u32, en: bool) -> Result<(), &'static str> {
        let i = self.find(id).ok_or("No such user.")?;
        if self.list[i].enabled == en { return Ok(()); }
        if !en && i == self.cur { return Err("You can’t disable the account you are signed in to."); }
        if !en && self.list[i].admin && self.admin_count() <= 1 { return Err("The last administrator can’t be disabled."); }
        self.list[i].enabled = en;
        self.events.push(UserEvent::EnabledChanged { login: self.list[i].login.clone(), enabled: en });
        self.rev += 1;
        Ok(())
    }

    pub fn set_pass(&mut self, id: u32, pass: &str, hint: Option<&str>) -> Result<(), &'static str> {
        if pass.chars().count() < MIN_PASS { return Err("Use at least 6 characters for the passphrase."); }
        let i = self.find(id).ok_or("No such user.")?;
        self.list[i].pass = String::from(pass);
        if let Some(h) = hint { self.list[i].hint = String::from(h); }
        self.events.push(UserEvent::PassphraseSet { login: self.list[i].login.clone(), passphrase: String::from(pass) });
        self.rev += 1;
        Ok(())
    }

    /// Make `id` the signed-in user (after a successful unlock on the lock screen).
    pub fn switch_to(&mut self, id: u32, now: i64) {
        if let Some(i) = self.find(id) {
            self.list[i].last_login = now;
            let login = self.list[i].login.clone();
            self.record_login(&login, id, "tty0", now, true);
            if i != self.cur { self.cur = i; self.events.push(UserEvent::Switched { login }); self.rev += 1; }
        }
    }
}

/// 0 = too weak … 4 = strong. Length matters most; common choices are always 0.
pub fn strength(p: &str) -> usize {
    const COMMON: [&str; 10] = ["password", "123456", "12345678", "qwerty", "letmein", "kash", "kashos", "iloveyou", "admin", "welcome"];
    let n = p.chars().count();
    if n == 0 { return 0; }
    let lower = p.to_lowercase();
    if COMMON.iter().any(|c| lower == *c || (lower.contains(*c) && n < c.len() + 4)) { return 0; }
    let first = p.chars().next().unwrap();
    if p.chars().all(|c| c == first) { return 0; }
    let classes = p.chars().any(|c| c.is_ascii_lowercase()) as usize + p.chars().any(|c| c.is_ascii_uppercase()) as usize + p.chars().any(|c| c.is_ascii_digit()) as usize + p.chars().any(|c| !c.is_ascii_alphanumeric()) as usize;
    let mut s = 0;
    if n >= MIN_PASS { s += 1; }
    if n >= 10 { s += 1; }
    if n >= 14 { s += 1; }
    if classes >= 3 || n >= 20 { s += 1; }
    s.min(4)
}
pub const STRENGTH_LABEL: [&str; 5] = ["Too weak", "Weak", "Fair", "Good", "Strong"];
pub const STRENGTH_COLOR: [u32; 5] = [0xFF453A, 0xFF9F0A, 0xFFD60A, 0x30D158, 0x30D158];

/// Round avatar: the Kash mark for the first account, initials on a gradient for everyone else.
pub fn avatar(cx: &mut Ctx, c: Pt, r: f32, u: &User, fade: f32) {
    let (c0, c1) = AVATARS[(u.color % 8) as usize];
    cx.cv.fill_circle(c.x, c.y, r, Paint::Linear { p0: Pt::new(c.x - r, c.y - r), p1: Pt::new(c.x + r, c.y + r), c0: Color::hex(c0).fade(fade), c1: Color::hex(c1).fade(fade) });
    if u.id == 1 {
        crate::icons::draw_kash_mark(cx.cv, Rect::new(c.x - r * 0.68, c.y - r * 0.68, r * 1.36, r * 1.36), Color::WHITE.fade(fade), Some(Color::hex(0xB6F3FF).fade(fade)));
    } else {
        let ini = u.initials();
        cx.text_in(Rect::new(c.x - r, c.y - r, r * 2.0, r * 2.0), &ini, round(r * 0.78), Weight::Semibold, Color::WHITE.fade(fade), Align::Center);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn nu<'a>(login: &'a str, pass: &'a str, admin: bool) -> NewUser<'a> { NewUser { login, name: "Test User", pass, hint: "", admin, color: 1 } }

    #[test]
    fn creates_users_and_queues_kernel_events() {
        let mut u = Users::new();
        let id = u.create(nu("asha", "correct horse", false), 100).unwrap();
        assert_eq!(u.list.len(), 2);
        assert_eq!(u.list[u.find(id).unwrap()].role(), "Standard");
        assert!(matches!(u.events[0], UserEvent::Created { ref login, admin: false, .. } if login == "asha"));
        assert!(matches!(u.events[1], UserEvent::PassphraseSet { ref login, .. } if login == "asha"));
    }
    #[test]
    fn rejects_bad_account_names() {
        let u = Users::new();
        for bad in ["a", "User", "1abc", "has space", "root", "user", "x".repeat(30).as_str(), "naïve"] { assert!(u.check_login(bad).is_err(), "{}", bad); }
        for good in ["bob", "bob_2", "a-b", "zz"] { assert!(u.check_login(good).is_ok(), "{}", good); }
    }
    #[test]
    fn rejects_short_passphrase_blank_name_and_overflow() {
        let mut u = Users::new();
        assert!(u.create(nu("bob", "abc", false), 0).is_err());
        assert!(u.create(NewUser { login: "bob", name: "   ", pass: "long enough", hint: "", admin: false, color: 0 }, 0).is_err());
        for i in 0..MAX_USERS - 1 { let l = alloc::format!("user{}", i); u.create(nu(&l, "long enough", false), 0).unwrap(); }
        assert!(u.create(nu("one_more", "long enough", false), 0).is_err());
    }
    #[test]
    fn cannot_delete_self_or_last_admin_but_can_delete_others() {
        let mut u = Users::new();
        let me = u.cur().id;
        assert!(u.delete(me).is_err());
        let b = u.create(nu("bob", "long enough", false), 0).unwrap();
        u.events.clear();
        assert!(u.delete(b).is_ok());
        assert!(matches!(u.events[0], UserEvent::Deleted { ref login } if login == "bob"));
        // promote then try to demote the only admin
        assert!(u.set_admin(me, false).is_err());
        let c = u.create(nu("cat", "long enough", true), 0).unwrap();
        assert!(u.set_admin(me, false).is_ok(), "a second admin exists now");
        assert!(u.set_admin(c, false).is_err(), "…and now cat is the last one");
    }
    #[test]
    fn deleting_a_user_above_the_current_one_keeps_the_current_user() {
        let mut u = Users::new();
        let a = u.create(nu("amy", "long enough", true), 0).unwrap();
        u.switch_to(a, 5);
        assert_eq!(u.cur().login, "amy");
        let first = u.list[0].id;
        u.delete(first).unwrap();
        assert_eq!(u.cur().login, "amy");
    }
    #[test]
    fn switching_records_login_time_and_emits_one_event() {
        let mut u = Users::new();
        let a = u.create(nu("amy", "long enough", false), 0).unwrap(); u.events.clear();
        u.switch_to(a, 77); u.switch_to(a, 88);
        assert_eq!(u.events.len(), 1);
        assert_eq!(u.cur().last_login, 88);
    }
    #[test]
    fn disabled_accounts_leave_the_lock_screen() {
        let mut u = Users::new();
        let a = u.create(nu("amy", "long enough", false), 0).unwrap();
        assert_eq!(u.enabled().len(), 2);
        u.set_enabled(a, false).unwrap();
        assert_eq!(u.enabled().len(), 1);
        assert!(u.set_enabled(u.cur().id, false).is_err());
    }
    #[test]
    fn login_suggestions_are_valid_and_unique() {
        let mut u = Users::new();
        let s = u.suggest_login("Asha Verma"); assert_eq!(s, "asha"); u.create(nu(&s, "long enough", false), 0).unwrap();
        let s2 = u.suggest_login("Asha K"); assert_eq!(s2, "asha2"); assert!(u.check_login(&s2).is_ok());
        assert!(u.check_login(&u.suggest_login("  ")).is_ok());
        assert!(u.check_login(&u.suggest_login("9lives")).is_ok());
    }
    #[test]
    fn strength_meter_orders_sensibly() {
        assert_eq!(strength(""), 0); assert_eq!(strength("password"), 0); assert_eq!(strength("aaaaaaaaaa"), 0);
        assert!(strength("abcdef") >= 1);
        assert!(strength("Tr0ub4dor&3") > strength("troubador"));
        assert_eq!(strength("correct horse battery staple"), 4);
    }
}
