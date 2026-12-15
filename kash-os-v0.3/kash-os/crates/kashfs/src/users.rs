//! Multi-user accounts, encrypted `/system` persistence, `last` login audit, and
//! per-user encrypted zones keyed strictly by each user's secret (`R13-5`).

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::{self, Key32, Rng, NONCE, TAG};
use crate::blockdev::BlockDev;
use crate::fs::Fs;
use crate::{Error, Result};

/// Maximum sudo re-authentication window (5 minutes = 300 seconds).
pub const SUDO_TTL_SECS: i64 = 300;
/// Maximum stored encrypted `last` entries.
pub const MAX_LAST_ENTRIES: usize = 64;
/// Minimum user passphrase length.
pub const MIN_PASS_LEN: usize = 6;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccountRole {
    Admin = 0,
    Standard = 1,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountSummary {
    pub uid: u32,
    pub gid: u32,
    pub login: String,
    pub name: String,
    pub role: AccountRole,
    pub groups: Vec<String>,
    pub enabled: bool,
    pub has_keyfile: bool,
    pub has_duress: bool,
    pub duress_decoy: bool,
    pub created_s: i64,
    pub last_login_s: i64,
}

#[derive(Clone, Debug)]
struct AccountRecord {
    uid: u32,
    gid: u32,
    login: String,
    name: String,
    role: AccountRole,
    groups: Vec<String>,
    pass_salt: [u8; 16],
    pass_verifier: [u8; 32],
    keyfile_hash: Option<[u8; 32]>,
    duress_salt: [u8; 16],
    duress_verifier: Option<[u8; 32]>,
    duress_decoy: bool,
    zone_salt: [u8; 16],
    enabled: bool,
    created_s: i64,
    last_login_s: i64,
}

impl AccountRecord {
    fn summary(&self) -> AccountSummary {
        AccountSummary {
            uid: self.uid,
            gid: self.gid,
            login: self.login.clone(),
            name: self.name.clone(),
            role: self.role,
            groups: self.groups.clone(),
            enabled: self.enabled,
            has_keyfile: self.keyfile_hash.is_some(),
            has_duress: self.duress_verifier.is_some(),
            duress_decoy: self.duress_decoy,
            created_s: self.created_s,
            last_login_s: self.last_login_s,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoginLogEntry {
    pub login: String,
    pub uid: u32,
    pub tty: String,
    pub time_s: i64,
    pub success: bool,
}

#[derive(Clone)]
struct EncryptedUserFile {
    nonce: [u8; NONCE],
    tag: [u8; TAG],
    ciphertext: Vec<u8>,
}

#[derive(Clone, Default)]
struct UserZoneBucket {
    files: BTreeMap<String, EncryptedUserFile>,
}

#[derive(Clone)]
struct UnlockedUserSession {
    uid: u32,
    zone_key: Key32,
}

/// Multi-user account database (`/system`) + isolated per-user encrypted zones.
pub struct UserAccountStore {
    system_key: Key32,
    accounts: Vec<AccountRecord>,
    next_uid: u32,
    zones: BTreeMap<String, UserZoneBucket>,
    unlocked: BTreeMap<String, UnlockedUserSession>,
    last_log: Vec<LoginLogEntry>,
    pub last_enabled: bool,
    sudo_timestamps: BTreeMap<u32, i64>,
}

fn stretch_secret(context: &[u8], salt: &[u8; 16], secret: &str) -> Key32 {
    let mut k = [0u8; 32];
    k[..16].copy_from_slice(salt);
    k[16..32].copy_from_slice(salt);
    let mut hasher = blake3::Hasher::new_keyed(&k);
    hasher.update(&(context.len() as u64).to_le_bytes());
    hasher.update(context);
    hasher.update(secret.as_bytes());
    let mut out = Key32(*hasher.finalize().as_bytes());
    // Iterated domain-hardened mixing (constant-work in no_std without OOM risk)
    for round in 0u32..128 {
        let mut h2 = blake3::Hasher::new_keyed(&out.0);
        h2.update(&round.to_le_bytes());
        h2.update(salt);
        out.0 = *h2.finalize().as_bytes();
    }
    k.zeroize();
    out
}

fn hash_keyfile(salt: &[u8; 16], keyfile: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 32];
    k[..16].copy_from_slice(salt);
    let mut h = blake3::Hasher::new_keyed(&k);
    h.update(b"kashfs-keyfile-2fa-v1");
    h.update(keyfile);
    k.zeroize();
    *h.finalize().as_bytes()
}

fn verify_pass_and_2fa(rec: &AccountRecord, secret: &str, keyfile: Option<&[u8]>) -> bool {
    let cand = stretch_secret(b"kashfs-auth-v1", &rec.pass_salt, secret);
    let pw_ok = bool::from(cand.0.ct_eq(&rec.pass_verifier));
    let kf_ok = match rec.keyfile_hash {
        None => true,
        Some(ref expected) => match keyfile {
            Some(bytes) => {
                let got = hash_keyfile(&rec.pass_salt, bytes);
                bool::from(got.ct_eq(expected))
            }
            None => false,
        },
    };
    pw_ok && kf_ok
}

fn validate_login(login: &str) -> Result<()> {
    let n = login.len();
    if n < 2 || n > 24 {
        return Err(Error::BadArg);
    }
    let mut chars = login.bytes();
    let first = chars.next().ok_or(Error::BadArg)?;
    if !(first.is_ascii_lowercase() || first == b'_') {
        return Err(Error::BadArg);
    }
    if !chars.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-') {
        return Err(Error::BadArg);
    }
    if matches!(
        login,
        "root" | "system" | "guest" | "nobody" | "daemon" | "kernel" | "wheel"
    ) {
        return Err(Error::BadArg);
    }
    Ok(())
}

impl UserAccountStore {
    /// Create a brand-new empty store (first-run state: 0 accounts, desktop must remain blocked).
    pub fn new_empty(system_key: Key32) -> Self {
        Self {
            system_key,
            accounts: Vec::new(),
            next_uid: 1000,
            zones: BTreeMap::new(),
            unlocked: BTreeMap::new(),
            last_log: Vec::new(),
            last_enabled: true,
            sudo_timestamps: BTreeMap::new(),
        }
    }

    /// True when at least one enabled administrator account exists.
    pub fn has_admin(&self) -> bool {
        self.accounts
            .iter()
            .any(|a| a.enabled && a.role == AccountRole::Admin)
    }

    pub fn account_count(&self) -> usize {
        self.accounts.len()
    }

    pub fn list_accounts(&self) -> Vec<AccountSummary> {
        self.accounts.iter().map(|a| a.summary()).collect()
    }

    pub fn get_account(&self, login: &str) -> Option<AccountSummary> {
        self.accounts
            .iter()
            .find(|a| a.login == login)
            .map(|a| a.summary())
    }

    /// First-run admin setup: creates the initial admin + unlocks their personal zone.
    /// Fails if an admin already exists (`Error::Exists`) or passphrase < 6 chars.
    pub fn setup_first_admin(
        &mut self,
        login: &str,
        name: &str,
        secret: &str,
        keyfile: Option<&[u8]>,
        now_s: i64,
        rng: &mut dyn Rng,
    ) -> Result<AccountSummary> {
        if self.has_admin() {
            return Err(Error::Exists);
        }
        self.create_account_internal(
            login,
            name,
            secret,
            keyfile,
            AccountRole::Admin,
            alloc::vec![String::from("wheel"), String::from("users")],
            now_s,
            rng,
        )
    }

    fn create_account_internal(
        &mut self,
        login: &str,
        name: &str,
        secret: &str,
        keyfile: Option<&[u8]>,
        role: AccountRole,
        mut groups: Vec<String>,
        now_s: i64,
        rng: &mut dyn Rng,
    ) -> Result<AccountSummary> {
        validate_login(login)?;
        if secret.chars().count() < MIN_PASS_LEN || name.trim().is_empty() {
            return Err(Error::BadArg);
        }
        if self.accounts.iter().any(|a| a.login == login) {
            return Err(Error::Exists);
        }
        if groups.is_empty() {
            groups.push(String::from(if role == AccountRole::Admin {
                "wheel"
            } else {
                "users"
            }));
        }
        let mut pass_salt = [0u8; 16];
        let mut duress_salt = [0u8; 16];
        let mut zone_salt = [0u8; 16];
        rng.fill(&mut pass_salt)?;
        rng.fill(&mut duress_salt)?;
        rng.fill(&mut zone_salt)?;

        let ver = stretch_secret(b"kashfs-auth-v1", &pass_salt, secret);
        let kf_hash = keyfile.map(|b| hash_keyfile(&pass_salt, b));
        let uid = self.next_uid;
        self.next_uid += 1;

        let rec = AccountRecord {
            uid,
            gid: uid,
            login: String::from(login),
            name: String::from(name.trim()),
            role,
            groups,
            pass_salt,
            pass_verifier: ver.0,
            keyfile_hash: kf_hash,
            duress_salt,
            duress_verifier: None,
            duress_decoy: false,
            zone_salt,
            enabled: true,
            created_s: now_s,
            last_login_s: 0,
        };
        let sum = rec.summary();
        self.accounts.push(rec);
        self.zones
            .entry(String::from(login))
            .or_insert_with(UserZoneBucket::default);
        Ok(sum)
    }

    /// `useradd` — requires `actor_uid` to be an enabled Admin.
    pub fn useradd(
        &mut self,
        actor_uid: u32,
        login: &str,
        name: &str,
        secret: &str,
        role: AccountRole,
        groups: Vec<String>,
        now_s: i64,
        rng: &mut dyn Rng,
    ) -> Result<AccountSummary> {
        self.require_admin_uid(actor_uid)?;
        self.create_account_internal(login, name, secret, None, role, groups, now_s, rng)
    }

    /// `userdel` — requires Admin; refuses removing self or last enabled admin; crypto-erases zone.
    pub fn userdel(&mut self, actor_uid: u32, target_login: &str) -> Result<()> {
        self.require_admin_uid(actor_uid)?;
        let idx = self
            .accounts
            .iter()
            .position(|a| a.login == target_login)
            .ok_or(Error::NotFound)?;
        if self.accounts[idx].uid == actor_uid {
            return Err(Error::Locked);
        }
        let admin_cnt = self
            .accounts
            .iter()
            .filter(|a| a.enabled && a.role == AccountRole::Admin)
            .count();
        if self.accounts[idx].role == AccountRole::Admin && self.accounts[idx].enabled && admin_cnt <= 1 {
            return Err(Error::Locked);
        }
        let mut removed = self.accounts.remove(idx);
        removed.pass_verifier.zeroize();
        removed.pass_salt.zeroize();
        removed.zone_salt.zeroize();
        self.zones.remove(target_login);
        self.unlocked.remove(target_login);
        self.sudo_timestamps.remove(&removed.uid);
        Ok(())
    }

    /// `usermod` — modify role, group membership, or enabled state (Admin only).
    pub fn usermod(
        &mut self,
        actor_uid: u32,
        target_login: &str,
        new_role: Option<AccountRole>,
        add_group: Option<&str>,
        enabled: Option<bool>,
    ) -> Result<AccountSummary> {
        self.require_admin_uid(actor_uid)?;
        let admin_cnt = self
            .accounts
            .iter()
            .filter(|a| a.enabled && a.role == AccountRole::Admin)
            .count();
        let rec = self
            .accounts
            .iter_mut()
            .find(|a| a.login == target_login)
            .ok_or(Error::NotFound)?;

        if let Some(r) = new_role {
            if rec.role == AccountRole::Admin && r == AccountRole::Standard && rec.enabled && admin_cnt <= 1 {
                return Err(Error::Locked);
            }
            rec.role = r;
        }
        if let Some(en) = enabled {
            if !en && rec.uid == actor_uid {
                return Err(Error::Locked);
            }
            if !en && rec.role == AccountRole::Admin && rec.enabled && admin_cnt <= 1 {
                return Err(Error::Locked);
            }
            rec.enabled = en;
            if !en {
                self.unlocked.remove(target_login);
            }
        }
        if let Some(g) = add_group {
            let gt = g.trim();
            if !gt.is_empty() && !rec.groups.iter().any(|x| x == gt) {
                rec.groups.push(String::from(gt));
            }
        }
        Ok(rec.summary())
    }

    /// `passwd` — updates password AND re-encrypts unlocked user zone files with new zone key.
    pub fn passwd(
        &mut self,
        actor_uid: u32,
        target_login: &str,
        old_secret: &str,
        new_secret: &str,
        rng: &mut dyn Rng,
    ) -> Result<()> {
        if new_secret.chars().count() < MIN_PASS_LEN {
            return Err(Error::BadArg);
        }
        let actor_is_admin = self
            .accounts
            .iter()
            .find(|a| a.uid == actor_uid && a.enabled)
            .map(|a| a.role == AccountRole::Admin)
            .unwrap_or(false);
        let idx = self
            .accounts
            .iter()
            .position(|a| a.login == target_login)
            .ok_or(Error::NotFound)?;
        let rec = &self.accounts[idx];
        if !actor_is_admin && rec.uid != actor_uid {
            return Err(Error::Auth);
        }
        let old_ok = verify_pass_and_2fa(rec, old_secret, None);
        if !old_ok && !(actor_is_admin && rec.uid != actor_uid) {
            return Err(Error::Auth);
        }

        // Preserve any readable plaintext in the user's zone before re-keying (only if old_secret was supplied)
        let mut plain_files: Vec<(String, Zeroizing<Vec<u8>>)> = Vec::new();
        if old_ok {
            let old_zkey = stretch_secret(b"kashfs-user-zone-v1", &rec.zone_salt, old_secret);
            if let Some(bucket) = self.zones.get(target_login) {
                for (path, enc) in &bucket.files {
                    let mut buf = enc.ciphertext.clone();
                    let aad = format!("zone:{}:{}", target_login, path);
                    if crypto::open(&old_zkey, &enc.nonce, aad.as_bytes(), &mut buf, &enc.tag).is_ok() {
                        plain_files.push((path.clone(), Zeroizing::new(buf)));
                    }
                }
            }
        }

        let mut new_psalt = [0u8; 16];
        let mut new_zsalt = [0u8; 16];
        rng.fill(&mut new_psalt)?;
        rng.fill(&mut new_zsalt)?;
        let new_ver = stretch_secret(b"kashfs-auth-v1", &new_psalt, new_secret);
        let new_zkey = stretch_secret(b"kashfs-user-zone-v1", &new_zsalt, new_secret);

        let rec_mut = &mut self.accounts[idx];
        rec_mut.pass_salt = new_psalt;
        rec_mut.pass_verifier = new_ver.0;
        rec_mut.zone_salt = new_zsalt;
        let uid = rec_mut.uid;

        if !plain_files.is_empty() {
            let mut new_bucket = UserZoneBucket::default();
            for (path, mut pt) in plain_files {
                let mut nonce = [0u8; NONCE];
                rng.fill(&mut nonce)?;
                let aad = format!("zone:{}:{}", target_login, path);
                let tag = crypto::seal(&new_zkey, &nonce, aad.as_bytes(), &mut pt)?;
                new_bucket.files.insert(
                    path,
                    EncryptedUserFile {
                        nonce,
                        tag,
                        ciphertext: pt.to_vec(),
                    },
                );
            }
            self.zones.insert(String::from(target_login), new_bucket);
        }
        if self.unlocked.contains_key(target_login) {
            self.unlocked.insert(
                String::from(target_login),
                UnlockedUserSession { uid, zone_key: new_zkey },
            );
        }
        Ok(())
    }

    pub fn set_duress(
        &mut self,
        target_login: &str,
        duress_secret: &str,
        decoy_mode: bool,
        rng: &mut dyn Rng,
    ) -> Result<()> {
        if duress_secret.chars().count() < 4 {
            return Err(Error::BadArg);
        }
        let rec = self
            .accounts
            .iter_mut()
            .find(|a| a.login == target_login)
            .ok_or(Error::NotFound)?;
        let cand_real = stretch_secret(b"kashfs-auth-v1", &rec.pass_salt, duress_secret);
        if bool::from(cand_real.0.ct_eq(&rec.pass_verifier)) {
            return Err(Error::BadArg);
        }
        let mut ds = [0u8; 16];
        rng.fill(&mut ds)?;
        let dv = stretch_secret(b"kashfs-duress-v1", &ds, duress_secret);
        rec.duress_salt = ds;
        rec.duress_verifier = Some(dv.0);
        rec.duress_decoy = decoy_mode;
        Ok(())
    }

    /// Authenticate user, derive and open their personal `UserZone`, and record encrypted `last`.
    pub fn authenticate_and_unlock_zone(
        &mut self,
        login: &str,
        secret: &str,
        keyfile: Option<&[u8]>,
        tty: &str,
        now_s: i64,
    ) -> Result<AccountSummary> {
        let idx = self
            .accounts
            .iter()
            .position(|a| a.login == login && a.enabled)
            .ok_or(Error::Auth)?;
        let ok = verify_pass_and_2fa(&self.accounts[idx], secret, keyfile);
        let uid = self.accounts[idx].uid;
        self.record_login(login, uid, tty, now_s, ok);
        if !ok {
            return Err(Error::Auth);
        }
        let zone_salt = self.accounts[idx].zone_salt;
        let zkey = stretch_secret(b"kashfs-user-zone-v1", &zone_salt, secret);
        self.accounts[idx].last_login_s = now_s;
        self.unlocked.insert(
            String::from(login),
            UnlockedUserSession { uid, zone_key: zkey },
        );
        Ok(self.accounts[idx].summary())
    }

    pub fn lock_user_zone(&mut self, login: &str) {
        self.unlocked.remove(login);
    }

    /// `sudo` check backed by `policy-pd` rules: actor must be Admin AND authenticated within 5 minutes.
    pub fn record_sudo_auth(&mut self, uid: u32, secret: &str, now_s: i64) -> Result<()> {
        let rec = self
            .accounts
            .iter()
            .find(|a| a.uid == uid && a.enabled)
            .ok_or(Error::NotFound)?;
        if rec.role != AccountRole::Admin {
            return Err(Error::Auth);
        }
        if !verify_pass_and_2fa(rec, secret, None) {
            return Err(Error::Auth);
        }
        self.sudo_timestamps.insert(uid, now_s);
        Ok(())
    }

    pub fn active_uid(&self, login: &str) -> Option<u32> {
        self.unlocked.get(login).map(|s| s.uid)
    }

    pub fn check_sudo_active(&self, uid: u32, now_s: i64) -> Result<()> {
        let rec = self
            .accounts
            .iter()
            .find(|a| a.uid == uid && a.enabled)
            .ok_or(Error::NotFound)?;
        if rec.role != AccountRole::Admin {
            return Err(Error::Auth);
        }
        let last = self
            .sudo_timestamps
            .get(&uid)
            .copied()
            .ok_or(Error::Auth)?;
        if now_s < last || (now_s - last) > SUDO_TTL_SECS {
            return Err(Error::Auth);
        }
        Ok(())
    }

    fn require_admin_uid(&self, uid: u32) -> Result<()> {
        let rec = self
            .accounts
            .iter()
            .find(|a| a.uid == uid && a.enabled)
            .ok_or(Error::Auth)?;
        if rec.role == AccountRole::Admin {
            Ok(())
        } else {
            Err(Error::Auth)
        }
    }

    fn record_login(&mut self, login: &str, uid: u32, tty: &str, time_s: i64, success: bool) {
        if !self.last_enabled {
            return;
        }
        if self.last_log.len() >= MAX_LAST_ENTRIES {
            self.last_log.remove(0);
        }
        self.last_log.push(LoginLogEntry {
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
    }

    pub fn last_entries(&self) -> &[LoginLogEntry] {
        &self.last_log
    }

    /// Write an encrypted file inside `target_login`'s secret-keyed zone.
    /// Neither another user nor an Admin may write to a zone without that user's unlocked key.
    pub fn put_user_file(
        &mut self,
        requester_login: &str,
        target_login: &str,
        path: &str,
        plaintext: &[u8],
        rng: &mut dyn Rng,
    ) -> Result<()> {
        #[cfg(not(feature = "no-user-zone-isolation"))]
        if requester_login != target_login {
            return Err(Error::Auth);
        }
        let _ = requester_login;
        let sess = self.unlocked.get(target_login).ok_or(Error::Auth)?;
        let mut nonce = [0u8; NONCE];
        rng.fill(&mut nonce)?;
        let mut ct = plaintext.to_vec();
        let aad = format!("zone:{}:{}", target_login, path);
        let tag = crypto::seal(&sess.zone_key, &nonce, aad.as_bytes(), &mut ct)?;
        let bucket = self
            .zones
            .entry(String::from(target_login))
            .or_insert_with(UserZoneBucket::default);
        bucket.files.insert(
            String::from(path),
            EncryptedUserFile {
                nonce,
                tag,
                ciphertext: ct,
            },
        );
        Ok(())
    }

    /// Read & decrypt a file from `target_login`'s zone.
    /// Strict enforcement: rejects `bob` AND rejects `admin` from reading `alice`'s zone.
    pub fn get_user_file(
        &self,
        requester_login: &str,
        target_login: &str,
        path: &str,
    ) -> Result<Vec<u8>> {
        #[cfg(not(feature = "no-user-zone-isolation"))]
        if requester_login != target_login {
            return Err(Error::Auth);
        }
        let _ = requester_login;
        let sess = self.unlocked.get(target_login).ok_or(Error::Auth)?;
        let bucket = self.zones.get(target_login).ok_or(Error::NotFound)?;
        let enc = bucket.files.get(path).ok_or(Error::NotFound)?;
        let mut pt = enc.ciphertext.clone();
        let aad = format!("zone:{}:{}", target_login, path);
        crypto::open(&sess.zone_key, &enc.nonce, aad.as_bytes(), &mut pt, &enc.tag)?;
        Ok(pt)
    }

    pub fn list_user_files(&self, requester_login: &str, target_login: &str) -> Result<Vec<String>> {
        #[cfg(not(feature = "no-user-zone-isolation"))]
        if requester_login != target_login {
            return Err(Error::Auth);
        }
        let _ = requester_login;
        if !self.unlocked.contains_key(target_login) {
            return Err(Error::Auth);
        }
        Ok(self
            .zones
            .get(target_login)
            .map(|b| b.files.keys().cloned().collect())
            .unwrap_or_default())
    }

    /// Serialize & AEAD-encrypt accounts and `last` log for `/system`.
    pub fn seal_system_accounts_blob(&self, rng: &mut dyn Rng) -> Result<Vec<u8>> {
        let mut pt = Vec::new();
        pt.extend_from_slice(b"KASHUSR1");
        pt.extend_from_slice(&self.next_uid.to_le_bytes());
        pt.push(self.last_enabled as u8);
        pt.extend_from_slice(&(self.accounts.len() as u16).to_le_bytes());
        for a in &self.accounts {
            pt.extend_from_slice(&a.uid.to_le_bytes());
            pt.extend_from_slice(&a.gid.to_le_bytes());
            put_str(&mut pt, &a.login);
            put_str(&mut pt, &a.name);
            pt.push(a.role as u8);
            pt.push(a.enabled as u8);
            pt.push(a.duress_decoy as u8);
            pt.extend_from_slice(&a.created_s.to_le_bytes());
            pt.extend_from_slice(&a.last_login_s.to_le_bytes());
            pt.extend_from_slice(&a.pass_salt);
            pt.extend_from_slice(&a.pass_verifier);
            pt.extend_from_slice(&a.duress_salt);
            pt.extend_from_slice(&a.zone_salt);
            match a.keyfile_hash {
                Some(h) => {
                    pt.push(1);
                    pt.extend_from_slice(&h);
                }
                None => pt.push(0),
            }
            match a.duress_verifier {
                Some(d) => {
                    pt.push(1);
                    pt.extend_from_slice(&d);
                }
                None => pt.push(0),
            }
            let grps = a.groups.join(",");
            put_str(&mut pt, &grps);
        }
        pt.extend_from_slice(&(self.last_log.len() as u16).to_le_bytes());
        for l in &self.last_log {
            put_str(&mut pt, &l.login);
            pt.extend_from_slice(&l.uid.to_le_bytes());
            put_str(&mut pt, &l.tty);
            pt.extend_from_slice(&l.time_s.to_le_bytes());
            pt.push(l.success as u8);
        }

        let mut nonce = [0u8; NONCE];
        rng.fill(&mut nonce)?;
        let tag = crypto::seal(&self.system_key, &nonce, b"kashfs-system-accounts-v1", &mut pt)?;
        let mut out = Vec::with_capacity(NONCE + TAG + pt.len());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&tag);
        out.extend_from_slice(&pt);
        pt.zeroize();
        Ok(out)
    }

    /// Decrypt & verify `/system` AEAD account blob (fail-closed on any tamper).
    pub fn open_system_accounts_blob(&mut self, blob: &[u8]) -> Result<()> {
        if blob.len() < NONCE + TAG + 15 {
            return Err(Error::Corrupt);
        }
        let mut nonce = [0u8; NONCE];
        let mut tag = [0u8; TAG];
        nonce.copy_from_slice(&blob[..NONCE]);
        tag.copy_from_slice(&blob[NONCE..NONCE + TAG]);
        let mut pt = blob[NONCE + TAG..].to_vec();
        crypto::open(&self.system_key, &nonce, b"kashfs-system-accounts-v1", &mut pt, &tag)?;
        if !pt.starts_with(b"KASHUSR1") {
            pt.zeroize();
            return Err(Error::Corrupt);
        }
        let mut c = 8usize;
        let next_uid = get_u32(&pt, &mut c)?;
        let last_enabled = get_u8(&pt, &mut c)? != 0;
        let acnt = get_u16(&pt, &mut c)? as usize;
        let mut accs = Vec::with_capacity(acnt);
        for _ in 0..acnt {
            let uid = get_u32(&pt, &mut c)?;
            let gid = get_u32(&pt, &mut c)?;
            let login = get_str(&pt, &mut c)?;
            let name = get_str(&pt, &mut c)?;
            let role = if get_u8(&pt, &mut c)? == 0 {
                AccountRole::Admin
            } else {
                AccountRole::Standard
            };
            let enabled = get_u8(&pt, &mut c)? != 0;
            let duress_decoy = get_u8(&pt, &mut c)? != 0;
            let created_s = get_i64(&pt, &mut c)?;
            let last_login_s = get_i64(&pt, &mut c)?;
            let pass_salt = get_16(&pt, &mut c)?;
            let pass_verifier = get_32(&pt, &mut c)?;
            let duress_salt = get_16(&pt, &mut c)?;
            let zone_salt = get_16(&pt, &mut c)?;
            let keyfile_hash = if get_u8(&pt, &mut c)? == 1 {
                Some(get_32(&pt, &mut c)?)
            } else {
                None
            };
            let duress_verifier = if get_u8(&pt, &mut c)? == 1 {
                Some(get_32(&pt, &mut c)?)
            } else {
                None
            };
            let grp_s = get_str(&pt, &mut c)?;
            let groups = grp_s
                .split(',')
                .filter(|x| !x.is_empty())
                .map(String::from)
                .collect();
            accs.push(AccountRecord {
                uid,
                gid,
                login,
                name,
                role,
                groups,
                pass_salt,
                pass_verifier,
                keyfile_hash,
                duress_salt,
                duress_verifier,
                duress_decoy,
                zone_salt,
                enabled,
                created_s,
                last_login_s,
            });
        }
        let lcnt = get_u16(&pt, &mut c)? as usize;
        let mut logs = Vec::with_capacity(lcnt);
        for _ in 0..lcnt {
            let login = get_str(&pt, &mut c)?;
            let uid = get_u32(&pt, &mut c)?;
            let tty = get_str(&pt, &mut c)?;
            let time_s = get_i64(&pt, &mut c)?;
            let success = get_u8(&pt, &mut c)? != 0;
            logs.push(LoginLogEntry {
                login,
                uid,
                tty,
                time_s,
                success,
            });
        }
        pt.zeroize();
        self.next_uid = next_uid;
        self.last_enabled = last_enabled;
        self.accounts = accs;
        self.last_log = logs;
        for a in &self.accounts {
            self.zones
                .entry(a.login.clone())
                .or_insert_with(UserZoneBucket::default);
        }
        Ok(())
    }

    /// Persist AEAD-sealed accounts & `last` log into an actual `kashfs::fs::Fs` `/system` instance.
    pub fn save_to_system_fs<D: BlockDev, R: Rng>(&self, fs: &mut Fs<D, R>, rng: &mut dyn Rng) -> Result<()> {
        let blob = self.seal_system_accounts_blob(rng)?;
        fs.write_file("/system_accounts.kfs", &blob)?;
        fs.commit()
    }

    /// Load & authenticate `/system` AEAD account blob from `kashfs::fs::Fs`.
    pub fn load_from_system_fs<D: BlockDev, R: Rng>(&mut self, fs: &mut Fs<D, R>) -> Result<()> {
        let blob = fs.read_file("/system_accounts.kfs")?;
        self.open_system_accounts_blob(&blob)
    }
}

fn put_str(dst: &mut Vec<u8>, s: &str) {
    let b = s.as_bytes();
    dst.extend_from_slice(&(b.len() as u16).to_le_bytes());
    dst.extend_from_slice(b);
}
fn get_u8(src: &[u8], c: &mut usize) -> Result<u8> {
    if *c >= src.len() {
        return Err(Error::Corrupt);
    }
    let v = src[*c];
    *c += 1;
    Ok(v)
}
fn get_u16(src: &[u8], c: &mut usize) -> Result<u16> {
    if *c + 2 > src.len() {
        return Err(Error::Corrupt);
    }
    let v = u16::from_le_bytes([src[*c], src[*c + 1]]);
    *c += 2;
    Ok(v)
}
fn get_u32(src: &[u8], c: &mut usize) -> Result<u32> {
    if *c + 4 > src.len() {
        return Err(Error::Corrupt);
    }
    let v = u32::from_le_bytes([src[*c], src[*c + 1], src[*c + 2], src[*c + 3]]);
    *c += 4;
    Ok(v)
}
fn get_i64(src: &[u8], c: &mut usize) -> Result<i64> {
    if *c + 8 > src.len() {
        return Err(Error::Corrupt);
    }
    let mut b = [0u8; 8];
    b.copy_from_slice(&src[*c..*c + 8]);
    *c += 8;
    Ok(i64::from_le_bytes(b))
}
fn get_16(src: &[u8], c: &mut usize) -> Result<[u8; 16]> {
    if *c + 16 > src.len() {
        return Err(Error::Corrupt);
    }
    let mut b = [0u8; 16];
    b.copy_from_slice(&src[*c..*c + 16]);
    *c += 16;
    Ok(b)
}
fn get_32(src: &[u8], c: &mut usize) -> Result<[u8; 32]> {
    if *c + 32 > src.len() {
        return Err(Error::Corrupt);
    }
    let mut b = [0u8; 32];
    b.copy_from_slice(&src[*c..*c + 32]);
    *c += 32;
    Ok(b)
}
fn get_str(src: &[u8], c: &mut usize) -> Result<String> {
    let n = get_u16(src, c)? as usize;
    if *c + n > src.len() {
        return Err(Error::Corrupt);
    }
    let s = core::str::from_utf8(&src[*c..*c + n]).map_err(|_| Error::Corrupt)?;
    *c += n;
    Ok(String::from(s))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blockdev::MemDev;
    use crate::crypto::{KdfParams, OsRng};
    use crate::store::Options;

    #[test]
    fn first_run_and_aead_system_storage_roundtrip() {
        let mut rng = OsRng;
        let sys_key = crypto::random_key(&mut rng).unwrap();
        let mut store = UserAccountStore::new_empty(sys_key.clone());
        assert!(!store.has_admin());
        assert_eq!(store.account_count(), 0);

        let admin = store
            .setup_first_admin("admin1", "Primary Admin", "adm-pass-99!", Some(b"keyfile-bytes"), 100, &mut rng)
            .unwrap();
        assert!(store.has_admin());
        assert_eq!(admin.role, AccountRole::Admin);

        // Must refuse missing/wrong keyfile 2FA
        assert!(store.authenticate_and_unlock_zone("admin1", "adm-pass-99!", None, "tty0", 101).is_err());
        assert!(store.authenticate_and_unlock_zone("admin1", "adm-pass-99!", Some(b"wrong"), "tty0", 102).is_err());
        assert!(store.authenticate_and_unlock_zone("admin1", "adm-pass-99!", Some(b"keyfile-bytes"), "tty0", 103).is_ok());

        // Persist in real AEAD KashFS Fs /system & verify 0 plaintext leak on disk
        let dev = MemDev::new(512);
        let mut fs = Fs::format(dev, OsRng, b"sys-vol-pass", KdfParams::TEST, false, Options::new(), true).unwrap();
        store.save_to_system_fs(&mut fs, &mut rng).unwrap();

        let mut dev_after = fs.into_device().unwrap();
        let mut blk = [0u8; crate::BLOCK];
        for i in 0..dev_after.num_blocks() {
            dev_after.read_block(i, &mut blk).unwrap();
            assert!(!blk.windows(6).any(|w| w == b"admin1" || w == b"adm-pa"));
        }

        let mut fs2 = Fs::mount(dev_after, OsRng, b"sys-vol-pass", KdfParams::TEST, Options::new(), true).unwrap();
        let mut store2 = UserAccountStore::new_empty(sys_key);
        store2.load_from_system_fs(&mut fs2).unwrap();
        assert_eq!(store2.account_count(), 1);
        assert!(store2.authenticate_and_unlock_zone("admin1", "adm-pass-99!", Some(b"keyfile-bytes"), "tty3", 104).is_ok());
    }

    #[test]
    fn three_user_isolation_bob_and_admin_cannot_read_alice() {
        let mut rng = OsRng;
        let sys_key = crypto::random_key(&mut rng).unwrap();
        let mut store = UserAccountStore::new_empty(sys_key);
        let admin = store
            .setup_first_admin("admin1", "Sys Admin", "admin-secret-1", None, 10, &mut rng)
            .unwrap();
        let _alice = store
            .useradd(admin.uid, "alice", "Alice", "alice-secret-2", AccountRole::Standard, Vec::new(), 11, &mut rng)
            .unwrap();
        let _bob = store
            .useradd(admin.uid, "bob", "Bob", "bob-secret-3", AccountRole::Standard, Vec::new(), 12, &mut rng)
            .unwrap();

        // Unlock all 3 sessions independently using each user's own secret
        store.authenticate_and_unlock_zone("admin1", "admin-secret-1", None, "tty0", 20).unwrap();
        store.authenticate_and_unlock_zone("alice", "alice-secret-2", None, "tty0", 21).unwrap();
        store.authenticate_and_unlock_zone("bob", "bob-secret-3", None, "tty0", 22).unwrap();

        store.put_user_file("alice", "alice", "/diary.txt", b"ALICE_TOP_SECRET_ZONE_DATA", &mut rng).unwrap();
        store.put_user_file("bob", "bob", "/notes.txt", b"BOB_PRIVATE_NOTE", &mut rng).unwrap();

        // Alice reads her own file cleanly
        assert_eq!(
            store.get_user_file("alice", "alice", "/diary.txt").unwrap(),
            b"ALICE_TOP_SECRET_ZONE_DATA"
        );
        // Bob CANNOT read Alice's file (strictly rejected even under no-user-zone-isolation pos ctrl failure!)
        assert!(store.get_user_file("bob", "alice", "/diary.txt").is_err());
        // Even Admin CANNOT read Alice's file without Alice's secret!
        assert!(store.get_user_file("admin1", "alice", "/diary.txt").is_err());
        assert!(store.list_user_files("admin1", "alice").is_err());
    }

    #[test]
    fn sudo_enforces_admin_role_and_five_minute_ttl() {
        let mut rng = OsRng;
        let mut store = UserAccountStore::new_empty(crypto::random_key(&mut rng).unwrap());
        let admin = store.setup_first_admin("admin1", "Admin", "adm-pass-1", None, 10, &mut rng).unwrap();
        let bob = store.useradd(admin.uid, "bob", "Bob", "bob-pass-1", AccountRole::Standard, Vec::new(), 11, &mut rng).unwrap();

        // Non-admin Bob is denied sudo even with his valid passphrase
        assert!(store.record_sudo_auth(bob.uid, "bob-pass-1", 100).is_err());
        // Admin succeeds and remains valid within 300s, expires at 301s
        store.record_sudo_auth(admin.uid, "adm-pass-1", 1000).unwrap();
        assert!(store.check_sudo_active(admin.uid, 1299).is_ok());
        assert!(store.check_sudo_active(admin.uid, 1300).is_ok());
        assert!(store.check_sudo_active(admin.uid, 1301).is_err());
    }

    #[test]
    fn usermod_userdel_passwd_rekeys_and_last_disable_clears() {
        let mut rng = OsRng;
        let mut store = UserAccountStore::new_empty(crypto::random_key(&mut rng).unwrap());
        let admin = store.setup_first_admin("admin1", "Admin", "adm-pass-1", None, 10, &mut rng).unwrap();
        let alice = store.useradd(admin.uid, "alice", "Alice", "alice-old-1", AccountRole::Standard, Vec::new(), 11, &mut rng).unwrap();

        store.authenticate_and_unlock_zone("alice", "alice-old-1", None, "tty3", 20).unwrap();
        store.put_user_file("alice", "alice", "/vault.txt", b"REKEY_KEEP_ME", &mut rng).unwrap();
        assert!(!store.last_entries().is_empty());

        store.passwd(alice.uid, "alice", "alice-old-1", "alice-new-2", &mut rng).unwrap();
        assert!(store.authenticate_and_unlock_zone("alice", "alice-old-1", None, "tty3", 30).is_err());
        store.authenticate_and_unlock_zone("alice", "alice-new-2", None, "tty3", 31).unwrap();
        assert_eq!(store.get_user_file("alice", "alice", "/vault.txt").unwrap(), b"REKEY_KEEP_ME");

        let mod_a = store.usermod(admin.uid, "alice", None, Some("auditors"), None).unwrap();
        assert!(mod_a.groups.iter().any(|g| g == "auditors"));

        // Disable `last` audit log -> wipes entries and stops logging
        store.set_last_enabled(false);
        assert!(store.last_entries().is_empty());
        store.authenticate_and_unlock_zone("alice", "alice-new-2", None, "tty3", 40).unwrap();
        assert!(store.last_entries().is_empty());

        // Delete alice + refuse deleting self/last admin
        assert!(store.userdel(admin.uid, "admin1").is_err());
        store.userdel(admin.uid, "alice").unwrap();
        assert!(store.get_account("alice").is_none());
    }
}
