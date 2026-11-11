//! The KashFS namespace and its rules.
//!
//!   /                       virtual root: exists only here, nothing called "personal" is on disk
//!   |- system/              OS core and configuration
//!   |- application/
//!   |   |- cli/             command-line programs
//!   |   `- gui/             graphical programs
//!   |- driver/              drivers and kernel modules
//!   `- personal/            all user data (the private vault)
//!
//! v0.2: every zone is its own encrypted volume (own header, Key Table, chunks, keys) on its own
//! block device or block range. Wiping or locking one zone does not touch the others.
//!
//! The rules below are enforced by this router. Your kernel must send every path-based call
//! through it, and must ask `can_exec` before loading a program.
//!
//! Running it as isolated services (seL4 / Microkit style, or your own kernel):
//!   * storage driver domain: only the SD controller registers and one DMA buffer; it implements
//!     `BlockDev` over IPC and never sees a key;
//!   * KashFS server domain: owns the keys and one `Kash`; the only code that sees plaintext paths;
//!   * container domains (FAT32 parsers, databases, ...): get ONE `Volume` each over IPC, nothing else;
//!   * session domain: asks for the passphrase and calls `open_zone` / `lock` / `touch`.

use alloc::string::String;
use alloc::vec::Vec;
use zeroize::Zeroizing;

use crate::blockdev::BlockDev;
use crate::crypto::{KdfParams, Rng};
use crate::fs::{Anchor, DirEntry, Fs, Kind, Volume};
use crate::store::Options;
use crate::{Error, Result};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Zone {
    System = 0,
    Application = 1,
    Driver = 2,
    Personal = 3,
}

#[derive(Clone, Copy, Debug)]
pub struct Policy {
    /// Writable at runtime? If false, only in update mode.
    pub writable: bool,
    /// May programs be loaded from here?
    pub allow_exec: bool,
    /// Double encryption (AES-256-CTR inside XChaCha20-Poly1305).
    pub cascade: bool,
    /// Commit after every change (small window for uncommitted data).
    pub autocommit: bool,
    /// Keys live in RAM only while the user is logged in (`lock` / `tick` / `panic_wipe` remove them).
    pub user_unlock: bool,
}

impl Zone {
    pub const ALL: [Zone; 4] = [Zone::System, Zone::Application, Zone::Driver, Zone::Personal];

    pub fn name(self) -> &'static str {
        match self {
            Zone::System => "system",
            Zone::Application => "application",
            Zone::Driver => "driver",
            Zone::Personal => "personal",
        }
    }

    pub fn policy(self) -> Policy {
        match self {
            Zone::System | Zone::Application | Zone::Driver => Policy {
                writable: false,
                allow_exec: true,
                cascade: false,
                autocommit: false,
                user_unlock: false,
            },
            Zone::Personal => Policy {
                writable: true,
                allow_exec: false,
                cascade: true,
                autocommit: true,
                user_unlock: true,
            },
        }
    }
}

/// "/application/cli/tool" -> (Application, "/cli/tool"). "/system" -> (System, "/").
pub fn route(path: &str) -> Result<(Zone, &str)> {
    let rest = path.strip_prefix('/').ok_or(Error::BadPath)?;
    let (first, tail) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let zone = Zone::ALL
        .iter()
        .copied()
        .find(|z| z.name() == first)
        .ok_or(Error::NotFound)?;
    Ok((zone, tail))
}

/// /application may only contain "cli" and "gui" at its top level.
fn app_layout_ok(tail: &str) -> bool {
    let t = tail.trim_start_matches('/');
    if t.is_empty() {
        return true;
    }
    let first = t.split('/').next().unwrap_or("");
    first == "cli" || first == "gui"
}

pub struct Kash<D: BlockDev, R: Rng> {
    zones: [Option<Fs<D, R>>; 4],
    update_mode: bool,
    last_touch_ms: u64,
    idle_limit_ms: u64,
    /// Devices of zones that reported tampering (their keys are already wiped).
    quarantined: Vec<(Zone, D)>,
}

impl<D: BlockDev, R: Rng> Kash<D, R> {
    pub fn new() -> Self {
        Kash {
            zones: [None, None, None, None],
            update_mode: false,
            last_touch_ms: 0,
            idle_limit_ms: 0,
            quarantined: Vec::new(),
        }
    }

    /// Format a zone on `dev` and attach it. For /application this also creates cli/ and gui/.
    pub fn create_zone(
        &mut self,
        zone: Zone,
        dev: D,
        rng: R,
        pass: &[u8],
        kdf: KdfParams,
        fill_random: bool,
        opts: Options,
    ) -> Result<()> {
        let p = zone.policy();
        let mut fs = Fs::format(dev, rng, pass, kdf, fill_random, opts.cascade(p.cascade), p.autocommit)?;
        if zone == Zone::Application {
            fs.mkdir("/cli")?;
            fs.mkdir("/gui")?;
            fs.commit()?;
        }
        self.zones[zone as usize] = Some(fs);
        Ok(())
    }

    /// Unlock an existing zone and attach it.
    pub fn open_zone(
        &mut self,
        zone: Zone,
        dev: D,
        rng: R,
        pass: &[u8],
        kdf: KdfParams,
        opts: Options,
    ) -> Result<()> {
        self.open_zone_anchored(zone, dev, rng, pass, kdf, opts, None)
    }

    /// Like `open_zone`, but refuses a disk older than `anchor` (see `Kash::anchor`). Keep the
    /// anchor in a TPM NV counter, on a USB token, or in protected memory: not on the disk.
    pub fn open_zone_anchored(
        &mut self,
        zone: Zone,
        dev: D,
        rng: R,
        pass: &[u8],
        kdf: KdfParams,
        opts: Options,
        anchor: Option<&Anchor>,
    ) -> Result<()> {
        let p = zone.policy();
        let fs = Fs::mount_anchored(dev, rng, pass, kdf, opts.cascade(p.cascade), p.autocommit, anchor)?;
        self.zones[zone as usize] = Some(fs);
        Ok(())
    }

    /// The zone's current anchor. Save it outside the disk after every commit you care about.
    pub fn anchor(&self, zone: Zone) -> Result<Anchor> {
        match self.zones[zone as usize].as_ref() {
            Some(fs) => Ok(fs.anchor()),
            None => Err(Error::Locked),
        }
    }

    /// Lock a zone: commit, drop all keys from RAM, give the device back for a later re-open.
    pub fn lock(&mut self, zone: Zone) -> Result<Option<D>> {
        match self.zones[zone as usize].take() {
            Some(fs) => Ok(Some(fs.into_device()?)),
            None => Ok(None),
        }
    }

    /// Emergency: destroy the zone's header right now (no commit) and wipe its keys.
    /// On flash the card may keep an old copy of the header; for a real wipe also destroy the keyfile.
    pub fn panic_wipe(&mut self, zone: Zone) -> Result<Option<D>> {
        match self.zones[zone as usize].take() {
            Some(fs) => Ok(Some(fs.panic_wipe()?)),
            None => Ok(None),
        }
    }

    /// Update mode lets the OS write to the read-only zones (install / update). Leaving it
    /// commits them.
    pub fn set_update_mode(&mut self, on: bool) -> Result<()> {
        if !on && self.update_mode {
            for z in Zone::ALL {
                if !z.policy().writable {
                    if let Some(fs) = self.zones[z as usize].as_mut() {
                        fs.commit()?;
                    }
                }
            }
        }
        self.update_mode = on;
        Ok(())
    }

    // ---- idle lock ------------------------------------------------------------------------

    /// Lock the user zones after this many milliseconds without `touch` (0 = never).
    pub fn set_idle_lock(&mut self, ms: u64) {
        self.idle_limit_ms = ms;
    }

    /// Call on user activity (key press, syscall from a user program) with your monotonic clock.
    pub fn touch(&mut self, now_ms: u64) {
        self.last_touch_ms = now_ms;
    }

    /// Call from a timer. Locks every zone with `user_unlock` that has been idle too long and
    /// returns their devices so they can be re-opened later.
    pub fn tick(&mut self, now_ms: u64) -> Result<Vec<(Zone, D)>> {
        let mut locked: Vec<(Zone, D)> = Vec::new();
        if self.idle_limit_ms == 0 || now_ms.saturating_sub(self.last_touch_ms) < self.idle_limit_ms {
            return Ok(locked);
        }
        for z in Zone::ALL {
            if z.policy().user_unlock {
                if let Some(dev) = self.lock(z)? {
                    locked.push((z, dev));
                }
            }
        }
        Ok(locked)
    }

    /// Devices of zones that were shut down after tamper detection. Raise an alarm, then decide
    /// what to do with them.
    pub fn take_quarantined(&mut self) -> Vec<(Zone, D)> {
        core::mem::take(&mut self.quarantined)
    }

    // ---- paths ----------------------------------------------------------------------------

    pub fn mkdir(&mut self, path: &str) -> Result<()> {
        let (zone, fs, p) = self.target(path, true)?;
        let r = fs.mkdir(p);
        self.after(zone, r)
    }

    pub fn write_file(&mut self, path: &str, data: &[u8]) -> Result<()> {
        let (zone, fs, p) = self.target(path, true)?;
        let r = fs.write_file(p, data);
        self.after(zone, r)
    }

    pub fn read_file(&mut self, path: &str) -> Result<Zeroizing<Vec<u8>>> {
        let (zone, fs, p) = self.target(path, false)?;
        let r = fs.read_file(p);
        self.after(zone, r)
    }

    pub fn remove(&mut self, path: &str) -> Result<()> {
        let (zone, fs, p) = self.target(path, true)?;
        let r = fs.remove(p);
        self.after(zone, r)
    }

    /// Create a sparse file that other formats can use as a disk (see `volume`).
    pub fn create_volume(&mut self, path: &str, size: u64) -> Result<()> {
        let (zone, fs, p) = self.target(path, true)?;
        let r = fs.create_volume(p, size);
        self.after(zone, r)
    }

    /// Open a file as a block device. Give a container or foreign filesystem driver ONLY this
    /// `Volume`, never the `Kash`: if its parser is exploited, the damage stays inside that file.
    pub fn volume(&mut self, path: &str) -> Result<Volume<'_, D, R>> {
        let (_, fs, p) = self.target(path, true)?;
        fs.open_volume(p)
    }

    // ---- added by the Kash OS integration (v0.3) -----------------------------------------
    // Block I/O on a volume file that goes through `target()` and `after()`. Two reasons:
    //  * a `Tamper` found while serving a virtual disk quarantines the zone exactly like every
    //    other call does (`volume()` returns a borrowed `Volume` and cannot do that);
    //  * read-only zones (/system, /application, /driver) can be READ without update mode, so
    //    read-only template disks can be served from them.

    /// Read one 4 KiB block of a volume file. Works in every zone, including read-only ones.
    pub fn volume_read(&mut self, path: &str, lba: u64, out: &mut [u8; crate::BLOCK]) -> Result<()> {
        let (zone, fs, p) = self.target(path, false)?;
        let r = match fs.open_volume(p) {
            Ok(mut v) => v.read_block(lba, out),
            Err(e) => Err(e),
        };
        self.after(zone, r)
    }

    /// Write one 4 KiB block of a volume file. Needs a writable zone (or update mode).
    pub fn volume_write(&mut self, path: &str, lba: u64, data: &[u8; crate::BLOCK]) -> Result<()> {
        let (zone, fs, p) = self.target(path, true)?;
        let r = match fs.open_volume(p) {
            Ok(mut v) => v.write_block(lba, data),
            Err(e) => Err(e),
        };
        self.after(zone, r)
    }

    /// Make a volume file's writes durable (commits).
    pub fn volume_flush(&mut self, path: &str) -> Result<()> {
        let (zone, fs, p) = self.target(path, true)?;
        let r = match fs.open_volume(p) {
            Ok(mut v) => v.flush(),
            Err(e) => Err(e),
        };
        self.after(zone, r)
    }

    /// Size of a volume file in 4 KiB blocks.
    pub fn volume_blocks(&mut self, path: &str) -> Result<u64> {
        let (zone, fs, p) = self.target(path, false)?;
        let r = match fs.open_volume(p) {
            Ok(v) => Ok(v.num_blocks()),
            Err(e) => Err(e),
        };
        self.after(zone, r)
    }

    /// "/" lists the four zones (virtual). Anything else is listed from its zone.
    pub fn list(&mut self, path: &str) -> Result<Vec<DirEntry>> {
        if path.starts_with('/') && path.trim_matches('/').is_empty() {
            return Ok(Zone::ALL
                .iter()
                .map(|z| DirEntry { name: String::from(z.name()), kind: Kind::Dir, size: 0 })
                .collect());
        }
        let (zone, fs, p) = self.target(path, false)?;
        let r = fs.list(p);
        self.after(zone, r)
    }

    /// May the loader run a program from this path? /personal: never.
    pub fn can_exec(&self, path: &str) -> bool {
        match route(path) {
            Ok((z, _)) => z.policy().allow_exec && self.zones[z as usize].is_some(),
            Err(_) => false,
        }
    }

    fn target<'a, 'p>(
        &'a mut self,
        path: &'p str,
        write: bool,
    ) -> Result<(Zone, &'a mut Fs<D, R>, &'p str)> {
        let (zone, tail) = route(path)?;
        if write && !zone.policy().writable && !self.update_mode {
            return Err(Error::ReadOnly);
        }
        if zone == Zone::Application && !app_layout_ok(tail) {
            return Err(Error::BadPath);
        }
        let fs = self.zones[zone as usize].as_mut().ok_or(Error::Locked)?;
        Ok((zone, fs, tail))
    }

    /// If an operation reports tampering, shut the zone down at once: keys are wiped, nothing more
    /// is written, and the device is set aside (`take_quarantined`).
    fn after<T>(&mut self, zone: Zone, r: Result<T>) -> Result<T> {
        if let Err(Error::Tamper) = &r {
            if let Some(fs) = self.zones[zone as usize].take() {
                self.quarantined.push((zone, fs.abandon()));
            }
        }
        r
    }
}

impl<D: BlockDev, R: Rng> Default for Kash<D, R> {
    fn default() -> Self {
        Kash::new()
    }
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::*;
    use crate::blockdev::MemDev;
    use crate::crypto::OsRng;
    use crate::BLOCK;

    const PASS: &[u8] = b"zone passphrase";
    const KDF: KdfParams = KdfParams::TEST;

    fn kash() -> Kash<MemDev, OsRng> {
        let mut k = Kash::new();
        for z in Zone::ALL {
            k.create_zone(z, MemDev::new(256), OsRng, PASS, KDF, true, Options::new())
                .unwrap();
        }
        k
    }

    /// A device the test can still reach after the Kash owns it.
    struct Shared(std::rc::Rc<std::cell::RefCell<MemDev>>);

    impl BlockDev for Shared {
        fn num_blocks(&self) -> u64 {
            self.0.borrow().num_blocks()
        }
        fn read_block(&mut self, lba: u64, buf: &mut [u8; BLOCK]) -> Result<()> {
            self.0.borrow_mut().read_block(lba, buf)
        }
        fn write_block(&mut self, lba: u64, buf: &[u8; BLOCK]) -> Result<()> {
            self.0.borrow_mut().write_block(lba, buf)
        }
        fn flush(&mut self) -> Result<()> {
            self.0.borrow_mut().flush()
        }
    }

    #[test]
    fn routing() {
        assert_eq!(route("/system").unwrap(), (Zone::System, "/"));
        assert_eq!(route("/application/cli/tool").unwrap(), (Zone::Application, "/cli/tool"));
        assert_eq!(route("/personal/a/b").unwrap(), (Zone::Personal, "/a/b"));
        assert_eq!(route("/nothing"), Err(Error::NotFound));
        assert_eq!(route("personal"), Err(Error::BadPath));
    }

    #[test]
    fn layout_policy_and_update_mode() {
        let mut k = kash();
        let top: Vec<String> = k.list("/").unwrap().into_iter().map(|e| e.name).collect();
        assert_eq!(top, ["system", "application", "driver", "personal"]);
        let app: Vec<String> =
            k.list("/application").unwrap().into_iter().map(|e| e.name).collect();
        assert_eq!(app, ["cli", "gui"]);

        // /personal is writable; the other zones are read-only until update mode.
        k.write_file("/personal/diary.txt", b"dear diary").unwrap();
        assert_eq!(
            k.read_file("/personal/diary.txt").unwrap().as_slice(),
            b"dear diary"
        );
        assert_eq!(k.write_file("/system/boot.cfg", b"x"), Err(Error::ReadOnly));
        assert_eq!(k.write_file("/driver/sd.ko", b"x"), Err(Error::ReadOnly));

        k.set_update_mode(true).unwrap();
        k.write_file("/system/boot.cfg", b"x").unwrap();
        k.write_file("/application/cli/tool", b"\x7fELF").unwrap();
        k.write_file("/application/gui/paint", b"gui").unwrap();
        assert_eq!(k.mkdir("/application/other"), Err(Error::BadPath));
        k.set_update_mode(false).unwrap();
        assert_eq!(k.write_file("/system/boot.cfg", b"y"), Err(Error::ReadOnly));
        assert_eq!(k.read_file("/system/boot.cfg").unwrap().as_slice(), b"x");

        // Programs may run from system/application/driver, never from /personal.
        assert!(k.can_exec("/application/cli/tool"));
        assert!(k.can_exec("/system/boot.cfg"));
        assert!(!k.can_exec("/personal/diary.txt"));
        assert!(!k.can_exec("/bogus"));
    }

    #[test]
    fn locking_personal_wipes_access() {
        let mut k = kash();
        k.write_file("/personal/diary.txt", b"dear diary").unwrap();
        let dev = k.lock(Zone::Personal).unwrap().unwrap();

        // Locked: nobody can read it, not even code running as the OS.
        assert_eq!(
            k.read_file("/personal/diary.txt").map(|_| ()),
            Err(Error::Locked)
        );
        assert_eq!(k.write_file("/personal/x", b"1"), Err(Error::Locked));

        // Wrong passphrase fails, right one unlocks again.
        assert!(k
            .open_zone(Zone::Personal, dev.clone(), OsRng, b"wrong", KDF, Options::new())
            .is_err());
        k.open_zone(Zone::Personal, dev, OsRng, PASS, KDF, Options::new())
            .unwrap();
        assert_eq!(
            k.read_file("/personal/diary.txt").unwrap().as_slice(),
            b"dear diary"
        );
    }

    #[test]
    fn personal_uses_double_encryption_and_others_do_not() {
        assert!(Zone::Personal.policy().cascade);
        assert!(!Zone::System.policy().cascade);
        assert!(Zone::Personal.policy().user_unlock);
        assert!(!Zone::Personal.policy().allow_exec);
    }

    #[test]
    fn personal_locks_itself_when_idle() {
        let mut k = kash();
        k.write_file("/personal/a", b"1").unwrap();
        k.set_idle_lock(1000);
        k.touch(10_000);
        assert!(k.tick(10_500).unwrap().is_empty()); // still active
        let locked = k.tick(11_001).unwrap(); // idle for more than a second
        assert_eq!(locked.len(), 1);
        assert_eq!(locked[0].0, Zone::Personal);
        assert_eq!(k.read_file("/personal/a").map(|_| ()), Err(Error::Locked));
        // The other zones stay mounted.
        assert!(k.list("/application").is_ok());
    }

    #[test]
    fn panic_wipe_destroys_one_zone_only() {
        let mut k = kash();
        k.write_file("/personal/a", b"1").unwrap();
        let dev = k.panic_wipe(Zone::Personal).unwrap().unwrap();
        assert!(k
            .open_zone(Zone::Personal, dev, OsRng, PASS, KDF, Options::new())
            .is_err());
        assert!(k.list("/application").is_ok()); // other zones are untouched
    }

    #[test]
    fn tampering_shuts_the_zone_down_and_sets_its_device_aside() {
        let mem = std::rc::Rc::new(std::cell::RefCell::new(MemDev::new(256)));
        let mut k: Kash<Shared, OsRng> = Kash::new();
        k.create_zone(
            Zone::Personal,
            Shared(mem.clone()),
            OsRng,
            PASS,
            KDF,
            true,
            Options::new(),
        )
        .unwrap();
        k.write_file("/personal/a", b"secret").unwrap();

        // Someone with the card changes bytes behind our back.
        {
            let mut m = mem.borrow_mut();
            for lba in 3..256u64 {
                let mut b = [0u8; BLOCK];
                m.read_block(lba, &mut b).unwrap();
                b[0] ^= 1;
                m.write_block(lba, &b).unwrap();
            }
        }
        assert_eq!(k.read_file("/personal/a").map(|_| ()), Err(Error::Tamper));
        // The zone is gone from RAM at once, and its device was set aside.
        assert_eq!(k.read_file("/personal/a").map(|_| ()), Err(Error::Locked));
        let q = k.take_quarantined();
        assert_eq!(q.len(), 1);
        assert_eq!(q[0].0, Zone::Personal);
    }

    #[test]
    fn volumes_are_block_devices_inside_personal() {
        let mut k = kash();
        k.create_volume("/personal/disk.img", 16 * 4096).unwrap();
        {
            let mut v = k.volume("/personal/disk.img").unwrap();
            v.write_block(3, &[0x5Au8; BLOCK]).unwrap();
            v.flush().unwrap();
        }
        let all = k.read_file("/personal/disk.img").unwrap();
        assert_eq!(all.len(), 16 * 4096);
        assert!(all[3 * 4096..4 * 4096].iter().all(|&b| b == 0x5A));
        assert!(all[..4096].iter().all(|&b| b == 0));
        // Read-only zones cannot host volumes outside update mode.
        assert_eq!(k.create_volume("/system/x.img", 4096), Err(Error::ReadOnly));
    }

    #[test]
    fn anchors_come_from_the_zone() {
        let mut k = kash();
        k.write_file("/personal/a", b"1").unwrap();
        let a = k.anchor(Zone::Personal).unwrap();
        assert!(a.generation >= 2);
        let _ = k.lock(Zone::Personal).unwrap();
        assert_eq!(k.anchor(Zone::Personal), Err(Error::Locked));
    }
}
