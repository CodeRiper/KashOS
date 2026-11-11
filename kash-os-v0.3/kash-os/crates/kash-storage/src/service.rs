//! The storage server's logic: one object that owns KashFS and answers requests whose caller
//! identity comes from the seL4 channel, never from the request.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use kash_abi::CellId;
use kash_fs_api::VolumeId as ApiVolume;
use kash_lock::{Lock, Order, OrderList, Outcome, Refusal, Snapshot, Verdict};
use kash_policy::{Cap, Policy, VolumeId};
use kashfs::blockdev::BlockDev;
use kashfs::crypto::{KdfParams, Rng};
use kashfs::fs::Anchor;
use kashfs::store::Options;
use kashfs::zone::{route, Kash, Zone};
use kashfs::{Error as KfsError, BLOCK};

use crate::bind::{validate_bindings, Backing, BindError, StorageConfig};
use crate::vfs::{HandleTable, ScopedVfs};

/// Which of the caller's disks a block request means.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DiskSel {
    /// The caller's n-th private data disk (in the order of its policy grants).
    Data(u8),
    /// The caller's read-only boot template.
    Template,
}

/// What a disk looks like to its VM.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct DiskInfo {
    /// Size in 4 KiB blocks.
    pub blocks: u64,
    /// Can the VM write to it?
    pub writable: bool,
}

/// Who is asking for a privileged storage action.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Caller {
    /// The trusted UI (a human).
    TrustedUi,
    /// A cell (identified by its channel).
    Cell(CellId),
}

/// Why a storage request was refused.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum StorageError {
    /// The caller is not a cell in the policy.
    NoSuchCell,
    /// The policy gives the caller no such storage.
    NotPermitted,
    /// The grant is read-only.
    ReadOnly,
    /// The block number is past the end of the disk.
    OutOfRange,
    /// The zone is locked (the user is not logged in).
    Locked,
    /// KashFS detected modified or corrupt data.
    Tamper,
    /// KashFS detected an older copy of the disk.
    Rollback,
    /// The volume file does not exist yet (call `provision`).
    NotProvisioned,
    /// The device failed.
    Io,
}

/// Things the trusted UI and the driver supervisor must hear about.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum StorageEvent {
    /// Modified or corrupt data was found in this zone.
    Tamper {
        /// The zone.
        zone: Zone,
    },
    /// An older copy of this zone's disk was presented.
    Rollback {
        /// The zone.
        zone: Zone,
    },
    /// KashFS shut this zone down after tampering. The storage driver is suspect.
    Quarantined {
        /// The zone.
        zone: Zone,
    },
}

/// Why an unlock did not produce an answer from the lock engine.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum UnlockError {
    /// Too soon after a failure.
    Throttled {
        /// How long to wait (milliseconds).
        retry_after_ms: u64,
    },
    /// Not applicable now (already unlocked).
    WrongState,
    /// The keys are gone.
    Wiped,
    /// Another attempt is running.
    Busy,
    /// Internal: the ticket did not match.
    BadTicket,
    /// The disk is older than the stored anchor.
    Rollback,
    /// The disk failed authentication beyond a wrong passphrase.
    Tamper,
}

impl From<Refusal> for UnlockError {
    fn from(r: Refusal) -> Self {
        match r {
            Refusal::Throttled { retry_after_ms } => UnlockError::Throttled { retry_after_ms },
            Refusal::WrongState => UnlockError::WrongState,
            Refusal::Wiped => UnlockError::Wiped,
            Refusal::AttemptInProgress => UnlockError::Busy,
            Refusal::BadTicket => UnlockError::BadTicket,
        }
    }
}

/// Where rollback anchors are kept. It **must not be on the disk it protects**: a TPM NV
/// counter, a secure element, or memory that only lives as long as it needs to.
pub trait AnchorStore {
    /// The newest anchor stored for this zone.
    fn load(&self, zone: Zone) -> Option<Anchor>;
    /// Remember a newer anchor.
    fn save(&mut self, zone: Zone, anchor: Anchor);
}

/// Overwrite block 0 (the header) of a zone's device with random bytes. This destroys the only
/// copy of the volume key material: the zone becomes unreadable for ever. It is what
/// `Kash::panic_wipe` does for an open zone, usable here on a **locked** one (there is no `Fs`
/// to call `panic_wipe` on).
pub fn wipe_locked_device<D: BlockDev, R: Rng>(dev: &mut D, rng: &mut R) -> Result<(), KfsError> {
    let mut junk = [0u8; BLOCK];
    rng.fill(&mut junk)?;
    dev.write_block(0, &junk)?;
    dev.flush()
}

struct Resolved {
    path: &'static str,
    writable: bool,
}

/// The storage service.
pub struct StorageService<'p, D: BlockDev, R: Rng> {
    policy: Policy<'p>,
    config: StorageConfig<'p>,
    kash: Kash<D, R>,
    tables: BTreeMap<(u8, u8), HandleTable>,
    events: Vec<StorageEvent>,
}

impl<'p, D: BlockDev, R: Rng> StorageService<'p, D, R> {
    /// Check the layout against the cell policy and take ownership of the filesystem.
    pub fn new(
        policy: Policy<'p>,
        config: StorageConfig<'p>,
        kash: Kash<D, R>,
    ) -> Result<Self, BindError> {
        validate_bindings(&policy, &config)?;
        Ok(Self { policy, config, kash, tables: BTreeMap::new(), events: Vec::new() })
    }

    /// The filesystem, for the owning protection domain only (provisioning, updates).
    pub fn kash(&self) -> &Kash<D, R> {
        &self.kash
    }

    /// The filesystem, mutably. Never hand this to a client.
    pub fn kash_mut(&mut self) -> &mut Kash<D, R> {
        &mut self.kash
    }

    // ---- errors and events -----------------------------------------------------------------

    fn fail(&mut self, path: &str, e: KfsError) -> StorageError {
        if matches!(e, KfsError::Tamper | KfsError::Corrupt | KfsError::Rollback) {
            if let Ok((zone, _)) = route(path) {
                self.events.push(if e == KfsError::Rollback {
                    StorageEvent::Rollback { zone }
                } else {
                    StorageEvent::Tamper { zone }
                });
            }
        }
        match e {
            KfsError::Tamper | KfsError::Corrupt | KfsError::Auth => StorageError::Tamper,
            KfsError::Rollback => StorageError::Rollback,
            KfsError::Locked => StorageError::Locked,
            KfsError::ReadOnly => StorageError::ReadOnly,
            KfsError::OutOfRange => StorageError::OutOfRange,
            KfsError::NotFound => StorageError::NotProvisioned,
            _ => StorageError::Io,
        }
    }

    /// Collect pending events, including zones KashFS shut down after tampering.
    pub fn drain_events(&mut self) -> Vec<StorageEvent> {
        for (zone, _dev) in self.kash.take_quarantined() {
            self.events.push(StorageEvent::Quarantined { zone });
        }
        core::mem::take(&mut self.events)
    }

    // ---- provisioning ----------------------------------------------------------------------

    fn mkdir_all(&mut self, path: &str) -> Result<(), StorageError> {
        let mut prefix = String::new();
        for (i, comp) in path.split('/').filter(|c| !c.is_empty()).enumerate() {
            prefix.push('/');
            prefix.push_str(comp);
            if i == 0 {
                continue; // the zone root always exists
            }
            match self.kash.mkdir(&prefix) {
                Ok(()) | Err(KfsError::Exists) => {}
                Err(e) => return Err(self.fail(&prefix, e)),
            }
        }
        Ok(())
    }

    /// Create the directories and volume files the layout needs. Safe to call at every boot.
    /// Read-only template images are installed by the updater in update mode, not here.
    pub fn provision(&mut self) -> Result<(), StorageError> {
        for b in self.config.volumes {
            match b.backing {
                Backing::Tree => self.mkdir_all(b.path)?,
                Backing::Disk { size } => {
                    let (parent, name) = b.path.rsplit_once('/').ok_or(StorageError::Io)?;
                    self.mkdir_all(parent)?;
                    let listing = match self.kash.list(parent) {
                        Ok(l) => l,
                        Err(e) => return Err(self.fail(parent, e)),
                    };
                    if !listing.iter().any(|e| e.name == name) {
                        if let Err(e) = self.kash.create_volume(b.path, size) {
                            return Err(self.fail(b.path, e));
                        }
                    }
                }
            }
        }
        Ok(())
    }

    // ---- disks for VMs ---------------------------------------------------------------------

    /// Find the caller's disk from the policy. The request carries no path and no volume.
    fn resolve(&self, caller: CellId, sel: DiskSel) -> Result<Resolved, StorageError> {
        let cell = self.policy.cell(caller).ok_or(StorageError::NoSuchCell)?;
        match sel {
            DiskSel::Template => {
                let t = self
                    .config
                    .templates
                    .iter()
                    .find(|t| t.cell == caller)
                    .ok_or(StorageError::NotPermitted)?;
                Ok(Resolved { path: t.path, writable: false })
            }
            DiskSel::Data(n) => {
                let mut index = 0u8;
                for cap in cell.caps {
                    let Cap::Storage { volume, write } = *cap else {
                        continue;
                    };
                    let Some(b) = self.config.volumes.iter().find(|b| b.volume == volume) else {
                        continue;
                    };
                    if matches!(b.backing, Backing::Disk { .. }) {
                        if index == n {
                            return Ok(Resolved { path: b.path, writable: write });
                        }
                        index = index.saturating_add(1);
                    }
                }
                Err(StorageError::NotPermitted)
            }
        }
    }

    /// Size and mode of one of the caller's disks.
    pub fn disk_info(&mut self, caller: CellId, sel: DiskSel) -> Result<DiskInfo, StorageError> {
        let r = self.resolve(caller, sel)?;
        match self.kash.volume_blocks(r.path) {
            Ok(blocks) => Ok(DiskInfo { blocks, writable: r.writable }),
            Err(e) => Err(self.fail(r.path, e)),
        }
    }

    /// Read one 4 KiB block of one of the caller's disks.
    pub fn disk_read(
        &mut self,
        caller: CellId,
        sel: DiskSel,
        lba: u64,
        out: &mut [u8; BLOCK],
    ) -> Result<(), StorageError> {
        let r = self.resolve(caller, sel)?;
        match self.kash.volume_read(r.path, lba, out) {
            Ok(()) => Ok(()),
            Err(e) => Err(self.fail(r.path, e)),
        }
    }

    /// Write one 4 KiB block of one of the caller's disks. A read-only grant (and every
    /// template) is refused here, before KashFS is even asked.
    pub fn disk_write(
        &mut self,
        caller: CellId,
        sel: DiskSel,
        lba: u64,
        data: &[u8; BLOCK],
    ) -> Result<(), StorageError> {
        let r = self.resolve(caller, sel)?;
        if !r.writable {
            return Err(StorageError::ReadOnly);
        }
        match self.kash.volume_write(r.path, lba, data) {
            Ok(()) => Ok(()),
            Err(e) => Err(self.fail(r.path, e)),
        }
    }

    /// Make the caller's earlier writes durable.
    pub fn disk_flush(&mut self, caller: CellId, sel: DiskSel) -> Result<(), StorageError> {
        let r = self.resolve(caller, sel)?;
        if !r.writable {
            return Ok(());
        }
        match self.kash.volume_flush(r.path) {
            Ok(()) => Ok(()),
            Err(e) => Err(self.fail(r.path, e)),
        }
    }

    /// **Crypto-erase** a cell's private disks: delete the volume files (their per-chunk keys
    /// are destroyed with them) and create fresh empty ones. The cell must be stopped first.
    /// Only the trusted UI may do this.
    pub fn reset_cell_data(&mut self, by: Caller, cell: CellId) -> Result<(), StorageError> {
        if by != Caller::TrustedUi {
            return Err(StorageError::NotPermitted);
        }
        let spec = self.policy.cell(cell).ok_or(StorageError::NoSuchCell)?;
        for cap in spec.caps {
            let Cap::Storage { volume, write: true } = *cap else {
                continue;
            };
            let Some(b) = self.config.volumes.iter().find(|b| b.volume == volume) else {
                continue;
            };
            let Backing::Disk { size } = b.backing else {
                continue;
            };
            match self.kash.remove(b.path) {
                Ok(()) | Err(KfsError::NotFound) => {}
                Err(e) => return Err(self.fail(b.path, e)),
            }
            if let Err(e) = self.kash.create_volume(b.path, size) {
                return Err(self.fail(b.path, e));
            }
        }
        Ok(())
    }

    // ---- files for native apps and services -------------------------------------------------

    /// Scoped, capability-style file handles on a *directory-tree* volume the caller's policy
    /// grants. The handle table persists between calls, so earlier handles stay valid.
    pub fn vfs(
        &mut self,
        caller: CellId,
        volume: VolumeId,
    ) -> Result<ScopedVfs<'_, D, R>, StorageError> {
        let cell = self.policy.cell(caller).ok_or(StorageError::NoSuchCell)?;
        let write = cell
            .caps
            .iter()
            .find_map(|c| match *c {
                Cap::Storage { volume: v, write } if v == volume => Some(write),
                _ => None,
            })
            .ok_or(StorageError::NotPermitted)?;
        let b = self
            .config
            .volumes
            .iter()
            .find(|b| b.volume == volume)
            .ok_or(StorageError::NotPermitted)?;
        if b.backing != Backing::Tree {
            return Err(StorageError::NotPermitted);
        }
        let path = b.path;
        let table = self
            .tables
            .entry((caller.0, volume.0))
            .or_insert_with(|| HandleTable::new(ApiVolume(volume.0), path, write));
        Ok(ScopedVfs::new(&mut self.kash, table))
    }

    // ---- unlock, lock, wipe -------------------------------------------------------------------

    /// Try to unlock a zone with a passphrase, under the `kash-lock` rules.
    ///
    /// 1. the attempt is counted **first** (`persist` gets the snapshot to put in
    ///    tamper-resistant storage, before the passphrase is even tried);
    /// 2. the stored anchor is handed to KashFS, so an older copy of the disk is refused;
    /// 3. the answer goes to the lock engine, which decides about delays and wiping.
    ///
    /// On success the new anchor is saved automatically. If the result's orders contain
    /// `Order::WipeKeys`, fetch a fresh handle to the same device and call
    /// [`wipe_locked_device`] on it.
    #[allow(clippy::too_many_arguments)]
    pub fn unlock<A: AnchorStore>(
        &mut self,
        lock: &mut Lock,
        zone: Zone,
        dev: D,
        rng: R,
        pass: &[u8],
        kdf: KdfParams,
        opts: Options,
        anchors: &mut A,
        persist: &mut dyn FnMut(Snapshot),
        now_ms: u64,
    ) -> Result<(Outcome, OrderList), UnlockError> {
        let ticket = lock.begin_attempt(now_ms)?;
        persist(lock.snapshot());
        let stored = anchors.load(zone);
        let opened =
            self.kash.open_zone_anchored(zone, dev, rng, pass, kdf, opts, stored.as_ref());
        match opened {
            Ok(()) => {
                if let Ok(a) = self.kash.anchor(zone) {
                    anchors.save(zone, a);
                }
                Ok(lock.finish_attempt(ticket, Verdict::Correct, now_ms)?)
            }
            Err(e) => {
                let (outcome, orders) = lock.finish_attempt(ticket, Verdict::Wrong, now_ms)?;
                match e {
                    KfsError::Rollback => {
                        self.events.push(StorageEvent::Rollback { zone });
                        Err(UnlockError::Rollback)
                    }
                    KfsError::Tamper | KfsError::Corrupt => {
                        self.events.push(StorageEvent::Tamper { zone });
                        Err(UnlockError::Tamper)
                    }
                    // A wrong passphrase, or anything else: the lock engine's answer stands.
                    _ => Ok((outcome, orders)),
                }
            }
        }
    }

    /// Save the current anchor of every open zone. Call it after commits, and before locking.
    pub fn checkpoint_anchors<A: AnchorStore>(&mut self, anchors: &mut A) {
        for zone in Zone::ALL {
            if let Ok(a) = self.kash.anchor(zone) {
                anchors.save(zone, a);
            }
        }
    }

    /// Carry out the storage-related orders of the lock engine. Only `WipeKeys` concerns
    /// storage here: it destroys the keys of every zone that needs the user to be logged in.
    /// Returns the devices of the zones that were open and got wiped.
    pub fn apply_orders(&mut self, orders: &OrderList) -> Result<Vec<(Zone, D)>, StorageError> {
        let mut out = Vec::new();
        if orders.contains(Order::WipeKeys) {
            for zone in Zone::ALL {
                if !zone.policy().user_unlock {
                    continue;
                }
                match self.kash.panic_wipe(zone) {
                    Ok(Some(d)) => out.push((zone, d)),
                    Ok(None) => {}
                    Err(_) => return Err(StorageError::Io),
                }
            }
        }
        Ok(out)
    }

    /// Evict the keys of every user-unlocked zone (before shutdown or reboot). Stop all cells
    /// first: their disks live in the personal zone.
    pub fn hard_lock(&mut self) -> Result<Vec<(Zone, D)>, StorageError> {
        let mut out = Vec::new();
        for zone in Zone::ALL {
            if !zone.policy().user_unlock {
                continue;
            }
            match self.kash.lock(zone) {
                Ok(Some(d)) => out.push((zone, d)),
                Ok(None) => {}
                Err(_) => return Err(StorageError::Io),
            }
        }
        self.tables.clear();
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
    use super::*;
    use crate::bind::{StorageConfig, TemplateBinding, VolumeBinding, MIN_DISK_BYTES};
    use alloc::rc::Rc;
    use core::cell::RefCell;
    use kash_fs_api::Vfs;
    use kash_lock::Config;
    use kash_policy::reference::{self as cells, POLICY};
    use kashfs::blockdev::MemDev;
    use kashfs::crypto::OsRng;
    use std::collections::BTreeMap as StdMap;

    const PASS: &[u8] = b"correct horse battery";
    const KDF: KdfParams = KdfParams::TEST;
    const MIB: u64 = 1 << 20;

    /// A device handle that stays valid after a failed unlock (like a handle to a real driver,
    /// which the caller can re-fetch; here it is just shared memory).
    #[derive(Clone)]
    struct SharedDev(Rc<RefCell<MemDev>>);
    impl BlockDev for SharedDev {
        fn num_blocks(&self) -> u64 {
            self.0.borrow().num_blocks()
        }
        fn read_block(&mut self, lba: u64, out: &mut [u8; BLOCK]) -> kashfs::Result<()> {
            self.0.borrow_mut().read_block(lba, out)
        }
        fn write_block(&mut self, lba: u64, data: &[u8; BLOCK]) -> kashfs::Result<()> {
            self.0.borrow_mut().write_block(lba, data)
        }
        fn flush(&mut self) -> kashfs::Result<()> {
            self.0.borrow_mut().flush()
        }
    }

    #[derive(Default)]
    struct MemAnchors(StdMap<u8, Anchor>);
    impl AnchorStore for MemAnchors {
        fn load(&self, zone: Zone) -> Option<Anchor> {
            self.0.get(&(zone as u8)).copied()
        }
        fn save(&mut self, zone: Zone, anchor: Anchor) {
            self.0.insert(zone as u8, anchor);
        }
    }

    static VOLUMES: [VolumeBinding; 4] = [
        VolumeBinding { volume: cells::V_KEYS, path: "/personal/vault", backing: Backing::Tree },
        VolumeBinding {
            volume: cells::V_PERSONAL,
            path: "/personal/cells/personal.img",
            backing: Backing::Disk { size: 2 * MIB },
        },
        VolumeBinding {
            volume: cells::V_WORK,
            path: "/personal/cells/work.img",
            backing: Backing::Disk { size: 2 * MIB },
        },
        VolumeBinding {
            volume: cells::V_BROWSER,
            path: "/personal/cells/browser.img",
            backing: Backing::Disk { size: 2 * MIB },
        },
    ];
    static TEMPLATES: [TemplateBinding; 1] =
        [TemplateBinding { cell: cells::PERSONAL, path: "/application/gui/templates/t.img" }];
    const CONFIG: StorageConfig<'static> = StorageConfig { volumes: &VOLUMES, templates: &TEMPLATES };

    struct Env {
        devs: Vec<Rc<RefCell<MemDev>>>,
    }
    impl Env {
        fn dev(&self, zone: Zone) -> SharedDev {
            SharedDev(self.devs[Zone::ALL.iter().position(|z| *z == zone).unwrap()].clone())
        }
    }

    fn setup() -> (StorageService<'static, SharedDev, OsRng>, Env) {
        let blocks = [512u64, 1024, 512, 4096]; // System, Application, Driver, Personal
        let devs: Vec<_> =
            blocks.iter().map(|b| Rc::new(RefCell::new(MemDev::new(*b)))).collect();
        let env = Env { devs };
        let mut kash: Kash<SharedDev, OsRng> = Kash::new();
        for zone in Zone::ALL {
            kash.create_zone(zone, env.dev(zone), OsRng, PASS, KDF, true, Options::new()).unwrap();
        }
        // Install a template in update mode, then go back to run-time mode.
        kash.set_update_mode(true).unwrap();
        // /application/gui already exists from create_zone; ensure it's there
        match kash.mkdir("/application/gui") {
            Ok(()) | Err(kashfs::Error::Exists) => {}
            Err(e) => panic!("failed to ensure /application/gui: {e:?}"),
        }
        kash.mkdir("/application/gui/templates").unwrap();
        kash.create_volume("/application/gui/templates/t.img", MIN_DISK_BYTES).unwrap();
        let mut boot = [0u8; BLOCK];
        boot[..9].copy_from_slice(b"TEMPLATE!");
        kash.volume_write("/application/gui/templates/t.img", 0, &boot).unwrap();
        kash.set_update_mode(false).unwrap();
        let mut svc = StorageService::new(POLICY, CONFIG, kash).unwrap();
        svc.provision().unwrap();
        (svc, env)
    }

    fn block(b: u8) -> [u8; BLOCK] {
        [b; BLOCK]
    }

    #[test]
    fn provisioning_creates_the_layout_and_can_be_repeated() {
        let (mut svc, _env) = setup();
        svc.provision().unwrap(); // idempotent
        let names: Vec<String> =
            svc.kash_mut().list("/personal/cells").unwrap().into_iter().map(|e| e.name).collect();
        for n in ["personal.img", "work.img", "browser.img"] {
            assert!(names.iter().any(|x| x == n), "{n} missing");
        }
        assert!(svc.kash_mut().list("/personal/vault").unwrap().is_empty());
        let info = svc.disk_info(cells::PERSONAL, DiskSel::Data(0)).unwrap();
        assert_eq!(info, DiskInfo { blocks: 2 * MIB / BLOCK as u64, writable: true });
    }

    #[test]
    fn a_cell_reaches_only_its_own_disk() {
        let (mut svc, _env) = setup();
        let mut out = [0u8; BLOCK];
        svc.disk_write(cells::PERSONAL, DiskSel::Data(0), 3, &block(0xAA)).unwrap();
        svc.disk_write(cells::WORK, DiskSel::Data(0), 3, &block(0xBB)).unwrap();
        svc.disk_read(cells::PERSONAL, DiskSel::Data(0), 3, &mut out).unwrap();
        assert_eq!(out, block(0xAA));
        svc.disk_read(cells::WORK, DiskSel::Data(0), 3, &mut out).unwrap();
        assert_eq!(out, block(0xBB));
        assert_eq!(
            svc.disk_read(cells::PERSONAL, DiskSel::Data(1), 0, &mut out),
            Err(StorageError::NotPermitted)
        );
        assert_eq!(
            svc.disk_read(cells::UNTRUSTED, DiskSel::Data(0), 0, &mut out),
            Err(StorageError::NotPermitted)
        );
        assert_eq!(
            svc.disk_read(cells::VAULT, DiskSel::Data(0), 0, &mut out),
            Err(StorageError::NotPermitted)
        );
        assert_eq!(
            svc.disk_read(CellId(200), DiskSel::Data(0), 0, &mut out),
            Err(StorageError::NoSuchCell)
        );
        svc.disk_read(cells::WORK, DiskSel::Data(0), 4, &mut out).unwrap();
        assert_eq!(out, block(0));
    }

    #[test]
    fn blocks_past_the_end_are_refused() {
        let (mut svc, _env) = setup();
        let end = svc.disk_info(cells::PERSONAL, DiskSel::Data(0)).unwrap().blocks;
        let mut out = [0u8; BLOCK];
        assert_eq!(
            svc.disk_read(cells::PERSONAL, DiskSel::Data(0), end, &mut out),
            Err(StorageError::OutOfRange)
        );
        assert_eq!(
            svc.disk_write(cells::PERSONAL, DiskSel::Data(0), end, &block(1)),
            Err(StorageError::OutOfRange)
        );
        svc.disk_write(cells::PERSONAL, DiskSel::Data(0), end - 1, &block(1)).unwrap();
    }

    #[test]
    fn templates_are_read_only_and_come_from_the_read_only_zone() {
        let (mut svc, _env) = setup();
        let mut out = [0u8; BLOCK];
        svc.disk_read(cells::PERSONAL, DiskSel::Template, 0, &mut out).unwrap();
        assert_eq!(&out[..9], b"TEMPLATE!");
        let info = svc.disk_info(cells::PERSONAL, DiskSel::Template).unwrap();
        assert!(!info.writable);
        assert_eq!(
            svc.disk_write(cells::PERSONAL, DiskSel::Template, 0, &block(0xFF)),
            Err(StorageError::ReadOnly)
        );
        assert_eq!(svc.disk_flush(cells::PERSONAL, DiskSel::Template), Ok(()));
        assert_eq!(
            svc.disk_read(cells::WORK, DiskSel::Template, 0, &mut out),
            Err(StorageError::NotPermitted)
        );
        assert_eq!(
            svc.kash_mut().volume_write("/application/gui/templates/t.img", 0, &block(1)),
            Err(KfsError::ReadOnly)
        );
    }

    #[test]
    fn resetting_a_cell_erases_only_that_cell_and_only_for_the_trusted_ui() {
        let (mut svc, _env) = setup();
        svc.disk_write(cells::PERSONAL, DiskSel::Data(0), 7, &block(0x11)).unwrap();
        svc.disk_write(cells::WORK, DiskSel::Data(0), 7, &block(0x22)).unwrap();
        assert_eq!(
            svc.reset_cell_data(Caller::Cell(cells::PERSONAL), cells::PERSONAL),
            Err(StorageError::NotPermitted)
        );
        assert_eq!(svc.reset_cell_data(Caller::TrustedUi, CellId(200)), Err(StorageError::NoSuchCell));
        svc.reset_cell_data(Caller::TrustedUi, cells::PERSONAL).unwrap();
        let mut out = [0u8; BLOCK];
        svc.disk_read(cells::PERSONAL, DiskSel::Data(0), 7, &mut out).unwrap();
        assert_eq!(out, block(0), "the old data must be gone");
        svc.disk_read(cells::WORK, DiskSel::Data(0), 7, &mut out).unwrap();
        assert_eq!(out, block(0x22), "other cells are untouched");
        svc.disk_write(cells::PERSONAL, DiskSel::Data(0), 7, &block(0x33)).unwrap();
    }

    #[test]
    fn scoped_handles_pass_the_filesystem_conformance_suite() {
        let (mut svc, _env) = setup();
        let mut vfs = svc.vfs(cells::VAULT, cells::V_KEYS).unwrap();
        kash_fs_api::conformance::run(&mut vfs, ApiVolume(cells::V_KEYS.0));
    }

    #[test]
    fn handles_persist_between_requests_and_stay_inside_their_directory() {
        let (mut svc, _env) = setup();
        let h = {
            let mut vfs = svc.vfs(cells::VAULT, cells::V_KEYS).unwrap();
            let root = vfs.root(ApiVolume(cells::V_KEYS.0)).unwrap();
            vfs.create_file(root, kash_fs_api::Name::new("key").unwrap()).unwrap()
        };
        let mut vfs = svc.vfs(cells::VAULT, cells::V_KEYS).unwrap();
        assert_eq!(vfs.write(h, 0, b"secret").unwrap(), 6);
        for bad in ["..", "../other", "a/b", "/etc"] {
            assert!(kash_fs_api::Name::new(bad).is_err(), "{bad}");
        }
        assert!(vfs.root(ApiVolume(cells::V_WORK.0)).is_err());
    }

    #[test]
    fn only_the_holder_of_a_tree_volume_gets_a_vfs() {
        let (mut svc, _env) = setup();
        assert_eq!(svc.vfs(cells::PERSONAL, cells::V_KEYS).err(), Some(StorageError::NotPermitted));
        assert_eq!(svc.vfs(cells::WORK, cells::V_WORK).err(), Some(StorageError::NotPermitted));
        assert_eq!(svc.vfs(CellId(200), cells::V_KEYS).err(), Some(StorageError::NoSuchCell));
    }

    // ---- unlock flow -----------------------------------------------------------------------

    fn locked_setup() -> (StorageService<'static, SharedDev, OsRng>, Env) {
        let (mut svc, env) = setup();
        svc.kash_mut().lock(Zone::Personal).unwrap(); // "reboot": keys gone
        (svc, env)
    }

    #[test]
    fn unlock_counts_before_checking_throttles_and_resets() {
        let (mut svc, env) = locked_setup();
        let mut lock = Lock::new(Config::strict()).unwrap();
        let mut anchors = MemAnchors::default();
        let saved = RefCell::new(Vec::<u32>::new());
        let mut persist = |s: Snapshot| saved.borrow_mut().push(s.failures);
        let mut try_pass = |svc: &mut StorageService<'static, SharedDev, OsRng>,
                             lock: &mut Lock,
                             pass: &[u8],
                             now: u64| {
            svc.unlock(
                lock,
                Zone::Personal,
                env.dev(Zone::Personal),
                OsRng,
                pass,
                KDF,
                Options::new(),
                &mut anchors,
                &mut persist,
                now,
            )
        };
        for _ in 0..3 {
            let (out, _) = try_pass(&mut svc, &mut lock, b"wrong", 0).unwrap();
            assert_eq!(out, Outcome::Rejected { retry_after_ms: 0 });
        }
        assert_eq!(*saved.borrow(), [1, 2, 3]);
        let (out, _) = try_pass(&mut svc, &mut lock, b"wrong", 0).unwrap();
        assert_eq!(out, Outcome::Rejected { retry_after_ms: 30_000 });
        assert_eq!(
            try_pass(&mut svc, &mut lock, PASS, 1_000).err(),
            Some(UnlockError::Throttled { retry_after_ms: 29_000 })
        );
        assert_eq!(saved.borrow().len(), 4);
        let (out, orders) = try_pass(&mut svc, &mut lock, PASS, 31_000).unwrap();
        assert_eq!(out, Outcome::Unlocked);
        assert!(orders.contains(Order::Unlock));
        assert_eq!(lock.failures(), 0);
        assert!(svc.kash_mut().list("/personal").is_ok());
    }

    #[test]
    fn too_many_wrong_guesses_wipe_the_keys_for_good() {
        let (mut svc, env) = locked_setup();
        let cfg = Config { wipe_after: 4, free_attempts: 1, ..Config::strict() };
        let mut lock = Lock::new(cfg).unwrap();
        let mut anchors = MemAnchors::default();
        let mut persist = |_s: Snapshot| {};
        let mut now = 0;
        let mut wiped = None;
        for _ in 0..4 {
            let r = svc
                .unlock(
                    &mut lock,
                    Zone::Personal,
                    env.dev(Zone::Personal),
                    OsRng,
                    b"wrong",
                    KDF,
                    Options::new(),
                    &mut anchors,
                    &mut persist,
                    now,
                )
                .unwrap();
            if r.0 == Outcome::Wiped {
                wiped = Some(r.1);
            }
            now += 10_000_000;
        }
        let orders = wiped.expect("the fourth failure must wipe");
        assert!(orders.contains(Order::WipeKeys));
        let mut dev = env.dev(Zone::Personal);
        wipe_locked_device(&mut dev, &mut OsRng).unwrap();
        let mut k: Kash<SharedDev, OsRng> = Kash::new();
        let r = k.open_zone(Zone::Personal, env.dev(Zone::Personal), OsRng, PASS, KDF, Options::new());
        assert_eq!(r, Err(KfsError::Auth));
        assert_eq!(
            svc.unlock(
                &mut lock,
                Zone::Personal,
                env.dev(Zone::Personal),
                OsRng,
                PASS,
                KDF,
                Options::new(),
                &mut anchors,
                &mut persist,
                now,
            )
            .err(),
            Some(UnlockError::Wiped)
        );
    }

    #[test]
    fn an_older_copy_of_the_disk_is_refused() {
        let (mut svc, env) = setup();
        let mut anchors = MemAnchors::default();
        svc.kash_mut().write_file("/personal/note", b"v1").unwrap();
        let old_disk = env.devs[3].borrow().clone(); // the attacker copies the disk now
        svc.kash_mut().write_file("/personal/note", b"v2").unwrap();
        svc.checkpoint_anchors(&mut anchors); // we remember how new the disk is
        svc.kash_mut().lock(Zone::Personal).unwrap();
        *env.devs[3].borrow_mut() = old_disk; // ...and puts the old copy back

        let mut lock = Lock::new(Config::strict()).unwrap();
        let mut persist = |_s: Snapshot| {};
        let r = svc.unlock(
            &mut lock,
            Zone::Personal,
            env.dev(Zone::Personal),
            OsRng,
            PASS,
            KDF,
            Options::new(),
            &mut anchors,
            &mut persist,
            0,
        );
        assert_eq!(r.err(), Some(UnlockError::Rollback));
        assert!(svc.drain_events().contains(&StorageEvent::Rollback { zone: Zone::Personal }));
    }

    #[test]
    fn hard_lock_evicts_keys_and_apply_orders_wipes_open_zones() {
        let (mut svc, _env) = setup();
        let devs = svc.hard_lock().unwrap();
        assert_eq!(devs.len(), 1); // only Personal has `user_unlock: true`
        assert!(svc.kash_mut().list("/personal").is_err());

        let (mut svc2, _env2) = setup();
        let mut lock = Lock::new(Config::strict()).unwrap();
        let t = lock.begin_attempt(0).unwrap();
        lock.finish_attempt(t, Verdict::Correct, 0).unwrap(); // Unlocked: now simulate a wipe
        let orders = lock.panic_wipe();
        let gone = svc2.apply_orders(&orders).unwrap();
        assert!(gone.iter().any(|(z, _)| *z == Zone::Personal));
        assert!(svc2.kash_mut().list("/personal").is_err());
    }
}
