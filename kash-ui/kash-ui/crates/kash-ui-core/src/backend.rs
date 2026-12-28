//! System Backend trait for microkernel / supervisor integration.
use alloc::boxed::Box;
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec::Vec;
use core::cell::RefCell;

#[derive(Clone, Debug)]
pub struct PdInfo {
    pub pid: usize,
    pub name: String,
    pub tier: usize,
    pub state: String,
    pub mem_quota_kib: usize,
    pub caps: usize,
}

#[derive(Clone, Debug)]
pub struct MemInfo {
    pub total_kib: usize,
    pub free_kib: usize,
    pub used_kib: usize,
}

#[derive(Clone, Debug)]
pub struct CapInfo {
    pub slot: usize,
    pub name: String,
    pub badge: usize,
    pub rights: String,
}

#[derive(Clone, Debug)]
pub struct NetInfo {
    pub ip: Option<String>,
    pub mac: Option<String>,
    pub link_up: bool,
    pub tx_pkts: usize,
    pub rx_pkts: usize,
    pub tx_bytes: usize,
    pub rx_bytes: usize,
}

#[derive(Clone, Debug)]
pub struct VaultInfo {
    pub sealed: bool,
    pub active_handles: usize,
}

#[derive(Clone, Debug)]
pub struct TestRow {
    pub name: String,
    pub ok: bool,
}

#[derive(Clone, Debug)]
pub struct StorageInfo {
    pub disk_present: bool,
    pub disk_model: String,
    pub total_bytes: u64,
    pub kashfs_bytes: u64,
    pub slots_active: u8,
    pub slots_total: u8,
}

#[derive(Clone, Debug)]
pub struct HardwareTelemetry {
    pub cpu_vendor: String,
    pub cpu_model: String,
    pub cpu_cores: u8,
    pub boot_fp: [u64; 3],
    pub fb_w: u16,
    pub fb_h: u16,
    pub fb_bpp: u8,
    pub has_audio: bool,
    pub has_bt: bool,
    pub has_wifi: bool,
    pub has_ahci: bool,
    pub has_e1000: bool,
    pub has_xhci: bool,
    pub has_ps2_kbd: bool,
    pub has_ps2_mouse: bool,
    pub nic_name: String,
    pub usb_hid_name: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WgState {
    pub peer_name: String,
    pub handshake_age_s: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NetState {
    Off,
    Up {
        ip: Option<String>,
        gw: Option<String>,
        wg: Option<WgState>,
    },
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Protections {
    pub nx: bool,
    pub smep: bool,
    pub smap: bool,
    pub iommu: bool,
    pub tpm: bool,
    pub secure_boot: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PermDecision {
    pub app: String,
    pub perm: crate::registry::Perm,
    pub state: crate::registry::PS,
    pub ts_unix: i64,
    pub enforced_by_refmon: bool,
}

/// Single read-only system facts snapshot owned by `ui_pd` and consumed by all UI surfaces.
#[derive(Clone, Debug)]
pub struct SysFacts {
    pub pds: Vec<PdInfo>,
    pub mem: MemInfo,
    pub net: NetState,
    pub protections: Protections,
    pub perms: Vec<PermDecision>,
    pub clock: crate::ui::SysClock,
    pub time_ms: u64,
}

impl TestRow {
    pub fn status_text(&self) -> &'static str {
        if self.ok { "PASSED" } else { "FAILED" }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BackendErr {
    NoBackend,
    IpcError,
    Denied,
    Unavailable(String),
}

pub trait SysBackend {
    fn ps(&mut self) -> Result<Vec<PdInfo>, BackendErr>;
    fn mem(&mut self) -> Result<MemInfo, BackendErr>;
    fn caps(&mut self) -> Result<Vec<CapInfo>, BackendErr>;
    fn net(&mut self) -> Result<NetInfo, BackendErr>;
    fn vault(&mut self) -> Result<VaultInfo, BackendErr>;
    fn selftest(&mut self) -> Result<Vec<TestRow>, BackendErr>;
    fn time(&mut self) -> Option<i64>;
    fn storage(&mut self) -> Result<StorageInfo, BackendErr> {
        Err(BackendErr::NoBackend)
    }
    fn hardware(&mut self) -> Result<HardwareTelemetry, BackendErr> {
        Err(BackendErr::NoBackend)
    }
    fn scrub_slots(&mut self) -> Result<usize, BackendErr> {
        Err(BackendErr::NoBackend)
    }
    fn panic_wipe(&mut self) -> Result<(), BackendErr> {
        Err(BackendErr::NoBackend)
    }
    fn facts(&mut self) -> Result<SysFacts, BackendErr> {
        let pds = self.ps()?;
        let mem = self.mem()?;
        let net = match self.net() {
            Ok(n) if n.link_up => NetState::Up { ip: n.ip, gw: None, wg: None },
            _ => NetState::Off,
        };
        let t = self.time().unwrap_or(0);
        Ok(SysFacts {
            pds,
            mem,
            net,
            protections: Protections::default(),
            perms: Vec::new(),
            clock: crate::ui::SysClock::new(t, 0),
            time_ms: 0,
        })
    }
    fn set_perm(
        &mut self,
        _app_idx: usize,
        _perm: crate::registry::Perm,
        _state: crate::registry::PS,
    ) -> Result<(), BackendErr> {
        Err(BackendErr::NoBackend)
    }
    /// Query live encrypted KashFS entry count inside the caller's authorized zone.
    fn fs_list(&mut self, _zone_id: usize) -> Result<usize, BackendErr> {
        Err(BackendErr::NoBackend)
    }
    /// Write bytes (`<= 512 B`) directly to an encrypted KashFS zone slot via `refmon-pd -> kashfs-pd`.
    fn fs_write(&mut self, _zone_id: usize, _slot: usize, _data: &[u8]) -> Result<(), BackendErr> {
        Err(BackendErr::NoBackend)
    }
    /// Read bytes (`<= 512 B`) directly from an encrypted KashFS zone slot via `refmon-pd -> kashfs-pd`.
    fn fs_read(&mut self, _zone_id: usize, _slot: usize) -> Result<Vec<u8>, BackendErr> {
        Err(BackendErr::NoBackend)
    }
    /// Delete an encrypted KashFS zone slot via `refmon-pd -> kashfs-pd`.
    fn fs_delete(&mut self, _zone_id: usize, _slot: usize) -> Result<(), BackendErr> {
        Err(BackendErr::NoBackend)
    }
}

#[derive(Clone)]
pub struct SysBackendHandle(pub Rc<RefCell<Option<Box<dyn SysBackend>>>>);

impl core::fmt::Debug for SysBackendHandle {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "SysBackendHandle({})", if self.0.borrow().is_some() { "active" } else { "none" })
    }
}

impl SysBackendHandle {
    pub fn none() -> Self {
        Self(Rc::new(RefCell::new(None)))
    }
    pub fn new(b: Box<dyn SysBackend>) -> Self {
        Self(Rc::new(RefCell::new(Some(b))))
    }
    pub fn set(&mut self, b: Box<dyn SysBackend>) {
        *self.0.borrow_mut() = Some(b);
    }
    pub fn is_active(&self) -> bool {
        self.0.borrow().is_some()
    }
    pub fn with<F, R>(&self, f: F) -> Result<R, BackendErr>
    where
        F: FnOnce(&mut dyn SysBackend) -> Result<R, BackendErr>,
    {
        let mut b = self.0.borrow_mut();
        if let Some(ref mut backend) = *b {
            f(&mut **backend)
        } else {
            Err(BackendErr::NoBackend)
        }
    }
    pub fn get_time(&self) -> Option<i64> {
        let mut b = self.0.borrow_mut();
        if let Some(ref mut backend) = *b {
            backend.time()
        } else {
            None
        }
    }
}
