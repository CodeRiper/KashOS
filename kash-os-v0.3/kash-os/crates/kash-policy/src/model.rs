//! The policy data model: what a cell *is* and what it is *allowed* to do.
//!
//! There is no "allow everything" value anywhere in this model. Every authority a cell
//! has is one explicit [`Cap`] in its list. An empty list is a valid cell: pure
//! computation in a box, no network, no storage, no friends.

use kash_abi::{CellId, TransferKind};

/// Hard cap on cells (security domains).
///
/// Microkit supports at most 63 protection domains in total, and every cell needs at
/// least one, plus drivers and services, so this is deliberately lower.
pub const MAX_CELLS: usize = 32;
/// Hard cap on volumes.
pub const MAX_VOLUMES: usize = 16;
/// Smallest RAM a cell may have (MiB).
pub const MIN_RAM_MIB: u32 = 16;
/// Largest RAM a cell may have (MiB).
pub const MAX_RAM_MIB: u32 = 1 << 16;
/// Largest per-cell transfer limit (bytes).
pub const MAX_TRANSFER_BYTES: u32 = 16 * 1024 * 1024;
/// Smallest CPU budget per period (microseconds).
pub const MIN_BUDGET_US: u32 = 100;
/// Smallest scheduling period (microseconds).
pub const MIN_PERIOD_US: u32 = 1_000;
/// Largest scheduling period (microseconds).
pub const MAX_PERIOD_US: u32 = 1_000_000;

/// How much we trust a cell. Lower is more trusted (the derived order is meaningful).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Trust {
    /// Core system service (vault, UI). Written and audited by us.
    System,
    /// The user's own trusted data (personal, work).
    Trusted,
    /// Normal applications.
    Standard,
    /// Assumed hostile: browsing the open web, unknown software.
    Untrusted,
    /// Assumed hostile and amnesic: wiped on every stop, no persistent writes.
    Disposable,
}

impl Trust {
    /// `true` for cells we assume an attacker may control.
    pub const fn is_hostile(self) -> bool {
        matches!(self, Trust::Untrusted | Trust::Disposable)
    }
}

/// What a cell is made of.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CellKind {
    /// Native Rust protection domain(s). A system service.
    Service,
    /// A Linux guest (for example Debian) running under a VMM.
    Vm,
    /// A Linux guest that owns hardware (USB controller, Wi-Fi card).
    /// It is assumed hostile and is heavily restricted (see the validation rules).
    DriverVm,
}

/// How a cell's traffic leaves the machine.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NetRoute {
    /// Straight out, no tunnel. Only for non-hostile cells.
    Direct,
    /// Through a VPN.
    Vpn,
    /// Through Tor.
    Tor,
}

/// Hardware a cell can be given.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Hardware {
    /// Sound playback through the mediated audio service.
    Audio,
    /// A USB controller.
    Usb,
    /// A Bluetooth controller.
    Bluetooth,
    /// A Wi-Fi card.
    Wifi,
}

/// A sensor a cell may use. Sensors are never raw hardware: a driver cell owns the device
/// and a mediated sensor service hands data to the cells the user allowed (see `kash-perm`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Sensor {
    /// Microphone capture.
    Microphone,
    /// Camera capture.
    Camera,
    /// Motion sensors (accelerometer, gyroscope, compass and similar).
    Motion,
}

impl Hardware {
    /// Raw hardware ownership is only allowed for [`CellKind::DriverVm`] cells.
    /// Playback audio goes through a mediated service, so it is not "raw".
    pub const fn is_raw(self) -> bool {
        !matches!(self, Hardware::Audio)
    }
}

/// A protocol two cells may speak.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Proto {
    /// Clipboard transfer (user-mediated).
    Clipboard,
    /// File copy (user-mediated).
    FileCopy,
    /// "Open this URL over there" (user-mediated).
    UrlOpen,
    /// Direct request/response calls (not user-mediated). Tightly restricted.
    Rpc,
}

impl Proto {
    /// The protocol a given transfer kind travels over.
    pub const fn for_transfer(kind: TransferKind) -> Self {
        match kind {
            TransferKind::Clipboard => Proto::Clipboard,
            TransferKind::File => Proto::FileCopy,
            TransferKind::Url => Proto::UrlOpen,
        }
    }
}

/// Identifies a storage volume.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct VolumeId(pub u8);

/// How sensitive a volume's contents are.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Sensitivity {
    /// Nobody minds if it leaks.
    Public,
    /// Personal data.
    Private,
    /// Keys and credentials. Holders get the strictest rules.
    Secret,
}

/// A storage volume.
#[derive(Clone, Copy, Debug)]
pub struct VolumeSpec {
    /// Its ID.
    pub id: VolumeId,
    /// A human-readable name.
    pub name: &'static str,
    /// How sensitive it is.
    pub sensitivity: Sensitivity,
}

/// One explicit grant of authority.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Cap {
    /// May use the network, only through its own firewall profile and route.
    Net {
        /// Where the traffic goes.
        route: NetRoute,
        /// Firewall profile number. `0` is invalid on purpose: a cell can never have
        /// "no firewall".
        fw_profile: u8,
    },
    /// May use a storage volume.
    Storage {
        /// Which volume.
        volume: VolumeId,
        /// Read-write (`true`) or read-only (`false`).
        write: bool,
    },
    /// Owns a piece of hardware.
    Hardware(Hardware),
    /// May ask the sensor service for this sensor. This is only the **ceiling**: at run time
    /// the user still decides, per app, whether data flows (see the `kash-perm` crate).
    Sensor(Sensor),
    /// May speak `proto` with `cell`. Must be declared on both sides.
    Peer {
        /// The other cell.
        cell: CellId,
        /// Which protocol.
        proto: Proto,
    },
    /// May ask the cell manager to start `cell` (and stop or reset it).
    Spawn {
        /// The cell it may launch.
        cell: CellId,
    },
    /// May show a window.
    Display,
}

/// Resource limits (what keeps one cell from starving the others).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Limits {
    /// RAM in MiB.
    pub ram_mib: u32,
    /// CPU budget per period in microseconds (seL4 MCS scheduling context).
    pub budget_us: u32,
    /// Scheduling period in microseconds.
    pub period_us: u32,
    /// Largest single cross-cell transfer in bytes.
    pub max_transfer_bytes: u32,
}

/// One cell.
#[derive(Clone, Copy, Debug)]
pub struct CellSpec {
    /// Its ID. Unique.
    pub id: CellId,
    /// A human-readable, unique, non-empty name.
    pub name: &'static str,
    /// What it is made of.
    pub kind: CellKind,
    /// How much we trust it.
    pub trust: Trust,
    /// Its resource limits.
    pub limits: Limits,
    /// Everything it is allowed to do. Nothing else is allowed.
    pub caps: &'static [Cap],
}

impl CellSpec {
    /// Does this cell hold `Peer { other, proto }`?
    pub fn has_peer(&self, other: CellId, proto: Proto) -> bool {
        self.caps.iter().any(|c| {
            matches!(c, Cap::Peer { cell, proto: p } if *cell == other && *p == proto)
        })
    }

    /// May this cell launch (and stop/reset) `target`?
    pub fn can_spawn(&self, target: CellId) -> bool {
        self.caps
            .iter()
            .any(|c| matches!(c, Cap::Spawn { cell } if *cell == target))
    }
}

/// The whole system policy: the machine, its volumes and its cells.
#[derive(Clone, Copy, Debug)]
pub struct Policy<'a> {
    /// Number of CPU cores. Used to refuse CPU over-commitment.
    pub cores: u32,
    /// All volumes.
    pub volumes: &'a [VolumeSpec],
    /// All cells.
    pub cells: &'a [CellSpec],
}

impl<'a> Policy<'a> {
    /// Find a cell by ID.
    pub fn cell(&self, id: CellId) -> Option<&'a CellSpec> {
        self.cells.iter().find(|c| c.id == id)
    }

    /// Position of a cell in the table (used as its slot number).
    pub fn slot(&self, id: CellId) -> Option<usize> {
        self.cells.iter().position(|c| c.id == id)
    }

    /// Find a volume by ID.
    pub fn volume(&self, id: VolumeId) -> Option<&'a VolumeSpec> {
        self.volumes.iter().find(|v| v.id == id)
    }
}
