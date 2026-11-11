//! Driver-space data model.

use kash_abi::CellId;
use kash_policy::Hardware;

/// Most drivers a system may have.
pub const MAX_DRIVERS: usize = 24;
/// Memory-protection granularity. MMIO and DMA regions must be aligned to it.
pub const PAGE_SIZE: u64 = 4096;
/// Largest RAM a native driver PD may have (MiB).
pub const MAX_DRIVER_RAM_MIB: u32 = 1024;
/// Largest `max_restarts` (the supervisor remembers this many plus one faults).
pub const MAX_RESTARTS_LIMIT: u8 = 7;
/// How many recent faults the supervisor remembers per driver.
pub const FAULT_HISTORY: usize = 8;

/// Identifies a driver.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct DriverId(pub u8);

/// The kind of device a driver serves.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DriverClass {
    /// A serial port.
    Serial,
    /// A timer.
    Timer,
    /// An Ethernet controller.
    Net,
    /// A storage controller.
    Block,
    /// A platform input device (keyboard controller, touchscreen).
    Input,
    /// A display controller.
    Display,
    /// An audio controller.
    Audio,
    /// A GPU.
    Gpu,
    /// A USB host controller.
    Usb,
    /// A Wi-Fi card.
    Wifi,
    /// A Bluetooth controller.
    Bluetooth,
}

impl DriverClass {
    /// Does a device of this class read or write RAM by itself (DMA)?
    pub const fn uses_dma(self) -> bool {
        !matches!(self, DriverClass::Serial | DriverClass::Timer | DriverClass::Input)
    }

    /// Classes for which no native driver stack exists: they run as a Linux driver VM.
    pub const fn needs_linux_vm(self) -> bool {
        matches!(
            self,
            DriverClass::Usb | DriverClass::Wifi | DriverClass::Gpu | DriverClass::Bluetooth
        )
    }

    /// The raw-hardware grant the owning cell must hold in the cell policy, if any.
    pub const fn policy_hardware(self) -> Option<Hardware> {
        match self {
            DriverClass::Usb => Some(Hardware::Usb),
            DriverClass::Wifi => Some(Hardware::Wifi),
            DriverClass::Bluetooth => Some(Hardware::Bluetooth),
            _ => None,
        }
    }

    /// May a driver of this class talk to a service in this role? Everything not listed
    /// here is impossible: a network driver can never reach the block layer, a USB driver
    /// can never reach the vault, and so on.
    pub fn may_talk_to(self, role: Role) -> bool {
        matches!(
            (self, role),
            (_, Role::Supervisor)
                | (DriverClass::Serial, Role::DebugConsole)
                | (DriverClass::Timer, Role::TimerService)
                | (DriverClass::Net | DriverClass::Wifi, Role::NetVirtualiser)
                | (DriverClass::Block, Role::BlockVirtualiser)
                | (DriverClass::Input, Role::InputRouter)
                | (DriverClass::Display | DriverClass::Gpu, Role::Compositor)
                | (DriverClass::Audio, Role::AudioMixer)
                | (DriverClass::Usb, Role::UsbBroker)
                | (DriverClass::Bluetooth, Role::BluetoothBroker)
        )
    }
}

/// A service a driver may talk to. There is deliberately no role for "a cell", "the vault"
/// or "the crypt service": a driver cannot be given a channel to them.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Role {
    /// The crash supervisor (restart, health checks).
    Supervisor,
    /// The debug console (development builds only).
    DebugConsole,
    /// The timer service.
    TimerService,
    /// The network virtualiser (shares one NIC between clients).
    NetVirtualiser,
    /// The block virtualiser (shares one disk between clients).
    BlockVirtualiser,
    /// The input router.
    InputRouter,
    /// The compositor.
    Compositor,
    /// The audio mixer.
    AudioMixer,
    /// The USB broker (attaches approved devices to cells).
    UsbBroker,
    /// The Bluetooth broker.
    BluetoothBroker,
}

/// How a driver runs.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    /// A native Rust protection domain.
    NativePd,
    /// A Linux guest that owns the device. The cell must be a `DriverVm` in the cell policy.
    LinuxVm(CellId),
}

/// A physical register block mapped into the driver (device memory, never executable).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct MmioRegion {
    /// Physical start address. Must be page-aligned.
    pub base: u64,
    /// Length in bytes. Must be a non-zero multiple of the page size.
    pub len: u64,
}

/// The one window of the DMA pool a device may reach through the IOMMU.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct DmaWindow {
    /// Physical start address. Must be page-aligned.
    pub base: u64,
    /// Length in bytes. Must be a non-zero multiple of the page size.
    pub len: u64,
}

/// What happens when a driver crashes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RestartPolicy {
    /// More than this many faults inside `window_ms` puts the driver in quarantine.
    pub max_restarts: u8,
    /// The time window for counting faults (milliseconds).
    pub window_ms: u32,
    /// First restart delay; doubles with every recent fault (milliseconds).
    pub backoff_ms: u32,
}

/// One driver.
#[derive(Clone, Copy, Debug)]
pub struct DriverSpec {
    /// Its ID.
    pub id: DriverId,
    /// Unique, non-empty name.
    pub name: &'static str,
    /// What device it serves.
    pub class: DriverClass,
    /// Native PD or Linux driver VM.
    pub mode: Mode,
    /// The register blocks it may map.
    pub mmio: &'static [MmioRegion],
    /// The interrupts it may receive.
    pub irqs: &'static [u32],
    /// Its DMA window, if the device does DMA.
    pub dma: Option<DmaWindow>,
    /// The services it may talk to.
    pub peers: &'static [Role],
    /// RAM in MiB. Native PDs only; must be 0 for a Linux VM (the cell policy sets it).
    pub ram_mib: u32,
    /// CPU share in parts per million of one core. Native PDs only; 0 for a Linux VM.
    pub cpu_ppm: u32,
    /// What to do when it crashes.
    pub restart: RestartPolicy,
    /// Does this driver expose a debug interface (console, JTAG helper)?
    pub debug_interface: bool,
}

/// Build profile.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Profile {
    /// Development: debug interfaces allowed.
    Dev,
    /// Release: no debug interfaces at all.
    Release,
}

/// Does this machine have a working IOMMU / SMMU configured for the drivers?
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Iommu {
    /// Yes.
    Present,
    /// No. DMA-capable devices can then reach all memory.
    Absent,
}

/// Everything the driver rules need to know about the machine.
#[derive(Clone, Copy, Debug)]
pub struct SystemSpec<'a> {
    /// Development or release.
    pub profile: Profile,
    /// IOMMU state.
    pub iommu: Iommu,
    /// Explicit, informed acceptance of DMA risk for *native* drivers when there is no
    /// IOMMU. It never applies to Linux driver VMs.
    pub accept_dma_risk: bool,
    /// The region of physical memory reserved for DMA buffers. It must not contain cell
    /// RAM, vault memory or any other secret.
    pub dma_pool: DmaWindow,
    /// All drivers.
    pub drivers: &'a [DriverSpec],
}
