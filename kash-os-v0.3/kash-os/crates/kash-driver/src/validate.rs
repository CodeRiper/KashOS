//! Static driver rules. A system that fails any of them must not ship.
//!
//! | Rule | Meaning |
//! |------|---------|
//! | D1 | At most `MAX_DRIVERS` drivers. IDs and names are unique and names are not empty. |
//! | D2 | Every MMIO region is page-aligned, non-empty and does not wrap around. A device register block belongs to **one** driver: no two regions overlap, not even by one page. (On real boards two devices that share one 4 KiB page cannot be isolated from each other. This rule makes you notice.) |
//! | D3 | An interrupt belongs to one driver. |
//! | D4 | Only devices that really use DMA get a DMA window, and every such device gets one. The window lies inside the dedicated DMA pool, is page-aligned, and never overlaps another driver's window. Cell RAM and key material are never in the pool. |
//! | D5 | Without an IOMMU a Linux driver VM can never get a DMA device. A native driver can only get one if the integrator explicitly accepted the risk. |
//! | D6 | A driver talks only to the roles its class allows (its virtualiser, its broker, the supervisor). It cannot be given a channel to a cell, the vault or the crypt service. |
//! | D7 | USB, Wi-Fi, Bluetooth and GPU drivers run as Linux driver VMs. The VM cell exists, is a `DriverVm`, holds the matching hardware grant, and serves only one driver. Every raw-hardware grant in the cell policy has a driver. |
//! | D8 | Release builds contain no debug interface. |
//! | D9 | RAM, CPU and restart settings are sane. For a Linux VM the cell policy owns RAM and CPU, so the driver entry must say 0. |
//! | D10 | Cells and native drivers together never commit more CPU than the machine has. |

use kash_abi::CellId;
use kash_policy::{Cap, CellKind, Policy};

use crate::model::{
    DriverClass, DriverId, DriverSpec, Iommu, Mode, Profile, Role, SystemSpec,
    MAX_DRIVERS, MAX_DRIVER_RAM_MIB, MAX_RESTARTS_LIMIT, PAGE_SIZE,
};

/// Why a driver set was rejected.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DriverError {
    /// D1: too many drivers.
    TooManyDrivers,
    /// D4: the DMA pool itself is malformed.
    BadPool,
    /// D1: two drivers share an ID.
    DuplicateId(DriverId),
    /// D1: two drivers share a name.
    DuplicateName(DriverId),
    /// D1: empty name.
    EmptyName(DriverId),
    /// D2: a malformed or self-overlapping MMIO list.
    BadMmio(DriverId),
    /// D2: two drivers map overlapping registers.
    MmioOverlap {
        /// First driver.
        a: DriverId,
        /// Second driver.
        b: DriverId,
    },
    /// D3: two drivers want the same interrupt.
    IrqShared {
        /// First driver.
        a: DriverId,
        /// Second driver.
        b: DriverId,
        /// The interrupt number.
        irq: u32,
    },
    /// D4: a device that does not use DMA was given a window.
    DmaNotAllowed(DriverId),
    /// D4: a DMA device has no window.
    DmaMissing(DriverId),
    /// D4: the window is malformed or outside the DMA pool.
    BadDmaWindow(DriverId),
    /// D4: two drivers have overlapping DMA windows.
    DmaOverlap {
        /// First driver.
        a: DriverId,
        /// Second driver.
        b: DriverId,
    },
    /// D5: a native DMA driver without an IOMMU and without accepted risk.
    DmaWithoutIommu(DriverId),
    /// D5: a Linux driver VM with a DMA device and no IOMMU.
    VmDmaWithoutIommu(DriverId),
    /// D6: no peers, or a peer listed twice.
    BadPeers(DriverId),
    /// D6: the class may not talk to this role.
    PeerNotAllowed {
        /// The driver.
        driver: DriverId,
        /// The forbidden role.
        role: Role,
    },
    /// D7: a class that needs a Linux VM was given a native PD.
    NeedsLinuxVm(DriverId),
    /// D7: the VM cell does not exist in the cell policy.
    UnknownVmCell {
        /// The driver.
        driver: DriverId,
        /// The missing cell.
        cell: CellId,
    },
    /// D7: the cell is not a `DriverVm`.
    VmCellNotDriverVm {
        /// The driver.
        driver: DriverId,
        /// The cell.
        cell: CellId,
    },
    /// D7: the cell lacks the hardware grant for this driver's class.
    VmCellMissingHardware {
        /// The driver.
        driver: DriverId,
        /// The cell.
        cell: CellId,
    },
    /// D7: one VM cell serves two drivers.
    VmCellShared(CellId),
    /// D7: a cell holds a raw-hardware grant but no driver serves it.
    HardwareWithoutDriver {
        /// The cell.
        cell: CellId,
    },
    /// D8: a debug interface in a release build.
    DebugInRelease(DriverId),
    /// D9: bad RAM setting.
    BadRam(DriverId),
    /// D9: bad CPU setting.
    BadCpu(DriverId),
    /// D9: bad restart policy.
    BadRestart(DriverId),
    /// D10: CPU over-committed.
    CpuOvercommitted,
}

/// `Some(end)` if the region is non-empty, page-aligned and does not wrap around.
fn region_end(base: u64, len: u64) -> Option<u64> {
    if len == 0 || base % PAGE_SIZE != 0 || len % PAGE_SIZE != 0 {
        return None;
    }
    base.checked_add(len)
}

fn overlap(a_base: u64, a_len: u64, b_base: u64, b_len: u64) -> bool {
    let a_end = a_base.saturating_add(a_len);
    let b_end = b_base.saturating_add(b_len);
    a_base < b_end && b_base < a_end
}

impl<'a> SystemSpec<'a> {
    /// Check every rule against the cell policy. Returns the first violation.
    pub fn validate(&self, policy: &Policy<'_>) -> Result<(), DriverError> {
        if self.drivers.len() > MAX_DRIVERS {
            return Err(DriverError::TooManyDrivers);
        }
        let pool_end = region_end(self.dma_pool.base, self.dma_pool.len)
            .ok_or(DriverError::BadPool)?;
        for (i, d) in self.drivers.iter().enumerate() {
            if d.name.is_empty() {
                return Err(DriverError::EmptyName(d.id));
            }
            check_resources(d)?;
            check_mmio(d)?;
            self.check_dma(d, pool_end)?;
            check_peers(d)?;
            if self.profile == Profile::Release && d.debug_interface {
                return Err(DriverError::DebugInRelease(d.id));
            }
            check_mode(d, policy)?;
            for e in self.drivers.iter().skip(i + 1) {
                check_pair(d, e)?;
            }
        }
        check_coverage(self.drivers, policy)?;
        self.check_cpu(policy)
    }

    fn check_dma(&self, d: &DriverSpec, pool_end: u64) -> Result<(), DriverError> {
        match (d.class.uses_dma(), d.dma) {
            (false, Some(_)) => Err(DriverError::DmaNotAllowed(d.id)),
            (true, None) => Err(DriverError::DmaMissing(d.id)),
            (false, None) => Ok(()),
            (true, Some(w)) => {
                let end = region_end(w.base, w.len).ok_or(DriverError::BadDmaWindow(d.id))?;
                if w.base < self.dma_pool.base || end > pool_end {
                    return Err(DriverError::BadDmaWindow(d.id));
                }
                if self.iommu == Iommu::Absent {
                    match d.mode {
                        Mode::LinuxVm(_) => return Err(DriverError::VmDmaWithoutIommu(d.id)),
                        Mode::NativePd => {
                            if !self.accept_dma_risk {
                                return Err(DriverError::DmaWithoutIommu(d.id));
                            }
                        }
                    }
                }
                Ok(())
            }
        }
    }

    fn check_cpu(&self, policy: &Policy<'_>) -> Result<(), DriverError> {
        let mut total = policy.cpu_ppm();
        for d in self.drivers {
            if d.mode == Mode::NativePd {
                total = total.saturating_add(u64::from(d.cpu_ppm));
            }
        }
        if total > u64::from(policy.cores).saturating_mul(1_000_000) {
            Err(DriverError::CpuOvercommitted)
        } else {
            Ok(())
        }
    }
}

fn check_resources(d: &DriverSpec) -> Result<(), DriverError> {
    match d.mode {
        Mode::NativePd => {
            if d.ram_mib == 0 || d.ram_mib > MAX_DRIVER_RAM_MIB {
                return Err(DriverError::BadRam(d.id));
            }
            if d.cpu_ppm == 0 || d.cpu_ppm > 1_000_000 {
                return Err(DriverError::BadCpu(d.id));
            }
        }
        Mode::LinuxVm(_) => {
            if d.ram_mib != 0 {
                return Err(DriverError::BadRam(d.id));
            }
            if d.cpu_ppm != 0 {
                return Err(DriverError::BadCpu(d.id));
            }
        }
    }
    let r = &d.restart;
    if r.max_restarts == 0
        || r.max_restarts > MAX_RESTARTS_LIMIT
        || r.window_ms < 1_000
        || r.backoff_ms < 10
        || r.backoff_ms > r.window_ms
    {
        return Err(DriverError::BadRestart(d.id));
    }
    Ok(())
}

fn check_mmio(d: &DriverSpec) -> Result<(), DriverError> {
    // The ARM generic timer, for example, is reached through system registers, not MMIO.
    if d.mmio.is_empty() && d.class != DriverClass::Timer {
        return Err(DriverError::BadMmio(d.id));
    }
    for (i, r) in d.mmio.iter().enumerate() {
        if region_end(r.base, r.len).is_none() {
            return Err(DriverError::BadMmio(d.id));
        }
        for s in d.mmio.iter().skip(i + 1) {
            if overlap(r.base, r.len, s.base, s.len) {
                return Err(DriverError::BadMmio(d.id));
            }
        }
    }
    Ok(())
}

fn check_peers(d: &DriverSpec) -> Result<(), DriverError> {
    if d.peers.is_empty() {
        return Err(DriverError::BadPeers(d.id));
    }
    for (i, role) in d.peers.iter().enumerate() {
        if d.peers.iter().skip(i + 1).any(|r| r == role) {
            return Err(DriverError::BadPeers(d.id));
        }
        if !d.class.may_talk_to(*role) {
            return Err(DriverError::PeerNotAllowed { driver: d.id, role: *role });
        }
    }
    Ok(())
}

fn check_mode(d: &DriverSpec, policy: &Policy<'_>) -> Result<(), DriverError> {
    match d.mode {
        Mode::NativePd => {
            if d.class.needs_linux_vm() {
                return Err(DriverError::NeedsLinuxVm(d.id));
            }
            Ok(())
        }
        Mode::LinuxVm(cell_id) => {
            let cell = policy
                .cell(cell_id)
                .ok_or(DriverError::UnknownVmCell { driver: d.id, cell: cell_id })?;
            if cell.kind != CellKind::DriverVm {
                return Err(DriverError::VmCellNotDriverVm { driver: d.id, cell: cell_id });
            }
            if let Some(hw) = d.class.policy_hardware() {
                let has = cell
                    .caps
                    .iter()
                    .any(|c| matches!(c, Cap::Hardware(h) if *h == hw));
                if !has {
                    return Err(DriverError::VmCellMissingHardware {
                        driver: d.id,
                        cell: cell_id,
                    });
                }
            }
            Ok(())
        }
    }
}

fn check_pair(a: &DriverSpec, b: &DriverSpec) -> Result<(), DriverError> {
    if a.id == b.id {
        return Err(DriverError::DuplicateId(a.id));
    }
    if a.name == b.name {
        return Err(DriverError::DuplicateName(a.id));
    }
    if let (Mode::LinuxVm(x), Mode::LinuxVm(y)) = (a.mode, b.mode) {
        if x == y {
            return Err(DriverError::VmCellShared(x));
        }
    }
    for ra in a.mmio {
        for rb in b.mmio {
            if overlap(ra.base, ra.len, rb.base, rb.len) {
                return Err(DriverError::MmioOverlap { a: a.id, b: b.id });
            }
        }
    }
    for irq in a.irqs {
        if b.irqs.contains(irq) {
            return Err(DriverError::IrqShared { a: a.id, b: b.id, irq: *irq });
        }
    }
    if let (Some(wa), Some(wb)) = (a.dma, b.dma) {
        if overlap(wa.base, wa.len, wb.base, wb.len) {
            return Err(DriverError::DmaOverlap { a: a.id, b: b.id });
        }
    }
    Ok(())
}

fn check_coverage(drivers: &[DriverSpec], policy: &Policy<'_>) -> Result<(), DriverError> {
    for cell in policy.cells {
        for cap in cell.caps {
            if let Cap::Hardware(hw) = *cap {
                if !hw.is_raw() {
                    continue;
                }
                let covered = drivers
                    .iter()
                    .any(|d| d.mode == Mode::LinuxVm(cell.id) && d.class.policy_hardware() == Some(hw));
                if !covered {
                    return Err(DriverError::HardwareWithoutDriver { cell: cell.id });
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
    use super::*;
    use crate::model::{DmaWindow, MmioRegion, RestartPolicy};
    use kash_policy::reference as cells;
    use std::vec::Vec;

    const POOL: DmaWindow = DmaWindow { base: 0x8000_0000, len: 0x0100_0000 };
    const RS: RestartPolicy = RestartPolicy { max_restarts: 3, window_ms: 60_000, backoff_ms: 100 };

    const BASE: DriverSpec = DriverSpec {
        id: DriverId(1),
        name: "net0",
        class: DriverClass::Net,
        mode: Mode::NativePd,
        mmio: &[MmioRegion { base: 0x0a00_0000, len: 0x1000 }],
        irqs: &[48],
        dma: Some(DmaWindow { base: 0x8000_0000, len: 0x20_0000 }),
        peers: &[Role::NetVirtualiser],
        ram_mib: 4,
        cpu_ppm: 50_000,
        restart: RS,
        debug_interface: false,
    };

    /// A second, completely independent driver (different id, name, registers, IRQ, DMA).
    const OTHER: DriverSpec = DriverSpec {
        id: DriverId(2),
        name: "blk0",
        class: DriverClass::Block,
        mmio: &[MmioRegion { base: 0x0a00_1000, len: 0x1000 }],
        irqs: &[49],
        dma: Some(DmaWindow { base: 0x8020_0000, len: 0x20_0000 }),
        peers: &[Role::BlockVirtualiser],
        ..BASE
    };

    fn sys(drivers: &[DriverSpec]) -> SystemSpec<'_> {
        SystemSpec {
            profile: Profile::Release,
            iommu: Iommu::Present,
            accept_dma_risk: false,
            dma_pool: POOL,
            drivers,
        }
    }

    fn empty_policy() -> Policy<'static> {
        Policy { cores: 4, volumes: &[], cells: &[] }
    }

    fn check(drivers: &[DriverSpec]) -> Result<(), DriverError> {
        sys(drivers).validate(&empty_policy())
    }

    #[test]
    fn well_formed_drivers_are_accepted() {
        assert_eq!(check(&[BASE]), Ok(()));
        assert_eq!(check(&[BASE, OTHER]), Ok(()));
        assert_eq!(check(&[]), Ok(()));
    }

    #[test]
    fn d1_identity() {
        let dup_id = DriverSpec { name: "other", ..BASE };
        assert_eq!(check(&[BASE, dup_id]), Err(DriverError::DuplicateId(DriverId(1))));
        let dup_name = DriverSpec { id: DriverId(2), ..BASE };
        assert_eq!(check(&[BASE, dup_name]), Err(DriverError::DuplicateName(DriverId(1))));
        let empty = DriverSpec { name: "", ..BASE };
        assert_eq!(check(&[empty]), Err(DriverError::EmptyName(DriverId(1))));
        let many: Vec<DriverSpec> = (0..=MAX_DRIVERS as u8)
            .map(|i| DriverSpec { id: DriverId(i), ..BASE })
            .collect();
        assert_eq!(check(&many), Err(DriverError::TooManyDrivers));
        let nothing: [DriverSpec; 0] = [];
        let bad_pool =
            SystemSpec { dma_pool: DmaWindow { base: 0x8000_0010, len: 0x1000 }, ..sys(&nothing) };
        assert_eq!(bad_pool.validate(&empty_policy()), Err(DriverError::BadPool));
    }

    #[test]
    fn d2_mmio_must_be_page_aligned_and_exclusive() {
        // The classic trap: two devices inside one 4 KiB page (QEMU virtio-mmio slots).
        let half_page = DriverSpec { mmio: &[MmioRegion { base: 0x0a00_0800, len: 0x1000 }], ..BASE };
        assert_eq!(check(&[half_page]), Err(DriverError::BadMmio(DriverId(1))));
        let no_len = DriverSpec { mmio: &[MmioRegion { base: 0x0a00_0000, len: 0 }], ..BASE };
        assert_eq!(check(&[no_len]), Err(DriverError::BadMmio(DriverId(1))));
        let odd_len = DriverSpec { mmio: &[MmioRegion { base: 0x0a00_0000, len: 0x1800 }], ..BASE };
        assert_eq!(check(&[odd_len]), Err(DriverError::BadMmio(DriverId(1))));
        let wraps = DriverSpec {
            mmio: &[MmioRegion { base: 0xFFFF_FFFF_FFFF_F000, len: 0x2000 }],
            ..BASE
        };
        assert_eq!(check(&[wraps]), Err(DriverError::BadMmio(DriverId(1))));
        let none = DriverSpec { mmio: &[], ..BASE };
        assert_eq!(check(&[none]), Err(DriverError::BadMmio(DriverId(1))));
        let selfish = DriverSpec {
            mmio: &[
                MmioRegion { base: 0x0a00_0000, len: 0x2000 },
                MmioRegion { base: 0x0a00_1000, len: 0x1000 },
            ],
            ..BASE
        };
        assert_eq!(check(&[selfish]), Err(DriverError::BadMmio(DriverId(1))));
        // A timer reached through system registers has no MMIO and that is fine.
        let timer = DriverSpec {
            id: DriverId(3),
            name: "timer0",
            class: DriverClass::Timer,
            mmio: &[],
            irqs: &[27],
            dma: None,
            peers: &[Role::TimerService],
            ..BASE
        };
        assert_eq!(check(&[timer]), Ok(()));
    }

    #[test]
    fn d2_two_drivers_never_share_registers() {
        let clash = DriverSpec { mmio: &[MmioRegion { base: 0x0a00_0000, len: 0x2000 }], ..OTHER };
        assert_eq!(
            check(&[BASE, clash]),
            Err(DriverError::MmioOverlap { a: DriverId(1), b: DriverId(2) })
        );
        // Directly adjacent is fine.
        assert_eq!(check(&[BASE, OTHER]), Ok(()));
    }

    #[test]
    fn d3_interrupts_are_exclusive() {
        let clash = DriverSpec { irqs: &[50, 48], ..OTHER };
        assert_eq!(
            check(&[BASE, clash]),
            Err(DriverError::IrqShared { a: DriverId(1), b: DriverId(2), irq: 48 })
        );
    }

    #[test]
    fn d4_dma_windows() {
        let serial = DriverSpec {
            id: DriverId(3),
            name: "serial0",
            class: DriverClass::Serial,
            peers: &[Role::DebugConsole],
            ..BASE
        };
        assert_eq!(check(&[serial]), Err(DriverError::DmaNotAllowed(DriverId(3))));
        let serial_ok = DriverSpec { dma: None, ..serial };
        assert_eq!(check(&[serial_ok]), Ok(()));

        let missing = DriverSpec { dma: None, ..BASE };
        assert_eq!(check(&[missing]), Err(DriverError::DmaMissing(DriverId(1))));

        let below = DriverSpec { dma: Some(DmaWindow { base: 0x7FF0_0000, len: 0x20_0000 }), ..BASE };
        assert_eq!(check(&[below]), Err(DriverError::BadDmaWindow(DriverId(1))));
        let above = DriverSpec { dma: Some(DmaWindow { base: 0x80F0_0000, len: 0x20_0000 }), ..BASE };
        assert_eq!(check(&[above]), Err(DriverError::BadDmaWindow(DriverId(1))));
        let skewed = DriverSpec { dma: Some(DmaWindow { base: 0x8000_0100, len: 0x20_0000 }), ..BASE };
        assert_eq!(check(&[skewed]), Err(DriverError::BadDmaWindow(DriverId(1))));
        let empty = DriverSpec { dma: Some(DmaWindow { base: 0x8000_0000, len: 0 }), ..BASE };
        assert_eq!(check(&[empty]), Err(DriverError::BadDmaWindow(DriverId(1))));

        let overlapping = DriverSpec { dma: Some(DmaWindow { base: 0x8010_0000, len: 0x20_0000 }), ..OTHER };
        assert_eq!(
            check(&[BASE, overlapping]),
            Err(DriverError::DmaOverlap { a: DriverId(1), b: DriverId(2) })
        );
    }

    #[test]
    fn d5_no_iommu_means_no_dma_for_vms_and_explicit_consent_for_native_drivers() {
        let drivers = [BASE];
        let no_iommu = SystemSpec { iommu: Iommu::Absent, ..sys(&drivers) };
        assert_eq!(
            no_iommu.validate(&empty_policy()),
            Err(DriverError::DmaWithoutIommu(DriverId(1)))
        );
        let consent = SystemSpec { iommu: Iommu::Absent, accept_dma_risk: true, ..sys(&drivers) };
        assert_eq!(consent.validate(&empty_policy()), Ok(()));

        // A Linux driver VM never gets a DMA device without an IOMMU, consent or not.
        let usb = DriverSpec {
            id: DriverId(5),
            name: "usb",
            class: DriverClass::Usb,
            mode: Mode::LinuxVm(cells::USBVM),
            mmio: &[MmioRegion { base: 0x0b00_0000, len: 0x10000 }],
            irqs: &[60],
            dma: Some(DmaWindow { base: 0x8040_0000, len: 0x40_0000 }),
            peers: &[Role::UsbBroker],
            ram_mib: 0,
            cpu_ppm: 0,
            ..BASE
        };
        let vm_drivers = [usb];
        let vm_no_iommu =
            SystemSpec { iommu: Iommu::Absent, accept_dma_risk: true, ..sys(&vm_drivers) };
        assert_eq!(
            vm_no_iommu.validate(&cells::POLICY),
            Err(DriverError::VmDmaWithoutIommu(DriverId(5)))
        );
    }

    #[test]
    fn d6_drivers_only_talk_to_their_own_service() {
        let none = DriverSpec { peers: &[], ..BASE };
        assert_eq!(check(&[none]), Err(DriverError::BadPeers(DriverId(1))));
        let twice = DriverSpec { peers: &[Role::NetVirtualiser, Role::NetVirtualiser], ..BASE };
        assert_eq!(check(&[twice]), Err(DriverError::BadPeers(DriverId(1))));
        let wrong = DriverSpec { peers: &[Role::BlockVirtualiser], ..BASE };
        assert_eq!(
            check(&[wrong]),
            Err(DriverError::PeerNotAllowed { driver: DriverId(1), role: Role::BlockVirtualiser })
        );
        let with_supervisor = DriverSpec { peers: &[Role::NetVirtualiser, Role::Supervisor], ..BASE };
        assert_eq!(check(&[with_supervisor]), Ok(()));
        // There is no role for the vault, the crypt service or a cell: every role a class
        // may talk to is a service in front of that class's own device.
        for class in [DriverClass::Net, DriverClass::Block, DriverClass::Usb, DriverClass::Wifi] {
            assert!(!class.may_talk_to(Role::DebugConsole));
            assert!(!class.may_talk_to(Role::AudioMixer));
        }
    }

    #[test]
    fn d7_linux_driver_vms() {
        let usb = DriverSpec {
            id: DriverId(5),
            name: "usb",
            class: DriverClass::Usb,
            mode: Mode::LinuxVm(cells::USBVM),
            mmio: &[MmioRegion { base: 0x0b00_0000, len: 0x10000 }],
            irqs: &[60],
            dma: Some(DmaWindow { base: 0x8040_0000, len: 0x40_0000 }),
            peers: &[Role::UsbBroker],
            ram_mib: 0,
            cpu_ppm: 0,
            ..BASE
        };
        let policy = cells::POLICY;
        // The VM must exist, be a driver VM, hold the matching hardware grant, and be unique.
        let native = DriverSpec { mode: Mode::NativePd, ram_mib: 4, cpu_ppm: 1_000, ..usb };
        assert_eq!(
            sys(&[native]).validate(&policy),
            Err(DriverError::NeedsLinuxVm(DriverId(5)))
        );
        let unknown = DriverSpec { mode: Mode::LinuxVm(CellId(200)), ..usb };
        assert_eq!(
            sys(&[unknown]).validate(&policy),
            Err(DriverError::UnknownVmCell { driver: DriverId(5), cell: CellId(200) })
        );
        let not_driver_vm = DriverSpec { mode: Mode::LinuxVm(cells::PERSONAL), ..usb };
        assert_eq!(
            sys(&[not_driver_vm]).validate(&policy),
            Err(DriverError::VmCellNotDriverVm { driver: DriverId(5), cell: cells::PERSONAL })
        );
        let wrong_hw = DriverSpec { mode: Mode::LinuxVm(cells::NETVM), ..usb };
        assert_eq!(
            sys(&[wrong_hw]).validate(&policy),
            Err(DriverError::VmCellMissingHardware { driver: DriverId(5), cell: cells::NETVM })
        );
        let twin = DriverSpec { id: DriverId(6), name: "usb-twin", ..usb };
        assert_eq!(
            sys(&[usb, twin]).validate(&policy),
            Err(DriverError::VmCellShared(cells::USBVM))
        );
        // A driver VM with RAM or CPU numbers of its own would be double counting.
        let double = DriverSpec { ram_mib: 64, ..usb };
        assert_eq!(sys(&[double]).validate(&policy), Err(DriverError::BadRam(DriverId(5))));
    }

    #[test]
    fn d7_every_raw_hardware_grant_needs_a_driver() {
        // The reference cell policy gives usbvm and netvm raw hardware; native drivers alone
        // do not cover them.
        assert_eq!(
            sys(&[BASE]).validate(&cells::POLICY),
            Err(DriverError::HardwareWithoutDriver { cell: cells::USBVM })
        );
    }

    #[test]
    fn d8_no_debug_interface_in_release() {
        let serial = DriverSpec {
            id: DriverId(3),
            name: "serial0",
            class: DriverClass::Serial,
            peers: &[Role::DebugConsole],
            dma: None,
            debug_interface: true,
            ..BASE
        };
        assert_eq!(check(&[serial]), Err(DriverError::DebugInRelease(DriverId(3))));
        let serials = [serial];
        let dev = SystemSpec { profile: Profile::Dev, ..sys(&serials) };
        assert_eq!(dev.validate(&empty_policy()), Ok(()));
    }

    #[test]
    fn d9_resource_and_restart_settings() {
        assert_eq!(check(&[DriverSpec { ram_mib: 0, ..BASE }]), Err(DriverError::BadRam(DriverId(1))));
        assert_eq!(
            check(&[DriverSpec { ram_mib: MAX_DRIVER_RAM_MIB + 1, ..BASE }]),
            Err(DriverError::BadRam(DriverId(1)))
        );
        assert_eq!(check(&[DriverSpec { cpu_ppm: 0, ..BASE }]), Err(DriverError::BadCpu(DriverId(1))));
        assert_eq!(
            check(&[DriverSpec { cpu_ppm: 1_000_001, ..BASE }]),
            Err(DriverError::BadCpu(DriverId(1)))
        );
        let bad = |restart: RestartPolicy| check(&[DriverSpec { restart, ..BASE }]);
        let ok = Err(DriverError::BadRestart(DriverId(1)));
        assert_eq!(bad(RestartPolicy { max_restarts: 0, ..RS }), ok);
        assert_eq!(bad(RestartPolicy { max_restarts: 8, ..RS }), ok);
        assert_eq!(bad(RestartPolicy { window_ms: 999, ..RS }), ok);
        assert_eq!(bad(RestartPolicy { backoff_ms: 9, ..RS }), ok);
        assert_eq!(bad(RestartPolicy { backoff_ms: 61_000, ..RS }), ok);
    }

    #[test]
    fn d10_cpu_is_never_overcommitted() {
        let timer = |id: u8, name: &'static str, irq: &'static [u32]| DriverSpec {
            id: DriverId(id),
            name,
            class: DriverClass::Timer,
            mmio: &[],
            irqs: irq,
            dma: None,
            peers: &[Role::TimerService],
            cpu_ppm: 600_000,
            ..BASE
        };
        let one_core = Policy { cores: 1, volumes: &[], cells: &[] };
        let a = timer(1, "t1", &[27]);
        let b = timer(2, "t2", &[28]);
        assert_eq!(sys(&[a]).validate(&one_core), Ok(()));
        assert_eq!(sys(&[a, b]).validate(&one_core), Err(DriverError::CpuOvercommitted));
    }

    // ---- property test: whatever is accepted really satisfies the rules ---------------

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            self.0 = x;
            x.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }
        fn pick<T: Copy>(&mut self, items: &[T]) -> T {
            items[(self.next() % items.len() as u64) as usize]
        }
    }

    const MMIO_OPTS: [&[MmioRegion]; 5] = [
        &[MmioRegion { base: 0x0a00_0000, len: 0x1000 }],
        &[MmioRegion { base: 0x0a00_0000, len: 0x2000 }],
        &[MmioRegion { base: 0x0a00_1000, len: 0x1000 }],
        &[MmioRegion { base: 0x0a00_0800, len: 0x1000 }],
        &[],
    ];
    const IRQ_OPTS: [&[u32]; 3] = [&[48], &[49], &[48, 50]];
    const DMA_OPTS: [Option<DmaWindow>; 5] = [
        None,
        Some(DmaWindow { base: 0x8000_0000, len: 0x20_0000 }),
        Some(DmaWindow { base: 0x8010_0000, len: 0x20_0000 }),
        Some(DmaWindow { base: 0x8040_0000, len: 0x20_0000 }),
        Some(DmaWindow { base: 0x7FF0_0000, len: 0x20_0000 }),
    ];

    fn peers_for(c: DriverClass) -> &'static [Role] {
        match c {
            DriverClass::Serial => &[Role::DebugConsole],
            DriverClass::Timer => &[Role::TimerService],
            DriverClass::Net => &[Role::NetVirtualiser],
            _ => &[Role::BlockVirtualiser],
        }
    }

    fn naive_overlap(a: (u64, u64), b: (u64, u64)) -> bool {
        a.0 < b.0 + b.1 && b.0 < a.0 + a.1
    }

    #[test]
    fn accepted_driver_sets_always_satisfy_the_rules() {
        let mut rng = Rng(0xD21E_BEEF_0123_4567);
        let classes = [DriverClass::Serial, DriverClass::Timer, DriverClass::Net, DriverClass::Block];
        let names = ["d1", "d2", "d3"];
        let mut accepted = 0u32;
        for _ in 0..40_000 {
            let n = 1 + (rng.next() % 3) as usize;
            let mut ds = [BASE; 3];
            for (i, d) in ds.iter_mut().enumerate().take(n) {
                d.id = DriverId(i as u8 + 1);
                d.name = names[i];
                d.class = rng.pick(&classes);
                d.mmio = rng.pick(&MMIO_OPTS);
                d.irqs = rng.pick(&IRQ_OPTS);
                d.dma = rng.pick(&DMA_OPTS);
                d.peers = peers_for(d.class);
            }
            let spec = SystemSpec {
                iommu: if rng.next() % 2 == 0 { Iommu::Present } else { Iommu::Absent },
                accept_dma_risk: rng.next() % 2 == 0,
                ..sys(&ds[..n])
            };
            if spec.validate(&empty_policy()).is_err() {
                continue;
            }
            accepted += 1;
            let drivers = &ds[..n];
            for (i, d) in drivers.iter().enumerate() {
                for r in d.mmio {
                    assert_eq!(r.base % 4096, 0);
                    assert_eq!(r.len % 4096, 0);
                    assert!(r.len > 0);
                }
                assert!(!d.mmio.is_empty() || d.class == DriverClass::Timer);
                assert_eq!(d.dma.is_some(), d.class.uses_dma());
                if let Some(w) = d.dma {
                    assert!(w.base >= POOL.base && w.base + w.len <= POOL.base + POOL.len);
                    if spec.iommu == Iommu::Absent {
                        assert!(spec.accept_dma_risk);
                    }
                }
                for p in d.peers {
                    assert!(d.class.may_talk_to(*p));
                }
                for e in &drivers[i + 1..] {
                    for ra in d.mmio {
                        for rb in e.mmio {
                            assert!(!naive_overlap((ra.base, ra.len), (rb.base, rb.len)));
                        }
                    }
                    assert!(d.irqs.iter().all(|q| !e.irqs.contains(q)));
                    if let (Some(x), Some(y)) = (d.dma, e.dma) {
                        assert!(!naive_overlap((x.base, x.len), (y.base, y.len)));
                    }
                }
            }
        }
        assert!(accepted > 300, "generator too weak: only {accepted} accepted");
    }
}
