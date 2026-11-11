//! A worked example: the drivers of an *imaginary* board.
//!
//! **The addresses and interrupt numbers below are made up for illustration.** Replace them
//! with the real values from your SoC's datasheet or device tree. The point of the example
//! is the *shape*: one page-aligned register block per driver, one DMA window each, and a
//! single service each driver may talk to. It matches the cell policy in
//! `kash_policy::reference` (the `usbvm` and `netvm` driver VMs).

use kash_policy::reference::{NETVM, USBVM};

use crate::model::{
    DmaWindow, DriverClass, DriverId, DriverSpec, Iommu, MmioRegion, Mode, Profile,
    RestartPolicy, Role, SystemSpec,
};

const RS: RestartPolicy = RestartPolicy { max_restarts: 3, window_ms: 60_000, backoff_ms: 100 };

/// 16 MiB of memory set aside for DMA buffers. No cell RAM and no key material lives here.
pub const DMA_POOL: DmaWindow = DmaWindow { base: 0x8000_0000, len: 0x0100_0000 };

const SERIAL: DriverSpec = DriverSpec {
    id: DriverId(1),
    name: "serial0",
    class: DriverClass::Serial,
    mode: Mode::NativePd,
    mmio: &[MmioRegion { base: 0x0900_0000, len: 0x1000 }],
    irqs: &[33],
    dma: None,
    peers: &[Role::DebugConsole, Role::Supervisor],
    ram_mib: 1,
    cpu_ppm: 5_000,
    restart: RS,
    debug_interface: true,
};

const TIMER: DriverSpec = DriverSpec {
    id: DriverId(2),
    name: "timer0",
    class: DriverClass::Timer,
    mode: Mode::NativePd,
    mmio: &[],
    irqs: &[27],
    dma: None,
    peers: &[Role::TimerService, Role::Supervisor],
    ram_mib: 1,
    cpu_ppm: 5_000,
    restart: RS,
    debug_interface: false,
};

const NET: DriverSpec = DriverSpec {
    id: DriverId(3),
    name: "net0",
    class: DriverClass::Net,
    mode: Mode::NativePd,
    mmio: &[MmioRegion { base: 0x0a00_0000, len: 0x1000 }],
    irqs: &[48],
    dma: Some(DmaWindow { base: 0x8000_0000, len: 0x20_0000 }),
    peers: &[Role::NetVirtualiser, Role::Supervisor],
    ram_mib: 4,
    cpu_ppm: 50_000,
    restart: RS,
    debug_interface: false,
};

const BLK: DriverSpec = DriverSpec {
    id: DriverId(4),
    name: "blk0",
    class: DriverClass::Block,
    mode: Mode::NativePd,
    mmio: &[MmioRegion { base: 0x0a00_1000, len: 0x1000 }],
    irqs: &[49],
    dma: Some(DmaWindow { base: 0x8020_0000, len: 0x20_0000 }),
    peers: &[Role::BlockVirtualiser, Role::Supervisor],
    ram_mib: 4,
    cpu_ppm: 50_000,
    restart: RS,
    debug_interface: false,
};

const INPUT: DriverSpec = DriverSpec {
    id: DriverId(5),
    name: "input0",
    class: DriverClass::Input,
    mode: Mode::NativePd,
    mmio: &[MmioRegion { base: 0x0a00_2000, len: 0x1000 }],
    irqs: &[50],
    dma: None,
    peers: &[Role::InputRouter, Role::Supervisor],
    ram_mib: 1,
    cpu_ppm: 5_000,
    restart: RS,
    debug_interface: false,
};

const USB: DriverSpec = DriverSpec {
    id: DriverId(6),
    name: "usb0",
    class: DriverClass::Usb,
    mode: Mode::LinuxVm(USBVM),
    mmio: &[MmioRegion { base: 0x0b00_0000, len: 0x1_0000 }],
    irqs: &[60],
    dma: Some(DmaWindow { base: 0x8040_0000, len: 0x40_0000 }),
    peers: &[Role::UsbBroker, Role::Supervisor],
    ram_mib: 0,
    cpu_ppm: 0,
    restart: RS,
    debug_interface: false,
};

const WIFI: DriverSpec = DriverSpec {
    id: DriverId(7),
    name: "wifi0",
    class: DriverClass::Wifi,
    mode: Mode::LinuxVm(NETVM),
    mmio: &[MmioRegion { base: 0x0b10_0000, len: 0x1_0000 }],
    irqs: &[61],
    dma: Some(DmaWindow { base: 0x8080_0000, len: 0x40_0000 }),
    peers: &[Role::NetVirtualiser, Role::Supervisor],
    ram_mib: 0,
    cpu_ppm: 0,
    restart: RS,
    debug_interface: false,
};

/// Drivers of a development build (with the serial console).
pub const DRIVERS_DEV: [DriverSpec; 7] = [SERIAL, TIMER, NET, BLK, INPUT, USB, WIFI];
/// Drivers of a release build (no serial console).
pub const DRIVERS_RELEASE: [DriverSpec; 6] = [TIMER, NET, BLK, INPUT, USB, WIFI];

/// A development system: serial console allowed, IOMMU present.
pub const DEV_SYSTEM: SystemSpec<'static> = SystemSpec {
    profile: Profile::Dev,
    iommu: Iommu::Present,
    accept_dma_risk: false,
    dma_pool: DMA_POOL,
    drivers: &DRIVERS_DEV,
};

/// A release system: no debug interface, IOMMU present.
pub const RELEASE_SYSTEM: SystemSpec<'static> = SystemSpec {
    profile: Profile::Release,
    iommu: Iommu::Present,
    accept_dma_risk: false,
    dma_pool: DMA_POOL,
    drivers: &DRIVERS_RELEASE,
};

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use crate::validate::DriverError;
    use kash_policy::reference::POLICY;

    #[test]
    fn the_reference_systems_are_valid_with_the_reference_cell_policy() {
        assert_eq!(DEV_SYSTEM.validate(&POLICY), Ok(()));
        assert_eq!(RELEASE_SYSTEM.validate(&POLICY), Ok(()));
    }

    #[test]
    fn the_dev_system_would_not_pass_as_a_release() {
        let as_release = SystemSpec { profile: Profile::Release, ..DEV_SYSTEM };
        assert_eq!(as_release.validate(&POLICY), Err(DriverError::DebugInRelease(DriverId(1))));
    }

    #[test]
    fn without_an_iommu_the_driver_vms_are_refused_even_with_accepted_risk() {
        let risky = SystemSpec { iommu: Iommu::Absent, accept_dma_risk: true, ..RELEASE_SYSTEM };
        // The native drivers come first in the list; accepted risk covers them. The first
        // Linux VM with a DMA device is then refused for good.
        assert_eq!(risky.validate(&POLICY), Err(DriverError::VmDmaWithoutIommu(DriverId(6))));
    }

    #[test]
    fn dma_windows_are_inside_the_pool_and_not_inside_any_cell_ram_map() {
        for d in RELEASE_SYSTEM.drivers {
            if let Some(w) = d.dma {
                assert!(w.base >= DMA_POOL.base);
                assert!(w.base + w.len <= DMA_POOL.base + DMA_POOL.len);
            }
        }
    }
}
