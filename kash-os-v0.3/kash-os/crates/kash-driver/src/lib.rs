//! # kash-driver
//!
//! The rules of **driver space**: how Kash confines the code that talks to hardware.
//!
//! Drivers are the buggiest code in any operating system, and a driver that can use DMA can
//! read and write *all* memory unless an IOMMU stops it. So Kash treats every driver as
//! hostile and boxes it in:
//!
//! * a driver sees **only** its own device registers (page-aligned MMIO), its own interrupts
//!   and, if the device does DMA, **one** window of a dedicated DMA pool (never cell RAM,
//!   never key material);
//! * it may talk **only** to the one service that fronts its device class (a driver for a
//!   network card talks to the network virtualiser and to nobody else);
//! * it has a fixed CPU and memory budget and a restart policy; a crashing driver is
//!   restarted with its memory wiped, and a driver that crashes in a loop is quarantined;
//! * release builds contain no debug interfaces.
//!
//! The crate has three parts:
//!
//! * [`validate`]: static rules D1 to D10 checked before the system builds;
//! * [`supervisor`]: the run-time crash supervisor (like the MINIX 3 "reincarnation server");
//! * [`usb`]: the USB port policy (off / charge-only / when unlocked / always) and the
//!   per-device approval logic (a defence against malicious "keyboards").
//!
//! `no_std`, no heap, no `unsafe`, no panics in non-test code.

#![no_std]
#![forbid(unsafe_code)]

#[cfg(test)]
extern crate std;

pub mod model;
pub mod reference;
pub mod supervisor;
pub mod usb;
pub mod validate;

pub use model::*;
pub use supervisor::{DriverOrder, DriverState, SupError, Supervisor};
pub use validate::DriverError;
