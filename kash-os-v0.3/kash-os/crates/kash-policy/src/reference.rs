//! A worked example policy: a "personas" desktop in the spirit of Qubes OS.
//!
//! It is also the fixture used by the engine tests. Replace it with your own.
//!
//! ```text
//!  vault      System     keys only. No network. Answers Rpc from personal and work.
//!  ui         System     trusted compositor + input. Source of all user gestures.
//!  personal   Trusted    VPN. Can launch a disposable cell for risky files.
//!  work       Trusted    separate VPN profile. Clipboard/file link to personal.
//!  browser    Standard   Tor. Receives URLs from personal.
//!  untrusted  Untrusted  Tor. No storage at all.
//!  disposable Disposable Tor. Wiped on every stop. Receives files from personal.
//!  usbvm      DriverVm   owns the USB controller. Boxed in.
//!  netvm      DriverVm   owns the Wi-Fi card. Boxed in.
//! ```

use kash_abi::CellId;

use crate::model::{
    Cap, CellKind, CellSpec, Hardware, Limits, NetRoute, Policy, Proto, Sensitivity, Sensor, Trust,
    VolumeId, VolumeSpec,
};

/// Key vault.
pub const VAULT: CellId = CellId(1);
/// Trusted UI (compositor + input).
pub const UI: CellId = CellId(2);
/// Personal persona.
pub const PERSONAL: CellId = CellId(3);
/// Work persona.
pub const WORK: CellId = CellId(4);
/// Web browser.
pub const BROWSER: CellId = CellId(5);
/// Untrusted scratch cell.
pub const UNTRUSTED: CellId = CellId(6);
/// Disposable cell.
pub const DISPOSABLE: CellId = CellId(7);
/// USB driver VM.
pub const USBVM: CellId = CellId(8);
/// Wi-Fi driver VM.
pub const NETVM: CellId = CellId(9);

/// The key volume (Secret).
pub const V_KEYS: VolumeId = VolumeId(1);
/// Personal data volume.
pub const V_PERSONAL: VolumeId = VolumeId(2);
/// Work data volume.
pub const V_WORK: VolumeId = VolumeId(3);
/// Browser profile volume.
pub const V_BROWSER: VolumeId = VolumeId(4);

const VOLUMES: [VolumeSpec; 4] = [
    VolumeSpec { id: V_KEYS, name: "keys", sensitivity: Sensitivity::Secret },
    VolumeSpec { id: V_PERSONAL, name: "personal", sensitivity: Sensitivity::Private },
    VolumeSpec { id: V_WORK, name: "work", sensitivity: Sensitivity::Private },
    VolumeSpec { id: V_BROWSER, name: "browser", sensitivity: Sensitivity::Private },
];

/// `budget_ms` of CPU per 100 ms period.
const fn limits(ram_mib: u32, budget_ms: u32, max_transfer_bytes: u32) -> Limits {
    Limits { ram_mib, budget_us: budget_ms * 1_000, period_us: 100_000, max_transfer_bytes }
}

const CELLS: [CellSpec; 9] = [
    CellSpec {
        id: VAULT,
        name: "vault",
        kind: CellKind::Service,
        trust: Trust::System,
        limits: limits(64, 5, 4_096),
        caps: &[
            Cap::Storage { volume: V_KEYS, write: true },
            Cap::Peer { cell: PERSONAL, proto: Proto::Rpc },
            Cap::Peer { cell: WORK, proto: Proto::Rpc },
        ],
    },
    CellSpec {
        id: UI,
        name: "ui",
        kind: CellKind::Service,
        trust: Trust::System,
        limits: limits(128, 20, 0),
        caps: &[Cap::Display],
    },
    CellSpec {
        id: PERSONAL,
        name: "personal",
        kind: CellKind::Vm,
        trust: Trust::Trusted,
        limits: limits(1024, 50, 1_048_576),
        caps: &[
            Cap::Net { route: NetRoute::Vpn, fw_profile: 2 },
            Cap::Storage { volume: V_PERSONAL, write: true },
            Cap::Display,
            Cap::Hardware(Hardware::Audio),
            Cap::Sensor(Sensor::Microphone),
            Cap::Sensor(Sensor::Camera),
            Cap::Peer { cell: WORK, proto: Proto::Clipboard },
            Cap::Peer { cell: WORK, proto: Proto::FileCopy },
            Cap::Peer { cell: BROWSER, proto: Proto::UrlOpen },
            Cap::Peer { cell: DISPOSABLE, proto: Proto::FileCopy },
            Cap::Peer { cell: VAULT, proto: Proto::Rpc },
            Cap::Spawn { cell: DISPOSABLE },
        ],
    },
    CellSpec {
        id: WORK,
        name: "work",
        kind: CellKind::Vm,
        trust: Trust::Trusted,
        limits: limits(1024, 50, 1_048_576),
        caps: &[
            Cap::Net { route: NetRoute::Vpn, fw_profile: 3 },
            Cap::Storage { volume: V_WORK, write: true },
            Cap::Display,
            Cap::Hardware(Hardware::Audio),
            Cap::Sensor(Sensor::Microphone),
            Cap::Sensor(Sensor::Camera),
            Cap::Peer { cell: PERSONAL, proto: Proto::Clipboard },
            Cap::Peer { cell: PERSONAL, proto: Proto::FileCopy },
            Cap::Peer { cell: VAULT, proto: Proto::Rpc },
        ],
    },
    CellSpec {
        id: BROWSER,
        name: "browser",
        kind: CellKind::Vm,
        trust: Trust::Standard,
        limits: limits(1024, 50, 65_536),
        caps: &[
            Cap::Net { route: NetRoute::Tor, fw_profile: 4 },
            Cap::Storage { volume: V_BROWSER, write: true },
            Cap::Display,
            Cap::Hardware(Hardware::Audio),
            Cap::Sensor(Sensor::Microphone),
            Cap::Sensor(Sensor::Camera),
            Cap::Peer { cell: PERSONAL, proto: Proto::UrlOpen },
        ],
    },
    CellSpec {
        id: UNTRUSTED,
        name: "untrusted",
        kind: CellKind::Vm,
        trust: Trust::Untrusted,
        limits: limits(512, 25, 65_536),
        caps: &[
            Cap::Net { route: NetRoute::Tor, fw_profile: 5 },
            Cap::Display,
            Cap::Hardware(Hardware::Audio),
        ],
    },
    CellSpec {
        id: DISPOSABLE,
        name: "disposable",
        kind: CellKind::Vm,
        trust: Trust::Disposable,
        limits: limits(512, 25, 1_048_576),
        caps: &[
            Cap::Net { route: NetRoute::Tor, fw_profile: 6 },
            Cap::Display,
            Cap::Peer { cell: PERSONAL, proto: Proto::FileCopy },
        ],
    },
    CellSpec {
        id: USBVM,
        name: "usbvm",
        kind: CellKind::DriverVm,
        trust: Trust::Untrusted,
        limits: limits(256, 10, 0),
        caps: &[Cap::Hardware(Hardware::Usb)],
    },
    CellSpec {
        id: NETVM,
        name: "netvm",
        kind: CellKind::DriverVm,
        trust: Trust::Untrusted,
        limits: limits(256, 25, 0),
        caps: &[Cap::Hardware(Hardware::Wifi)],
    },
];

/// The example policy: 4 cores, 4 volumes, 9 cells (260 % CPU committed).
pub const POLICY: Policy<'static> = Policy { cores: 4, volumes: &VOLUMES, cells: &CELLS };

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;

    #[test]
    fn the_reference_policy_is_valid() {
        assert_eq!(POLICY.validate(), Ok(()));
    }

    #[test]
    fn every_cell_id_constant_matches_its_table_entry() {
        let expect = [
            (VAULT, "vault"),
            (UI, "ui"),
            (PERSONAL, "personal"),
            (WORK, "work"),
            (BROWSER, "browser"),
            (UNTRUSTED, "untrusted"),
            (DISPOSABLE, "disposable"),
            (USBVM, "usbvm"),
            (NETVM, "netvm"),
        ];
        for (id, name) in expect {
            assert_eq!(POLICY.cell(id).unwrap().name, name);
        }
    }

    #[test]
    fn hostile_cells_never_have_a_direct_route_and_secrets_never_see_a_network() {
        for c in POLICY.cells {
            let net = c.caps.iter().any(|cap| matches!(cap, Cap::Net { .. }));
            let direct = c
                .caps
                .iter()
                .any(|cap| matches!(cap, Cap::Net { route: NetRoute::Direct, .. }));
            if c.trust.is_hostile() {
                assert!(!direct, "{} has a direct route", c.name);
            }
            let secret = c.caps.iter().any(|cap| {
                matches!(cap, Cap::Storage { volume, .. }
                    if POLICY.volume(*volume).map(|v| v.sensitivity) == Some(Sensitivity::Secret))
            });
            if secret {
                assert!(!net, "{} holds secrets and has a network", c.name);
            }
        }
    }
}
