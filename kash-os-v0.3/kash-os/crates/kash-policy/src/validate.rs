//! Static validation: the invariants every Kash policy must satisfy *before* the system
//! is built or booted. A policy that fails here must never ship.
//!
//! | Rule | Meaning |
//! |------|---------|
//! | R1 | At most [`MAX_CELLS`] cells and [`MAX_VOLUMES`] volumes. |
//! | R2 | Cell IDs and names are unique; names are not empty. Volume IDs are unique. |
//! | R3 | RAM, CPU budget and transfer limits are sane. CPU is never over-committed. |
//! | R4 | Peer links name real, different cells and are declared on **both** sides. `Rpc` is only allowed between equal-trust cells or with a `System` cell. |
//! | R5 | At most one network grant, with a non-zero firewall profile. Hostile cells never get `Direct`. |
//! | R6 | A cell that can touch a `Secret` volume is `System`/`Trusted`, has **no** network, and has no link to a hostile cell or driver VM. |
//! | R7 | Raw hardware (USB, Bluetooth, Wi-Fi) only in a `DriverVm`. A `DriverVm` is `Untrusted`, has no storage, and only talks `Rpc` to `System` cells. |
//! | R8 | `Disposable` cells never get writable storage. |
//! | R9 | Only `System`/`Trusted` cells may hold `Spawn`; never on themselves or on `System` cells. |
//! | R10 | Every referenced volume exists. |
//! | R11 | Hostile cells (`Untrusted`, `Disposable`) never hold a sensor grant (microphone, camera, motion). |

use kash_abi::CellId;

use crate::model::{
    Cap, CellKind, CellSpec, Hardware, NetRoute, Policy, Proto, Sensitivity, Sensor, Trust, VolumeId,
    MAX_CELLS, MAX_PERIOD_US, MAX_RAM_MIB, MAX_TRANSFER_BYTES, MAX_VOLUMES, MIN_BUDGET_US,
    MIN_PERIOD_US, MIN_RAM_MIB,
};

/// Why a policy was rejected. Every variant names the offending cell where there is one.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PolicyError {
    /// R1: more than `MAX_CELLS` cells.
    TooManyCells,
    /// R1: more than `MAX_VOLUMES` volumes.
    TooManyVolumes,
    /// R2: two volumes share an ID.
    DuplicateVolumeId(VolumeId),
    /// R2: two cells share an ID.
    DuplicateCellId(CellId),
    /// R2: two cells share a name.
    DuplicateCellName(CellId),
    /// R2: a cell has an empty name.
    EmptyName(CellId),
    /// R3: RAM outside the allowed range.
    BadRam(CellId),
    /// R3: CPU budget/period outside the allowed range, or budget larger than period.
    BadBudget(CellId),
    /// R3: transfer limit larger than `MAX_TRANSFER_BYTES`.
    BadTransferLimit(CellId),
    /// R3: the CPU budgets add up to more than the machine has.
    CpuOvercommitted,
    /// R4: a peer link names a cell that does not exist.
    PeerUnknown {
        /// The cell holding the link.
        cell: CellId,
        /// The missing peer.
        peer: CellId,
    },
    /// R4: a cell is linked to itself.
    PeerSelf(CellId),
    /// R4: the other side did not declare the same link.
    PeerAsymmetric {
        /// The cell holding the link.
        cell: CellId,
        /// The peer that does not agree.
        peer: CellId,
    },
    /// R4: `Rpc` between cells of different trust, with no `System` cell involved.
    RpcAcrossTrust {
        /// The cell holding the link.
        cell: CellId,
        /// The peer.
        peer: CellId,
    },
    /// R5: more than one network grant.
    NetMultiple(CellId),
    /// R5: firewall profile 0 ("no firewall").
    NetNoFirewall(CellId),
    /// R5: a hostile cell asked for a direct (untunnelled) route.
    NetDirectHostile(CellId),
    /// R10: a storage grant names a volume that does not exist.
    VolumeUnknown {
        /// The cell holding the grant.
        cell: CellId,
        /// The missing volume.
        volume: VolumeId,
    },
    /// R6: a `Secret` volume holder is not `System`/`Trusted`.
    SecretTooUntrusted(CellId),
    /// R6: a `Secret` volume holder has a network grant.
    SecretWithNet(CellId),
    /// R6: a `Secret` volume holder is linked to a hostile cell or driver VM.
    SecretPeerHostile {
        /// The secret holder.
        cell: CellId,
        /// The hostile peer.
        peer: CellId,
    },
    /// R7: raw hardware granted outside a `DriverVm`.
    RawHardwareOutsideDriverVm {
        /// The offending cell.
        cell: CellId,
        /// The hardware.
        hardware: Hardware,
    },
    /// R7: a `DriverVm` that is not `Untrusted`.
    DriverVmNotUntrusted(CellId),
    /// R7: a `DriverVm` with a storage grant.
    DriverVmHasStorage(CellId),
    /// R7: a `DriverVm` linked to something other than a `System` cell over `Rpc`.
    DriverVmBadPeer {
        /// One side of the link.
        cell: CellId,
        /// The other side.
        peer: CellId,
    },
    /// R11: a hostile cell holds a sensor grant.
    SensorForHostileCell {
        /// The offending cell.
        cell: CellId,
        /// The sensor.
        sensor: Sensor,
    },
    /// R8: a `Disposable` cell with writable storage.
    DisposableWritable(CellId),
    /// R9: a cell that may not spawn tried to (or tried to spawn a `System` cell).
    SpawnNotAllowed(CellId),
    /// R9: spawn target does not exist.
    SpawnUnknown {
        /// The spawner.
        cell: CellId,
        /// The missing target.
        target: CellId,
    },
    /// R9: a cell may not spawn itself.
    SpawnSelf(CellId),
}

impl<'a> Policy<'a> {
    /// Check every rule. Returns the first violation found.
    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.cells.len() > MAX_CELLS {
            return Err(PolicyError::TooManyCells);
        }
        if self.volumes.len() > MAX_VOLUMES {
            return Err(PolicyError::TooManyVolumes);
        }
        self.check_volumes()?;
        self.check_identity()?;
        let mut ppm: u64 = 0;
        for cell in self.cells {
            check_limits(cell)?;
            ppm = ppm.saturating_add(utilisation_ppm(cell));
            self.check_caps(cell)?;
        }
        if ppm > u64::from(self.cores).saturating_mul(1_000_000) {
            return Err(PolicyError::CpuOvercommitted);
        }
        Ok(())
    }

    fn check_volumes(&self) -> Result<(), PolicyError> {
        for (i, v) in self.volumes.iter().enumerate() {
            if self.volumes.iter().skip(i + 1).any(|w| w.id == v.id) {
                return Err(PolicyError::DuplicateVolumeId(v.id));
            }
        }
        Ok(())
    }

    fn check_identity(&self) -> Result<(), PolicyError> {
        for (i, c) in self.cells.iter().enumerate() {
            if c.name.is_empty() {
                return Err(PolicyError::EmptyName(c.id));
            }
            for d in self.cells.iter().skip(i + 1) {
                if d.id == c.id {
                    return Err(PolicyError::DuplicateCellId(c.id));
                }
                if d.name == c.name {
                    return Err(PolicyError::DuplicateCellName(c.id));
                }
            }
        }
        Ok(())
    }

    fn check_caps(&self, cell: &CellSpec) -> Result<(), PolicyError> {
        let mut nets: u8 = 0;
        let mut touches_secret = false;
        for cap in cell.caps {
            match *cap {
                Cap::Net { route, fw_profile } => {
                    nets = nets.saturating_add(1);
                    if fw_profile == 0 {
                        return Err(PolicyError::NetNoFirewall(cell.id));
                    }
                    if route == NetRoute::Direct && cell.trust.is_hostile() {
                        return Err(PolicyError::NetDirectHostile(cell.id));
                    }
                }
                Cap::Storage { volume, write } => {
                    let vol = self
                        .volume(volume)
                        .ok_or(PolicyError::VolumeUnknown { cell: cell.id, volume })?;
                    if vol.sensitivity == Sensitivity::Secret {
                        touches_secret = true;
                    }
                    if write && cell.trust == Trust::Disposable {
                        return Err(PolicyError::DisposableWritable(cell.id));
                    }
                    if cell.kind == CellKind::DriverVm {
                        return Err(PolicyError::DriverVmHasStorage(cell.id));
                    }
                }
                Cap::Hardware(hardware) => {
                    if hardware.is_raw() && cell.kind != CellKind::DriverVm {
                        return Err(PolicyError::RawHardwareOutsideDriverVm {
                            cell: cell.id,
                            hardware,
                        });
                    }
                }
                Cap::Sensor(sensor) => {
                    if cell.trust.is_hostile() {
                        return Err(PolicyError::SensorForHostileCell { cell: cell.id, sensor });
                    }
                }
                Cap::Peer { cell: peer_id, proto } => self.check_peer(cell, peer_id, proto)?,
                Cap::Spawn { cell: target } => self.check_spawn(cell, target)?,
                Cap::Display => {}
            }
        }
        if nets > 1 {
            return Err(PolicyError::NetMultiple(cell.id));
        }
        if touches_secret {
            self.check_secret_holder(cell, nets)?;
        }
        if cell.kind == CellKind::DriverVm && cell.trust != Trust::Untrusted {
            return Err(PolicyError::DriverVmNotUntrusted(cell.id));
        }
        Ok(())
    }

    fn check_peer(
        &self,
        cell: &CellSpec,
        peer_id: CellId,
        proto: Proto,
    ) -> Result<(), PolicyError> {
        if peer_id == cell.id {
            return Err(PolicyError::PeerSelf(cell.id));
        }
        let peer = self
            .cell(peer_id)
            .ok_or(PolicyError::PeerUnknown { cell: cell.id, peer: peer_id })?;
        if !peer.has_peer(cell.id, proto) {
            return Err(PolicyError::PeerAsymmetric { cell: cell.id, peer: peer_id });
        }
        if proto == Proto::Rpc {
            let same_trust = cell.trust == peer.trust;
            let involves_system = cell.trust == Trust::System || peer.trust == Trust::System;
            if !(same_trust || involves_system) {
                return Err(PolicyError::RpcAcrossTrust { cell: cell.id, peer: peer_id });
            }
        }
        // Driver VMs are assumed hostile: they may only call System services over Rpc.
        if cell.kind == CellKind::DriverVm
            && !(proto == Proto::Rpc && peer.trust == Trust::System)
        {
            return Err(PolicyError::DriverVmBadPeer { cell: cell.id, peer: peer_id });
        }
        if peer.kind == CellKind::DriverVm
            && !(proto == Proto::Rpc && cell.trust == Trust::System)
        {
            return Err(PolicyError::DriverVmBadPeer { cell: cell.id, peer: peer_id });
        }
        Ok(())
    }

    fn check_secret_holder(&self, cell: &CellSpec, nets: u8) -> Result<(), PolicyError> {
        if cell.trust > Trust::Trusted {
            return Err(PolicyError::SecretTooUntrusted(cell.id));
        }
        if nets > 0 {
            return Err(PolicyError::SecretWithNet(cell.id));
        }
        for cap in cell.caps {
            if let Cap::Peer { cell: peer_id, .. } = *cap {
                if let Some(peer) = self.cell(peer_id) {
                    if peer.trust.is_hostile() || peer.kind == CellKind::DriverVm {
                        return Err(PolicyError::SecretPeerHostile {
                            cell: cell.id,
                            peer: peer_id,
                        });
                    }
                }
            }
        }
        Ok(())
    }

    fn check_spawn(&self, cell: &CellSpec, target: CellId) -> Result<(), PolicyError> {
        if cell.trust > Trust::Trusted {
            return Err(PolicyError::SpawnNotAllowed(cell.id));
        }
        if target == cell.id {
            return Err(PolicyError::SpawnSelf(cell.id));
        }
        let t = self
            .cell(target)
            .ok_or(PolicyError::SpawnUnknown { cell: cell.id, target })?;
        if t.trust == Trust::System {
            return Err(PolicyError::SpawnNotAllowed(cell.id));
        }
        Ok(())
    }
}

impl<'a> Policy<'a> {
    /// Total CPU commitment of all cells, in parts per million of one core.
    /// (`kash-driver` adds the drivers' share and compares the sum with the core count.)
    pub fn cpu_ppm(&self) -> u64 {
        self.cells
            .iter()
            .fold(0u64, |acc, c| acc.saturating_add(utilisation_ppm(c)))
    }
}

fn check_limits(c: &CellSpec) -> Result<(), PolicyError> {
    let l = &c.limits;
    if l.ram_mib < MIN_RAM_MIB || l.ram_mib > MAX_RAM_MIB {
        return Err(PolicyError::BadRam(c.id));
    }
    if l.budget_us < MIN_BUDGET_US
        || l.period_us < MIN_PERIOD_US
        || l.period_us > MAX_PERIOD_US
        || l.budget_us > l.period_us
    {
        return Err(PolicyError::BadBudget(c.id));
    }
    if l.max_transfer_bytes > MAX_TRANSFER_BYTES {
        return Err(PolicyError::BadTransferLimit(c.id));
    }
    Ok(())
}

/// CPU share in parts per million. The period is never zero (`.max(1)` is belt and braces).
fn utilisation_ppm(c: &CellSpec) -> u64 {
    u64::from(c.limits.budget_us).saturating_mul(1_000_000) / u64::from(c.limits.period_us.max(1))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
    use super::*;
    use crate::model::{Limits, VolumeSpec};
    use std::vec::Vec;

    const LIM: Limits = Limits {
        ram_mib: 256,
        budget_us: 10_000,
        period_us: 100_000,
        max_transfer_bytes: 65_536,
    };
    const V_PUB: VolumeId = VolumeId(1);
    const V_KEYS: VolumeId = VolumeId(2);
    static VOLS: [VolumeSpec; 2] = [
        VolumeSpec { id: V_PUB, name: "pub", sensitivity: Sensitivity::Public },
        VolumeSpec { id: V_KEYS, name: "keys", sensitivity: Sensitivity::Secret },
    ];

    fn cell(
        id: u8,
        name: &'static str,
        kind: CellKind,
        trust: Trust,
        caps: &'static [Cap],
    ) -> CellSpec {
        CellSpec { id: CellId(id), name, kind, trust, limits: LIM, caps }
    }
    fn vm(id: u8, name: &'static str, trust: Trust, caps: &'static [Cap]) -> CellSpec {
        cell(id, name, CellKind::Vm, trust, caps)
    }
    fn pol(cells: &[CellSpec]) -> Policy<'_> {
        Policy { cores: 4, volumes: &VOLS, cells }
    }
    // A macro (not a fn): it must expand to a plain struct literal so that `&[peer!(..)]`
    // is promoted to `'static`. Rust does not promote function calls.
    macro_rules! peer {
        ($cell:expr, $proto:expr) => {
            Cap::Peer { cell: CellId($cell), proto: $proto }
        };
    }

    #[test]
    fn empty_policy_is_valid() {
        assert_eq!(pol(&[]).validate(), Ok(()));
    }

    #[test]
    fn r1_too_many_cells_and_volumes() {
        let cells: Vec<CellSpec> =
            (0..=MAX_CELLS as u8).map(|i| vm(i, "c", Trust::Standard, &[])).collect();
        assert_eq!(pol(&cells).validate(), Err(PolicyError::TooManyCells));

        let vols: Vec<VolumeSpec> = (0..=MAX_VOLUMES as u8)
            .map(|i| VolumeSpec { id: VolumeId(i), name: "v", sensitivity: Sensitivity::Public })
            .collect();
        let p = Policy { cores: 1, volumes: &vols, cells: &[] };
        assert_eq!(p.validate(), Err(PolicyError::TooManyVolumes));
    }

    #[test]
    fn r2_identity() {
        let a = vm(1, "a", Trust::Standard, &[]);
        let b = vm(1, "b", Trust::Standard, &[]);
        assert_eq!(pol(&[a, b]).validate(), Err(PolicyError::DuplicateCellId(CellId(1))));
        let b = vm(2, "a", Trust::Standard, &[]);
        assert_eq!(pol(&[a, b]).validate(), Err(PolicyError::DuplicateCellName(CellId(1))));
        let e = vm(3, "", Trust::Standard, &[]);
        assert_eq!(pol(&[e]).validate(), Err(PolicyError::EmptyName(CellId(3))));
        let dup = [
            VolumeSpec { id: V_PUB, name: "x", sensitivity: Sensitivity::Public },
            VolumeSpec { id: V_PUB, name: "y", sensitivity: Sensitivity::Public },
        ];
        let p = Policy { cores: 1, volumes: &dup, cells: &[] };
        assert_eq!(p.validate(), Err(PolicyError::DuplicateVolumeId(V_PUB)));
    }

    #[test]
    fn r3_limits() {
        let mut c = vm(1, "a", Trust::Standard, &[]);
        c.limits.ram_mib = MIN_RAM_MIB - 1;
        assert_eq!(pol(&[c]).validate(), Err(PolicyError::BadRam(CellId(1))));
        let mut c = vm(1, "a", Trust::Standard, &[]);
        c.limits.ram_mib = MAX_RAM_MIB + 1;
        assert_eq!(pol(&[c]).validate(), Err(PolicyError::BadRam(CellId(1))));
        let mut c = vm(1, "a", Trust::Standard, &[]);
        c.limits.budget_us = c.limits.period_us + 1;
        assert_eq!(pol(&[c]).validate(), Err(PolicyError::BadBudget(CellId(1))));
        let mut c = vm(1, "a", Trust::Standard, &[]);
        c.limits.period_us = 0;
        assert_eq!(pol(&[c]).validate(), Err(PolicyError::BadBudget(CellId(1))));
        let mut c = vm(1, "a", Trust::Standard, &[]);
        c.limits.max_transfer_bytes = MAX_TRANSFER_BYTES + 1;
        assert_eq!(pol(&[c]).validate(), Err(PolicyError::BadTransferLimit(CellId(1))));
    }

    #[test]
    fn r3_cpu_is_never_overcommitted() {
        let full = |id: u8, name: &'static str| {
            let mut c = vm(id, name, Trust::Standard, &[]);
            c.limits.budget_us = c.limits.period_us; // 100% of one core
            c
        };
        // Exactly 4 cores' worth on 4 cores: fine.
        let four = [full(1, "a"), full(2, "b"), full(3, "c"), full(4, "d")];
        assert_eq!(pol(&four).validate(), Ok(()));
        // One more: refused.
        let five = [full(1, "a"), full(2, "b"), full(3, "c"), full(4, "d"), full(5, "e")];
        assert_eq!(pol(&five).validate(), Err(PolicyError::CpuOvercommitted));
    }

    #[test]
    fn r4_peers_must_be_symmetric_real_and_not_self() {
        let a = vm(1, "a", Trust::Standard, &[peer!(2, Proto::Clipboard)]);
        let b = vm(2, "b", Trust::Standard, &[peer!(1, Proto::Clipboard)]);
        assert_eq!(pol(&[a, b]).validate(), Ok(()));

        let b_silent = vm(2, "b", Trust::Standard, &[]);
        assert_eq!(
            pol(&[a, b_silent]).validate(),
            Err(PolicyError::PeerAsymmetric { cell: CellId(1), peer: CellId(2) })
        );
        // Same peer, different protocol on the other side: still asymmetric.
        let b_other = vm(2, "b", Trust::Standard, &[peer!(1, Proto::FileCopy)]);
        assert_eq!(
            pol(&[a, b_other]).validate(),
            Err(PolicyError::PeerAsymmetric { cell: CellId(1), peer: CellId(2) })
        );
        assert_eq!(
            pol(&[a]).validate(),
            Err(PolicyError::PeerUnknown { cell: CellId(1), peer: CellId(2) })
        );
        let s = vm(1, "a", Trust::Standard, &[peer!(1, Proto::Clipboard)]);
        assert_eq!(pol(&[s]).validate(), Err(PolicyError::PeerSelf(CellId(1))));
    }

    #[test]
    fn r4_rpc_only_within_trust_or_with_system() {
        let a = vm(1, "a", Trust::Standard, &[peer!(2, Proto::Rpc)]);
        let b = vm(2, "b", Trust::Untrusted, &[peer!(1, Proto::Rpc)]);
        assert_eq!(
            pol(&[a, b]).validate(),
            Err(PolicyError::RpcAcrossTrust { cell: CellId(1), peer: CellId(2) })
        );
        let same = vm(2, "b", Trust::Standard, &[peer!(1, Proto::Rpc)]);
        assert_eq!(pol(&[a, same]).validate(), Ok(()));
        let sys = cell(2, "sys", CellKind::Service, Trust::System, &[peer!(1, Proto::Rpc)]);
        assert_eq!(pol(&[a, sys]).validate(), Ok(()));
    }

    #[test]
    fn r5_network_rules() {
        let tor = &[Cap::Net { route: NetRoute::Tor, fw_profile: 1 }];
        assert_eq!(pol(&[vm(1, "a", Trust::Untrusted, tor)]).validate(), Ok(()));

        let direct = &[Cap::Net { route: NetRoute::Direct, fw_profile: 1 }];
        assert_eq!(pol(&[vm(1, "a", Trust::Standard, direct)]).validate(), Ok(()));
        assert_eq!(
            pol(&[vm(1, "a", Trust::Untrusted, direct)]).validate(),
            Err(PolicyError::NetDirectHostile(CellId(1)))
        );
        assert_eq!(
            pol(&[vm(1, "a", Trust::Disposable, direct)]).validate(),
            Err(PolicyError::NetDirectHostile(CellId(1)))
        );

        let nofw = &[Cap::Net { route: NetRoute::Tor, fw_profile: 0 }];
        assert_eq!(
            pol(&[vm(1, "a", Trust::Standard, nofw)]).validate(),
            Err(PolicyError::NetNoFirewall(CellId(1)))
        );

        let two = &[
            Cap::Net { route: NetRoute::Tor, fw_profile: 1 },
            Cap::Net { route: NetRoute::Vpn, fw_profile: 2 },
        ];
        assert_eq!(
            pol(&[vm(1, "a", Trust::Standard, two)]).validate(),
            Err(PolicyError::NetMultiple(CellId(1)))
        );
    }

    #[test]
    fn r6_secret_holders_are_isolated_from_the_network_and_from_hostile_cells() {
        let ok = &[Cap::Storage { volume: V_KEYS, write: true }];
        assert_eq!(pol(&[vm(1, "a", Trust::Trusted, ok)]).validate(), Ok(()));

        let with_net = &[
            Cap::Storage { volume: V_KEYS, write: true },
            Cap::Net { route: NetRoute::Vpn, fw_profile: 1 },
        ];
        assert_eq!(
            pol(&[vm(1, "a", Trust::Trusted, with_net)]).validate(),
            Err(PolicyError::SecretWithNet(CellId(1)))
        );
        // Order of the grants must not matter.
        let net_first = &[
            Cap::Net { route: NetRoute::Vpn, fw_profile: 1 },
            Cap::Storage { volume: V_KEYS, write: false },
        ];
        assert_eq!(
            pol(&[vm(1, "a", Trust::Trusted, net_first)]).validate(),
            Err(PolicyError::SecretWithNet(CellId(1)))
        );

        assert_eq!(
            pol(&[vm(1, "a", Trust::Standard, ok)]).validate(),
            Err(PolicyError::SecretTooUntrusted(CellId(1)))
        );

        let a = vm(
            1,
            "a",
            Trust::Trusted,
            &[Cap::Storage { volume: V_KEYS, write: false }, peer!(2, Proto::Clipboard)],
        );
        let b = vm(2, "b", Trust::Untrusted, &[peer!(1, Proto::Clipboard)]);
        assert_eq!(
            pol(&[a, b]).validate(),
            Err(PolicyError::SecretPeerHostile { cell: CellId(1), peer: CellId(2) })
        );
    }

    #[test]
    fn r7_raw_hardware_only_in_driver_vms_and_they_are_boxed_in() {
        let usb = &[Cap::Hardware(Hardware::Usb)];
        assert_eq!(
            pol(&[vm(1, "a", Trust::Standard, usb)]).validate(),
            Err(PolicyError::RawHardwareOutsideDriverVm {
                cell: CellId(1),
                hardware: Hardware::Usb
            })
        );
        // Mediated audio is fine anywhere.
        let audio = &[Cap::Hardware(Hardware::Audio)];
        assert_eq!(pol(&[vm(1, "a", Trust::Disposable, audio)]).validate(), Ok(()));

        let good = cell(1, "usb", CellKind::DriverVm, Trust::Untrusted, usb);
        assert_eq!(pol(&[good]).validate(), Ok(()));
        let trusted = cell(1, "usb", CellKind::DriverVm, Trust::Standard, usb);
        assert_eq!(
            pol(&[trusted]).validate(),
            Err(PolicyError::DriverVmNotUntrusted(CellId(1)))
        );
        let storage = &[Cap::Hardware(Hardware::Usb), Cap::Storage { volume: V_PUB, write: false }];
        let st = cell(1, "usb", CellKind::DriverVm, Trust::Untrusted, storage);
        assert_eq!(pol(&[st]).validate(), Err(PolicyError::DriverVmHasStorage(CellId(1))));

        let d = cell(1, "usb", CellKind::DriverVm, Trust::Untrusted, &[peer!(2, Proto::Clipboard)]);
        let other = vm(2, "b", Trust::Standard, &[peer!(1, Proto::Clipboard)]);
        assert_eq!(
            pol(&[d, other]).validate(),
            Err(PolicyError::DriverVmBadPeer { cell: CellId(1), peer: CellId(2) })
        );
        // ...but Rpc to a System service is allowed.
        let d = cell(1, "usb", CellKind::DriverVm, Trust::Untrusted, &[peer!(2, Proto::Rpc)]);
        let sys = cell(2, "sys", CellKind::Service, Trust::System, &[peer!(1, Proto::Rpc)]);
        assert_eq!(pol(&[d, sys]).validate(), Ok(()));
        // A normal cell may not hold a link to a driver VM.
        let n = vm(2, "n", Trust::Trusted, &[peer!(1, Proto::Rpc)]);
        let d = cell(1, "usb", CellKind::DriverVm, Trust::Untrusted, &[peer!(2, Proto::Rpc)]);
        assert!(pol(&[d, n]).validate().is_err());
    }

    #[test]
    fn r8_disposable_cells_have_no_writable_storage() {
        let rw = &[Cap::Storage { volume: V_PUB, write: true }];
        let ro = &[Cap::Storage { volume: V_PUB, write: false }];
        assert_eq!(
            pol(&[vm(1, "d", Trust::Disposable, rw)]).validate(),
            Err(PolicyError::DisposableWritable(CellId(1)))
        );
        assert_eq!(pol(&[vm(1, "d", Trust::Disposable, ro)]).validate(), Ok(()));
    }

    #[test]
    fn r9_spawn_rules() {
        let spawn2 = &[Cap::Spawn { cell: CellId(2) }];
        let target = vm(2, "t", Trust::Standard, &[]);
        assert_eq!(pol(&[vm(1, "a", Trust::Trusted, spawn2), target]).validate(), Ok(()));
        assert_eq!(
            pol(&[vm(1, "a", Trust::Standard, spawn2), target]).validate(),
            Err(PolicyError::SpawnNotAllowed(CellId(1)))
        );
        let self_spawn = &[Cap::Spawn { cell: CellId(1) }];
        assert_eq!(
            pol(&[vm(1, "a", Trust::Trusted, self_spawn)]).validate(),
            Err(PolicyError::SpawnSelf(CellId(1)))
        );
        assert_eq!(
            pol(&[vm(1, "a", Trust::Trusted, spawn2)]).validate(),
            Err(PolicyError::SpawnUnknown { cell: CellId(1), target: CellId(2) })
        );
        let sys = cell(2, "sys", CellKind::Service, Trust::System, &[]);
        assert_eq!(
            pol(&[vm(1, "a", Trust::Trusted, spawn2), sys]).validate(),
            Err(PolicyError::SpawnNotAllowed(CellId(1)))
        );
    }

    #[test]
    fn r11_hostile_cells_get_no_sensors() {
        let cam = &[Cap::Sensor(Sensor::Camera)];
        assert_eq!(pol(&[vm(1, "a", Trust::Trusted, cam)]).validate(), Ok(()));
        assert_eq!(pol(&[vm(1, "a", Trust::Standard, cam)]).validate(), Ok(()));
        for t in [Trust::Untrusted, Trust::Disposable] {
            assert_eq!(
                pol(&[vm(1, "a", t, cam)]).validate(),
                Err(PolicyError::SensorForHostileCell { cell: CellId(1), sensor: Sensor::Camera })
            );
        }
    }

    #[test]
    fn cpu_ppm_adds_up() {
        let a = vm(1, "a", Trust::Standard, &[]); // 10 % of one core
        let b = vm(2, "b", Trust::Standard, &[]);
        assert_eq!(pol(&[a, b]).cpu_ppm(), 200_000);
        assert_eq!(pol(&[]).cpu_ppm(), 0);
    }

    #[test]
    fn r10_unknown_volume() {
        let bad = &[Cap::Storage { volume: VolumeId(99), write: false }];
        assert_eq!(
            pol(&[vm(1, "a", Trust::Standard, bad)]).validate(),
            Err(PolicyError::VolumeUnknown { cell: CellId(1), volume: VolumeId(99) })
        );
    }

    // ---- property test: whatever validate() accepts really satisfies the rules ----------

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

    const POOL: [&[Cap]; 10] = [
        &[],
        &[Cap::Display],
        &[Cap::Net { route: NetRoute::Tor, fw_profile: 1 }],
        &[Cap::Net { route: NetRoute::Direct, fw_profile: 2 }],
        &[Cap::Storage { volume: V_PUB, write: true }],
        &[Cap::Storage { volume: V_KEYS, write: false }],
        &[Cap::Hardware(Hardware::Usb)],
        &[Cap::Sensor(Sensor::Camera)],
        &[Cap::Peer { cell: CellId(1), proto: Proto::Clipboard }],
        &[Cap::Peer { cell: CellId(2), proto: Proto::Clipboard }],
    ];

    /// Independent re-statement of the rules, checked on every accepted policy.
    fn assert_rules_hold(p: &Policy<'_>) {
        let mut ppm = 0u64;
        for c in p.cells {
            ppm += u64::from(c.limits.budget_us) * 1_000_000 / u64::from(c.limits.period_us);
            let mut nets = 0;
            let mut secret = false;
            for cap in c.caps {
                match *cap {
                    Cap::Net { route, fw_profile } => {
                        nets += 1;
                        assert_ne!(fw_profile, 0);
                        if c.trust.is_hostile() {
                            assert_ne!(route, NetRoute::Direct);
                        }
                    }
                    Cap::Storage { volume, write } => {
                        if p.volume(volume).unwrap().sensitivity == Sensitivity::Secret {
                            secret = true;
                        }
                        if c.trust == Trust::Disposable {
                            assert!(!write);
                        }
                    }
                    Cap::Hardware(h) => {
                        if h.is_raw() {
                            assert_eq!(c.kind, CellKind::DriverVm);
                        }
                    }
                    Cap::Peer { cell, proto } => {
                        let other = p.cell(cell).unwrap();
                        assert_ne!(other.id, c.id);
                        assert!(other.has_peer(c.id, proto));
                    }
                    Cap::Sensor(_) => assert!(!c.trust.is_hostile()),
                    Cap::Spawn { .. } | Cap::Display => {}
                }
            }
            assert!(nets <= 1);
            if secret {
                assert_eq!(nets, 0);
                assert!(c.trust <= Trust::Trusted);
            }
        }
        assert!(ppm <= u64::from(p.cores) * 1_000_000);
    }

    #[test]
    fn accepted_policies_always_satisfy_the_rules() {
        let mut rng = Rng(0xC0FF_EE00_DEAD_BEEF);
        let kinds = [CellKind::Service, CellKind::Vm];
        let trusts =
            [Trust::System, Trust::Trusted, Trust::Standard, Trust::Untrusted, Trust::Disposable];
        let budgets = [10_000u32, 50_000, 100_000];
        let mut accepted = 0u32;
        for _ in 0..50_000 {
            let n = 1 + (rng.next() % 4) as usize;
            let mut cells = [
                vm(1, "c1", Trust::Standard, &[]),
                vm(2, "c2", Trust::Standard, &[]),
                vm(3, "c3", Trust::Standard, &[]),
                vm(4, "c4", Trust::Standard, &[]),
            ];
            for c in cells.iter_mut().take(n) {
                c.kind = rng.pick(&kinds);
                c.trust = rng.pick(&trusts);
                c.caps = rng.pick(&POOL);
                c.limits.budget_us = rng.pick(&budgets);
            }
            let p = Policy { cores: 1 + (rng.next() % 4) as u32, volumes: &VOLS, cells: &cells[..n] };
            if p.validate().is_ok() {
                accepted += 1;
                assert_rules_hold(&p);
            }
        }
        assert!(accepted > 500, "generator too weak: only {accepted} accepted");
    }
}
