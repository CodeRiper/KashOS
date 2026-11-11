//! Where each policy volume lives in KashFS, and the rules that keep that safe.
//!
//! The cell policy (`kash-policy`) talks about *volumes* with a sensitivity. KashFS talks about
//! *zones* and *paths*. A [`StorageConfig`] joins the two and [`validate_bindings`] refuses
//! layouts that would break the policy's promises.
//!
//! | Rule | Meaning |
//! |------|---------|
//! | B1 | Every policy volume has exactly one binding; no binding names an unknown volume. |
//! | B2 | Paths are clean (absolute, no `..`, no empty parts), inside a KashFS zone, and **below** the zone root. |
//! | B3 | No two bindings overlap. |
//! | B4 | A volume any cell may *write* lives in a writable zone (only `/personal` at run time). |
//! | B5 | A `Secret` volume lives in `/personal` (double-encrypted, keys only while the user is logged in) and is a directory tree, never a VM disk. |
//! | B6 | A VM disk is held by `Vm` cells only; a directory tree by `Service` cells only. |
//! | B7 | **A VM disk has exactly one holder.** Two VMs sharing a disk would corrupt each other and open a covert channel. |
//! | B8 | A disk is 1 MiB to 16 GiB (KashFS's per-file limit), a whole number of 4 KiB blocks. |
//! | B9 | A read-only template lives in `/system`, `/application` or `/driver`, belongs to a `Vm` cell, and each cell has at most one. |

use kash_abi::CellId;
use kash_policy::{Cap, CellKind, Policy, Sensitivity, VolumeId};
use kashfs::zone::{route, Zone};
use kashfs::BLOCK;

/// Smallest VM disk: 1 MiB.
pub const MIN_DISK_BYTES: u64 = 1 << 20;
/// Largest VM disk: KashFS's per-file limit, 2^22 chunks of 4 KiB = 16 GiB.
pub const MAX_DISK_BYTES: u64 = (1u64 << 22) * BLOCK as u64;
/// Largest plain file the directory-tree adapter handles (KashFS reads and writes plain files
/// whole; use a volume for big data).
pub const MAX_TREE_FILE: usize = 16 * 1024 * 1024;

/// How a volume is stored.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Backing {
    /// A directory tree, reached through `ScopedVfs`.
    Tree,
    /// A sparse KashFS volume file used as a VM's virtual disk.
    Disk {
        /// Size in bytes: a multiple of 4096, between 1 MiB and 16 GiB.
        size: u64,
    },
}

/// One row of the table: this policy volume lives at this KashFS path.
#[derive(Clone, Copy, Debug)]
pub struct VolumeBinding {
    /// The policy volume.
    pub volume: VolumeId,
    /// Absolute KashFS path, for example `/personal/cells/work.img`.
    pub path: &'static str,
    /// Tree or VM disk.
    pub backing: Backing,
}

/// A read-only disk image a VM cell boots from (a "template").
#[derive(Clone, Copy, Debug)]
pub struct TemplateBinding {
    /// The VM cell.
    pub cell: CellId,
    /// Absolute KashFS path of a volume file in a read-only zone.
    pub path: &'static str,
}

/// The whole storage layout.
#[derive(Clone, Copy, Debug)]
pub struct StorageConfig<'a> {
    /// Policy volumes and where they live.
    pub volumes: &'a [VolumeBinding],
    /// Read-only boot images for VM cells.
    pub templates: &'a [TemplateBinding],
}

/// Why a layout was refused.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BindError {
    /// B1: a binding names a volume the policy does not have.
    UnknownVolume(VolumeId),
    /// B1: a policy volume has no binding.
    UnboundVolume(VolumeId),
    /// B1: a volume is bound twice.
    DuplicateBinding(VolumeId),
    /// B2: malformed path, or not inside a KashFS zone.
    BadPath(VolumeId),
    /// B2: the path is a whole zone.
    ZoneRoot(VolumeId),
    /// B3: two bindings overlap.
    Overlap {
        /// First volume.
        a: VolumeId,
        /// Second volume.
        b: VolumeId,
    },
    /// B4: a cell may write a volume that lives in a read-only zone.
    WritableInReadOnlyZone(VolumeId),
    /// B5: a `Secret` volume outside `/personal`.
    SecretOutsidePersonal(VolumeId),
    /// B5: a `Secret` volume that is not a directory tree.
    SecretNotATree(VolumeId),
    /// B6: the holder's kind does not fit the backing.
    WrongHolderKind {
        /// The volume.
        volume: VolumeId,
        /// The cell.
        cell: CellId,
    },
    /// B7: a VM disk with no holder or more than one.
    DiskHolders(VolumeId),
    /// B8: bad disk size.
    BadDiskSize(VolumeId),
    /// B9: bad template (unknown cell, not a VM, bad path or zone).
    BadTemplate(CellId),
    /// B9: two templates for one cell.
    DuplicateTemplate(CellId),
}

fn under(path: &str, base: &str) -> bool {
    path.strip_prefix(base).is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

fn clean(path: &str) -> bool {
    if path.len() > 255 {
        return false;
    }
    let Some(rest) = path.strip_prefix('/') else {
        return false;
    };
    !rest.is_empty()
        && rest.split('/').all(|c| {
            !c.is_empty() && c != "." && c != ".." && !c.chars().any(|ch| ch.is_control())
        })
}

/// The zone of a clean path, and whether the path is strictly inside it.
fn zone_of(path: &str) -> Option<(Zone, bool)> {
    if !clean(path) {
        return None;
    }
    let (zone, tail) = route(path).ok()?;
    Some((zone, tail != "/"))
}

/// Every cell in `policy` that holds `volume`, with its kind and `write` flag.
fn holders<'a>(
    policy: &'a Policy<'a>,
    volume: VolumeId,
) -> impl Iterator<Item = (CellId, CellKind, bool)> + 'a {
    policy.cells.iter().flat_map(move |cell| {
        cell.caps.iter().filter_map(move |cap| match *cap {
            Cap::Storage { volume: v, write } if v == volume => Some((cell.id, cell.kind, write)),
            _ => None,
        })
    })
}

/// Check the whole layout against the cell policy.
pub fn validate_bindings(policy: &Policy<'_>, config: &StorageConfig<'_>) -> Result<(), BindError> {
    // B1
    for (i, b) in config.volumes.iter().enumerate() {
        if policy.volume(b.volume).is_none() {
            return Err(BindError::UnknownVolume(b.volume));
        }
        if config.volumes.iter().skip(i + 1).any(|o| o.volume == b.volume) {
            return Err(BindError::DuplicateBinding(b.volume));
        }
    }
    for v in policy.volumes {
        if !config.volumes.iter().any(|b| b.volume == v.id) {
            return Err(BindError::UnboundVolume(v.id));
        }
    }
    for (i, b) in config.volumes.iter().enumerate() {
        // B2
        let (zone, inside) = zone_of(b.path).ok_or(BindError::BadPath(b.volume))?;
        if !inside {
            return Err(BindError::ZoneRoot(b.volume));
        }
        // B3
        for o in config.volumes.iter().skip(i + 1) {
            if under(b.path, o.path) || under(o.path, b.path) {
                return Err(BindError::Overlap { a: b.volume, b: o.volume });
            }
        }
        // B4
        if !zone.policy().writable && holders(policy, b.volume).any(|(_, _, write)| write) {
            return Err(BindError::WritableInReadOnlyZone(b.volume));
        }
        // B5
        if policy.volume(b.volume).map(|v| v.sensitivity) == Some(Sensitivity::Secret) {
            if zone != Zone::Personal {
                return Err(BindError::SecretOutsidePersonal(b.volume));
            }
            if b.backing != Backing::Tree {
                return Err(BindError::SecretNotATree(b.volume));
            }
        }
        // B6, B7, B8
        let mut n_holders = 0usize;
        for (cell, kind, _) in holders(policy, b.volume) {
            n_holders += 1;
            let fits = matches!(
                (b.backing, kind),
                (Backing::Disk { .. }, CellKind::Vm) | (Backing::Tree, CellKind::Service)
            );
            if !fits {
                return Err(BindError::WrongHolderKind { volume: b.volume, cell });
            }
        }
        if let Backing::Disk { size } = b.backing {
            if n_holders != 1 {
                return Err(BindError::DiskHolders(b.volume));
            }
            if size < MIN_DISK_BYTES || size > MAX_DISK_BYTES || size % BLOCK as u64 != 0 {
                return Err(BindError::BadDiskSize(b.volume));
            }
        }
    }
    // B9
    for (i, t) in config.templates.iter().enumerate() {
        let cell = policy.cell(t.cell).ok_or(BindError::BadTemplate(t.cell))?;
        if cell.kind != CellKind::Vm {
            return Err(BindError::BadTemplate(t.cell));
        }
        match zone_of(t.path) {
            Some((zone, true)) if !zone.policy().writable => {}
            _ => return Err(BindError::BadTemplate(t.cell)),
        }
        if config.templates.iter().skip(i + 1).any(|o| o.cell == t.cell) {
            return Err(BindError::DuplicateTemplate(t.cell));
        }
    }
    Ok(())
}

/// The layout that goes with `kash_policy::reference::POLICY`.
pub mod reference {
    use super::{Backing, StorageConfig, TemplateBinding, VolumeBinding};
    use kash_policy::reference::{
        BROWSER, DISPOSABLE, PERSONAL, UNTRUSTED, V_BROWSER, V_KEYS, V_PERSONAL, V_WORK, WORK,
    };

    const GIB: u64 = 1 << 30;

    const VOLUMES: [VolumeBinding; 4] = [
        // Keys: a directory tree in the user-unlocked zone. Only the vault cell holds it.
        VolumeBinding { volume: V_KEYS, path: "/personal/vault", backing: Backing::Tree },
        // Each VM's private data is one sparse volume file: deleting it erases it for good.
        VolumeBinding {
            volume: V_PERSONAL,
            path: "/personal/cells/personal.img",
            backing: Backing::Disk { size: 8 * GIB },
        },
        VolumeBinding {
            volume: V_WORK,
            path: "/personal/cells/work.img",
            backing: Backing::Disk { size: 8 * GIB },
        },
        VolumeBinding {
            volume: V_BROWSER,
            path: "/personal/cells/browser.img",
            backing: Backing::Disk { size: 4 * GIB },
        },
    ];

    // Boot images: read-only disks in the zone that cannot be written at run time.
    const TEMPLATES: [TemplateBinding; 5] = [
        TemplateBinding { cell: PERSONAL, path: "/application/gui/templates/debian.img" },
        TemplateBinding { cell: WORK, path: "/application/gui/templates/debian.img" },
        TemplateBinding { cell: BROWSER, path: "/application/gui/templates/debian-browser.img" },
        TemplateBinding { cell: UNTRUSTED, path: "/application/gui/templates/debian-min.img" },
        TemplateBinding { cell: DISPOSABLE, path: "/application/gui/templates/debian-min.img" },
    ];

    /// The reference storage layout.
    pub const CONFIG: StorageConfig<'static> =
        StorageConfig { volumes: &VOLUMES, templates: &TEMPLATES };
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
    use super::*;
    use kash_policy::reference::{self as cells, POLICY};

    const GIB: u64 = 1 << 30;

    fn vol(volume: VolumeId, path: &'static str, backing: Backing) -> VolumeBinding {
        VolumeBinding { volume, path, backing }
    }
    fn good() -> [VolumeBinding; 4] {
        [
            vol(cells::V_KEYS, "/personal/vault", Backing::Tree),
            vol(cells::V_PERSONAL, "/personal/cells/personal.img", Backing::Disk { size: GIB }),
            vol(cells::V_WORK, "/personal/cells/work.img", Backing::Disk { size: GIB }),
            vol(cells::V_BROWSER, "/personal/cells/browser.img", Backing::Disk { size: GIB }),
        ]
    }
    fn check(v: &[VolumeBinding]) -> Result<(), BindError> {
        validate_bindings(&POLICY, &StorageConfig { volumes: v, templates: &[] })
    }

    #[test]
    fn the_reference_layout_is_valid() {
        assert_eq!(validate_bindings(&POLICY, &reference::CONFIG), Ok(()));
        assert_eq!(check(&good()), Ok(()));
    }

    #[test]
    fn b1_every_volume_is_bound_exactly_once() {
        let g = good();
        assert_eq!(check(&g[1..]), Err(BindError::UnboundVolume(cells::V_KEYS)));
        let mut dup = g.to_vec();
        dup.push(g[1]);
        assert_eq!(check(&dup), Err(BindError::DuplicateBinding(cells::V_PERSONAL)));
        let mut stray = g.to_vec();
        stray.push(vol(VolumeId(99), "/personal/x", Backing::Tree));
        assert_eq!(check(&stray), Err(BindError::UnknownVolume(VolumeId(99))));
    }

    #[test]
    fn b2_paths_must_be_clean_and_inside_a_zone() {
        for bad in [
            "personal/vault",
            "/personal/../system",
            "/personal//vault",
            "/personal/./vault",
            "/nowhere/vault",
            "/personal/vault/",
            "/personal/va\tult",
        ] {
            let mut g = good();
            g[0].path = bad;
            assert_eq!(check(&g), Err(BindError::BadPath(cells::V_KEYS)), "{bad:?}");
        }
        let mut g = good();
        g[0].path = "/personal";
        assert_eq!(check(&g), Err(BindError::ZoneRoot(cells::V_KEYS)));
    }

    #[test]
    fn b3_bindings_never_overlap() {
        let mut g = good();
        g[2].path = "/personal/cells/personal.img/inside";
        assert_eq!(check(&g), Err(BindError::Overlap { a: cells::V_PERSONAL, b: cells::V_WORK }));
        let mut g = good();
        g[2].path = "/personal/cells/personal.img";
        assert!(matches!(check(&g), Err(BindError::Overlap { .. })));
        let mut g = good();
        g[2].path = "/personal/cells/personal.img2"; // similar name, not nested
        assert_eq!(check(&g), Ok(()));
    }

    #[test]
    fn b4_writable_data_needs_a_writable_zone() {
        let mut g = good();
        g[0].path = "/driver/vault";
        assert_eq!(check(&g), Err(BindError::WritableInReadOnlyZone(cells::V_KEYS)));
        let mut g = good();
        g[1].path = "/application/gui/personal.img";
        assert_eq!(check(&g), Err(BindError::WritableInReadOnlyZone(cells::V_PERSONAL)));
    }

    #[test]
    fn b5_secrets_stay_in_the_user_unlocked_zone_as_a_tree() {
        let mut g = good();
        g[0].backing = Backing::Disk { size: GIB };
        assert_eq!(check(&g), Err(BindError::SecretNotATree(cells::V_KEYS)));
    }

    #[test]
    fn b6_holder_kinds_fit_the_backing() {
        let mut g = good();
        g[1].backing = Backing::Tree;
        assert_eq!(
            check(&g),
            Err(BindError::WrongHolderKind { volume: cells::V_PERSONAL, cell: cells::PERSONAL })
        );
    }

    #[test]
    fn b8_disk_sizes() {
        for size in [0, 4096, MIN_DISK_BYTES - 4096, MAX_DISK_BYTES + 4096, MIN_DISK_BYTES + 1] {
            let mut g = good();
            g[1].backing = Backing::Disk { size };
            assert_eq!(check(&g), Err(BindError::BadDiskSize(cells::V_PERSONAL)), "{size}");
        }
        let mut g = good();
        g[1].backing = Backing::Disk { size: MAX_DISK_BYTES };
        assert_eq!(check(&g), Ok(()));
    }

    #[test]
    fn b9_templates() {
        let g = good();
        let ok = [TemplateBinding { cell: cells::PERSONAL, path: "/application/gui/t.img" }];
        let run = |t: &[TemplateBinding]| {
            validate_bindings(&POLICY, &StorageConfig { volumes: &g, templates: t })
        };
        assert_eq!(run(&ok), Ok(()));
        let w = [TemplateBinding { cell: cells::PERSONAL, path: "/personal/t.img" }];
        assert_eq!(run(&w), Err(BindError::BadTemplate(cells::PERSONAL)));
        let s = [TemplateBinding { cell: cells::VAULT, path: "/application/gui/t.img" }];
        assert_eq!(run(&s), Err(BindError::BadTemplate(cells::VAULT)));
        let u = [TemplateBinding { cell: CellId(200), path: "/application/gui/t.img" }];
        assert_eq!(run(&u), Err(BindError::BadTemplate(CellId(200))));
        let zr = [TemplateBinding { cell: cells::PERSONAL, path: "/application" }];
        assert_eq!(run(&zr), Err(BindError::BadTemplate(cells::PERSONAL)));
        let twice =
            [ok[0], TemplateBinding { cell: cells::PERSONAL, path: "/application/gui/u.img" }];
        assert_eq!(run(&twice), Err(BindError::DuplicateTemplate(cells::PERSONAL)));
        let shared = [
            TemplateBinding { cell: cells::PERSONAL, path: "/application/gui/t.img" },
            TemplateBinding { cell: cells::WORK, path: "/application/gui/t.img" },
        ];
        assert_eq!(run(&shared), Ok(()));
    }
}
