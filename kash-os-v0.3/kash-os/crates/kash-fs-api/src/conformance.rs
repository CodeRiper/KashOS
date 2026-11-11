//! A conformance suite for [`Vfs`] implementations.
//!
//! Call [`run`] with your filesystem. It panics with a clear message at the first rule your
//! implementation breaks. The checks follow the "Rules every implementation must follow"
//! list on the [`Vfs`] trait, plus the rights table.
//!
//! The suite creates its own sub-directories under the root, so it can run on a
//! filesystem that already contains data. It needs `std` (tests only).
#![allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::{FsError, Name, NodeKind, Rights, Vfs, VolumeId};

fn n(s: &str) -> Name<'_> {
    Name::new(s).unwrap()
}

/// Run every check against `fs`, which must serve `volume` and start empty or contain
/// nothing named `basic`, `errors`, `rights`, `handles`, `mv` or `enum` in its root.
pub fn run<F: Vfs>(fs: &mut F, volume: VolumeId) {
    basic_io(fs, volume);
    errors(fs, volume);
    rights(fs, volume);
    handles(fs, volume);
    unlink_and_rename(fs, volume);
    enumeration(fs, volume);
}

fn basic_io<F: Vfs>(fs: &mut F, vol: VolumeId) {
    let root = fs.root(vol).unwrap();
    assert_eq!(
        fs.rights(root).unwrap(),
        Rights::ALL,
        "the root handle must carry the volume's full rights"
    );
    assert_eq!(fs.stat(root).unwrap().kind, NodeKind::Dir);

    let dir = fs.create_dir(root, n("basic")).unwrap();
    let f = fs.create_file(dir, n("a.txt")).unwrap();
    assert_eq!(fs.write(f, 0, b"hello").unwrap(), 5);

    let mut buf = [0u8; 16];
    assert_eq!(fs.read(f, 0, &mut buf).unwrap(), 5);
    assert_eq!(&buf[..5], b"hello");
    assert_eq!(fs.read(f, 3, &mut buf).unwrap(), 2);
    assert_eq!(&buf[..2], b"lo");
    assert_eq!(fs.read(f, 5, &mut buf).unwrap(), 0, "a read at EOF must return 0");
    assert_eq!(fs.read(f, 1 << 40, &mut buf).unwrap(), 0, "a read far past EOF must return 0");
    assert_eq!(fs.stat(f).unwrap().len, 5);

    // Writing past the end zero-fills the gap (rule 6).
    fs.write(f, 8, b"!").unwrap();
    assert_eq!(fs.stat(f).unwrap().len, 9);
    assert_eq!(fs.read(f, 5, &mut buf).unwrap(), 4);
    assert_eq!(&buf[..4], &[0, 0, 0, b'!'], "the gap must be zero-filled");

    // Truncate, then extend: the extension must be zeros, not old data.
    fs.set_len(f, 2).unwrap();
    assert_eq!(fs.stat(f).unwrap().len, 2);
    fs.set_len(f, 6).unwrap();
    assert_eq!(fs.read(f, 0, &mut buf).unwrap(), 6);
    assert_eq!(&buf[..6], &[b'h', b'e', 0, 0, 0, 0], "truncated data must not come back");

    // A zero-length read and write are fine.
    assert_eq!(fs.read(f, 0, &mut []).unwrap(), 0);
    assert_eq!(fs.write(f, 0, b"").unwrap(), 0);
}

fn errors<F: Vfs>(fs: &mut F, vol: VolumeId) {
    let root = fs.root(vol).unwrap();
    let dir = fs.create_dir(root, n("errors")).unwrap();
    let f = fs.create_file(dir, n("f")).unwrap();

    assert_eq!(fs.create_file(dir, n("f")).unwrap_err(), FsError::Exists);
    assert_eq!(fs.create_dir(dir, n("f")).unwrap_err(), FsError::Exists);
    assert_eq!(fs.lookup(dir, n("missing")).unwrap_err(), FsError::NotFound);
    assert_eq!(fs.lookup(f, n("x")).unwrap_err(), FsError::NotDir);
    assert_eq!(fs.create_file(f, n("x")).unwrap_err(), FsError::NotDir);

    let mut b = [0u8; 4];
    assert_eq!(fs.read(dir, 0, &mut b).unwrap_err(), FsError::IsDir);
    assert_eq!(fs.write(dir, 0, b"x").unwrap_err(), FsError::IsDir);
    assert_eq!(fs.set_len(dir, 0).unwrap_err(), FsError::IsDir);
    assert_eq!(fs.entry_at(f, 0).unwrap_err(), FsError::NotDir);

    let other = VolumeId(vol.0.wrapping_add(1));
    assert_eq!(
        fs.root(other).unwrap_err(),
        FsError::NotFound,
        "a volume the cell was not given must not exist for it"
    );
}

fn rights<F: Vfs>(fs: &mut F, vol: VolumeId) {
    let root = fs.root(vol).unwrap();
    let dir = fs.create_dir(root, n("rights")).unwrap();
    let f = fs.create_file(dir, n("f")).unwrap();
    fs.write(f, 0, b"data").unwrap();

    // A read-only, lookup-only directory handle.
    let rl = Rights::READ.union(Rights::LOOKUP);
    let ro_dir = fs.attenuate(dir, rl).unwrap();
    assert_eq!(fs.rights(ro_dir).unwrap(), rl);
    assert_eq!(fs.create_file(ro_dir, n("g")).unwrap_err(), FsError::Denied);
    assert_eq!(fs.create_dir(ro_dir, n("g")).unwrap_err(), FsError::Denied);
    assert_eq!(fs.unlink(ro_dir, n("f")).unwrap_err(), FsError::Denied);

    // Rule 1: what you find through a handle never has more rights than the handle.
    let ro_f = fs.lookup(ro_dir, n("f")).unwrap();
    assert!(
        fs.rights(ro_f).unwrap().is_subset_of(fs.rights(ro_dir).unwrap()),
        "a looked-up handle must not gain rights"
    );
    let mut b = [0u8; 8];
    assert_eq!(fs.read(ro_f, 0, &mut b).unwrap(), 4);
    assert_eq!(fs.write(ro_f, 0, b"x").unwrap_err(), FsError::Denied);
    assert_eq!(fs.set_len(ro_f, 0).unwrap_err(), FsError::Denied);

    // Rule 2: attenuate can only remove rights.
    let again = fs.attenuate(ro_dir, Rights::ALL).unwrap();
    assert_eq!(fs.rights(again).unwrap(), rl, "attenuate must never add rights");

    // Without LOOKUP you cannot traverse; without READ you cannot list.
    let no_lookup = fs.attenuate(dir, Rights::READ).unwrap();
    assert_eq!(fs.lookup(no_lookup, n("f")).unwrap_err(), FsError::Denied);
    let no_read = fs.attenuate(dir, Rights::LOOKUP).unwrap();
    assert_eq!(fs.entry_at(no_read, 0).unwrap_err(), FsError::Denied);

    // A write-only file handle cannot read.
    let wo = fs.attenuate(f, Rights::WRITE).unwrap();
    assert_eq!(fs.read(wo, 0, &mut b).unwrap_err(), FsError::Denied);
    assert_eq!(fs.write(wo, 0, b"D").unwrap(), 1);

    // The original handle is unaffected by the weaker copies.
    assert_eq!(fs.rights(dir).unwrap(), Rights::ALL);
}

fn handles<F: Vfs>(fs: &mut F, vol: VolumeId) {
    let root = fs.root(vol).unwrap();
    let dir = fs.create_dir(root, n("handles")).unwrap();
    let f = fs.create_file(dir, n("f")).unwrap();

    fs.close(f).unwrap();
    assert_eq!(fs.stat(f).unwrap_err(), FsError::BadHandle, "a closed handle must be dead");
    assert_eq!(fs.close(f).unwrap_err(), FsError::BadHandle, "double close must fail");
    assert_eq!(fs.rights(f).unwrap_err(), FsError::BadHandle);

    // Rule 3: a new handle may reuse the old slot, but must never revive the old handle.
    let g = fs.lookup(dir, n("f")).unwrap();
    assert_eq!(
        fs.stat(f).unwrap_err(),
        FsError::BadHandle,
        "a stale handle must not alias a newer one"
    );
    assert_eq!(fs.stat(g).unwrap().kind, NodeKind::File);
    assert_ne!(f, g);
}

fn unlink_and_rename<F: Vfs>(fs: &mut F, vol: VolumeId) {
    let root = fs.root(vol).unwrap();
    let base = fs.create_dir(root, n("mv")).unwrap();
    let a = fs.create_dir(base, n("a")).unwrap();
    let b = fs.create_dir(base, n("b")).unwrap();
    let f = fs.create_file(a, n("f")).unwrap();
    fs.write(f, 0, b"x").unwrap();

    // A directory that still has entries cannot be removed.
    assert_eq!(fs.unlink(base, n("a")).unwrap_err(), FsError::NotEmpty);

    // Rename moves the node; the old name disappears.
    fs.rename(a, n("f"), b, n("g")).unwrap();
    assert_eq!(fs.lookup(a, n("f")).unwrap_err(), FsError::NotFound);
    let g = fs.lookup(b, n("g")).unwrap();
    let mut buf = [0u8; 4];
    assert_eq!(fs.read(g, 0, &mut buf).unwrap(), 1);
    assert_eq!(buf[0], b'x');

    // Rule 4: no silent overwrite.
    fs.create_file(b, n("h")).unwrap();
    assert_eq!(fs.rename(b, n("g"), b, n("h")).unwrap_err(), FsError::Exists);

    // Rule 4: never into itself or into its own subtree.
    let sub = fs.create_dir(a, n("sub")).unwrap();
    assert_eq!(fs.rename(base, n("a"), a, n("a2")).unwrap_err(), FsError::Invalid);
    assert_eq!(fs.rename(base, n("a"), sub, n("a3")).unwrap_err(), FsError::Invalid);

    // Rename needs DELETE on the source directory and CREATE on the destination.
    let no_delete = fs.attenuate(b, Rights::CREATE.union(Rights::LOOKUP)).unwrap();
    assert_eq!(fs.rename(no_delete, n("h"), b, n("h2")).unwrap_err(), FsError::Denied);
    let no_create = fs.attenuate(b, Rights::DELETE.union(Rights::LOOKUP)).unwrap();
    assert_eq!(fs.rename(b, n("h"), no_create, n("h3")).unwrap_err(), FsError::Denied);

    // Removal.
    fs.unlink(b, n("g")).unwrap();
    assert_eq!(fs.lookup(b, n("g")).unwrap_err(), FsError::NotFound);
    assert_eq!(fs.unlink(b, n("g")).unwrap_err(), FsError::NotFound);
    fs.sync().unwrap();
}

fn enumeration<F: Vfs>(fs: &mut F, vol: VolumeId) {
    let root = fs.root(vol).unwrap();
    let dir = fs.create_dir(root, n("enum")).unwrap();
    for name in ["x", "y", "z"] {
        fs.create_file(dir, n(name)).unwrap();
    }

    let mut seen: Vec<String> = Vec::new();
    let mut i = 0u64;
    while let Some((name, kind)) = fs.entry_at(dir, i).unwrap() {
        assert_eq!(kind, NodeKind::File);
        seen.push(String::from(name.as_str()));
        i += 1;
        assert!(i <= 3, "enumeration does not terminate");
    }
    seen.sort();
    assert_eq!(seen, ["x", "y", "z"], "every entry must be listed exactly once");
    assert_eq!(fs.stat(dir).unwrap().len, 3);

    // An out-of-range index is a clean `None`, not an error.
    assert!(fs.entry_at(dir, u64::MAX).unwrap().is_none());
}
