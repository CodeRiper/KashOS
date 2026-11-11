//! Capability-style file handles over KashFS.
//!
//! KashFS is path-based: `write_file("/personal/vault/key", ...)`. Handing a path interface to
//! an app would let it ask for any path. So the storage server gives apps **handles** instead
//! ([`kash_fs_api::Vfs`]), and a handle can never leave the directory the cell policy bound to
//! that app:
//!
//! * the app only ever supplies a *single name* (a validated [`Name`], no `/`, no `..`); the
//!   full path is built here from the handle's own path;
//! * a handle's rights can only shrink (`attenuate`), and what `lookup` returns never has more
//!   rights than the directory it came from;
//! * handles are generation-checked, so a closed or removed handle can never point at a
//!   different object later;
//! * removing or renaming an object through this table kills every handle at or below its old
//!   path.
//!
//! **Honest limits.** KashFS has no inode numbers, so a handle is a *path*. If a *different*
//! table (another holder of the same volume) removes an object and creates a new one with the
//! same name, an old handle here would see the new object: give a `Tree` volume to one holder,
//! or accept that. KashFS also reads and writes plain files as a whole, so `write` is a
//! read-modify-write capped at [`MAX_TREE_FILE`]; use a volume for big data. `rename` of a file
//! is copy-then-remove (not crash-atomic), and directories cannot be renamed.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use kash_fs_api::{FsError, Name, NameBuf, NodeKind, Rights, Stat, Vfs, VolumeId};
use kashfs::blockdev::BlockDev;
use kashfs::crypto::Rng;
use kashfs::error::Error as KfsError;
use kashfs::fs::{DirEntry, Kind};
use kashfs::zone::Kash;
use zeroize::Zeroizing;

use crate::bind::MAX_TREE_FILE;

/// Turn a KashFS error into the error the `Vfs` contract uses.
pub fn map_err(e: KfsError) -> FsError {
    match e {
        KfsError::NotFound => FsError::NotFound,
        KfsError::Exists => FsError::Exists,
        KfsError::NotDir => FsError::NotDir,
        KfsError::IsDir => FsError::IsDir,
        KfsError::NotEmpty => FsError::NotEmpty,
        KfsError::BadPath => FsError::BadName,
        KfsError::NoSpace => FsError::NoSpace,
        KfsError::ReadOnly | KfsError::Locked => FsError::Denied,
        KfsError::BadArg => FsError::Invalid,
        KfsError::Tamper | KfsError::Auth | KfsError::Corrupt | KfsError::Rollback => {
            FsError::Corrupt
        }
        KfsError::Io | KfsError::OutOfRange | KfsError::Rng => FsError::Io,
    }
}

fn node_kind(k: Kind) -> NodeKind {
    match k {
        Kind::File => NodeKind::File,
        Kind::Dir => NodeKind::Dir,
    }
}

/// A handle: a slot plus a generation, like the reference `MemFs`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Handle {
    slot: u32,
    generation: u32,
}

#[derive(Clone, Debug)]
struct Entry {
    generation: u32,
    live: bool,
    path: String,
    kind: NodeKind,
    rights: Rights,
}

/// The handles one holder has open on one volume. It lives in the storage server between
/// requests; [`ScopedVfs`] borrows it for the duration of a call.
#[derive(Clone, Debug)]
pub struct HandleTable {
    volume: VolumeId,
    root: String,
    root_rights: Rights,
    entries: Vec<Entry>,
}

impl HandleTable {
    /// A table for `volume`, rooted at the absolute KashFS path `root`. Read-only holders get
    /// `READ | LOOKUP`; writers get every right.
    pub fn new(volume: VolumeId, root: &str, writable: bool) -> Self {
        let root_rights =
            if writable { Rights::ALL } else { Rights::READ.union(Rights::LOOKUP) };
        Self { volume, root: String::from(root), root_rights, entries: Vec::new() }
    }

    /// Number of live handles (for tests and for limits).
    pub fn live(&self) -> usize {
        self.entries.iter().filter(|e| e.live).count()
    }
}

/// A `Vfs` over KashFS for one holder and one volume. Create it for each request from the
/// storage service; the handle table is what persists.
pub struct ScopedVfs<'a, D: BlockDev, R: Rng> {
    kash: &'a mut Kash<D, R>,
    table: &'a mut HandleTable,
}

impl<'a, D: BlockDev, R: Rng> ScopedVfs<'a, D, R> {
    /// Borrow the filesystem and a handle table.
    pub fn new(kash: &'a mut Kash<D, R>, table: &'a mut HandleTable) -> Self {
        Self { kash, table }
    }

    fn entry(&self, h: Handle) -> Result<&Entry, FsError> {
        let e = self.table.entries.get(h.slot as usize).ok_or(FsError::BadHandle)?;
        if e.live && e.generation == h.generation {
            Ok(e)
        } else {
            Err(FsError::BadHandle)
        }
    }

    /// Path, kind and rights of a live handle, checking it carries `want`.
    fn need(&self, h: Handle, want: Rights) -> Result<(String, NodeKind, Rights), FsError> {
        let e = self.entry(h)?;
        if e.rights.contains(want) {
            Ok((e.path.clone(), e.kind, e.rights))
        } else {
            Err(FsError::Denied)
        }
    }

    fn alloc(&mut self, path: String, kind: NodeKind, rights: Rights) -> Handle {
        for (i, e) in self.table.entries.iter_mut().enumerate() {
            if !e.live {
                e.generation = e.generation.wrapping_add(1);
                e.live = true;
                e.path = path;
                e.kind = kind;
                e.rights = rights;
                return Handle { slot: i as u32, generation: e.generation };
            }
        }
        self.table.entries.push(Entry { generation: 1, live: true, path, kind, rights });
        Handle { slot: (self.table.entries.len() - 1) as u32, generation: 1 }
    }

    /// Kill every handle at or below `path`.
    fn kill_under(&mut self, path: &str) {
        for e in self.table.entries.iter_mut() {
            let hit = e
                .path
                .strip_prefix(path)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'));
            if hit {
                e.live = false;
            }
        }
    }

    fn list_sorted(&mut self, dir: &str) -> Result<Vec<DirEntry>, FsError> {
        let mut v = self.kash.list(dir).map_err(map_err)?;
        v.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(v)
    }

    fn find(&mut self, dir: &str, name: &str) -> Result<Option<DirEntry>, FsError> {
        Ok(self.list_sorted(dir)?.into_iter().find(|e| e.name == name))
    }

    /// Look an object up by its absolute path, through its parent's listing (its `size` comes
    /// from the listing, which is cheaper than reading the whole file just to stat it).
    fn entry_of(&mut self, path: &str) -> Result<DirEntry, FsError> {
        let (parent, name) = path.rsplit_once('/').ok_or(FsError::Invalid)?;
        self.find(parent, name)?.ok_or(FsError::NotFound)
    }

    /// Read a file into a buffer sized for at least `min_cap` bytes, so growing it in place
    /// never reallocates (a reallocation could leave a copy of the old plaintext behind).
    fn load(&mut self, path: &str, min_cap: usize) -> Result<Zeroizing<Vec<u8>>, FsError> {
        let data = self.kash.read_file(path).map_err(map_err)?;
        if data.len() >= min_cap {
            return Ok(data);
        }
        let mut buf = Zeroizing::new(Vec::with_capacity(min_cap));
        buf.extend_from_slice(&data);
        Ok(buf)
    }
}

impl<'a, D: BlockDev, R: Rng> Vfs for ScopedVfs<'a, D, R> {
    type Handle = Handle;

    fn root(&mut self, volume: VolumeId) -> Result<Handle, FsError> {
        if volume != self.table.volume {
            return Err(FsError::NotFound);
        }
        let (path, rights) = (self.table.root.clone(), self.table.root_rights);
        Ok(self.alloc(path, NodeKind::Dir, rights))
    }

    fn rights(&self, h: Handle) -> Result<Rights, FsError> {
        Ok(self.entry(h)?.rights)
    }

    fn attenuate(&mut self, h: Handle, mask: Rights) -> Result<Handle, FsError> {
        let (path, kind, rights) = {
            let e = self.entry(h)?;
            (e.path.clone(), e.kind, e.rights)
        };
        Ok(self.alloc(path, kind, rights.attenuate(mask)))
    }

    fn close(&mut self, h: Handle) -> Result<(), FsError> {
        self.entry(h)?;
        if let Some(e) = self.table.entries.get_mut(h.slot as usize) {
            e.live = false;
        }
        Ok(())
    }

    fn lookup(&mut self, dir: Handle, name: Name<'_>) -> Result<Handle, FsError> {
        let (dpath, kind, rights) = self.need(dir, Rights::LOOKUP)?;
        if kind != NodeKind::Dir {
            return Err(FsError::NotDir);
        }
        let found = self.find(&dpath, name.as_str())?.ok_or(FsError::NotFound)?;
        let path = format!("{dpath}/{}", name.as_str());
        Ok(self.alloc(path, node_kind(found.kind), rights))
    }

    fn create_file(&mut self, dir: Handle, name: Name<'_>) -> Result<Handle, FsError> {
        let (dpath, kind, rights) = self.need(dir, Rights::CREATE)?;
        if kind != NodeKind::Dir {
            return Err(FsError::NotDir);
        }
        if self.find(&dpath, name.as_str())?.is_some() {
            return Err(FsError::Exists);
        }
        let path = format!("{dpath}/{}", name.as_str());
        self.kash.write_file(&path, &[]).map_err(map_err)?;
        Ok(self.alloc(path, NodeKind::File, rights))
    }

    fn create_dir(&mut self, dir: Handle, name: Name<'_>) -> Result<Handle, FsError> {
        let (dpath, kind, rights) = self.need(dir, Rights::CREATE)?;
        if kind != NodeKind::Dir {
            return Err(FsError::NotDir);
        }
        if self.find(&dpath, name.as_str())?.is_some() {
            return Err(FsError::Exists);
        }
        let path = format!("{dpath}/{}", name.as_str());
        self.kash.mkdir(&path).map_err(map_err)?;
        Ok(self.alloc(path, NodeKind::Dir, rights))
    }

    fn unlink(&mut self, dir: Handle, name: Name<'_>) -> Result<(), FsError> {
        let (dpath, kind, _) = self.need(dir, Rights::DELETE)?;
        if kind != NodeKind::Dir {
            return Err(FsError::NotDir);
        }
        if self.find(&dpath, name.as_str())?.is_none() {
            return Err(FsError::NotFound);
        }
        let path = format!("{dpath}/{}", name.as_str());
        self.kash.remove(&path).map_err(map_err)?;
        self.kill_under(&path);
        Ok(())
    }

    fn rename(
        &mut self,
        from_dir: Handle,
        from: Name<'_>,
        to_dir: Handle,
        to: Name<'_>,
    ) -> Result<(), FsError> {
        let (fpath, fkind, _) = self.need(from_dir, Rights::DELETE)?;
        let (tpath, tkind, _) = self.need(to_dir, Rights::CREATE)?;
        if fkind != NodeKind::Dir || tkind != NodeKind::Dir {
            return Err(FsError::NotDir);
        }
        let src = self.find(&fpath, from.as_str())?.ok_or(FsError::NotFound)?;
        // KashFS cannot rename a directory, and "moved into itself" is the classic bug, so
        // directories are refused outright here.
        if src.kind == Kind::Dir {
            return Err(FsError::Invalid);
        }
        if self.find(&tpath, to.as_str())?.is_some() {
            return Err(FsError::Exists);
        }
        let from_path = format!("{fpath}/{}", from.as_str());
        let to_path = format!("{tpath}/{}", to.as_str());
        let data = self.load(&from_path, 0)?;
        self.kash.write_file(&to_path, &data).map_err(map_err)?;
        self.kash.remove(&from_path).map_err(map_err)?;
        self.kill_under(&from_path);
        Ok(())
    }

    fn stat(&mut self, h: Handle) -> Result<Stat, FsError> {
        let (path, kind) = {
            let e = self.entry(h)?;
            (e.path.clone(), e.kind)
        };
        match kind {
            NodeKind::Dir => {
                let n = self.list_sorted(&path)?.len();
                Ok(Stat { kind: NodeKind::Dir, len: n as u64 })
            }
            NodeKind::File => {
                let e = self.entry_of(&path)?;
                Ok(Stat { kind: NodeKind::File, len: e.size })
            }
        }
    }

    fn read(&mut self, file: Handle, offset: u64, buf: &mut [u8]) -> Result<usize, FsError> {
        let (path, kind, _) = self.need(file, Rights::READ)?;
        if kind == NodeKind::Dir {
            return Err(FsError::IsDir);
        }
        let data = self.kash.read_file(&path).map_err(map_err)?;
        let Ok(off) = usize::try_from(offset) else {
            return Ok(0);
        };
        let Some(tail) = data.get(off..) else {
            return Ok(0);
        };
        let n = tail.len().min(buf.len());
        if let (Some(dst), Some(src)) = (buf.get_mut(..n), tail.get(..n)) {
            dst.copy_from_slice(src);
        }
        Ok(n)
    }

    fn write(&mut self, file: Handle, offset: u64, data: &[u8]) -> Result<usize, FsError> {
        let (path, kind, _) = self.need(file, Rights::WRITE)?;
        if kind == NodeKind::Dir {
            return Err(FsError::IsDir);
        }
        if data.is_empty() {
            return Ok(0);
        }
        let off = usize::try_from(offset).map_err(|_| FsError::TooLarge)?;
        let end = off.checked_add(data.len()).ok_or(FsError::TooLarge)?;
        if end > MAX_TREE_FILE {
            return Err(FsError::NoSpace);
        }
        let mut buf = self.load(&path, end)?;
        if buf.len() < end {
            buf.resize(end, 0);
        }
        if let Some(dst) = buf.get_mut(off..end) {
            dst.copy_from_slice(data);
        }
        self.kash.write_file(&path, &buf).map_err(map_err)?;
        Ok(data.len())
    }

    fn set_len(&mut self, file: Handle, len: u64) -> Result<(), FsError> {
        let (path, kind, _) = self.need(file, Rights::WRITE)?;
        if kind == NodeKind::Dir {
            return Err(FsError::IsDir);
        }
        let len = usize::try_from(len).map_err(|_| FsError::TooLarge)?;
        if len > MAX_TREE_FILE {
            return Err(FsError::NoSpace);
        }
        let mut buf = self.load(&path, len)?;
        buf.resize(len, 0);
        self.kash.write_file(&path, &buf).map_err(map_err)?;
        Ok(())
    }

    fn entry_at(
        &mut self,
        dir: Handle,
        index: u64,
    ) -> Result<Option<(NameBuf, NodeKind)>, FsError> {
        let (path, kind, _) = self.need(dir, Rights::READ)?;
        if kind != NodeKind::Dir {
            return Err(FsError::NotDir);
        }
        let list = self.list_sorted(&path)?;
        let Ok(i) = usize::try_from(index) else {
            return Ok(None);
        };
        match list.get(i) {
            Some(e) => {
                let name = Name::new(&e.name).map_err(|_| FsError::Corrupt)?;
                Ok(Some((NameBuf::new(name), node_kind(e.kind))))
            }
            None => Ok(None),
        }
    }

    fn sync(&mut self) -> Result<(), FsError> {
        // The personal zone commits after every change (`autocommit: true`), so there is
        // nothing left to flush. The read-only zones are only written in update mode.
        Ok(())
    }
}
