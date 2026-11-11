//! A small in-memory filesystem that implements [`Vfs`].
//!
//! It exists for two reasons: to show exactly how the contract is meant to be implemented
//! (rights checks on every operation, generation-checked handles, cycle-free rename), and
//! to prove that the conformance suite in [`crate::conformance`] is itself correct.
//!
//! Only compiled for tests or with the `reference` feature (it needs `std`).
#![allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;

use crate::{FsError, Name, NameBuf, NodeKind, Rights, Stat, Vfs, VolumeId};

/// A handle: a slot number plus a generation. A reused slot gets a new generation, so an
/// old handle can never point at a new object.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Handle {
    slot: u32,
    generation: u32,
}

enum Data {
    File(Vec<u8>),
    Dir(BTreeMap<String, usize>),
}

struct Node {
    parent: usize,
    data: Data,
}

struct HandleEntry {
    generation: u32,
    live: bool,
    node: usize,
    rights: Rights,
}

/// The in-memory filesystem. One volume, no persistence.
pub struct MemFs {
    volume: VolumeId,
    nodes: Vec<Option<Node>>,
    handles: Vec<HandleEntry>,
    max_file_len: u64,
}

impl MemFs {
    /// A new, empty filesystem serving `volume`.
    pub fn new(volume: VolumeId) -> Self {
        Self {
            volume,
            nodes: vec![Some(Node { parent: 0, data: Data::Dir(BTreeMap::new()) })],
            handles: Vec::new(),
            max_file_len: 1 << 20,
        }
    }

    /// Change the maximum file size (default 1 MiB).
    pub fn with_max_file_len(mut self, n: u64) -> Self {
        self.max_file_len = n;
        self
    }

    fn alloc_handle(&mut self, node: usize, rights: Rights) -> Handle {
        if let Some((i, e)) = self.handles.iter_mut().enumerate().find(|(_, e)| !e.live) {
            e.generation = e.generation.wrapping_add(1);
            e.live = true;
            e.node = node;
            e.rights = rights;
            return Handle { slot: i as u32, generation: e.generation };
        }
        self.handles.push(HandleEntry { generation: 1, live: true, node, rights });
        Handle { slot: (self.handles.len() - 1) as u32, generation: 1 }
    }

    fn entry(&self, h: Handle) -> Result<&HandleEntry, FsError> {
        let e = self.handles.get(h.slot as usize).ok_or(FsError::BadHandle)?;
        if e.live && e.generation == h.generation {
            Ok(e)
        } else {
            Err(FsError::BadHandle)
        }
    }

    /// Resolve a handle and check it carries `want`. Returns (node index, its rights).
    fn need(&self, h: Handle, want: Rights) -> Result<(usize, Rights), FsError> {
        let e = self.entry(h)?;
        if e.rights.contains(want) {
            Ok((e.node, e.rights))
        } else {
            Err(FsError::Denied)
        }
    }

    fn node(&self, idx: usize) -> Result<&Node, FsError> {
        self.nodes.get(idx).and_then(|n| n.as_ref()).ok_or(FsError::NotFound)
    }

    fn node_mut(&mut self, idx: usize) -> Result<&mut Node, FsError> {
        self.nodes.get_mut(idx).and_then(|n| n.as_mut()).ok_or(FsError::NotFound)
    }

    fn child(&self, dir: usize, name: &str) -> Result<usize, FsError> {
        match &self.node(dir)?.data {
            Data::Dir(m) => m.get(name).copied().ok_or(FsError::NotFound),
            Data::File(_) => Err(FsError::NotDir),
        }
    }

    fn insert(&mut self, dir: usize, name: &str, data: Data) -> Result<usize, FsError> {
        match &self.node(dir)?.data {
            Data::Dir(m) => {
                if m.contains_key(name) {
                    return Err(FsError::Exists);
                }
            }
            Data::File(_) => return Err(FsError::NotDir),
        }
        let id = self.nodes.len();
        self.nodes.push(Some(Node { parent: dir, data }));
        if let Data::Dir(m) = &mut self.node_mut(dir)?.data {
            m.insert(String::from(name), id);
        }
        Ok(id)
    }

    /// Is `anc` equal to `node` or one of its ancestors? (Bounded walk: cannot loop.)
    fn is_ancestor_or_self(&self, anc: usize, node: usize) -> bool {
        let mut cur = node;
        for _ in 0..=self.nodes.len() {
            if cur == anc {
                return true;
            }
            let parent = match self.nodes.get(cur).and_then(|n| n.as_ref()) {
                Some(n) => n.parent,
                None => return false,
            };
            if parent == cur {
                return false; // reached the root
            }
            cur = parent;
        }
        false
    }
}

impl Vfs for MemFs {
    type Handle = Handle;

    fn root(&mut self, volume: VolumeId) -> Result<Handle, FsError> {
        if volume != self.volume {
            return Err(FsError::NotFound);
        }
        Ok(self.alloc_handle(0, Rights::ALL))
    }

    fn rights(&self, h: Handle) -> Result<Rights, FsError> {
        Ok(self.entry(h)?.rights)
    }

    fn attenuate(&mut self, h: Handle, mask: Rights) -> Result<Handle, FsError> {
        let (node, rights) = {
            let e = self.entry(h)?;
            (e.node, e.rights)
        };
        Ok(self.alloc_handle(node, rights.attenuate(mask)))
    }

    fn close(&mut self, h: Handle) -> Result<(), FsError> {
        self.entry(h)?;
        if let Some(e) = self.handles.get_mut(h.slot as usize) {
            e.live = false;
        }
        Ok(())
    }

    fn lookup(&mut self, dir: Handle, name: Name<'_>) -> Result<Handle, FsError> {
        let (dn, rights) = self.need(dir, Rights::LOOKUP)?;
        let c = self.child(dn, name.as_str())?;
        // Rule 1: the child never has more rights than its parent.
        Ok(self.alloc_handle(c, rights))
    }

    fn create_file(&mut self, dir: Handle, name: Name<'_>) -> Result<Handle, FsError> {
        let (dn, rights) = self.need(dir, Rights::CREATE)?;
        let id = self.insert(dn, name.as_str(), Data::File(Vec::new()))?;
        Ok(self.alloc_handle(id, rights))
    }

    fn create_dir(&mut self, dir: Handle, name: Name<'_>) -> Result<Handle, FsError> {
        let (dn, rights) = self.need(dir, Rights::CREATE)?;
        let id = self.insert(dn, name.as_str(), Data::Dir(BTreeMap::new()))?;
        Ok(self.alloc_handle(id, rights))
    }

    fn unlink(&mut self, dir: Handle, name: Name<'_>) -> Result<(), FsError> {
        let (dn, _) = self.need(dir, Rights::DELETE)?;
        let id = self.child(dn, name.as_str())?;
        if let Data::Dir(m) = &self.node(id)?.data {
            if !m.is_empty() {
                return Err(FsError::NotEmpty);
            }
        }
        if let Data::Dir(m) = &mut self.node_mut(dn)?.data {
            m.remove(name.as_str());
        }
        if let Some(slot) = self.nodes.get_mut(id) {
            *slot = None;
        }
        Ok(())
    }

    fn rename(
        &mut self,
        from_dir: Handle,
        from: Name<'_>,
        to_dir: Handle,
        to: Name<'_>,
    ) -> Result<(), FsError> {
        let (fd, _) = self.need(from_dir, Rights::DELETE)?;
        let (td, _) = self.need(to_dir, Rights::CREATE)?;
        let moving = self.child(fd, from.as_str())?;
        // Rule 4: never move a directory into itself or its own subtree.
        if self.is_ancestor_or_self(moving, td) {
            return Err(FsError::Invalid);
        }
        match &self.node(td)?.data {
            Data::Dir(m) => {
                if m.contains_key(to.as_str()) {
                    return Err(FsError::Exists);
                }
            }
            Data::File(_) => return Err(FsError::NotDir),
        }
        if let Data::Dir(m) = &mut self.node_mut(fd)?.data {
            m.remove(from.as_str());
        }
        if let Data::Dir(m) = &mut self.node_mut(td)?.data {
            m.insert(String::from(to.as_str()), moving);
        }
        self.node_mut(moving)?.parent = td;
        Ok(())
    }

    fn stat(&mut self, h: Handle) -> Result<Stat, FsError> {
        let node = self.entry(h)?.node;
        match &self.node(node)?.data {
            Data::File(v) => Ok(Stat { kind: NodeKind::File, len: v.len() as u64 }),
            Data::Dir(m) => Ok(Stat { kind: NodeKind::Dir, len: m.len() as u64 }),
        }
    }

    fn read(&mut self, file: Handle, offset: u64, buf: &mut [u8]) -> Result<usize, FsError> {
        let (n, _) = self.need(file, Rights::READ)?;
        match &self.node(n)?.data {
            Data::Dir(_) => Err(FsError::IsDir),
            Data::File(v) => {
                let Ok(off) = usize::try_from(offset) else {
                    return Ok(0);
                };
                if off >= v.len() {
                    return Ok(0);
                }
                let avail = &v[off..];
                let k = avail.len().min(buf.len());
                buf[..k].copy_from_slice(&avail[..k]);
                Ok(k)
            }
        }
    }

    fn write(&mut self, file: Handle, offset: u64, data: &[u8]) -> Result<usize, FsError> {
        let (n, _) = self.need(file, Rights::WRITE)?;
        let max = self.max_file_len;
        match &mut self.node_mut(n)?.data {
            Data::Dir(_) => Err(FsError::IsDir),
            Data::File(v) => {
                let off = usize::try_from(offset).map_err(|_| FsError::TooLarge)?;
                let end = off.checked_add(data.len()).ok_or(FsError::TooLarge)?;
                if (end as u64) > max {
                    return Err(FsError::NoSpace);
                }
                if v.len() < end {
                    v.resize(end, 0);
                }
                v[off..end].copy_from_slice(data);
                Ok(data.len())
            }
        }
    }

    fn set_len(&mut self, file: Handle, len: u64) -> Result<(), FsError> {
        let (n, _) = self.need(file, Rights::WRITE)?;
        if len > self.max_file_len {
            return Err(FsError::NoSpace);
        }
        match &mut self.node_mut(n)?.data {
            Data::Dir(_) => Err(FsError::IsDir),
            Data::File(v) => {
                v.resize(usize::try_from(len).map_err(|_| FsError::TooLarge)?, 0);
                Ok(())
            }
        }
    }

    fn entry_at(
        &mut self,
        dir: Handle,
        index: u64,
    ) -> Result<Option<(NameBuf, NodeKind)>, FsError> {
        let (dn, _) = self.need(dir, Rights::READ)?;
        let Data::Dir(m) = &self.node(dn)?.data else {
            return Err(FsError::NotDir);
        };
        let Ok(i) = usize::try_from(index) else {
            return Ok(None);
        };
        let Some((name, &id)) = m.iter().nth(i) else {
            return Ok(None);
        };
        let kind = match &self.node(id)?.data {
            Data::File(_) => NodeKind::File,
            Data::Dir(_) => NodeKind::Dir,
        };
        let name = Name::new(name).map_err(|_| FsError::Corrupt)?;
        Ok(Some((NameBuf::new(name), kind)))
    }

    fn sync(&mut self) -> Result<(), FsError> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memfs_passes_the_conformance_suite() {
        let mut fs = MemFs::new(VolumeId(7));
        crate::conformance::run(&mut fs, VolumeId(7));
    }

    #[test]
    fn size_limits_are_enforced() {
        let mut fs = MemFs::new(VolumeId(0)).with_max_file_len(8);
        let root = fs.root(VolumeId(0)).unwrap();
        let f = fs.create_file(root, Name::new("f").unwrap()).unwrap();
        assert_eq!(fs.write(f, 0, b"12345678").unwrap(), 8);
        assert_eq!(fs.write(f, 8, b"9"), Err(FsError::NoSpace));
        assert_eq!(fs.set_len(f, 9), Err(FsError::NoSpace));
        assert_eq!(fs.write(f, u64::MAX, b"x"), Err(FsError::TooLarge));
        assert_eq!(fs.stat(f).unwrap().len, 8);
    }

    #[test]
    fn many_handles_do_not_confuse_each_other() {
        let mut fs = MemFs::new(VolumeId(0));
        let root = fs.root(VolumeId(0)).unwrap();
        let mut dead = Vec::new();
        for i in 0..50 {
            let name = format!("f{i}");
            let h = fs.create_file(root, Name::new(&name).unwrap()).unwrap();
            fs.close(h).unwrap();
            dead.push(h);
        }
        let live = fs.lookup(root, Name::new("f0").unwrap()).unwrap();
        for h in dead {
            assert_eq!(fs.stat(h), Err(FsError::BadHandle));
            assert_ne!(h, live);
        }
        assert_eq!(fs.stat(live).unwrap().kind, NodeKind::File);
    }
}
