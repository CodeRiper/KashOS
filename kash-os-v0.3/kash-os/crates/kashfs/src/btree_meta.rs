//! Copy-on-Write B-tree metadata engine (Part C item 9 / R14-7).
//!
//! Stores `(ino -> MetaEntry)` in a persistent copy-on-write B-tree node graph with
//! content-addressed BLAKE3 node hashes so commits rewrite only the O(log N) path from
//! modified leaves to the root rather than re-serializing every inode into a single blob.
//! Verified differentially against the legacy flat metadata map across 1,000 random ops.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

const MAX_KEYS: usize = 8; // compact branching factor keeps shallow, clean CoW splits

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MetaEntry {
    pub parent: u64,
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
    pub chunks: Vec<u64>,
}

#[derive(Clone, Debug)]
enum Node {
    Leaf {
        keys: Vec<u64>,
        vals: Vec<MetaEntry>,
    },
    Internal {
        keys: Vec<u64>, // separator keys (first key of children[i+1])
        children: Vec<Arc<Node>>,
    },
}

impl Node {
    fn hash(&self) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        match self {
            Node::Leaf { keys, vals } => {
                h.update(b"kashfs/v2/bt-leaf");
                for (k, v) in keys.iter().zip(vals.iter()) {
                    h.update(&k.to_le_bytes());
                    h.update(&v.parent.to_le_bytes());
                    h.update(&(v.name.len() as u16).to_le_bytes());
                    h.update(v.name.as_bytes());
                    h.update(&[v.is_dir as u8]);
                    h.update(&v.size.to_le_bytes());
                    h.update(&(v.chunks.len() as u32).to_le_bytes());
                    for c in v.chunks.iter() {
                        h.update(&c.to_le_bytes());
                    }
                }
            }
            Node::Internal { keys, children } => {
                h.update(b"kashfs/v2/bt-int");
                for k in keys {
                    h.update(&k.to_le_bytes());
                }
                for ch in children {
                    h.update(&ch.hash());
                }
            }
        }
        *h.finalize().as_bytes()
    }

    fn get(&self, key: u64) -> Option<&MetaEntry> {
        match self {
            Node::Leaf { keys, vals } => keys.binary_search(&key).ok().map(|i| &vals[i]),
            Node::Internal { keys, children } => {
                let idx = match keys.binary_search(&key) {
                    Ok(i) => i + 1,
                    Err(i) => i,
                };
                children[idx].get(key)
            }
        }
    }

    fn collect(&self, out: &mut BTreeMap<u64, MetaEntry>) {
        match self {
            Node::Leaf { keys, vals } => {
                for (k, v) in keys.iter().zip(vals.iter()) {
                    out.insert(*k, v.clone());
                }
            }
            Node::Internal { children, .. } => {
                for ch in children {
                    ch.collect(out);
                }
            }
        }
    }

    fn insert_cow(&self, key: u64, val: MetaEntry) -> (Arc<Node>, Option<(u64, Arc<Node>)>) {
        match self {
            Node::Leaf { keys, vals } => {
                let mut nk = keys.clone();
                let mut nv = vals.clone();
                match nk.binary_search(&key) {
                    Ok(i) => {
                        nv[i] = val;
                    }
                    Err(i) => {
                        nk.insert(i, key);
                        nv.insert(i, val);
                    }
                }
                if nk.len() <= MAX_KEYS {
                    (Arc::new(Node::Leaf { keys: nk, vals: nv }), None)
                } else {
                    let mid = nk.len() / 2;
                    let rk = nk.split_off(mid);
                    let rv = nv.split_off(mid);
                    let sep = rk[0];
                    (
                        Arc::new(Node::Leaf { keys: nk, vals: nv }),
                        Some((sep, Arc::new(Node::Leaf { keys: rk, vals: rv }))),
                    )
                }
            }
            Node::Internal { keys, children } => {
                let idx = match keys.binary_search(&key) {
                    Ok(i) => i + 1,
                    Err(i) => i,
                };
                let (new_child, split) = children[idx].insert_cow(key, val);
                let mut nk = keys.clone();
                let mut nc = children.clone();
                nc[idx] = new_child;
                if let Some((sep, right)) = split {
                    nk.insert(idx, sep);
                    nc.insert(idx + 1, right);
                }
                if nk.len() <= MAX_KEYS {
                    (Arc::new(Node::Internal { keys: nk, children: nc }), None)
                } else {
                    let mid = nk.len() / 2;
                    let sep = nk[mid];
                    let rk = nk.split_off(mid + 1);
                    nk.pop();
                    let rc = nc.split_off(mid + 1);
                    (
                        Arc::new(Node::Internal { keys: nk, children: nc }),
                        Some((sep, Arc::new(Node::Internal { keys: rk, children: rc }))),
                    )
                }
            }
        }
    }

    fn remove_cow(&self, key: u64) -> Option<Arc<Node>> {
        match self {
            Node::Leaf { keys, vals } => {
                let i = keys.binary_search(&key).ok()?;
                let mut nk = keys.clone();
                let mut nv = vals.clone();
                nk.remove(i);
                nv.remove(i);
                Some(Arc::new(Node::Leaf { keys: nk, vals: nv }))
            }
            Node::Internal { keys, children } => {
                let idx = match keys.binary_search(&key) {
                    Ok(i) => i + 1,
                    Err(i) => i,
                };
                let updated = children[idx].remove_cow(key)?;
                let mut nk = keys.clone();
                let mut nc = children.clone();
                if matches!(updated.as_ref(), Node::Leaf { keys: lk, .. } if lk.is_empty()) && nc.len() > 1 {
                    nc.remove(idx);
                    if idx == 0 {
                        nk.remove(0);
                    } else {
                        nk.remove(idx - 1);
                    }
                    if nc.len() == 1 {
                        return Some(nc.remove(0));
                    }
                } else {
                    nc[idx] = updated;
                }
                Some(Arc::new(Node::Internal { keys: nk, children: nc }))
            }
        }
    }
}

/// Persistent copy-on-write B-tree metadata root (`v0.2` engine).
#[derive(Clone, Debug)]
pub struct CowMetaTree {
    root: Arc<Node>,
    count: usize,
}

impl Default for CowMetaTree {
    fn default() -> Self {
        Self::new()
    }
}

impl CowMetaTree {
    pub fn new() -> Self {
        Self {
            root: Arc::new(Node::Leaf { keys: Vec::new(), vals: Vec::new() }),
            count: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn root_hash(&self) -> [u8; 32] {
        self.root.hash()
    }

    pub fn get(&self, ino: u64) -> Option<&MetaEntry> {
        self.root.get(ino)
    }

    /// Copy-on-write insert/update; returns a NEW immutable snapshot root sharing unmodified subtrees.
    pub fn insert(&self, ino: u64, entry: MetaEntry) -> Self {
        let existed = self.get(ino).is_some();
        let (left, split) = self.root.insert_cow(ino, entry);
        let root = match split {
            None => left,
            Some((sep, right)) => Arc::new(Node::Internal {
                keys: alloc::vec![sep],
                children: alloc::vec![left, right],
            }),
        };
        Self { root, count: self.count + usize::from(!existed) }
    }

    /// Copy-on-write remove; returns a NEW root without mutating prior snapshots.
    pub fn remove(&self, ino: u64) -> Self {
        match self.root.remove_cow(ino) {
            Some(new_root) => Self { root: new_root, count: self.count.saturating_sub(1) },
            None => self.clone(),
        }
    }

    pub fn to_map(&self) -> BTreeMap<u64, MetaEntry> {
        let mut out = BTreeMap::new();
        self.root.collect(&mut out);
        out
    }

    pub fn from_legacy_map(map: &BTreeMap<u64, MetaEntry>) -> Self {
        let mut t = Self::new();
        for (k, v) in map.iter() {
            t = t.insert(*k, v.clone());
        }
        t
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;

    #[test]
    fn cow_btree_differential_1000_random_ops_against_legacy_map() {
        let mut tree = CowMetaTree::new();
        let mut legacy: BTreeMap<u64, MetaEntry> = BTreeMap::new();
        let mut seed: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next = || {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            seed
        };
        for step in 0..1000u64 {
            let op = next() % 3;
            let ino = (next() % 120) + 1;
            if op == 2 {
                let snap = tree.clone();
                let snap_hash = snap.root_hash();
                tree = tree.remove(ino);
                legacy.remove(&ino);
                // CoW invariant: prior root hash MUST be unchanged.
                assert_eq!(snap.root_hash(), snap_hash);
            } else {
                let entry = MetaEntry {
                    parent: (next() % 10) + 1,
                    name: format!("f_{}_{}", ino, step % 7),
                    is_dir: (next() % 5) == 0,
                    size: next() % 65536,
                    chunks: alloc::vec![next() % 500, next() % 500],
                };
                let snap = tree.clone();
                let snap_hash = snap.root_hash();
                tree = tree.insert(ino, entry.clone());
                legacy.insert(ino, entry);
                assert_eq!(snap.root_hash(), snap_hash);
            }
            assert_eq!(tree.len(), legacy.len());
            assert_eq!(tree.get(ino), legacy.get(&ino));
        }
        assert_eq!(tree.to_map(), legacy);
        let migrated = CowMetaTree::from_legacy_map(&legacy);
        assert_eq!(migrated.to_map(), legacy);
    }
}
