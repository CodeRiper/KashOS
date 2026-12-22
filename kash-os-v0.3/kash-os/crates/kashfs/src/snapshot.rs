//! Optional encrypted snapshots, OFF by default (Part C item 7).
//!
//! Snapshots keep old data readable until they expire or are deleted. Therefore the default
//! retention is `0` (disabled). When enabled, snapshot metadata lives strictly inside the
//! encrypted zone blob (never names or sizes in cleartext), and deleting or expiring a snapshot
//! returns the exact list of chunk IDs referenced *only* by that snapshot so the caller
//! crypto-shreds their keys immediately.

use alloc::collections::BTreeSet;
use alloc::vec::Vec;
use zeroize::Zeroize;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotRecord {
    pub id: u64,
    pub created_unix_s: u64,
    pub expires_unix_s: u64,
    /// Chunk IDs referenced by this snapshot (kept in encrypted zone metadata only).
    pub chunk_ids: Vec<u64>,
}

impl Drop for SnapshotRecord {
    fn drop(&mut self) {
        for c in self.chunk_ids.iter_mut() {
            c.zeroize();
        }
        self.chunk_ids.clear();
    }
}

#[derive(Clone, Debug)]
pub struct SnapshotPolicy {
    /// Maximum number of retained snapshots. Default `0` = snapshots disabled.
    pub retention: usize,
    /// Automatic expiry window in seconds (used when `retention > 0`).
    pub ttl_secs: u64,
    pub records: Vec<SnapshotRecord>,
    next_id: u64,
}

impl Default for SnapshotPolicy {
    fn default() -> Self {
        Self::disabled()
    }
}

impl SnapshotPolicy {
    /// Off by default (retention = 0): zero old versions retained.
    pub const fn disabled() -> Self {
        Self {
            retention: 0,
            ttl_secs: 0,
            records: Vec::new(),
            next_id: 1,
        }
    }

    /// Create a snapshot when enabled; returns `None` when `retention == 0`.
    pub fn take(&mut self, now_unix_s: u64, live_chunks: &[u64]) -> Option<u64> {
        if self.retention == 0 {
            return None;
        }
        let id = self.next_id;
        self.next_id += 1;
        let expires = if self.ttl_secs == 0 {
            u64::MAX
        } else {
            now_unix_s.saturating_add(self.ttl_secs)
        };
        self.records.push(SnapshotRecord {
            id,
            created_unix_s: now_unix_s,
            expires_unix_s: expires,
            chunk_ids: live_chunks.to_vec(),
        });
        Some(id)
    }

    /// Delete one snapshot and return chunk IDs no longer referenced by any remaining snapshot
    /// or `still_live_chunks` so the caller can crypto-shred them immediately.
    pub fn delete(&mut self, snap_id: u64, still_live_chunks: &[u64]) -> Vec<u64> {
        let Some(pos) = self.records.iter().position(|r| r.id == snap_id) else {
            return Vec::new();
        };
        let removed = self.records.remove(pos);
        let mut keep: BTreeSet<u64> = still_live_chunks.iter().copied().collect();
        for rec in self.records.iter() {
            keep.extend(rec.chunk_ids.iter().copied());
        }
        removed
            .chunk_ids
            .iter()
            .copied()
            .filter(|id| !keep.contains(id))
            .collect()
    }

    /// Expire all snapshots whose TTL passed or exceed `retention`; returns unique orphan chunk IDs to shred.
    pub fn prune(&mut self, now_unix_s: u64, still_live_chunks: &[u64]) -> Vec<u64> {
        let mut shred: BTreeSet<u64> = BTreeSet::new();
        let expired_ids: Vec<u64> = self
            .records
            .iter()
            .filter(|r| now_unix_s >= r.expires_unix_s)
            .map(|r| r.id)
            .collect();
        for id in expired_ids {
            shred.extend(self.delete(id, still_live_chunks));
        }
        while self.records.len() > self.retention {
            let oldest = self.records[0].id;
            shred.extend(self.delete(oldest, still_live_chunks));
        }
        shred.into_iter().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshots_default_off_and_delete_shreds_only_unshared_chunks() {
        let mut pol = SnapshotPolicy::default();
        assert_eq!(pol.retention, 0);
        assert!(pol.take(100, &[1, 2, 3]).is_none());

        pol.retention = 2;
        pol.ttl_secs = 60;
        let s1 = pol.take(100, &[1, 2, 3]).unwrap();
        let _s2 = pol.take(120, &[2, 3, 4]).unwrap();
        // Deleting s1 when live=[2, 4] must shred ONLY 1 (since 2 is live/s2, 3 is in s2).
        let to_shred = pol.delete(s1, &[2, 4]);
        assert_eq!(to_shred, alloc::vec![1]);

        // Expiry at t=180 removes s2 and shreds 3 (since 2, 4 remain live).
        let expired = pol.prune(180, &[2, 4]);
        assert_eq!(expired, alloc::vec![3]);
        assert!(pol.records.is_empty());
    }
}
