//! Power-loss simulator (host only).
//!
//! `LogDev` behaves like a RAM disk and records every write and flush the filesystem makes.
//! `disk_after` then rebuilds the disk as it could look if the power had been cut after any number
//! of those events. Mount the result and check it: this is how the commit protocol is tested.
//!
//! Three kinds of cut are modelled (`Cut`): everything written before the cut arrived; writes since
//! the last flush were lost; or the last write was torn, with only its first sectors arriving.

use crate::blockdev::{BlockDev, MemDev};
use crate::{Result, BLOCK};
use std::cell::RefCell;
use std::rc::Rc;

/// One thing the filesystem asked the disk to do.
#[derive(Clone)]
pub enum Event {
    Write(u64, Box<[u8; BLOCK]>),
    Flush,
}

/// How the last moments before the power cut behaved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cut {
    /// Every write before the cut reached the disk.
    Prefix,
    /// Writes since the last flush were lost (the drive cache never reached the medium).
    DropUnflushed,
    /// Like `Prefix`, but the very last write was torn: only its first `n` sectors (512 B each) arrived.
    Torn(usize),
}

/// A RAM disk that records its writes. The filesystem owns the `LogDev`; you keep the `Handle`.
pub struct LogDev {
    disk: Rc<RefCell<MemDev>>,
    log: Rc<RefCell<Vec<Event>>>,
}

pub struct Handle {
    disk: Rc<RefCell<MemDev>>,
    log: Rc<RefCell<Vec<Event>>>,
}

impl LogDev {
    pub fn new(disk: MemDev) -> (LogDev, Handle) {
        let disk = Rc::new(RefCell::new(disk));
        let log = Rc::new(RefCell::new(Vec::new()));
        (
            LogDev { disk: disk.clone(), log: log.clone() },
            Handle { disk, log },
        )
    }
}

impl Handle {
    /// The disk as it is right now.
    pub fn snapshot(&self) -> MemDev {
        self.disk.borrow().clone()
    }

    /// Everything recorded since the last `clear`.
    pub fn events(&self) -> Vec<Event> {
        self.log.borrow().clone()
    }

    pub fn clear(&self) {
        self.log.borrow_mut().clear();
    }
}

impl BlockDev for LogDev {
    fn num_blocks(&self) -> u64 {
        self.disk.borrow().num_blocks()
    }

    fn read_block(&mut self, lba: u64, buf: &mut [u8; BLOCK]) -> Result<()> {
        self.disk.borrow_mut().read_block(lba, buf)
    }

    fn write_block(&mut self, lba: u64, buf: &[u8; BLOCK]) -> Result<()> {
        self.disk.borrow_mut().write_block(lba, buf)?;
        self.log.borrow_mut().push(Event::Write(lba, Box::new(*buf)));
        Ok(())
    }

    fn flush(&mut self) -> Result<()> {
        self.log.borrow_mut().push(Event::Flush);
        self.disk.borrow_mut().flush()
    }
}

/// The disk after power was cut following the first `k` events, starting from `start`.
pub fn disk_after(start: &MemDev, events: &[Event], k: usize, cut: Cut) -> MemDev {
    let k = k.min(events.len());
    let mut d = start.clone();
    let apply = |disk: &mut MemDev, e: &Event| {
        if let Event::Write(lba, data) = e {
            let _ = disk.write_block(*lba, data);
        }
    };
    match cut {
        Cut::Prefix => {
            for e in &events[..k] {
                apply(&mut d, e);
            }
        }
        Cut::DropUnflushed => {
            let upto = events[..k]
                .iter()
                .rposition(|e| matches!(e, Event::Flush))
                .map_or(0, |p| p + 1);
            for e in &events[..upto] {
                apply(&mut d, e);
            }
        }
        Cut::Torn(sectors) => {
            if k == 0 {
                return d;
            }
            for e in &events[..k - 1] {
                apply(&mut d, e);
            }
            if let Event::Write(lba, data) = &events[k - 1] {
                let mut block = [0u8; BLOCK];
                let _ = d.read_block(*lba, &mut block);
                let n = sectors.min(BLOCK / 512) * 512;
                block[..n].copy_from_slice(&data[..n]);
                let _ = d.write_block(*lba, &block);
            }
        }
    }
    d
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{KdfParams, OsRng};
    use crate::fs::Fs;
    use crate::store::{ChunkRef, Options, Store};
    use crate::Error;

    const PASS: &[u8] = b"crash test";
    const KDF: KdfParams = KdfParams::TEST;
    const OLD: [u8; 5000] = [7u8; 5000];
    const NEW: [u8; 6000] = [9u8; 6000];
    const CUTS: [Cut; 5] = [
        Cut::Prefix,
        Cut::DropUnflushed,
        Cut::Torn(1),
        Cut::Torn(3),
        Cut::Torn(7),
    ];

    fn blank() -> MemDev {
        MemDev::new(256)
    }

    /// A committed disk that holds /a with `data`; also returns the chunk references of /a.
    fn disk_with_a(data: &[u8]) -> (MemDev, Vec<ChunkRef>) {
        let mut fs = Fs::format(blank(), OsRng, PASS, KDF, true, Options::new(), true).unwrap();
        fs.write_file("/a", data).unwrap();
        let refs = fs.debug_chunk_refs("/a").unwrap();
        (fs.into_device().unwrap(), refs)
    }

    fn empty_disk() -> MemDev {
        let fs = Fs::format(blank(), OsRng, PASS, KDF, true, Options::new(), true).unwrap();
        fs.into_device().unwrap()
    }

    /// Run `op` on a recording device. Returns the disk as it was right before `op` (after mounting)
    /// and every write and flush that `op` made.
    fn record<F: FnOnce(&mut Fs<LogDev, OsRng>)>(base: &MemDev, op: F) -> (MemDev, Vec<Event>) {
        let (dev, h) = LogDev::new(base.clone());
        let mut fs = Fs::mount(dev, OsRng, PASS, KDF, Options::new(), true).unwrap();
        let start = h.snapshot();
        h.clear();
        op(&mut fs);
        drop(fs);
        (start, h.events())
    }

    fn mount_after_cut(start: &MemDev, events: &[Event], k: usize, cut: Cut) -> Fs<MemDev, OsRng> {
        let disk = disk_after(start, events, k, cut);
        match Fs::mount(disk, OsRng, PASS, KDF, Options::new(), true) {
            Ok(fs) => fs,
            Err(e) => panic!(
                "cannot mount after power cut {:?} at event {} of {}: {:?}",
                cut,
                k,
                events.len(),
                e
            ),
        }
    }

    /// The old chunks of a deleted file must not open any more, even with the right passphrase.
    fn assert_gone(fs: Fs<MemDev, OsRng>, refs: &[ChunkRef], note: &str) {
        let dev = fs.abandon();
        let mut s = Store::open(dev, OsRng, PASS, KDF).unwrap();
        let mut out = [0u8; BLOCK];
        for r in refs {
            assert_eq!(
                s.read_chunk(r, &mut out),
                Err(Error::Auth),
                "deleted data is still readable: {}",
                note
            );
        }
    }

    #[test]
    fn power_cut_at_any_point_of_a_removal() {
        let (base, refs) = disk_with_a(&OLD);
        let (start, events) = record(&base, |fs| fs.remove("/a").unwrap());
        assert!(events.len() > 5, "a removal should make several writes");
        for k in 0..=events.len() {
            for cut in CUTS {
                let note = format!("{:?} at event {}", cut, k);
                let mut fs = mount_after_cut(&start, &events, k, cut);
                match fs.read_file("/a") {
                    Ok(d) => assert_eq!(d.as_slice(), &OLD[..], "old file damaged: {}", note),
                    Err(Error::NotFound) => assert_gone(fs, &refs, &note),
                    Err(e) => panic!("unexpected error {:?}: {}", e, note),
                }
            }
        }
    }

    #[test]
    fn power_cut_at_any_point_of_a_replacement() {
        let (base, refs) = disk_with_a(&OLD);
        let (start, events) = record(&base, |fs| fs.write_file("/a", &NEW).unwrap());
        assert!(events.len() > 5, "a replacement should make several writes");
        for k in 0..=events.len() {
            for cut in CUTS {
                let note = format!("{:?} at event {}", cut, k);
                let mut fs = mount_after_cut(&start, &events, k, cut);
                let data = fs
                    .read_file("/a")
                    .unwrap_or_else(|e| panic!("file lost ({:?}): {}", e, note));
                if data.as_slice() != &OLD[..] {
                    // The new version: it must be complete, and the old chunks must be unreadable.
                    assert_eq!(data.as_slice(), &NEW[..], "neither old nor new: {}", note);
                    drop(data);
                    assert_gone(fs, &refs, &note);
                }
            }
        }
    }

    #[test]
    fn power_cut_at_any_point_of_a_creation() {
        let base = empty_disk();
        let (start, events) = record(&base, |fs| fs.write_file("/a", &NEW).unwrap());
        for k in 0..=events.len() {
            for cut in CUTS {
                let note = format!("{:?} at event {}", cut, k);
                let mut fs = mount_after_cut(&start, &events, k, cut);
                match fs.read_file("/a") {
                    Ok(d) => assert_eq!(d.as_slice(), &NEW[..], "new file damaged: {}", note),
                    Err(Error::NotFound) => {}
                    Err(e) => panic!("unexpected error {:?}: {}", e, note),
                }
            }
        }
    }

    #[test]
    fn power_cut_at_any_point_of_a_volume_write() {
        let mut fs = Fs::format(blank(), OsRng, PASS, KDF, true, Options::new(), true).unwrap();
        fs.create_volume("/v.img", 8 * 4096).unwrap();
        fs.write_at("/v.img", 0, &[1u8; 4096]).unwrap();
        let base = fs.into_device().unwrap();
        let (start, events) =
            record(&base, |fs| fs.write_at("/v.img", 100, &[2u8; 50]).unwrap());

        let old = [1u8; 4096];
        let mut new = old;
        for b in new[100..150].iter_mut() {
            *b = 2;
        }
        for k in 0..=events.len() {
            for cut in CUTS {
                let note = format!("{:?} at event {}", cut, k);
                let mut fs = mount_after_cut(&start, &events, k, cut);
                let mut buf = [0u8; 4096];
                assert_eq!(fs.read_at("/v.img", 0, &mut buf).unwrap(), 4096, "{}", note);
                assert!(buf == old || buf == new, "neither old nor new: {}", note);
            }
        }
    }

    #[test]
    fn mounting_twice_after_a_cut_gives_the_same_result() {
        let (base, _) = disk_with_a(&OLD);
        let (start, events) = record(&base, |fs| fs.remove("/a").unwrap());
        for k in 0..=events.len() {
            let disk = disk_after(&start, &events, k, Cut::DropUnflushed);
            let fs1 = Fs::mount(disk, OsRng, PASS, KDF, Options::new(), true).unwrap();
            let dev = fs1.into_device().unwrap();
            let mut fs2 = Fs::mount(dev, OsRng, PASS, KDF, Options::new(), true).unwrap();
            match fs2.read_file("/a") {
                Ok(d) => assert_eq!(d.as_slice(), &OLD[..]),
                Err(Error::NotFound) => {}
                Err(e) => panic!("unexpected error {:?} at event {}", e, k),
            }
        }
    }
}
