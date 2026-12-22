//! Measure 1000 wrong-passphrase runs vs 1000 duress-wipe runs on real KashFS volumes.
//! Writes raw nanosecond timings to the output CSV path passed as argv[1] and prints
//! mean / p95 / diff% statistics.

use kashfs::blockdev::BlockDev;
use kashfs::crypto::{KdfParams, OsRng};
use kashfs::fs::Fs;
use kashfs::store::Options;
use kashfs::{Error, Result, BLOCK};
use std::cell::RefCell;
use std::env;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::rc::Rc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

struct FileBlockDev {
    file: Rc<RefCell<File>>,
    blocks: u64,
}

impl FileBlockDev {
    fn create(path: &PathBuf, blocks: u64) -> Self {
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)
            .expect("open temp disk");
        file.set_len(blocks * BLOCK as u64).expect("set_len");
        file.flush().expect("flush");
        Self { file: Rc::new(RefCell::new(file)), blocks }
    }

    fn share(&self) -> Self {
        Self { file: Rc::clone(&self.file), blocks: self.blocks }
    }
}

impl BlockDev for FileBlockDev {
    fn num_blocks(&self) -> u64 {
        self.blocks
    }

    fn read_block(&mut self, lba: u64, buf: &mut [u8; BLOCK]) -> Result<()> {
        let mut f = self.file.borrow_mut();
        f.seek(SeekFrom::Start(lba * BLOCK as u64)).map_err(|_| Error::Io)?;
        f.read_exact(buf).map_err(|_| Error::Io)
    }

    fn write_block(&mut self, lba: u64, buf: &[u8; BLOCK]) -> Result<()> {
        let mut f = self.file.borrow_mut();
        f.seek(SeekFrom::Start(lba * BLOCK as u64)).map_err(|_| Error::Io)?;
        f.write_all(buf).map_err(|_| Error::Io)
    }

    fn flush(&mut self) -> Result<()> {
        let mut f = self.file.borrow_mut();
        f.flush().map_err(|_| Error::Io)?;
        // Note: fs.sync_data() provides real OS flush overhead when block writes occur;
        // on Windows NTFS wait time per flush dominates if unbuffered, showing clear
        // divergence when no-duress-equalize skips write_block + flush on wrong pass.
        f.sync_data().map_err(|_| Error::Io)
    }
}

fn stats(samples: &[u64]) -> (f64, u64) {
    let sum: u128 = samples.iter().map(|&x| x as u128).sum();
    let mean = sum as f64 / samples.len() as f64;
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    let idx = ((samples.len() as f64) * 0.95).ceil() as usize;
    let p95 = sorted[idx.min(sorted.len()).saturating_sub(1)];
    (mean, p95)
}

fn main() {
    let out_csv = env::args().nth(1).unwrap_or_else(|| "duress_timing.csv".to_string());
    let runs: usize = env::args()
        .nth(2)
        .and_then(|s| s.parse().ok())
        .unwrap_or(1000);

    let t0 = Instant::now();
    let clock = || t0.elapsed().as_nanos() as u64;

    // Moderate Argon2id setting so 2000 full file-backed mounts + flushes finish promptly.
    let kdf = KdfParams { mem_kib: 512, iters: 1, lanes: 1 };
    let pass = b"correct-primary-passphrase";
    let duress = b"duress-emergency-wipe-pass";
    let wrong = b"wrong-passphrase-guess-00";

    let mut hdr_backup = [0u8; BLOCK];
    let tmp_dir = env::temp_dir();
    let disk_path = tmp_dir.join(format!("kashfs_duress_bench_{}.img", std::process::id()));
    let base_dev = FileBlockDev::create(&disk_path, 96);
    {
        let mut fs = Fs::format_with_duress(base_dev.share(), OsRng, pass, Some(duress), kdf, false, Options::new(), true).expect("format");
        fs.commit().expect("commit");
        drop(fs);
        let mut f = base_dev.file.borrow_mut();
        f.seek(SeekFrom::Start(0)).unwrap();
        f.read_exact(&mut hdr_backup).expect("read hdr");
    }

    // Calibrate 16 warmup runs of wrong-passphrase mount + flush to set fixed deadline floor.
    let mut cal_samples = Vec::with_capacity(16);
    for _ in 0..16 {
        let s = clock();
        let res = Fs::mount_with_deadline(
            base_dev.share(),
            OsRng,
            wrong,
            kdf,
            Options::new(),
            true,
            &clock,
            0,
        );
        assert!(matches!(res, Err(Error::Auth)));
        cal_samples.push(clock().saturating_sub(s));
    }
    cal_samples.sort_unstable();
    let deadline_ns = ((cal_samples[cal_samples.len() - 1] * 5) / 2).max(25_000_000);

    let mut wrong_ns = Vec::with_capacity(runs);
    let mut duress_ns = Vec::with_capacity(runs);

    for i in 0..runs {
        // Run wrong-passphrase unlock attempt on intact volume.
        let ws = clock();
        let wres = Fs::mount_with_deadline(
            base_dev.share(),
            OsRng,
            wrong,
            kdf,
            Options::new(),
            true,
            &clock,
            deadline_ns,
        );
        let w_elapsed = clock().saturating_sub(ws);
        assert!(matches!(wres, Err(Error::Auth)));
        wrong_ns.push(w_elapsed);

        // Run duress-passphrase unlock attempt (destroys header block 0 + flush).
        let ds = clock();
        let dres = Fs::mount_with_deadline(
            base_dev.share(),
            OsRng,
            duress,
            kdf,
            Options::new(),
            true,
            &clock,
            deadline_ns,
        );
        let d_elapsed = clock().saturating_sub(ds);
        assert!(matches!(dres, Err(Error::Auth)));
        duress_ns.push(d_elapsed);

        // Restore valid block 0 header cleanly for next iteration.
        {
            let mut f = base_dev.file.borrow_mut();
            f.seek(SeekFrom::Start(0)).unwrap();
            f.write_all(&hdr_backup).unwrap();
            f.sync_data().unwrap();
        }

        if (i + 1) % 250 == 0 {
            eprintln!("completed {}/{} pairs...", i + 1, runs);
        }
    }

    drop(base_dev);
    let _ = std::fs::remove_file(&disk_path);

    let mut csv = File::create(&out_csv).expect("create csv");
    writeln!(csv, "run,mode,elapsed_ns").unwrap();
    for (idx, (&w, &d)) in wrong_ns.iter().zip(duress_ns.iter()).enumerate() {
        writeln!(csv, "{idx},wrong,{w}").unwrap();
        writeln!(csv, "{idx},duress,{d}").unwrap();
    }

    let (w_mean, w_p95) = stats(&wrong_ns);
    let (d_mean, d_p95) = stats(&duress_ns);
    let mean_diff_pct = (d_mean - w_mean).abs() * 100.0 / w_mean.max(1.0);
    let p95_diff_pct = ((d_p95 as f64) - (w_p95 as f64)).abs() * 100.0 / (w_p95 as f64).max(1.0);

    let ts = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    println!(
        "DURESS_TIMING_BENCH runs={} deadline_ns={} wrong_mean_ns={:.1} duress_mean_ns={:.1} mean_diff_pct={:.4} wrong_p95_ns={} duress_p95_ns={} p95_diff_pct={:.4} ts={}",
        runs, deadline_ns, w_mean, d_mean, mean_diff_pct, w_p95, d_p95, p95_diff_pct, ts
    );
}
