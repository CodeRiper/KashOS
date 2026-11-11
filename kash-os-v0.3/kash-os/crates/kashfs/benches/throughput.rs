//! Host-side throughput check:  cargo bench --bench throughput
//!
//! Writes and reads a 32 MiB file through KashFS on a RAM disk, so the numbers show the CPU cost of
//! the crypto and the benefit of extra threads. Run it on the Pi under Linux to see what one core
//! and four cores can do. The real limit on a Pi Zero 2 W is the SD card (roughly 20 to 40 MB/s),
//! so compare these numbers with that.

use kashfs::blockdev::MemDev;
use kashfs::crypto::{KdfParams, OsRng};
use kashfs::fs::Fs;
use kashfs::parallel::Threads;
use kashfs::store::Options;
use std::sync::Arc;
use std::time::Instant;

fn run(label: &str, opts: Options) {
    const MIB: usize = 32;
    let data = vec![0x5Au8; MIB * 1024 * 1024];
    let blocks = (MIB * 1024 * 1024 / 4096 * 11 / 10 + 512) as u64; // 10% headroom + key table
    let mut fs = Fs::format(
        MemDev::new(blocks),
        OsRng,
        b"bench",
        KdfParams::TEST,
        false,
        opts,
        false,
    )
    .unwrap();

    let t = Instant::now();
    fs.write_file("/big", &data).unwrap();
    let w = t.elapsed().as_secs_f64();

    let t = Instant::now();
    let back = fs.read_file("/big").unwrap();
    let r = t.elapsed().as_secs_f64();
    assert_eq!(back.len(), data.len());

    let mb = MIB as f64 * 1.048576;
    println!("{:<34} write {:>7.1} MB/s   read {:>7.1} MB/s", label, mb / w, mb / r);
}

fn main() {
    run("serial, XChaCha20-Poly1305", Options::new());
    for n in [2usize, 4] {
        run(
            &format!("{} threads, XChaCha20-Poly1305", n),
            Options::new().pool(Arc::new(Threads(n))),
        );
    }
    run("serial, double encryption", Options::new().cascade(true));
    run(
        "4 threads, double encryption",
        Options::new().cascade(true).pool(Arc::new(Threads(4))),
    );
}
