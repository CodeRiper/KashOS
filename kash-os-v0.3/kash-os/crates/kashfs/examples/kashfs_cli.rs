//! Host CLI wrapper exposing KashFS Round 14 `export`, `import`, `epoch`, and `snapshots` operations.
use kashfs::backup::{export_bundle, import_bundle};
use kashfs::blockdev::{BlockDev, MemDev};
use kashfs::crypto::{KdfParams, OsRng};
use kashfs::fs::Fs;
use kashfs::snapshot::SnapshotPolicy;
use kashfs::store::Options;
use kashfs::BLOCK;

fn read_dev(path: &str) -> MemDev {
    let raw = std::fs::read(path).expect("read disk image");
    assert!(raw.len() % BLOCK == 0, "image size must be multiple of 4096");
    let mut dev = MemDev::new((raw.len() / BLOCK) as u64);
    let mut blk = [0u8; BLOCK];
    for (i, ch) in raw.chunks_exact(BLOCK).enumerate() {
        blk.copy_from_slice(ch);
        dev.write_block(i as u64, &blk).unwrap();
    }
    dev
}

fn write_dev(path: &str, dev: &mut MemDev) {
    let mut out = Vec::with_capacity((dev.num_blocks() as usize) * BLOCK);
    let mut blk = [0u8; BLOCK];
    for i in 0..dev.num_blocks() {
        dev.read_block(i, &mut blk).unwrap();
        out.extend_from_slice(&blk);
    }
    std::fs::write(path, out).expect("write disk image");
}

fn key_from_pass(pass: &str) -> [u8; 32] {
    blake3::derive_key("kashfs/v1/export-bundle-key", pass.as_bytes())
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(|s| s.as_str()).unwrap_or("");
    match cmd {
        "export" => {
            let (src, dst, pass) = (&args[2], &args[3], &args[4]);
            let mut dev = read_dev(src);
            let bundle = export_bundle(&mut dev, &key_from_pass(pass)).expect("export_bundle");
            std::fs::write(dst, &bundle).expect("write bundle");
            println!("exported={} bytes", bundle.len());
        }
        "import" => {
            let (src, dst, pass) = (&args[2], &args[3], &args[4]);
            let bundle = std::fs::read(src).expect("read bundle");
            let count = (bundle.len().saturating_sub(80)) / BLOCK;
            let mut dev = MemDev::new(count as u64);
            match import_bundle(&bundle, &key_from_pass(pass), &mut dev) {
                Ok((n, root)) => {
                    write_dev(dst, &mut dev);
                    println!("imported={} blocks root={:02x}{:02x}{:02x}{:02x}", n, root[0], root[1], root[2], root[3]);
                }
                Err(e) => {
                    eprintln!("import refused: {:?}", e);
                    std::process::exit(1);
                }
            }
        }
        "epoch" => {
            let (img, pass) = (&args[2], &args[3]);
            let dev = read_dev(img);
            let kdf = KdfParams { mem_kib: 8192, iters: 1, lanes: 1 };
            let fs = Fs::mount(dev, OsRng, pass.as_bytes(), kdf, Options::new().padding_chunks(0), true).expect("mount");
            let w = fs.epoch_words();
            println!("epoch={}-{}-{}-{} gen={}", w[0], w[1], w[2], w[3], fs.generation());
        }
        "snapshots" => {
            let pol = SnapshotPolicy::default();
            println!("snapshots_retention={} default_off={}", pol.retention, pol.retention == 0);
        }
        _ => {
            eprintln!("Usage: kashfs_cli <export|import|epoch|snapshots> ...");
            std::process::exit(2);
        }
    }
}
