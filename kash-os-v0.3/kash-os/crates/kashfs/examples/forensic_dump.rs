use kashfs::blockdev::{BlockDev, MemDev};
use kashfs::crypto::{KdfParams, OsRng, Rng};
use kashfs::fs::Fs;
use kashfs::store::Options;
use kashfs::BLOCK;

fn main() {
    let out = std::env::args().nth(1).expect("output path");
    let kdf = KdfParams { mem_kib: 8192, iters: 1, lanes: 1 };
    let mut mem = MemDev::new(256);
    let mut rng = OsRng;
    let mut noise = [0u8; BLOCK];
    for i in 0..mem.num_blocks() {
        rng.fill(&mut noise).unwrap();
        mem.write_block(i, &noise).unwrap();
    }
    let mut fs = Fs::format(mem, OsRng, b"forensic-test-pass", kdf, false, Options::new().padding_chunks(2), true).unwrap();
    fs.write_file("/secret_note.txt", b"CANARY-9f3a21c7-kashos-secret-note").unwrap();
    fs.write_file("/doc.pdf", b"%PDF-1.7\n% KashOS forensic canary PDF\n").unwrap();
    fs.write_file("/pic.png", b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR").unwrap();
    fs.write_file("/temp.txt", b"CANARY-deadbeef-deleted-file-body").unwrap();
    fs.commit().unwrap();
    fs.remove("/temp.txt").unwrap();
    fs.commit().unwrap();
    let mut dev = fs.into_device().unwrap();
    let mut raw = Vec::with_capacity(256 * BLOCK);
    let mut blk = [0u8; BLOCK];
    for i in 0..dev.num_blocks() {
        dev.read_block(i, &mut blk).unwrap();
        raw.extend_from_slice(&blk);
    }
    std::fs::write(&out, &raw).unwrap();
}
