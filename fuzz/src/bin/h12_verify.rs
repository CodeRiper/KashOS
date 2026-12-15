use kashfs::blockdev::MemDev;
use kashfs::crypto::{KdfParams, OsRng};
use kashfs::fs::Fs;
use kashfs::store::Options;
use std::env;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};

const DEFAULT_PART2_START_LBA: u64 = 262_144;

fn find_gpt_part2_lba_bytes(f: &mut File, total_bytes: u64) -> (u64, usize) {
    // Primary GPT header is at LBA 1 (byte 512); partition entries start at LBA 2 (byte 1024).
    // Entry 1 (Partition 2, 128 bytes each) starts at offset 1024 + 128 = 1152.
    let mut entry = [0u8; 128];
    if f.seek(SeekFrom::Start(1024 + 128)).is_ok() && f.read_exact(&mut entry).is_ok() {
        let first_lba = u64::from_le_bytes(entry[32..40].try_into().unwrap());
        let last_lba = u64::from_le_bytes(entry[40..48].try_into().unwrap());
        if first_lba >= 2048 && last_lba > first_lba && (last_lba + 1) * 512 <= total_bytes {
            let blks_4k = ((last_lba - first_lba + 1) / 8) as usize;
            return (first_lba * 512, blks_4k * 4096);
        }
    }
    let off = DEFAULT_PART2_START_LBA * 512;
    let blks_4k = ((total_bytes.saturating_sub(off + 34 * 512)) / 4096) as usize;
    (off, blks_4k * 4096)
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 3 {
        eprintln!("usage: h12_verify <raw_disk_img> <passphrase> [--corrupt-pos-ctrl]");
        std::process::exit(2);
    }
    let path = &args[1];
    let pass = args[2].as_bytes();
    let corrupt_pos = args.iter().any(|a| a == "--corrupt-pos-ctrl");

    let mut f = File::open(path).expect("open disk");
    let total_bytes = f.metadata().expect("meta").len();
    let (part2_off, part2_bytes) = find_gpt_part2_lba_bytes(&mut f, total_bytes);
    if part2_bytes < 64 * 4096 || part2_off + (part2_bytes as u64) > total_bytes {
        eprintln!("invalid partition 2 geometry off={} bytes={} total={}", part2_off, part2_bytes, total_bytes);
        std::process::exit(1);
    }
    f.seek(SeekFrom::Start(part2_off)).expect("seek");
    let mut raw = vec![0u8; part2_bytes];
    f.read_exact(&mut raw).expect("read part2");
    if corrupt_pos {
        // Deliberately wipe header block 0 + root records to prove verifier fails on broken disk.
        for b in raw[..3 * 4096].iter_mut() {
            *b ^= 0xA5;
        }
    }

    let dev = MemDev::from_raw(raw);
    let floor = KdfParams {
        mem_kib: KdfParams::POLICY_FLOOR_MEM_KIB,
        iters: KdfParams::POLICY_FLOOR_ITERS,
        lanes: 1,
    };
    let mut fs = match Fs::mount(dev, OsRng, pass, floor, Options::new(), true) {
        Ok(fs) => fs,
        Err(e) => {
            eprintln!("H12_VERIFY_FAIL: mount returned {:?}", e);
            std::process::exit(1);
        }
    };
    match fs.verify() {
        Ok(v) => {
            println!("H12_VERIFY_OK gen={} files={} chunks={}", fs.generation(), v.files, v.chunks);
        }
        Err(e) => {
            eprintln!("H12_VERIFY_FAIL: verify returned {:?}", e);
            std::process::exit(1);
        }
    }
}
