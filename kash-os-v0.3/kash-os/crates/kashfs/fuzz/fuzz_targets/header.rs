#![no_main]
use kashfs::{crypto::KdfParams, header, BLOCK};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() < BLOCK {
        return;
    }
    let mut blk = [0u8; BLOCK];
    blk.copy_from_slice(&data[..BLOCK]);
    // Any 4 KiB of bytes is a possible header: unlocking must fail cleanly, never panic.
    let _ = header::unlock(&blk, b"fuzz", &KdfParams::TEST);
});
