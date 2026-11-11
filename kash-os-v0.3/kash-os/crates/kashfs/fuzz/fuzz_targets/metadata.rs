#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // The metadata parser must never panic, whatever bytes it is given.
    let _ = kashfs::fs::fuzz_decode_metadata(data);
});
