use kash_fuzz::targets::media_decoders::test_one_input;
use kash_fuzz::{load_corpus, run_fuzzer, run_fuzzer_timed};
use std::env;

fn main() {
    let args: Vec<String> = env::args().collect();
    let inject_bug = args.iter().any(|a| a == "--inject-bug");
    let seconds = args
        .windows(2)
        .find(|w| w[0] == "--seconds")
        .and_then(|w| w[1].parse::<u64>().ok());

    let seeds = load_corpus("fuzz/corpus/media_decoders");
    let stats = if let Some(secs) = seconds {
        println!("[fuzz_media_decoders] Loaded {} seeds. Timed run {}s...", seeds.len(), secs);
        run_fuzzer_timed("media_decoders", &seeds, secs, 4096, |d| {
            if inject_bug && !d.is_empty() {
                panic!("positive-control injected crash in fuzz_media_decoders");
            }
            test_one_input(d)
        })
    } else {
        let iters = args.get(1).and_then(|s| s.parse::<u64>().ok()).unwrap_or(200_000);
        run_fuzzer("media_decoders", &seeds, iters, 4096, |d| {
            if inject_bug && !d.is_empty() {
                panic!("positive-control injected crash in fuzz_media_decoders");
            }
            test_one_input(d)
        })
    };
    assert_eq!(stats.panics, 0, "Fuzzer encountered fatal panics!");
    println!("[fuzz_media_decoders] Summary:\n{}", stats.to_json());
}
