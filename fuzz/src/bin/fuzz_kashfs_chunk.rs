use kash_fuzz::targets::kashfs_chunk::test_one_input;
use kash_fuzz::{load_corpus, run_fuzzer, run_fuzzer_timed};
use kashfs::BLOCK;
use std::env;

fn main() {
    let args: Vec<String> = env::args().collect();
    let inject_bug = args.iter().any(|a| a == "--inject-bug");
    let seconds = args
        .windows(2)
        .find(|w| w[0] == "--seconds")
        .and_then(|w| w[1].parse::<u64>().ok());

    let seeds = load_corpus("fuzz/corpus/kashfs_chunk");
    let stats = if let Some(secs) = seconds {
        println!("[fuzz_kashfs_chunk] Loaded {} seeds. Timed run {}s...", seeds.len(), secs);
        run_fuzzer_timed("kashfs_chunk", &seeds, secs, BLOCK, |d| {
            if inject_bug && !d.is_empty() {
                panic!("positive-control injected crash in fuzz_kashfs_chunk");
            }
            test_one_input(d)
        })
    } else {
        let iters = args.get(1).and_then(|s| s.parse::<u64>().ok()).unwrap_or(250_000);
        run_fuzzer("kashfs_chunk", &seeds, iters, BLOCK, test_one_input)
    };
    assert_eq!(stats.panics, 0, "Fuzzer encountered fatal panics!");
    println!("[fuzz_kashfs_chunk] Summary:\n{}", stats.to_json());
}
