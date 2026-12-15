use kash_fuzz::targets::kashfs_header::test_one_input;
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

    let seeds = load_corpus("fuzz/corpus/kashfs_header");
    let stats = if let Some(secs) = seconds {
        println!("[fuzz_kashfs_header] Loaded {} seeds. Timed run {}s...", seeds.len(), secs);
        run_fuzzer_timed("kashfs_header", &seeds, secs, BLOCK, |d| {
            if inject_bug && d.len() > 2 {
                panic!("positive-control injected crash in fuzz_kashfs_header");
            }
            test_one_input(d)
        })
    } else {
        let iters = args.get(1).and_then(|s| s.parse::<u64>().ok()).unwrap_or(250_000);
        run_fuzzer("kashfs_header", &seeds, iters, BLOCK, |d| {
            if inject_bug && d.len() > 2 {
                panic!("positive-control injected crash in fuzz_kashfs_header");
            }
            test_one_input(d)
        })
    };
    assert_eq!(stats.panics, 0, "Fuzzer encountered fatal panics!");
    println!("[fuzz_kashfs_header] Summary:\n{}", stats.to_json());
}
