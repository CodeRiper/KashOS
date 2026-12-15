use kash_fuzz::targets::kash_app_abi::test_one_input;
use kash_fuzz::{load_corpus, run_fuzzer, run_fuzzer_timed};
use std::env;

fn main() {
    let args: Vec<String> = env::args().collect();
    let inject_bug = args.iter().any(|a| a == "--inject-bug");
    let seconds = args
        .windows(2)
        .find(|w| w[0] == "--seconds")
        .and_then(|w| w[1].parse::<u64>().ok());

    let seeds = load_corpus("fuzz/corpus/kash_app_abi");
    let stats = if let Some(secs) = seconds {
        println!("[fuzz_kash_app_abi] Loaded {} seeds. Timed run {}s...", seeds.len(), secs);
        run_fuzzer_timed("kash_app_abi", &seeds, secs, 4096, |d| {
            if inject_bug && !d.is_empty() {
                panic!("positive-control injected crash in fuzz_kash_app_abi");
            }
            test_one_input(d)
        })
    } else {
        let iters = args.get(1).and_then(|s| s.parse::<u64>().ok()).unwrap_or(200_000);
        run_fuzzer("kash_app_abi", &seeds, iters, 4096, |d| {
            if inject_bug && !d.is_empty() {
                panic!("positive-control injected crash in fuzz_kash_app_abi");
            }
            test_one_input(d)
        })
    };
    assert_eq!(stats.panics, 0, "Fuzzer encountered fatal panics!");
    println!("[fuzz_kash_app_abi] Summary:\n{}", stats.to_json());
}
