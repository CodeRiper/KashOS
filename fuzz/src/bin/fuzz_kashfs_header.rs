use kash_fuzz::targets::kashfs_header::test_one_input;
use kash_fuzz::{load_corpus, run_fuzzer};
use kashfs::BLOCK;
use std::env;

fn main() {
    let args: Vec<String> = env::args().collect();
    let iters = args
        .get(1)
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(250_000);

    let seeds = load_corpus("fuzz/corpus/kashfs_header");
    println!("[fuzz_kashfs_header] Loaded {} seed files. Starting {} iterations...", seeds.len(), iters);

    let stats = run_fuzzer("kashfs_header", &seeds, iters, BLOCK, test_one_input);
    assert_eq!(stats.panics, 0, "Fuzzer encountered fatal panics!");
    println!("[fuzz_kashfs_header] Summary:\n{}", stats.to_json());
}
