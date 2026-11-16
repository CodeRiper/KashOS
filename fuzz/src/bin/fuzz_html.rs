use kash_fuzz::targets::html::test_one_input;
use kash_fuzz::{load_corpus, run_fuzzer};
use std::env;

fn main() {
    let args: Vec<String> = env::args().collect();
    let iters = args
        .get(1)
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(250_000);

    let seeds = load_corpus("fuzz/corpus/html");
    println!("[fuzz_html] Loaded {} seed files. Starting {} iterations...", seeds.len(), iters);

    let stats = run_fuzzer("html", &seeds, iters, 1024, test_one_input);
    assert_eq!(stats.panics, 0, "Fuzzer encountered fatal panics!");
    println!("[fuzz_html] Summary:\n{}", stats.to_json());
}
