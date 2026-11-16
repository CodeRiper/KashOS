//! High-throughput orchestrator running all 5 KashOS fuzz targets.
//!
//! Validates resilience against hostile, randomized, and boundary-value inputs across:
//! - kash_abi: wire format decoding, canonical encoding round-trips
//! - kashfs_header: volume header parser, slot unwrap, duress wipe
//! - kash_wg: Noise_IKpsk2 handshake & transport packet decoders
//! - elf: ELF64 program header bounds, W^X enforcement, Multiboot tags
//! - html: HTML/entity parser, image decoders (PNG, JPEG, BMP, GIF)

use kash_fuzz::targets::{elf, html, kash_abi, kash_wg, kashfs_header};
use kash_fuzz::{load_corpus, run_fuzzer, FuzzStats};
use kashfs::BLOCK;
use std::env;
use std::fs;
use std::path::Path;

fn main() {
    let args: Vec<String> = env::args().collect();
    let iters_per_target = args
        .get(1)
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(250_000);

    println!("================================================================================");
    println!("  KASHOS PHASE P11 ASSURANCE FUZZING HARNESS");
    println!("  Targets: kash_abi, kashfs_header, kash_wg, elf, html");
    println!("  Iterations per target: {}", iters_per_target);
    println!("================================================================================\n");

    let out_dir = Path::new("evidence/p11");
    if !out_dir.exists() {
        let _ = fs::create_dir_all(out_dir);
    }

    let mut all_stats: Vec<FuzzStats> = Vec::new();

    // 1. kash_abi
    {
        println!(">>> Running target 1/5: kash_abi (IPC wire format)");
        let seeds = load_corpus("fuzz/corpus/kash_abi");
        let stats = run_fuzzer("kash_abi", &seeds, iters_per_target, 64, kash_abi::test_one_input);
        assert_eq!(stats.panics, 0, "kash_abi encountered panic!");
        let log_path = out_dir.join("fuzz_kash_abi.log");
        let _ = fs::write(&log_path, stats.to_json());
        all_stats.push(stats);
        println!();
    }

    // 2. kashfs_header
    {
        println!(">>> Running target 2/5: kashfs_header (Volume header & slot unwrap)");
        let seeds = load_corpus("fuzz/corpus/kashfs_header");
        let stats = run_fuzzer("kashfs_header", &seeds, iters_per_target, BLOCK, kashfs_header::test_one_input);
        assert_eq!(stats.panics, 0, "kashfs_header encountered panic!");
        let log_path = out_dir.join("fuzz_kashfs_header.log");
        let _ = fs::write(&log_path, stats.to_json());
        all_stats.push(stats);
        println!();
    }

    // 3. kash_wg
    {
        println!(">>> Running target 3/5: kash_wg (WireGuard Noise_IKpsk2 parsers)");
        let seeds = load_corpus("fuzz/corpus/kash_wg");
        let stats = run_fuzzer("kash_wg", &seeds, iters_per_target, 256, kash_wg::test_one_input);
        assert_eq!(stats.panics, 0, "kash_wg encountered panic!");
        let log_path = out_dir.join("fuzz_kash_wg.log");
        let _ = fs::write(&log_path, stats.to_json());
        all_stats.push(stats);
        println!();
    }

    // 4. elf
    {
        println!(">>> Running target 4/5: elf (ELF64 & Multiboot tag parser)");
        let seeds = load_corpus("fuzz/corpus/elf");
        let stats = run_fuzzer("elf", &seeds, iters_per_target, 512, elf::test_one_input);
        assert_eq!(stats.panics, 0, "elf encountered panic!");
        let log_path = out_dir.join("fuzz_elf.log");
        let _ = fs::write(&log_path, stats.to_json());
        all_stats.push(stats);
        println!();
    }

    // 5. html
    {
        println!(">>> Running target 5/5: html (HTML parser & media image decoders)");
        let seeds = load_corpus("fuzz/corpus/html");
        let stats = run_fuzzer("html", &seeds, iters_per_target, 1024, html::test_one_input);
        assert_eq!(stats.panics, 0, "html encountered panic!");
        let log_path = out_dir.join("fuzz_html.log");
        let _ = fs::write(&log_path, stats.to_json());
        all_stats.push(stats);
        println!();
    }

    // Generate comprehensive summary JSON
    let mut json_out = String::from("[\n");
    for (i, s) in all_stats.iter().enumerate() {
        json_out.push_str(&format!("  {}", s.to_json()));
        if i + 1 < all_stats.len() {
            json_out.push_str(",\n");
        } else {
            json_out.push('\n');
        }
    }
    json_out.push_str("]\n");

    let summary_path = out_dir.join("fuzz_summary.json");
    let _ = fs::write(&summary_path, &json_out);
    println!(">>> All 5 fuzz targets completed with 0 panics!");
    println!(">>> Summary written to {}", summary_path.display());
}
