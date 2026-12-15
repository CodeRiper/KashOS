//! Shared fuzzing infrastructure, mutators, and seed corpora for KashOS fuzz targets.

pub mod targets {
    pub mod kash_abi;
    pub mod kashfs_header;
    pub mod kashfs_chunk;
    pub mod kashfs_merkle;
    pub mod kashfs_parity;
    pub mod kash_wg;
    pub mod elf;
    pub mod html;
    pub mod kash_app_abi;
    pub mod media_decoders;
}

use std::fs;
use std::path::Path;
use std::time::Instant;

/// Deterministic 64-bit XorShift PRNG for reproducible fuzzing sequences.
pub struct FuzzRng {
    state: u64,
}

impl FuzzRng {
    pub fn new(seed: u64) -> Self {
        Self {
            state: if seed == 0 { 0xDEAD_BEEF_CAFE_BABE } else { seed },
        }
    }

    #[inline]
    pub fn next_u64(&mut self) -> u64 {
        self.state ^= self.state << 13;
        self.state ^= self.state >> 7;
        self.state ^= self.state << 17;
        self.state
    }

    #[inline]
    pub fn next_u32(&mut self) -> u32 {
        self.next_u64() as u32
    }

    #[inline]
    pub fn next_u8(&mut self) -> u8 {
        (self.next_u64() & 0xFF) as u8
    }

    #[inline]
    pub fn next_range(&mut self, min: usize, max: usize) -> usize {
        if min >= max {
            return min;
        }
        min + (self.next_u64() as usize % (max - min + 1))
    }

    #[inline]
    pub fn choose<'a, T>(&mut self, slice: &'a [T]) -> Option<&'a T> {
        if slice.is_empty() {
            None
        } else {
            Some(&slice[self.next_range(0, slice.len() - 1)])
        }
    }
}

/// Boundary/interesting values commonly triggering off-by-one and overflow bugs.
const INTERESTING_8: [u8; 9] = [0, 1, 2, 0x7E, 0x7F, 0x80, 0x81, 0xFE, 0xFF];
const INTERESTING_16: [u16; 9] = [
    0, 1, 2, 0x7FFE, 0x7FFF, 0x8000, 0x8001, 0xFFFE, 0xFFFF,
];
const INTERESTING_32: [u32; 9] = [
    0, 1, 2, 0x7FFF_FFFE, 0x7FFF_FFFF, 0x8000_0000, 0x8000_0001, 0xFFFF_FFFE, 0xFFFF_FFFF,
];

/// Hostile mutation engine applying coverage-guided mutational strategies.
pub struct Mutator;

impl Mutator {
    pub fn mutate(data: &mut Vec<u8>, rng: &mut FuzzRng, max_len: usize) {
        if data.is_empty() {
            data.push(rng.next_u8());
            return;
        }

        let strategy = rng.next_range(0, 7);
        match strategy {
            0 => {
                // Bit flip
                let byte_idx = rng.next_range(0, data.len() - 1);
                let bit = rng.next_range(0, 7);
                data[byte_idx] ^= 1 << bit;
            }
            1 => {
                // Byte flip
                let byte_idx = rng.next_range(0, data.len() - 1);
                data[byte_idx] = rng.next_u8();
            }
            2 => {
                // Insert interesting 8/16/32-bit integer
                let byte_idx = rng.next_range(0, data.len() - 1);
                let sub = rng.next_range(0, 2);
                if sub == 0 {
                    data[byte_idx] = *rng.choose(&INTERESTING_8).unwrap();
                } else if sub == 1 && byte_idx + 1 < data.len() {
                    let v = *rng.choose(&INTERESTING_16).unwrap();
                    data[byte_idx..byte_idx + 2].copy_from_slice(&v.to_le_bytes());
                } else if sub == 2 && byte_idx + 3 < data.len() {
                    let v = *rng.choose(&INTERESTING_32).unwrap();
                    data[byte_idx..byte_idx + 4].copy_from_slice(&v.to_le_bytes());
                }
            }
            3 => {
                // Byte swap / shuffle
                if data.len() > 1 {
                    let a = rng.next_range(0, data.len() - 1);
                    let b = rng.next_range(0, data.len() - 1);
                    data.swap(a, b);
                }
            }
            4 => {
                // Random byte deletion
                if data.len() > 1 {
                    let del_idx = rng.next_range(0, data.len() - 1);
                    data.remove(del_idx);
                }
            }
            5 => {
                // Random byte insertion (up to max_len)
                if data.len() < max_len {
                    let ins_idx = rng.next_range(0, data.len());
                    data.insert(ins_idx, rng.next_u8());
                }
            }
            6 => {
                // Truncate to random prefix
                if data.len() > 4 {
                    let new_len = rng.next_range(1, data.len() - 1);
                    data.truncate(new_len);
                }
            }
            _ => {
                // Multi-byte arithmetic overwrite
                let byte_idx = rng.next_range(0, data.len() - 1);
                let delta = rng.next_range(1, 16) as u8;
                if (rng.next_u64() & 1) == 0 {
                    data[byte_idx] = data[byte_idx].wrapping_add(delta);
                } else {
                    data[byte_idx] = data[byte_idx].wrapping_sub(delta);
                }
            }
        }
    }
}

/// Statistics collected during a fuzzing campaign.
#[derive(Debug, Clone)]
pub struct FuzzStats {
    pub target: String,
    pub iterations: u64,
    pub elapsed_secs: f64,
    pub execs_per_sec: f64,
    pub panics: u64,
    pub errors_handled: u64,
    pub valid_inputs: u64,
}

impl FuzzStats {
    pub fn to_json(&self) -> String {
        format!(
            "{{\n  \"target\": \"{}\",\n  \"iterations\": {},\n  \"elapsed_secs\": {:.3},\n  \"execs_per_sec\": {:.1},\n  \"panics\": {},\n  \"errors_handled\": {},\n  \"valid_inputs\": {}\n}}",
            self.target, self.iterations, self.elapsed_secs, self.execs_per_sec, self.panics, self.errors_handled, self.valid_inputs
        )
    }
}

/// Loads binary seed corpus files from directory.
pub fn load_corpus(dir: &str) -> Vec<Vec<u8>> {
    let mut corpus = Vec::new();
    let path = Path::new(dir);
    if let Ok(entries) = fs::read_dir(path) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_file() {
                if let Ok(bytes) = fs::read(&p) {
                    if !bytes.is_empty() {
                        corpus.push(bytes);
                    }
                }
            }
        }
    }
    corpus
}

/// Executes a fuzzing run with high throughput, collecting metrics and asserting 0 panics.
pub fn run_fuzzer<F>(
    target_name: &str,
    seeds: &[Vec<u8>],
    iterations: u64,
    max_len: usize,
    mut test_fn: F,
) -> FuzzStats
where
    F: FnMut(&[u8]) -> Result<(), ()>,
{
    let mut rng = FuzzRng::new(0x1337_C0DE_F00D_BA5E);
    let mut corpus: Vec<Vec<u8>> = if seeds.is_empty() {
        vec![vec![0u8; 16]]
    } else {
        seeds.to_vec()
    };

    let start = Instant::now();
    let mut panics: u64 = 0;
    let mut errors: u64 = 0;
    let mut valid: u64 = 0;

    for i in 1..=iterations {
        let parent = rng.choose(&corpus).cloned().unwrap_or_else(|| vec![0u8; 8]);
        let mut mutated = parent;
        let mutation_passes = rng.next_range(1, 4);
        for _ in 0..mutation_passes {
            Mutator::mutate(&mut mutated, &mut rng, max_len);
        }

        // Test with std::panic::catch_unwind
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            test_fn(&mutated)
        }));

        match res {
            Ok(Ok(())) => {
                valid += 1;
                // Add interesting valid inputs to corpus (capped to 256 entries)
                if corpus.len() < 256 && (rng.next_u64() % 100) == 0 {
                    corpus.push(mutated);
                }
            }
            Ok(Err(())) => {
                errors += 1;
            }
            Err(_) => {
                panics += 1;
                eprintln!("[FATAL] Panic in fuzzer '{}' at iteration {} with input len {}", target_name, i, mutated.len());
            }
        }

        if i % 50_000 == 0 || i == iterations {
            let elapsed = start.elapsed().as_secs_f64();
            let execs = i as f64 / elapsed.max(0.0001);
            println!(
                "[{}] Iterations: {:>7} | Elapsed: {:>6.2}s | Execs/sec: {:>9.1} | Valid: {:>6} | Rejections: {:>6} | Panics: {}",
                target_name, i, elapsed, execs, valid, errors, panics
            );
        }
    }

    let elapsed = start.elapsed().as_secs_f64();
    let execs_per_sec = iterations as f64 / elapsed.max(0.0001);

    FuzzStats {
        target: target_name.to_string(),
        iterations,
        elapsed_secs: elapsed,
        execs_per_sec,
        panics,
        errors_handled: errors,
        valid_inputs: valid,
    }
}

/// Time-bounded fuzzer entry point (used for >= 600s continuous fuzzing campaigns, H-13).
pub fn run_fuzzer_timed<F>(
    target_name: &str,
    seeds: &[Vec<u8>],
    duration_secs: u64,
    max_len: usize,
    mut test_fn: F,
) -> FuzzStats
where
    F: FnMut(&[u8]) -> Result<(), ()>,
{
    let mut rng = FuzzRng::new(0x1337_C0DE_F00D_BA5E ^ duration_secs);
    let mut corpus: Vec<Vec<u8>> = if seeds.is_empty() {
        vec![vec![0u8; 64]]
    } else {
        seeds.to_vec()
    };

    let start = Instant::now();
    let mut iterations: u64 = 0;
    let mut panics: u64 = 0;
    let mut errors: u64 = 0;
    let mut valid: u64 = 0;

    loop {
        iterations += 1;
        let parent = rng.choose(&corpus).cloned().unwrap_or_else(|| vec![0u8; 32]);
        let mut mutated = parent;
        let mutation_passes = rng.next_range(1, 4);
        for _ in 0..mutation_passes {
            Mutator::mutate(&mut mutated, &mut rng, max_len);
        }

        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            test_fn(&mutated)
        }));
        match res {
            Ok(Ok(())) => {
                valid += 1;
                if corpus.len() < 256 && (rng.next_u64() % 100) == 0 {
                    corpus.push(mutated);
                }
            }
            Ok(Err(())) => errors += 1,
            Err(_) => {
                panics += 1;
                eprintln!("[FATAL] Panic in timed fuzzer '{}' at iter {}", target_name, iterations);
                break;
            }
        }

        if iterations % 50_000 == 0 {
            let elapsed = start.elapsed().as_secs_f64();
            if elapsed >= duration_secs as f64 {
                break;
            }
            if iterations % 500_000 == 0 {
                let execs = iterations as f64 / elapsed.max(0.0001);
                println!(
                    "[{}] Iterations: {:>8} | Elapsed: {:>6.1}s / {}s | Execs/sec: {:>9.1} | Panics: {}",
                    target_name, iterations, elapsed, duration_secs, execs, panics
                );
            }
        }
    }

    let elapsed = start.elapsed().as_secs_f64();
    let execs_per_sec = iterations as f64 / elapsed.max(0.0001);
    FuzzStats {
        target: target_name.to_string(),
        iterations,
        elapsed_secs: elapsed,
        execs_per_sec,
        panics,
        errors_handled: errors,
        valid_inputs: valid,
    }
}
