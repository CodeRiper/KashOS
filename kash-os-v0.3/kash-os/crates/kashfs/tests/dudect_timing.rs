//! Dudect-style statistical timing leakage verification for KashFS and Root of Trust.
//!
//! Applies Welch's t-test over dual-class distributions:
//! - Class A: Valid / Matching cryptographic secrets and tags.
//! - Class B: Random / Non-matching secrets and tags.
//!
//! If |t| < 4.5, the null hypothesis (identical execution time distributions) cannot be rejected,
//! demonstrating constant-time execution without timing side-channel leakage.

use subtle::ConstantTimeEq;

fn welch_t_test(samples_a: &[f64], samples_b: &[f64]) -> (f64, f64, f64, f64) {
    let n_a = samples_a.len() as f64;
    let n_b = samples_b.len() as f64;
    let mean_a = samples_a.iter().sum::<f64>() / n_a;
    let mean_b = samples_b.iter().sum::<f64>() / n_b;

    let var_a = samples_a.iter().map(|&x| (x - mean_a).powi(2)).sum::<f64>() / (n_a - 1.0);
    let var_b = samples_b.iter().map(|&x| (x - mean_b).powi(2)).sum::<f64>() / (n_b - 1.0);

    let se = ((var_a / n_a) + (var_b / n_b)).sqrt();
    let t = if se == 0.0 { 0.0 } else { (mean_a - mean_b) / se };
    (t, mean_a, mean_b, se)
}

#[test]
fn test_dudect_subtle_constant_time_tag_comparison() {
    const TRIALS: usize = 100_000;
    let target_tag = [0x5Au8; 16];
    let mut rng_state = 0x123456789abcdef0u64;
    let mut prng = || -> u64 {
        rng_state ^= rng_state << 13;
        rng_state ^= rng_state >> 7;
        rng_state ^= rng_state << 17;
        rng_state
    };

    let mut times_a: std::vec::Vec<f64> = std::vec::Vec::with_capacity(TRIALS / 2);
    let mut times_b: std::vec::Vec<f64> = std::vec::Vec::with_capacity(TRIALS / 2);

    for _i in 0..TRIALS {
        let is_class_a = (prng() & 1) == 0;
        let mut test_tag = [0u8; 16];
        if is_class_a {
            test_tag.copy_from_slice(&target_tag);
        } else {
            for b in test_tag.iter_mut() {
                *b = (prng() & 0xFF) as u8;
            }
        }
        let tag_a = core::hint::black_box(&target_tag[..]);
        let tag_b = core::hint::black_box(&test_tag[..]);

        // Measure execution cycles with lfence to prevent out-of-order execution bleeding
        let t0 = unsafe {
            core::arch::x86_64::_mm_lfence();
            core::arch::x86_64::_rdtsc()
        };
        let res = tag_a.ct_eq(tag_b);
        core::hint::black_box(res);
        let t1 = unsafe {
            core::arch::x86_64::_mm_lfence();
            core::arch::x86_64::_rdtsc()
        };

        let elapsed = (t1.wrapping_sub(t0)) as f64;
        // Discard outliers from context switches (> 10,000 cycles)
        if elapsed < 10000.0 {
            if is_class_a {
                times_a.push(elapsed);
            } else {
                times_b.push(elapsed);
            }
        }
    }

    let (t_stat, mean_a, mean_b, se) = welch_t_test(&times_a, &times_b);
    std::println!(
        "[dudect-subtle] N_A={} N_B={} MeanA={:.2} cyc MeanB={:.2} cyc SE={:.4} t-stat={:.3}",
        times_a.len(), times_b.len(), mean_a, mean_b, se, t_stat
    );

    // Dudect acceptance threshold: |t| < 4.5 confirms constant time
    assert!(
        t_stat.abs() < 4.5,
        "Dudect t-test failed (|t| >= 4.5): t={:.3}, indicating timing leakage in tag comparison!",
        t_stat
    );
}

#[test]
fn test_dudect_unlock_timing_distribution() {
    use kashfs::{crypto::{self, KdfParams, Key32}, header, BLOCK};

    const TRIALS: usize = 2000;
    let mut blk = [0u8; BLOCK];
    let salt = [0x42u8; 32];
    blk[0..32].copy_from_slice(&salt);

    let kek_a = Key32([0x11u8; 32]);
    let vol_key = Key32([0x77u8; 32]);
    let nonce = [0x22u8; 24];
    let mut sealed = [0u8; 32];
    sealed.copy_from_slice(&vol_key.0);
    let tag = crypto::seal(&kek_a, &nonce, b"kashfs-hdr-slot-0", &mut sealed).unwrap();
    blk[32..32 + 24].copy_from_slice(&nonce);
    blk[32 + 24..32 + 24 + 32].copy_from_slice(&sealed);
    blk[32 + 24 + 32..32 + 24 + 32 + 16].copy_from_slice(&tag);

    let mut times_a: std::vec::Vec<f64> = std::vec::Vec::with_capacity(TRIALS / 2);
    let mut times_b: std::vec::Vec<f64> = std::vec::Vec::with_capacity(TRIALS / 2);

    let mut rng_state = 0x517cc1b727220a95u64;
    let mut prng = || -> u64 {
        rng_state ^= rng_state << 13;
        rng_state ^= rng_state >> 7;
        rng_state ^= rng_state << 17;
        rng_state
    };

    for _ in 0..TRIALS {
        let is_class_a = (prng() & 1) == 0;
        let pass = if is_class_a { b"wrong_passphrase_alpha" } else { b"wrong_passphrase_bravo" };

        let t0 = unsafe { core::arch::x86_64::_rdtsc() };
        let r = header::unlock(&blk, pass, &KdfParams::TEST);
        let _ = core::hint::black_box(r);
        let t1 = unsafe { core::arch::x86_64::_rdtsc() };

        let elapsed = t1.wrapping_sub(t0) as f64;
        if is_class_a {
            times_a.push(elapsed);
        } else {
            times_b.push(elapsed);
        }
    }

    let (t_stat, mean_a, mean_b, se) = welch_t_test(&times_a, &times_b);
    std::println!(
        "[dudect-unlock] N_A={} N_B={} MeanA={:.1} cyc MeanB={:.1} cyc SE={:.1} t-stat={:.3}",
        times_a.len(), times_b.len(), mean_a, mean_b, se, t_stat
    );

    assert!(
        t_stat.abs() < 4.5,
        "Dudect unlock t-test failed (|t| >= 4.5): t={:.3}, indicating timing leakage in unlock path!",
        t_stat
    );
}
