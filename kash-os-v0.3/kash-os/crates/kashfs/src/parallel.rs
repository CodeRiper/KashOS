//! Parallel crypto. Every chunk has its own key, so chunks are independent: any core can
//! encrypt or decrypt any chunk with no locks. The storage side (SD card, hard disk) still has
//! ONE queue, so the I/O thread keeps doing reads and writes in order; only the CPU work is spread.
//!
//! The trait is tiny on purpose, so you can implement it with your kernel's own worker tasks:
//!   * split `jobs` into `parallelism()` slices,
//!   * hand one slice to each core (persistent workers, NOT a new thread per request),
//!   * wait until all slices are done, then return.
//!
//! Lesson from dm-crypt: handing every small request to a worker thread adds latency. So `Threads`
//! runs small batches inline and only spreads batches of 8 or more chunks.

use crate::crypto::{Key32, TAG};
use crate::BLOCK;
use zeroize::Zeroize;

/// One chunk of crypto work. `buf` holds plaintext going in and ciphertext coming out (or the
/// reverse when decrypting).
pub struct Job {
    pub id: u64,
    pub key: Key32,
    pub buf: [u8; BLOCK],
    pub tag: [u8; TAG],
    pub ok: bool,
}

impl Drop for Job {
    fn drop(&mut self) {
        self.buf.zeroize();
    }
}

pub trait Pool: Send + Sync {
    /// How many cores `run` may use.
    fn parallelism(&self) -> usize;
    /// Call `f` on every job, possibly on several cores. Return only when all jobs are done.
    fn run(&self, jobs: &mut [Job], f: &(dyn Fn(&mut Job) + Sync));
}

/// Everything on the calling thread. Always correct, good for tiny machines and for tests.
pub struct Serial;

impl Pool for Serial {
    fn parallelism(&self) -> usize {
        1
    }

    fn run(&self, jobs: &mut [Job], f: &(dyn Fn(&mut Job) + Sync)) {
        for j in jobs.iter_mut() {
            f(j);
        }
    }
}

/// Host-side pool built on `std` scoped threads (tests, mkfs tools, benchmarks).
/// In your kernel write your own `Pool` with persistent workers.
#[cfg(feature = "std")]
pub struct Threads(pub usize);

#[cfg(feature = "std")]
impl Pool for Threads {
    fn parallelism(&self) -> usize {
        self.0.max(1)
    }

    fn run(&self, jobs: &mut [Job], f: &(dyn Fn(&mut Job) + Sync)) {
        let n = self.0.max(1);
        if n == 1 || jobs.len() < 8 {
            for j in jobs.iter_mut() {
                f(j);
            }
            return;
        }
        let per = (jobs.len() + n - 1) / n;
        std::thread::scope(|s| {
            for part in jobs.chunks_mut(per) {
                s.spawn(move || {
                    for j in part.iter_mut() {
                        f(j);
                    }
                });
            }
        });
    }
}
