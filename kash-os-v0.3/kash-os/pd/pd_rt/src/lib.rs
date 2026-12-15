#![no_std]

pub mod console;
pub mod entropy;
pub mod heap;
pub mod proto;
pub mod syscall;
#[cfg(feature = "updater")]
pub mod updater;



use core::panic::PanicInfo;

/// Shared panic handler usable by Protection Domain crates via `pd_rt::panic_halt`.
pub fn panic_halt(pd_name: &str, info: &PanicInfo<'_>) -> ! {
    crate::println!("[{}] PANIC: {}", pd_name, info);
    loop {
        core::hint::spin_loop();
    }
}

/// Hardware volatile byte wipe (`scrub`) + compiler barrier.
/// Returns the number of nonzero bytes observed on readback (always `0` on healthy writable RAM).
// SAFETY: Caller must uphold hardware, capability, and pointer preconditions required by `zeroize_and_verify`.
pub unsafe fn zeroize_and_verify(ptr: *mut u8, len: usize) -> usize {
    let mut off = 0usize;
    let base = ptr as usize;
    while off < len && ((base + off) & 7) != 0 {
        // SAFETY: Pointer dereference / volatile access bounded by kernel-mapped frame or valid aligned Rust allocation.
        unsafe { core::ptr::write_volatile(ptr.add(off), 0); }
        off += 1;
    }
    while off + 8 <= len {
        // SAFETY: Pointer dereference / volatile access bounded by kernel-mapped frame or valid aligned Rust allocation.
        unsafe { core::ptr::write_volatile(ptr.add(off) as *mut u64, 0); }
        off += 8;
    }
    while off < len {
        // SAFETY: Pointer dereference / volatile access bounded by kernel-mapped frame or valid aligned Rust allocation.
        unsafe { core::ptr::write_volatile(ptr.add(off), 0); }
        off += 1;
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    let mut nonzero = 0usize;
    let mut roff = 0usize;
    while roff < len && ((base + roff) & 7) != 0 {
        // SAFETY: Pointer dereference / volatile access bounded by kernel-mapped frame or valid aligned Rust allocation.
        if unsafe { core::ptr::read_volatile(ptr.add(roff)) } != 0 {
            nonzero += 1;
        }
        roff += 1;
    }
    while roff + 8 <= len {
        // SAFETY: Pointer dereference / volatile access bounded by kernel-mapped frame or valid aligned Rust allocation.
        let w = unsafe { core::ptr::read_volatile(ptr.add(roff) as *const u64) };
        if w != 0 {
            for b in 0..8 {
                if ((w >> (b * 8)) & 0xFF) != 0 {
                    nonzero += 1;
                }
            }
        }
        roff += 8;
    }
    while roff < len {
        // SAFETY: Pointer dereference / volatile access bounded by kernel-mapped frame or valid aligned Rust allocation.
        if unsafe { core::ptr::read_volatile(ptr.add(roff)) } != 0 {
            nonzero += 1;
        }
        roff += 1;
    }
    nonzero
}
