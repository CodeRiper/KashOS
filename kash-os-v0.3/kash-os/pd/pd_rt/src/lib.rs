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
pub unsafe fn zeroize_and_verify(ptr: *mut u8, len: usize) -> usize {
    for i in 0..len {
        // SAFETY: Caller guarantees `ptr..ptr+len` is mapped, aligned for u8, and writable.
        unsafe {
            core::ptr::write_volatile(ptr.add(i), 0);
        }
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    let mut nonzero = 0usize;
    for i in 0..len {
        // SAFETY: Caller guarantees `ptr..ptr+len` is mapped and readable.
        if unsafe { core::ptr::read_volatile(ptr.add(i)) } != 0 {
            nonzero += 1;
        }
    }
    nonzero
}
