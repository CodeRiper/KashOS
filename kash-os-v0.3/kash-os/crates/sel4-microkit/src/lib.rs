#![no_std]

extern crate alloc;

use core::alloc::{GlobalAlloc, Layout};
use core::sync::atomic::{AtomicUsize, Ordering};

pub use core::convert::Infallible;
pub use sel4_microkit_macros::protection_domain;

/// An seL4 Microkit Channel identifier.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct Channel(usize);

impl Channel {
    pub const fn new(id: usize) -> Self {
        Self(id)
    }

    pub const fn id(self) -> usize {
        self.0
    }
}

/// A set of notified channels delivered by an seL4 notification.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct ChannelSet(pub u64);

impl ChannelSet {
    pub const fn new() -> Self {
        Self(0)
    }

    pub fn insert(&mut self, ch: Channel) {
        if ch.0 < 64 {
            self.0 |= 1 << ch.0;
        }
    }

    pub fn contains(&self, ch: Channel) -> bool {
        if ch.0 < 64 {
            (self.0 & (1 << ch.0)) != 0
        } else {
            false
        }
    }
}

/// Information register passing message metadata in seL4 IPC.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct MessageInfo {
    label: usize,
    count: usize,
}

impl MessageInfo {
    pub const fn new(label: usize, count: usize) -> Self {
        Self { label, count }
    }

    pub const fn label(&self) -> usize {
        self.label
    }

    pub const fn count(&self) -> usize {
        self.count
    }
}

/// The protection domain event and request handler trait.
pub trait Handler {
    type Error;
    fn notified(&mut self, channels: ChannelSet) -> Result<(), Self::Error>;
    fn protected(&mut self, channel: Channel, msg_info: MessageInfo) -> Result<MessageInfo, Self::Error>;
    fn fault(&mut self, _channel: Channel) -> Result<(), Self::Error> {
        Ok(())
    }
}

// Thread message registers for Microkit IPC
static mut MSG_REGISTERS: [usize; 64] = [0; 64];

#[inline]
pub fn get_mr(index: usize) -> usize {
    if index < 64 {
        unsafe { MSG_REGISTERS[index] }
    } else {
        0
    }
}

#[inline]
pub fn set_mr(index: usize, value: usize) {
    if index < 64 {
        unsafe { MSG_REGISTERS[index] = value; }
    }
}

/// The Microkit main protection domain event dispatch loop.
pub fn run_loop<H: Handler>(_handler: &mut H) -> ! {
    loop {
        core::hint::spin_loop();
    }
}

#[macro_export]
macro_rules! debug_println {
    ($($arg:tt)*) => {
        // seL4 debug console logging
    };
}

/// Simple bump allocator for no_std protection domains.
pub struct StaticAlloc<const N: usize> {
    arena: core::cell::UnsafeCell<[u8; N]>,
    offset: AtomicUsize,
}

unsafe impl<const N: usize> Sync for StaticAlloc<N> {}

impl<const N: usize> StaticAlloc<N> {
    pub const fn new() -> Self {
        Self {
            arena: core::cell::UnsafeCell::new([0u8; N]),
            offset: AtomicUsize::new(0),
        }
    }
}

unsafe impl<const N: usize> GlobalAlloc for StaticAlloc<N> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let align = layout.align();
        let size = layout.size();
        let current = self.offset.load(Ordering::Relaxed);
        let aligned = (current + align - 1) & !(align - 1);
        if aligned + size > N {
            core::ptr::null_mut()
        } else {
            self.offset.store(aligned + size, Ordering::Relaxed);
            (self.arena.get() as *mut u8).add(aligned)
        }
    }

    unsafe fn dealloc(&self, _ptr: *mut u8, _layout: Layout) {}
}

#[global_allocator]
static ALLOC: StaticAlloc<{ 4 * 1024 * 1024 }> = StaticAlloc::new(); // 4 MiB static heap

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
