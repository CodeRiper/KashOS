//! Coalescing free-list global allocator with volatile zeroize-on-free.

use core::alloc::{GlobalAlloc, Layout};
use core::ptr::null_mut;
use core::sync::atomic::{AtomicBool, Ordering};

const MIN_BLOCK: usize = 32;
const HDR_BYTES: usize = 16;

#[repr(C)]
struct FreeNode {
    size: usize,
    next: *mut FreeNode,
}

#[inline(always)]
const fn align_up(val: usize, align: usize) -> usize {
    (val + align - 1) & !(align - 1)
}

#[inline(always)]
const fn align_down(val: usize, align: usize) -> usize {
    val & !(align - 1)
}

/// Zeroizing free-list allocator backed by explicitly mapped RAM pages.
pub struct FreeListAllocator {
    lock: AtomicBool,
    head: *mut FreeNode,
}

// SAFETY: Synchronized via `AtomicBool` spinlock; each PD runs single-threaded.
unsafe impl Sync for FreeListAllocator {}

impl FreeListAllocator {
    pub const fn new() -> Self {
        Self {
            lock: AtomicBool::new(false),
            head: null_mut(),
        }
    }

    #[inline]
    fn acquire(&self) {
        while self
            .lock
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
    }

    #[inline]
    fn release(&self) {
        self.lock.store(false, Ordering::Release);
    }

    /// Initialize allocator with mapped RW RAM region `[base, base + size)`.
    ///
    /// # Safety
    /// Region must be exclusively owned mapped RW RAM remaining valid for all allocations.
    pub unsafe fn init(&self, base: usize, size: usize) {
        let start = align_up(base, 16);
        let end = align_down(base.saturating_add(size), 16);
        if end <= start || (end - start) < MIN_BLOCK {
            return;
        }
        self.acquire();
        // SAFETY: `[start, end)` is exclusively owned RW memory aligned to 16 bytes.
        unsafe {
            let node = start as *mut FreeNode;
            (*node).size = end - start;
            (*node).next = self.head;
            self.set_head(node);
        }
        self.release();
    }

    /// Mutable access while holding `self.lock`.
    #[allow(invalid_reference_casting)]
    unsafe fn set_head(&self, ptr: *mut FreeNode) {
        // SAFETY: Protected by `self.lock` atomic spinlock.
        let head_ptr = core::ptr::addr_of!(self.head) as *mut *mut FreeNode;
        unsafe {
            *head_ptr = ptr;
        }
    }

    unsafe fn insert_and_coalesce(&self, start: usize, size: usize) {
        let mut prev: *mut FreeNode = null_mut();
        let mut curr = self.head;
        while !curr.is_null() && (curr as usize) < start {
            prev = curr;
            // SAFETY: Free list nodes live inside valid heap memory.
            curr = unsafe { (*curr).next };
        }

        let node = start as *mut FreeNode;
        // SAFETY: `[start, start + size)` is owned free block >= MIN_BLOCK bytes.
        unsafe {
            (*node).size = size;
            (*node).next = curr;
        }

        if prev.is_null() {
            // SAFETY: Lock held.
            unsafe {
                self.set_head(node);
            }
        } else {
            // SAFETY: `prev` is a valid free node preceding `node`.
            unsafe {
                (*prev).next = node;
            }
        }

        // Merge with next if contiguous
        if !curr.is_null() && start + unsafe { (*node).size } == (curr as usize) {
            // SAFETY: Both `node` and `curr` are valid contiguous free nodes.
            unsafe {
                (*node).size += (*curr).size;
                (*node).next = (*curr).next;
            }
        }

        // Merge prev with node if contiguous
        if !prev.is_null() {
            // SAFETY: `prev` and `node` are valid free nodes.
            unsafe {
                if (prev as usize) + (*prev).size == (node as usize) {
                    (*prev).size += (*node).size;
                    (*prev).next = (*node).next;
                }
            }
        }
    }
}

unsafe impl GlobalAlloc for FreeListAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let req_size = layout.size().max(1);
        let eff_align = layout.align().max(16);

        self.acquire();
        let mut prev: *mut FreeNode = null_mut();
        let mut curr = self.head;

        while !curr.is_null() {
            let block_start = curr as usize;
            // SAFETY: `curr` points to a valid `FreeNode` in owned heap RAM.
            let block_size = unsafe { (*curr).size };
            let block_end = block_start + block_size;
            let next = unsafe { (*curr).next };

            let min_user = align_up(block_start + HDR_BYTES, eff_align);
            let mut prefix_split = false;
            let mut alloc_start = block_start;
            if min_user - HDR_BYTES - block_start >= MIN_BLOCK {
                alloc_start = min_user - HDR_BYTES;
                prefix_split = true;
            }
            let alloc_end = align_up(min_user.saturating_add(req_size), 16);

            if alloc_end <= block_end && alloc_end >= min_user {
                // Remove `curr` from list first
                if prev.is_null() {
                    // SAFETY: Lock held.
                    unsafe {
                        self.set_head(next);
                    }
                } else {
                    // SAFETY: `prev` is valid free node.
                    unsafe {
                        (*prev).next = next;
                    }
                }

                if prefix_split {
                    let prefix_size = alloc_start - block_start;
                    // SAFETY: `prefix_size >= MIN_BLOCK` inside `[block_start, alloc_start)`.
                    unsafe {
                        self.insert_and_coalesce(block_start, prefix_size);
                    }
                }

                let mut total_size = block_end - alloc_start;
                if block_end - alloc_end >= MIN_BLOCK {
                    let tail_size = block_end - alloc_end;
                    total_size = alloc_end - alloc_start;
                    // SAFETY: `tail_size >= MIN_BLOCK` inside `[alloc_end, block_end)`.
                    unsafe {
                        self.insert_and_coalesce(alloc_end, tail_size);
                    }
                }

                let hdr_ptr = (min_user - HDR_BYTES) as *mut usize;
                // SAFETY: `[min_user - 16, min_user)` lies within `[alloc_start, alloc_end)` and is 16B aligned.
                unsafe {
                    hdr_ptr.write(alloc_start);
                    hdr_ptr.add(1).write(total_size);
                }
                self.release();
                return min_user as *mut u8;
            }

            prev = curr;
            curr = next;
        }

        self.release();
        null_mut()
    }

    unsafe fn dealloc(&self, ptr: *mut u8, _layout: Layout) {
        if ptr.is_null() {
            return;
        }
        let user_addr = ptr as usize;
        // SAFETY: `ptr` was returned by `alloc`, so 16-byte header sits at `user_addr - 16`.
        let (orig_start, orig_size) = unsafe {
            let hdr_ptr = (user_addr - HDR_BYTES) as *const usize;
            (hdr_ptr.read(), hdr_ptr.add(1).read())
        };
        if orig_size < MIN_BLOCK {
            return;
        }
        // Zeroize freed block before releasing back to free list.
        // SAFETY: `[orig_start, orig_start + orig_size)` is exclusively owned RW memory being freed.
        unsafe {
            let _ = crate::zeroize_and_verify(orig_start as *mut u8, orig_size);
        }
        self.acquire();
        // SAFETY: Lock held, `[orig_start, orig_start + orig_size)` is free >= MIN_BLOCK.
        unsafe {
            self.insert_and_coalesce(orig_start, orig_size);
        }
        self.release();
    }
}
