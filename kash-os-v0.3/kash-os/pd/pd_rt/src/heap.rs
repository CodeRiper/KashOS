//! Hardened coalescing free-list global allocator (GrapheneOS-inspired).
//! Enforces per-allocation pointer-bound pre/post canaries (detects 1-byte overflows),
//! immediate volatile zero-on-free, 32-slot delayed-reuse quarantine with UAF tamper
//! verification on eviction, and double-free traps. Hardware guard pages wrap every
//! PD's mapped heap region (`CHILD_HEAP_VADDR - 4096` and `heap_end`).

use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::ptr::null_mut;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

const MIN_BLOCK: usize = 64;
const HDR_BYTES: usize = 32;
const TAIL_BYTES: usize = 16;
const QUARANTINE_CAP: usize = 32;
const MAX_QUARANTINE_BLOCK_BYTES: usize = 64 * 1024;

const CANARY_MAGIC: u64 = 0x9E37_79B9_7F4A_7C15;
#[cfg_attr(feature = "no-hardened-alloc", allow(dead_code))]
const TAIL_XOR0: u64 = 0xA55A_3CC3_5AA5_C33C;
#[cfg_attr(feature = "no-hardened-alloc", allow(dead_code))]
const TAIL_XOR1: u64 = 0xD1B5_4A32_D192_ED03;
const FREED_MAGIC: u64 = 0xDEAD_BEEF_CAFE_F00D;

#[repr(C)]
struct FreeNode {
    size: usize,
    next: *mut FreeNode,
}

#[derive(Clone, Copy)]
#[repr(C)]
struct QuarantineEntry {
    orig_start: usize,
    total_size: usize,
    user_addr: usize,
    req_end: usize,
}

impl QuarantineEntry {
    const fn empty() -> Self {
        Self {
            orig_start: 0,
            total_size: 0,
            user_addr: 0,
            req_end: 0,
        }
    }
}

#[repr(C)]
struct QuarantineRing {
    entries: [QuarantineEntry; QUARANTINE_CAP],
    head: usize,
    len: usize,
}

impl QuarantineRing {
    const fn new() -> Self {
        Self {
            entries: [QuarantineEntry::empty(); QUARANTINE_CAP],
            head: 0,
            len: 0,
        }
    }
}

/// Snapshot of runtime allocator hardening counters and active quarantine depth.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeapStats {
    pub allocs: usize,
    pub frees: usize,
    pub quarantined: usize,
    pub overflow_traps: usize,
    pub double_free_traps: usize,
    pub uaf_traps: usize,
    pub heap_base: usize,
    pub heap_end: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ViolationKind {
    Overflow = 1,
    DoubleFree = 2,
    UseAfterFree = 3,
}

#[inline(always)]
const fn align_up(val: usize, align: usize) -> usize {
    (val + align - 1) & !(align - 1)
}

#[inline(always)]
const fn align_down(val: usize, align: usize) -> usize {
    val & !(align - 1)
}

#[inline(always)]
const fn alloc_canary(user_addr: usize, req_size: usize) -> u64 {
    CANARY_MAGIC ^ (user_addr as u64).rotate_left(13) ^ (req_size as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9)
}

/// Hardened zeroizing allocator backed by explicitly mapped RW RAM pages.
pub struct FreeListAllocator {
    lock: AtomicBool,
    head: *mut FreeNode,
    quarantine: UnsafeCell<QuarantineRing>,
    heap_base: AtomicUsize,
    heap_end: AtomicUsize,
    allocs: AtomicUsize,
    frees: AtomicUsize,
    overflow_traps: AtomicUsize,
    double_free_traps: AtomicUsize,
    uaf_traps: AtomicUsize,
    trap_on_violation: AtomicBool,
}

// SAFETY: Synchronized via `AtomicBool` spinlock across all mutable internals.
unsafe impl Sync for FreeListAllocator {}

impl FreeListAllocator {
    pub const fn new() -> Self {
        Self {
            lock: AtomicBool::new(false),
            head: null_mut(),
            quarantine: UnsafeCell::new(QuarantineRing::new()),
            heap_base: AtomicUsize::new(0),
            heap_end: AtomicUsize::new(0),
            allocs: AtomicUsize::new(0),
            frees: AtomicUsize::new(0),
            overflow_traps: AtomicUsize::new(0),
            double_free_traps: AtomicUsize::new(0),
            uaf_traps: AtomicUsize::new(0),
            trap_on_violation: AtomicBool::new(true),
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

    /// Configure whether integrity violations abort immediately (default: `true`).
    /// Host/VM verification harnesses can set `false` temporarily to count trapped probes safely.
    pub fn set_trap_on_violation(&self, trap: bool) {
        self.trap_on_violation.store(trap, Ordering::Release);
    }

    pub fn stats(&self) -> HeapStats {
        self.acquire();
        // SAFETY: `self.lock` held; reading QuarantineRing len exclusively.
        let quarantined = unsafe { (*self.quarantine.get()).len };
        self.release();
        HeapStats {
            allocs: self.allocs.load(Ordering::Relaxed),
            frees: self.frees.load(Ordering::Relaxed),
            quarantined,
            overflow_traps: self.overflow_traps.load(Ordering::Relaxed),
            double_free_traps: self.double_free_traps.load(Ordering::Relaxed),
            uaf_traps: self.uaf_traps.load(Ordering::Relaxed),
            heap_base: self.heap_base.load(Ordering::Relaxed),
            heap_end: self.heap_end.load(Ordering::Relaxed),
        }
    }

    /// Initialize allocator with mapped RW RAM region `[base, base + size)`.
    /// Adjacent pages (`base - 4096` and `base + size`) are unmapped guard pages in PD VSpaces.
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
        let prev_base = self.heap_base.load(Ordering::Relaxed);
        if prev_base == 0 || start < prev_base {
            self.heap_base.store(start, Ordering::Relaxed);
        }
        let prev_end = self.heap_end.load(Ordering::Relaxed);
        if end > prev_end {
            self.heap_end.store(end, Ordering::Relaxed);
        }
        // SAFETY: `[start, end)` is exclusively owned RW memory aligned to 16 bytes.
        unsafe {
            let node = start as *mut FreeNode;
            (*node).size = end - start;
            (*node).next = self.head;
            self.set_head(node);
        }
        self.release();
    }

    #[cfg_attr(feature = "no-hardened-alloc", allow(dead_code))]
    fn record_violation(&self, kind: ViolationKind) {
        match kind {
            ViolationKind::Overflow => {
                self.overflow_traps.fetch_add(1, Ordering::Relaxed);
            }
            ViolationKind::DoubleFree => {
                self.double_free_traps.fetch_add(1, Ordering::Relaxed);
            }
            ViolationKind::UseAfterFree => {
                self.uaf_traps.fetch_add(1, Ordering::Relaxed);
            }
        }
        if self.trap_on_violation.load(Ordering::Acquire) {
            panic!("pd_rt hardened allocator trapped violation: {:?}", kind);
        }
    }

    /// Mutable access while holding `self.lock`.
    // SAFETY: Protected by `self.lock` atomic spinlock.
    #[allow(invalid_reference_casting)]
    unsafe fn set_head(&self, ptr: *mut FreeNode) {
        // SAFETY: Protected by `self.lock` atomic spinlock.
        let head_ptr = core::ptr::addr_of!(self.head) as *mut *mut FreeNode;
        unsafe {
            *head_ptr = ptr;
        }
    }

    // SAFETY: Caller must hold `self.lock`; `[start, start + size)` is owned free block >= MIN_BLOCK.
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
        // SAFETY: Both `node` and `curr` are valid heap nodes under `self.lock`.
        if !curr.is_null() && start + unsafe { (*node).size } == (curr as usize) {
            // SAFETY: Contiguous valid nodes.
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

    /// Check quarantined block payload for write-after-free tampering, wipe metadata, and return to free list.
    // SAFETY: Caller holds `self.lock` and owns `e`'s underlying heap block.
    unsafe fn evict_one_quarantine_locked(&self) -> bool {
        // SAFETY: Exclusive access under `self.lock`.
        let q = unsafe { &mut *self.quarantine.get() };
        if q.len == 0 {
            return false;
        }
        let e = q.entries[q.head];
        q.head = (q.head + 1) % QUARANTINE_CAP;
        q.len -= 1;

        #[cfg(not(feature = "no-hardened-alloc"))]
        {
            // Verify nobody wrote to freed payload while quarantined (UAF write check).
            let mut p = e.user_addr;
            let mut uaf_detected = false;
            while p < e.req_end {
                // SAFETY: `e.user_addr..e.req_end` lies within owned quarantined heap block.
                if unsafe { core::ptr::read_volatile(p as *const u8) } != 0 {
                    uaf_detected = true;
                    break;
                }
                p += 1;
            }
            if uaf_detected {
                self.release();
                self.record_violation(ViolationKind::UseAfterFree);
                self.acquire();
            }
        }

        // SAFETY: Clear metadata header before coalescing back to free list.
        unsafe {
            let _ = crate::zeroize_and_verify(e.orig_start as *mut u8, e.total_size);
            self.insert_and_coalesce(e.orig_start, e.total_size);
        }
        true
    }

    // SAFETY: Caller holds `self.lock`.
    unsafe fn alloc_from_freelist_locked(&self, req_size: usize, eff_align: usize) -> *mut u8 {
        let pad_tail = if cfg!(feature = "no-hardened-alloc") { 0 } else { TAIL_BYTES };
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
            let req_end = min_user.saturating_add(req_size);
            let alloc_end = align_up(req_end.saturating_add(pad_tail), 16);

            if alloc_end <= block_end && alloc_end >= req_end {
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

                let canary = alloc_canary(min_user, req_size);
                let hdr_ptr = (min_user - HDR_BYTES) as *mut usize;
                // SAFETY: `[min_user - 32, min_user)` and trailing `[req_end, req_end + 16)` fit inside `[alloc_start, alloc_start + total_size)`.
                unsafe {
                    hdr_ptr.write(alloc_start);
                    hdr_ptr.add(1).write(total_size);
                    hdr_ptr.add(2).write(req_end);
                    (hdr_ptr.add(3) as *mut u64).write(canary);
                    #[cfg(not(feature = "no-hardened-alloc"))]
                    {
                        let t0 = (canary ^ TAIL_XOR0).to_ne_bytes();
                        let t1 = (canary ^ TAIL_XOR1).to_ne_bytes();
                        core::ptr::copy_nonoverlapping(t0.as_ptr(), req_end as *mut u8, 8);
                        core::ptr::copy_nonoverlapping(t1.as_ptr(), (req_end + 8) as *mut u8, 8);
                    }
                }
                self.allocs.fetch_add(1, Ordering::Relaxed);
                return min_user as *mut u8;
            }

            prev = curr;
            curr = next;
        }

        null_mut()
    }
}

// SAFETY: GlobalAlloc synchronization and exclusive heap range invariants upheld by internal atomic spinlock.
unsafe impl GlobalAlloc for FreeListAllocator {
    // SAFETY: Allocator initialized with valid mapped RW memory.
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let req_size = layout.size().max(1);
        let eff_align = layout.align().max(16);

        self.acquire();
        // SAFETY: `self.lock` held.
        let mut ptr = unsafe { self.alloc_from_freelist_locked(req_size, eff_align) };
        while ptr.is_null() {
            // Memory pressure fallback: flush quarantine entries (checking UAF before freeing)
            // SAFETY: `self.lock` held.
            if !unsafe { self.evict_one_quarantine_locked() } {
                break;
            }
            // SAFETY: `self.lock` held.
            ptr = unsafe { self.alloc_from_freelist_locked(req_size, eff_align) };
        }
        self.release();
        ptr
    }

    // SAFETY: Caller supplies valid pointer originally returned by `alloc` on this allocator.
    unsafe fn dealloc(&self, ptr: *mut u8, _layout: Layout) {
        if ptr.is_null() {
            return;
        }
        let user_addr = ptr as usize;
        // SAFETY: `ptr` was returned by `alloc`, so 32-byte header sits at `user_addr - 32`.
        let (orig_start, total_size, req_end, _hdr_canary) = unsafe {
            let hdr_ptr = (user_addr - HDR_BYTES) as *const usize;
            (
                hdr_ptr.read(),
                hdr_ptr.add(1).read(),
                hdr_ptr.add(2).read(),
                (hdr_ptr.add(3) as *const u64).read(),
            )
        };
        if total_size < MIN_BLOCK {
            return;
        }

        #[cfg(not(feature = "no-hardened-alloc"))]
        {
            if _hdr_canary == FREED_MAGIC {
                self.record_violation(ViolationKind::DoubleFree);
                return;
            }
            let req_size = req_end.saturating_sub(user_addr);
            let expected = alloc_canary(user_addr, req_size);
            let mut t0_bytes = [0u8; 8];
            let mut t1_bytes = [0u8; 8];
            // SAFETY: Tail redzone `[req_end, req_end + 16)` lies within `[orig_start, orig_start + total_size)`.
            unsafe {
                core::ptr::copy_nonoverlapping(req_end as *const u8, t0_bytes.as_mut_ptr(), 8);
                core::ptr::copy_nonoverlapping((req_end + 8) as *const u8, t1_bytes.as_mut_ptr(), 8);
            }
            let t0 = u64::from_ne_bytes(t0_bytes);
            let t1 = u64::from_ne_bytes(t1_bytes);
            if _hdr_canary != expected || t0 != (expected ^ TAIL_XOR0) || t1 != (expected ^ TAIL_XOR1) {
                self.record_violation(ViolationKind::Overflow);
            }
        }

        // Zeroize user payload immediately before quarantine / free list release.
        let payload_len = (orig_start + total_size).saturating_sub(user_addr);
        // SAFETY: `[user_addr, orig_start + total_size)` is exclusively owned heap block being freed.
        unsafe {
            let _ = crate::zeroize_and_verify(user_addr as *mut u8, payload_len);
            ((user_addr - 8) as *mut u64).write_volatile(FREED_MAGIC);
        }
        self.frees.fetch_add(1, Ordering::Relaxed);

        self.acquire();
        #[cfg(not(feature = "no-hardened-alloc"))]
        if total_size <= MAX_QUARANTINE_BLOCK_BYTES {
            // SAFETY: `self.lock` held; quarantine ring protected exclusively.
            unsafe {
                let q = &mut *self.quarantine.get();
                if q.len >= QUARANTINE_CAP {
                    self.evict_one_quarantine_locked();
                }
                let tail = (q.head + q.len) % QUARANTINE_CAP;
                q.entries[tail] = QuarantineEntry {
                    orig_start,
                    total_size,
                    user_addr,
                    req_end,
                };
                q.len += 1;
            }
            self.release();
            return;
        }
        // Zero header & coalesce immediately for large blocks or `no-hardened-alloc` control builds.
        // SAFETY: `self.lock` held; block `[orig_start, orig_start + total_size)` exclusively owned.
        unsafe {
            let _ = crate::zeroize_and_verify(orig_start as *mut u8, total_size);
            self.insert_and_coalesce(orig_start, total_size);
        }
        self.release();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[repr(align(16))]
    struct AlignedArena<const N: usize>([u8; N]);

    #[test]
    fn zero_on_free_and_delayed_reuse_quarantine() {
        let mut backing = AlignedArena([0u8; 64 * 1024]);
        let alloc = FreeListAllocator::new();
        // SAFETY: `backing` is dedicated valid RW buffer outliving `alloc`.
        unsafe {
            alloc.init(backing.0.as_mut_ptr() as usize, backing.0.len());
        }
        let lay = Layout::from_size_align(64, 16).unwrap();
        // SAFETY: Valid layout & returned pointer.
        let p1 = unsafe { alloc.alloc(lay) };
        assert!(!p1.is_null());
        // SAFETY: Writing within 64-byte allocation.
        unsafe {
            core::ptr::write_bytes(p1, 0xA7, 64);
            alloc.dealloc(p1, lay);
        }
        // Zero-on-free readback check:
        // SAFETY: Checking zeroized memory immediately after free inside `backing`.
        let nonzero = (0..64usize).filter(|&i| unsafe { core::ptr::read_volatile(p1.add(i)) } != 0).count();
        assert_eq!(nonzero, 0, "freed payload must be zeroized immediately");

        // Delayed reuse check: next allocations must NOT return `p1` while in quarantine!
        let mut addrs = [null_mut(); 16];
        for slot in addrs.iter_mut() {
            // SAFETY: Valid layout.
            let p = unsafe { alloc.alloc(lay) };
            assert!(!p.is_null());
            assert_ne!(p, p1, "quarantine must delay reuse of recently freed pointer");
            *slot = p;
        }
        for &p in addrs.iter() {
            // SAFETY: Valid pointer from `alloc`.
            unsafe { alloc.dealloc(p, lay) };
        }
    }

    #[test]
    fn overflow_double_free_and_uaf_trap() {
        let mut backing = AlignedArena([0u8; 64 * 1024]);
        let alloc = FreeListAllocator::new();
        alloc.set_trap_on_violation(false);
        // SAFETY: Exclusive buffer outliving `alloc`.
        unsafe {
            alloc.init(backing.0.as_mut_ptr() as usize, backing.0.len());
        }
        let lay = Layout::from_size_align(23, 16).unwrap();

        // 1. 1-byte buffer overflow past exact requested size (`req_size=23`) traps on free.
        // SAFETY: Testing intentional 1-byte canary overwrite inside our own trailing redzone.
        unsafe {
            let p = alloc.alloc(lay);
            core::ptr::write_volatile(p.add(23), 0x41);
            alloc.dealloc(p, lay);
        }
        assert_eq!(alloc.stats().overflow_traps, 1);

        // 2. Double-free traps immediately.
        // SAFETY: Testing double-free detection.
        unsafe {
            let p = alloc.alloc(lay);
            alloc.dealloc(p, lay);
            alloc.dealloc(p, lay);
        }
        assert_eq!(alloc.stats().double_free_traps, 1);

        // 3. Write-after-free while in quarantine traps on eviction.
        // SAFETY: Testing UAF detection across quarantine eviction.
        unsafe {
            let p = alloc.alloc(lay);
            alloc.dealloc(p, lay);
            core::ptr::write_volatile(p.add(4), 0x55);
            for _ in 0..QUARANTINE_CAP {
                let q = alloc.alloc(lay);
                alloc.dealloc(q, lay);
            }
        }
        assert_eq!(alloc.stats().uaf_traps, 1);
    }

    #[test]
    #[should_panic(expected = "pd_rt hardened allocator trapped violation")]
    fn overflow_panics_when_trap_enabled() {
        let mut backing = AlignedArena([0u8; 64 * 1024]);
        let alloc = FreeListAllocator::new();
        // SAFETY: Exclusive buffer outliving `alloc`.
        unsafe {
            alloc.init(backing.0.as_mut_ptr() as usize, backing.0.len());
        }
        let lay = Layout::from_size_align(32, 16).unwrap();
        // SAFETY: Intentional 1-byte tail canary smash to verify fail-closed trap panic.
        unsafe {
            let p = alloc.alloc(lay);
            core::ptr::write_volatile(p.add(32), 0xFF);
            alloc.dealloc(p, lay);
        }
    }
}
