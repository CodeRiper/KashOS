//! Real VirtIO-Blk block controller driver for `storage-pd`.
//! Supports legacy VirtIO-PCI (Vendor 0x1AF4, Device 0x1001) over I/O ports.
//! Configures split virtqueue rings (descriptor table, avail ring, used ring) in DMA memory,
//! issues block read/write requests, and notifies the host device.

use core::sync::atomic::{compiler_fence, Ordering};
use pd_rt::println;
use pd_rt::syscall::{
    sel4_x86_ioport_in16, sel4_x86_ioport_in32, sel4_x86_ioport_in8, sel4_x86_ioport_out16,
    sel4_x86_ioport_out32, sel4_x86_ioport_out8, sel4_x86_page_get_address,
};

const DMA_VADDR: usize = 0x3800_0000;
const DMA_SLOT_BASE: usize = 32;

// VirtIO legacy I/O register offsets
const VIRTIO_REG_DEVICE_FEATURES: u16 = 0x00;
const VIRTIO_REG_GUEST_FEATURES: u16 = 0x04;
const VIRTIO_REG_QUEUE_PFN: u16 = 0x08;
const VIRTIO_REG_QUEUE_SIZE: u16 = 0x0C;
const VIRTIO_REG_QUEUE_SEL: u16 = 0x0E;
const VIRTIO_REG_QUEUE_NOTIFY: u16 = 0x10;
const VIRTIO_REG_DEVICE_STATUS: u16 = 0x12;
const VIRTIO_REG_ISR_STATUS: u16 = 0x13;
const VIRTIO_REG_BLK_CAPACITY: u16 = 0x14;

// VirtIO status flags
const VIRTIO_STATUS_ACKNOWLEDGE: u8 = 1;
const VIRTIO_STATUS_DRIVER: u8 = 2;
const VIRTIO_STATUS_DRIVER_OK: u8 = 4;

// Virtqueue descriptor flags
const VRING_DESC_F_NEXT: u16 = 1;
const VRING_DESC_F_WRITE: u16 = 2;

// VirtIO block request types
const VIRTIO_BLK_T_IN: u32 = 0;  // Read
const VIRTIO_BLK_T_OUT: u32 = 1; // Write

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VirtqDesc {
    addr: u64,
    len: u32,
    flags: u16,
    next: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VirtqUsedElem {
    id: u32,
    len: u32,
}

pub struct VirtioBlkDriver {
    pub io_base: u16,
    pub ioport_cap: usize,
    pub paddr_dma0: usize,
    pub paddr_dma1: usize,
    pub paddr_dma2: usize,
    pub queue_size: u16,
    pub total_sectors: u64,
    pub last_used_idx: u16,
}

impl VirtioBlkDriver {
    pub const fn new(io_base: u16, ioport_cap: usize) -> Self {
        Self {
            io_base,
            ioport_cap,
            paddr_dma0: 0,
            paddr_dma1: 0,
            paddr_dma2: 0,
            queue_size: 128,
            total_sectors: 0,
            last_used_idx: 0,
        }
    }

    // SAFETY: Caller must hold the corresponding IOPort capability or ring-0 IOPL privilege for `in8`.
    #[inline(always)]
    unsafe fn in8(&self, reg: u16) -> u8 {
        sel4_x86_ioport_in8(self.ioport_cap, self.io_base + reg).unwrap_or(0)
    }

    // SAFETY: Caller must hold the corresponding IOPort capability or ring-0 IOPL privilege for `out8`.
    #[inline(always)]
    unsafe fn out8(&self, reg: u16, val: u8) {
        let _ = sel4_x86_ioport_out8(self.ioport_cap, self.io_base + reg, val);
    }

    // SAFETY: Caller must hold the corresponding IOPort capability or ring-0 IOPL privilege for `in16`.
    #[inline(always)]
    unsafe fn in16(&self, reg: u16) -> u16 {
        sel4_x86_ioport_in16(self.ioport_cap, self.io_base + reg).unwrap_or(0)
    }

    // SAFETY: Caller must hold the corresponding IOPort capability or ring-0 IOPL privilege for `out16`.
    #[inline(always)]
    unsafe fn out16(&self, reg: u16, val: u16) {
        let _ = sel4_x86_ioport_out16(self.ioport_cap, self.io_base + reg, val);
    }

    // SAFETY: Caller must hold the corresponding IOPort capability or ring-0 IOPL privilege for `in32`.
    #[inline(always)]
    unsafe fn in32(&self, reg: u16) -> u32 {
        sel4_x86_ioport_in32(self.ioport_cap, self.io_base + reg).unwrap_or(0)
    }

    // SAFETY: Caller must hold the corresponding IOPort capability or ring-0 IOPL privilege for `out32`.
    #[inline(always)]
    unsafe fn out32(&self, reg: u16, val: u32) {
        let _ = sel4_x86_ioport_out32(self.ioport_cap, self.io_base + reg, val);
    }

    // SAFETY: Caller must ensure exclusive controller ownership and valid mapped MMIO/DMA/IOPort caps for `init`.
    pub unsafe fn init(&mut self) -> Result<(), ()> {
        // Query DMA page physical addresses
        self.paddr_dma0 = sel4_x86_page_get_address(DMA_SLOT_BASE).map_err(|_| ())?;
        self.paddr_dma1 = sel4_x86_page_get_address(DMA_SLOT_BASE + 1).map_err(|_| ())?;
        self.paddr_dma2 = sel4_x86_page_get_address(DMA_SLOT_BASE + 2).map_err(|_| ())?;

        // 1. Reset device
        self.out8(VIRTIO_REG_DEVICE_STATUS, 0);

        // 2. Acknowledge and set driver status
        self.out8(VIRTIO_REG_DEVICE_STATUS, VIRTIO_STATUS_ACKNOWLEDGE);
        self.out8(
            VIRTIO_REG_DEVICE_STATUS,
            VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER,
        );

        // 3. Negotiate features (accept basic features)
        let _features = self.in32(VIRTIO_REG_DEVICE_FEATURES);
        self.out32(VIRTIO_REG_GUEST_FEATURES, 0);

        // 4. Select queue 0 and read queue size
        self.out16(VIRTIO_REG_QUEUE_SEL, 0);
        let qsz = self.in16(VIRTIO_REG_QUEUE_SIZE);
        if qsz == 0 {
            return Err(());
        }
        self.queue_size = qsz;

        // 5. Zero out queue memory frames (4 pages = 16 KiB)
        core::ptr::write_bytes(DMA_VADDR as *mut u8, 0, 16384);

        // 6. Provide physical address of queue page to device (4096-byte PFN)
        let pfn = (self.paddr_dma0 / 4096) as u32;
        self.out32(VIRTIO_REG_QUEUE_PFN, pfn);

        // 7. Set DRIVER_OK status
        self.out8(
            VIRTIO_REG_DEVICE_STATUS,
            VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER | VIRTIO_STATUS_DRIVER_OK,
        );

        // 8. Read block capacity from device config
        let cap_lo = self.in32(VIRTIO_REG_BLK_CAPACITY) as u64;
        let cap_hi = self.in32(VIRTIO_REG_BLK_CAPACITY + 4) as u64;
        self.total_sectors = (cap_hi << 32) | cap_lo;

        println!(
            "[virtio-blk] device detected: sectors={} (capacity {} MB) io_base=0x{:x} qsz={}",
            self.total_sectors,
            self.total_sectors * 512 / (1024 * 1024),
            self.io_base,
            self.queue_size
        );

        Ok(())
    }

    // SAFETY: Caller must ensure exclusive controller ownership and valid mapped MMIO/DMA/IOPort caps for `exec_request`.
    unsafe fn exec_request(&mut self, is_write: bool, lba: u64, count: usize, buf_paddr: usize) -> Result<(), ()> {
        if count == 0 {
            return Err(());
        }

        let desc_table = DMA_VADDR as *mut VirtqDesc;
        let avail_ring_base = DMA_VADDR + (self.queue_size as usize) * 16;
        let avail_idx_ptr = (avail_ring_base + 2) as *mut u16;
        let avail_ring = (avail_ring_base + 4) as *mut u16;

        let used_base = DMA_VADDR + 8192;
        let used_idx_ptr = (used_base + 2) as *const u16;

        // Setup Request Header (16 bytes) at DMA_VADDR + 12288
        let req_hdr_vaddr = DMA_VADDR + 12288;
        let req_hdr_paddr = self.paddr_dma0 + 12288;
        let req_ptr = req_hdr_vaddr as *mut u32;
        *req_ptr.add(0) = if is_write { VIRTIO_BLK_T_OUT } else { VIRTIO_BLK_T_IN };
        *req_ptr.add(1) = 0; // ioprio
        let sector_ptr = (req_hdr_vaddr + 8) as *mut u64;
        *sector_ptr = lba;

        // Status byte at req_hdr_vaddr + 16 (initialized to 0xFF)
        let status_vaddr = req_hdr_vaddr + 16;
        let status_paddr = req_hdr_paddr + 16;
        *(status_vaddr as *mut u8) = 0xFF;

        // Populate Descriptor 0: Request Header (read-only by device)
        *desc_table.add(0) = VirtqDesc {
            addr: req_hdr_paddr as u64,
            len: 16,
            flags: VRING_DESC_F_NEXT,
            next: 1,
        };

        // Populate Descriptor 1: Data Buffer
        let data_flags = if is_write {
            VRING_DESC_F_NEXT
        } else {
            VRING_DESC_F_NEXT | VRING_DESC_F_WRITE
        };
        *desc_table.add(1) = VirtqDesc {
            addr: buf_paddr as u64,
            len: (count * 512) as u32,
            flags: data_flags,
            next: 2,
        };

        // Populate Descriptor 2: Status Byte (write-only by device)
        *desc_table.add(2) = VirtqDesc {
            addr: status_paddr as u64,
            len: 1,
            flags: VRING_DESC_F_WRITE,
            next: 0,
        };

        compiler_fence(Ordering::SeqCst);

        // Put head descriptor (0) into available ring
        let cur_avail = core::ptr::read_volatile(avail_idx_ptr);
        *avail_ring.add((cur_avail % self.queue_size) as usize) = 0;
        core::ptr::write_volatile(avail_idx_ptr, cur_avail.wrapping_add(1));

        compiler_fence(Ordering::SeqCst);

        // Notify device: write queue index (0) to Notify register
        self.out16(VIRTIO_REG_QUEUE_NOTIFY, 0);

        // Poll used ring for completion
        let target_used = self.last_used_idx.wrapping_add(1);
        for _ in 0..1_000_000 {
            let cur_used = core::ptr::read_volatile(used_idx_ptr);
            if cur_used == target_used {
                self.last_used_idx = cur_used;
                compiler_fence(Ordering::SeqCst);
                let st = *(status_vaddr as *const u8);
                if st == 0 {
                    return Ok(());
                } else {
                    return Err(());
                }
            }
            core::hint::spin_loop();
        }

        Err(())
    }

    // SAFETY: Caller must ensure exclusive controller ownership and valid mapped MMIO/DMA/IOPort caps for `read_sectors`.
    pub unsafe fn read_sectors(&mut self, lba: u64, count: usize, out: &mut [u8]) -> Result<(), ()> {
        if count == 0 || out.len() < count * 512 {
            return Err(());
        }
        self.exec_request(false, lba, count, self.paddr_dma0 + 16384)?;
        let src = core::slice::from_raw_parts((DMA_VADDR + 16384) as *const u8, count * 512);
        out[..count * 512].copy_from_slice(src);
        Ok(())
    }

    // SAFETY: Caller must ensure exclusive controller ownership and valid mapped MMIO/DMA/IOPort caps for `write_sectors`.
    pub unsafe fn write_sectors(&mut self, lba: u64, count: usize, data: &[u8]) -> Result<(), ()> {
        if count == 0 || data.len() < count * 512 {
            return Err(());
        }
        let dst = core::slice::from_raw_parts_mut((DMA_VADDR + 16384) as *mut u8, count * 512);
        dst.copy_from_slice(&data[..count * 512]);
        self.exec_request(true, lba, count, self.paddr_dma0 + 16384)?;
        Ok(())
    }
}
