//! Minimal real NVMe 1.4 MMIO driver (`nvme-pd` / `storage-pd` secondary NVMe probe).
//! Uses CacheDisabled MMIO BAR0 mapped at `mmio_vaddr` (`>= 0x4000` bytes covering
//! controller regs `0x0000..0x0FFF` and doorbell stride regs at `0x1000+`) and
//! 5 pinned 4 KiB DMA frames:
//!   - page 0: Admin Submission Queue (ASQ)
//!   - page 1: Admin Completion Queue (ACQ)
//!   - page 2: I/O Submission Queue (IOSQ, qid=1)
//!   - page 3: I/O Completion Queue (IOCQ, qid=1)
//!   - page 4: 4 KiB Data / Identify Controller buffer

use core::sync::atomic::{compiler_fence, Ordering};
use pd_rt::println;
use pd_rt::syscall::sel4_x86_page_get_address;

const NVME_CAP: usize = 0x00;
const NVME_VS: usize = 0x08;
const NVME_CC: usize = 0x14;
const NVME_CSTS: usize = 0x1C;
const NVME_AQA: usize = 0x24;
const NVME_ASQ: usize = 0x28;
const NVME_ACQ: usize = 0x30;
const NVME_DOORBELL_BASE: usize = 0x1000;

const NVME_ADMIN_CREATE_IOSQ: u8 = 0x01;
const NVME_ADMIN_CREATE_IOCQ: u8 = 0x05;
const NVME_ADMIN_IDENTIFY: u8 = 0x06;
const NVME_CMD_READ: u8 = 0x02;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct NvmeSqe {
    cdw0: u32,
    nsid: u32,
    rsvd: u64,
    mptr: u64,
    prp1: u64,
    prp2: u64,
    cdw10: u32,
    cdw11: u32,
    cdw12: u32,
    cdw13: u32,
    cdw14: u32,
    cdw15: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct NvmeCqe {
    dw0: u32,
    dw1: u32,
    sq_head_id: u32,
    status_cid: u32,
}

pub struct NvmeDriver {
    mmio_vaddr: usize,
    dma_vaddr: usize,
    dma_slot_base: usize,
    db_stride: usize,
    asq_tail: usize,
    acq_head: usize,
    acq_phase: u16,
    iosq_tail: usize,
    iocq_head: usize,
    iocq_phase: u16,
    cid: u16,
    paddr_asq: u64,
    paddr_acq: u64,
    paddr_iosq: u64,
    paddr_iocq: u64,
    paddr_data: u64,
}

impl NvmeDriver {
    pub const fn new(mmio_vaddr: usize, dma_vaddr: usize, dma_slot_base: usize) -> Self {
        Self {
            mmio_vaddr,
            dma_vaddr,
            dma_slot_base,
            db_stride: 4,
            asq_tail: 0,
            acq_head: 0,
            acq_phase: 1,
            iosq_tail: 0,
            iocq_head: 0,
            iocq_phase: 1,
            cid: 1,
            paddr_asq: 0,
            paddr_acq: 0,
            paddr_iosq: 0,
            paddr_iocq: 0,
            paddr_data: 0,
        }
    }

    // SAFETY: Caller maps CacheDisabled NVMe BAR0 at `self.mmio_vaddr`.
    #[inline(always)]
    unsafe fn r32(&self, off: usize) -> u32 {
        core::ptr::read_volatile((self.mmio_vaddr + off) as *const u32)
    }

    // SAFETY: Caller maps CacheDisabled NVMe BAR0 at `self.mmio_vaddr`.
    #[inline(always)]
    unsafe fn r64(&self, off: usize) -> u64 {
        let lo = self.r32(off) as u64;
        let hi = self.r32(off + 4) as u64;
        lo | (hi << 32)
    }

    // SAFETY: Caller maps CacheDisabled NVMe BAR0 at `self.mmio_vaddr`.
    #[inline(always)]
    unsafe fn w32(&self, off: usize, v: u32) {
        core::ptr::write_volatile((self.mmio_vaddr + off) as *mut u32, v);
    }

    // SAFETY: Caller maps CacheDisabled NVMe BAR0 at `self.mmio_vaddr`.
    #[inline(always)]
    unsafe fn w64(&self, off: usize, v: u64) {
        self.w32(off, v as u32);
        self.w32(off + 4, (v >> 32) as u32);
    }

    #[inline(always)]
    fn next_cid(&mut self) -> u16 {
        let c = self.cid;
        self.cid = self.cid.wrapping_add(1).max(1);
        c
    }

    // SAFETY: Caller provides valid exclusively mapped NVMe BAR0 MMIO and 5 pinned 4K DMA frames.
    unsafe fn wait_ready(&self, want: bool) -> bool {
        for _ in 0..500_000 {
            let rdy = (self.r32(NVME_CSTS) & 1) != 0;
            if rdy == want {
                return true;
            }
            core::hint::spin_loop();
        }
        false
    }

    // SAFETY: Caller ensures exclusive ownership of Admin queues.
    unsafe fn submit_admin(&mut self, mut sqe: NvmeSqe) -> Result<NvmeCqe, u16> {
        let cid = self.next_cid();
        sqe.cdw0 = (sqe.cdw0 & 0x0000_FFFF) | ((cid as u32) << 16);
        let sq = self.dma_vaddr as *mut NvmeSqe;
        core::ptr::write_volatile(sq.add(self.asq_tail), sqe);
        self.asq_tail = (self.asq_tail + 1) & 15;
        compiler_fence(Ordering::SeqCst);
        self.w32(NVME_DOORBELL_BASE, self.asq_tail as u32);

        let cq = (self.dma_vaddr + 0x1000) as *const NvmeCqe;
        for _ in 0..1_000_000 {
            let cqe = core::ptr::read_volatile(cq.add(self.acq_head));
            let phase = ((cqe.status_cid >> 16) & 1) as u16;
            if phase == self.acq_phase {
                self.acq_head = (self.acq_head + 1) & 15;
                if self.acq_head == 0 {
                    self.acq_phase ^= 1;
                }
                self.w32(NVME_DOORBELL_BASE + self.db_stride, self.acq_head as u32);
                let status = ((cqe.status_cid >> 17) & 0x7FFF) as u16;
                if status == 0 {
                    return Ok(cqe);
                }
                return Err(status);
            }
            core::hint::spin_loop();
        }
        Err(0xFFFF)
    }

    // SAFETY: Caller ensures exclusive ownership of I/O queue 1.
    unsafe fn submit_io_read(&mut self, lba: u64, out_512: &mut [u8; 512]) -> Result<(), u16> {
        core::ptr::write_bytes((self.dma_vaddr + 0x4000) as *mut u8, 0, 512);
        let cid = self.next_cid();
        let sqe = NvmeSqe {
            cdw0: (NVME_CMD_READ as u32) | ((cid as u32) << 16),
            nsid: 1,
            prp1: self.paddr_data,
            cdw10: lba as u32,
            cdw11: (lba >> 32) as u32,
            cdw12: 0, // 0 = 1 logical block (nlb-1)
            ..Default::default()
        };
        let sq = (self.dma_vaddr + 0x2000) as *mut NvmeSqe;
        core::ptr::write_volatile(sq.add(self.iosq_tail), sqe);
        self.iosq_tail = (self.iosq_tail + 1) & 15;
        compiler_fence(Ordering::SeqCst);
        self.w32(NVME_DOORBELL_BASE + 2 * self.db_stride, self.iosq_tail as u32);

        let cq = (self.dma_vaddr + 0x3000) as *const NvmeCqe;
        for _ in 0..1_000_000 {
            let cqe = core::ptr::read_volatile(cq.add(self.iocq_head));
            let phase = ((cqe.status_cid >> 16) & 1) as u16;
            if phase == self.iocq_phase {
                self.iocq_head = (self.iocq_head + 1) & 15;
                if self.iocq_head == 0 {
                    self.iocq_phase ^= 1;
                }
                self.w32(NVME_DOORBELL_BASE + 3 * self.db_stride, self.iocq_head as u32);
                let status = ((cqe.status_cid >> 17) & 0x7FFF) as u16;
                if status != 0 {
                    return Err(status);
                }
                core::ptr::copy_nonoverlapping(
                    (self.dma_vaddr + 0x4000) as *const u8,
                    out_512.as_mut_ptr(),
                    512,
                );
                return Ok(());
            }
            core::hint::spin_loop();
        }
        Err(0xFFFF)
    }

    /// Initializes the NVMe controller, runs Identify Controller, creates I/O Q1, and reads LBA 0.
    // SAFETY: Caller provides mapped BAR0 MMIO (`>= 0x4000`) and 5 pinned 4 KiB DMA frames.
    pub unsafe fn init_and_probe_lba0(&mut self) -> Result<[u8; 512], ()> {
        let cap = self.r64(NVME_CAP);
        let vs = self.r32(NVME_VS);
        if cap == 0 || cap == u64::MAX {
            return Err(());
        }
        let dstrd = ((cap >> 32) & 0xF) as usize;
        self.db_stride = 4usize << dstrd;

        self.paddr_asq = sel4_x86_page_get_address(self.dma_slot_base).map_err(|_| ())? as u64;
        self.paddr_acq = sel4_x86_page_get_address(self.dma_slot_base + 1).map_err(|_| ())? as u64;
        self.paddr_iosq = sel4_x86_page_get_address(self.dma_slot_base + 2).map_err(|_| ())? as u64;
        self.paddr_iocq = sel4_x86_page_get_address(self.dma_slot_base + 3).map_err(|_| ())? as u64;
        self.paddr_data = sel4_x86_page_get_address(self.dma_slot_base + 4).map_err(|_| ())? as u64;

        // Zero all 5 DMA pages
        core::ptr::write_bytes(self.dma_vaddr as *mut u8, 0, 5 * 4096);

        // Disable controller and wait CSTS.RDY == 0
        self.w32(NVME_CC, 0);
        if !self.wait_ready(false) {
            println!("[nvme] FAIL: timeout waiting CSTS.RDY=0");
            return Err(());
        }

        // Configure 16-entry Admin CQ/SQ (0-based -> 15)
        self.w32(NVME_AQA, (15 << 16) | 15);
        self.w64(NVME_ASQ, self.paddr_asq);
        self.w64(NVME_ACQ, self.paddr_acq);
        compiler_fence(Ordering::SeqCst);

        // Enable controller: EN=1, CSS=NVM(0), MPS=0(4K), IOSQES=6(64B), IOCQES=4(16B)
        let cc = 1u32 | (6 << 16) | (4 << 20);
        self.w32(NVME_CC, cc);
        if !self.wait_ready(true) {
            println!("[nvme] FAIL: timeout waiting CSTS.RDY=1");
            return Err(());
        }

        // Identify Controller (CNS=1)
        let id_sqe = NvmeSqe {
            cdw0: NVME_ADMIN_IDENTIFY as u32,
            nsid: 0,
            prp1: self.paddr_data,
            cdw10: 1,
            ..Default::default()
        };
        if let Err(st) = self.submit_admin(id_sqe) {
            println!("[nvme] FAIL: Identify Controller status=0x{:x}", st);
            return Err(());
        }
        let mut model = [0u8; 40];
        core::ptr::copy_nonoverlapping((self.dma_vaddr + 0x4000 + 24) as *const u8, model.as_mut_ptr(), 40);
        let model_str = core::str::from_utf8(&model).unwrap_or("?").trim();
        println!(
            "[nvme] init OK vs={}.{} model=\"{}\" db_stride={}",
            vs >> 16,
            (vs >> 8) & 0xFF,
            model_str,
            self.db_stride
        );

        // Create I/O Completion Queue (qid=1, qsize=16, PC=1)
        let cq_sqe = NvmeSqe {
            cdw0: NVME_ADMIN_CREATE_IOCQ as u32,
            prp1: self.paddr_iocq,
            cdw10: (15 << 16) | 1,
            cdw11: 1, // Physically Contiguous
            ..Default::default()
        };
        if let Err(st) = self.submit_admin(cq_sqe) {
            println!("[nvme] FAIL: Create IOCQ status=0x{:x}", st);
            return Err(());
        }

        // Create I/O Submission Queue (qid=1, qsize=16, PC=1, cqid=1)
        let sq_sqe = NvmeSqe {
            cdw0: NVME_ADMIN_CREATE_IOSQ as u32,
            prp1: self.paddr_iosq,
            cdw10: (15 << 16) | 1,
            cdw11: (1 << 16) | 1,
            ..Default::default()
        };
        if let Err(st) = self.submit_admin(sq_sqe) {
            println!("[nvme] FAIL: Create IOSQ status=0x{:x}", st);
            return Err(());
        }

        let mut sec0 = [0u8; 512];
        if let Err(st) = self.submit_io_read(0, &mut sec0) {
            println!("[nvme] FAIL: LBA0 Read status=0x{:x}", st);
            return Err(());
        }
        // Print printable ASCII prefix of LBA 0
        let mut plen = 0usize;
        while plen < 64 && sec0[plen] >= 0x20 && sec0[plen] < 0x7F {
            plen += 1;
        }
        let ascii = core::str::from_utf8(&sec0[..plen]).unwrap_or("");
        println!("[nvme] LBA0 read OK bytes=512 ascii=\"{}\"", ascii);
        Ok(sec0)
    }
}
