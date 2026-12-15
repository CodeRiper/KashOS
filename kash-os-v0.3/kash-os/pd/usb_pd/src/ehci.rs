//! KashOS Real EHCI (Enhanced Host Controller Interface) Driver (USB 2.0).
//! Uses capability-confined MMIO (`0x3000_0000`) and DMA pages (`0x3800_0000`, slots 32..48)
//! matching `xhci.rs`. Supports host controller init, `PORTSC` discovery/reset, Async QH/qTD
//! synchronous control transfers, and Interrupt IN polling.

use crate::xhci::{mmio_read32, mmio_write32, XHCI_DMA_VADDR, XHCI_MMIO_VADDR};
use core::sync::atomic::{compiler_fence, Ordering};
use pd_rt::println;
use pd_rt::syscall::sel4_x86_page_get_address;

const OP_USBCMD: usize = 0x00;
const OP_USBSTS: usize = 0x04;
const OP_CTRLDSSEGMENT: usize = 0x10;
const OP_PERIODICLISTBASE: usize = 0x14;
const OP_ASYNCLISTADDR: usize = 0x18;
const OP_CONFIGFLAG: usize = 0x40;
const OP_PORTSC_BASE: usize = 0x44;

const CMD_RUN: u32 = 1 << 0;
const CMD_HCRESET: u32 = 1 << 1;
const CMD_PERIODIC_EN: u32 = 1 << 4;
const CMD_ASYNC_EN: u32 = 1 << 5;

const STS_HCHALTED: u32 = 1 << 12;

pub const EHCI_PORT_CCS: u32 = 1 << 0;
pub const EHCI_PORT_CSC: u32 = 1 << 1;
pub const EHCI_PORT_PE: u32 = 1 << 2;
pub const EHCI_PORT_RESET: u32 = 1 << 8;
pub const EHCI_PORT_LINE_MASK: u32 = 3 << 10;
pub const EHCI_PORT_POWER: u32 = 1 << 12;
pub const EHCI_PORT_OWNER: u32 = 1 << 13;

const QTD_TERMINATE: u32 = 1;
const QTD_STS_ACTIVE: u32 = 1 << 7;
const QTD_STS_HALTED: u32 = 1 << 6;

/// EHCI 64-byte aligned Queue Head (48 hardware bytes + 16 pad).
#[repr(C, align(64))]
#[derive(Clone, Copy)]
pub struct EhciQh {
    pub horiz_link: u32,
    pub ep_char: u32,
    pub ep_caps: u32,
    pub cur_qtd: u32,
    pub next_qtd: u32,
    pub alt_next_qtd: u32,
    pub token: u32,
    pub buf: [u32; 5],
    pub ext_buf: [u32; 5],
}

/// EHCI 32-byte aligned Queue Element Transfer Descriptor.
#[repr(C, align(32))]
#[derive(Clone, Copy)]
pub struct EhciQtd {
    pub next_qtd: u32,
    pub alt_next_qtd: u32,
    pub token: u32,
    pub buf: [u32; 5],
    pub ext_buf: [u32; 5],
}

pub struct EhciController {
    pub mmio_base: usize,
    pub op_base: usize,
    pub n_ports: usize,
    pub addr64: bool,
    pub periodic_vaddr: usize,
    pub periodic_paddr: u64,
    pub async_qh_vaddr: usize,
    pub async_qh_paddr: u64,
    pub work_qh_vaddr: usize,
    pub work_qh_paddr: u64,
    pub qtd_base_vaddr: usize,
    pub qtd_base_paddr: u64,
    pub bounce_vaddr: usize,
    pub bounce_paddr: u64,
    pub int_qh_vaddr: usize,
    pub int_qh_paddr: u64,
    pub int_qtd_vaddr: usize,
    pub int_qtd_paddr: u64,
    pub int_buf_vaddr: usize,
    pub int_buf_paddr: u64,
    pub int_active: bool,
    pub int_max_pkt: u16,
    pub int_toggle: u32,
    pub int_report: [u8; 8],
}

impl EhciController {
    /// Locate a mapped DMA 4 KiB frame's physical address from rootserver-provided slot `32 + page`.
    // SAFETY: Caller must uphold hardware, capability, and pointer preconditions required by `dma_page`.
    unsafe fn dma_page(page: usize) -> (usize, u64) {
        let vaddr = XHCI_DMA_VADDR + page * 4096;
        let paddr = sel4_x86_page_get_address(32 + page).unwrap_or(0) as u64;
        (vaddr, paddr)
    }

    /// Initialize EHCI hardware registers and Async/Periodic DMA rings.
    // SAFETY: Caller must uphold hardware, capability, and pointer preconditions required by `new`.
    pub unsafe fn new() -> Option<Self> {
        let mmio_base = XHCI_MMIO_VADDR;
        let cap0 = mmio_read32(mmio_base);
        let caplength = (cap0 & 0xFF) as usize;
        let hciversion = ((cap0 >> 16) & 0xFFFF) as u16;
        if caplength < 0x10 || caplength == 0xFF {
            println!("[ehci] invalid CAPLENGTH=0x{:02x} at MMIO 0x{:08x}", caplength, mmio_base);
            return None;
        }
        let hcsparams = mmio_read32(mmio_base + 0x04);
        let hccparams = mmio_read32(mmio_base + 0x08);
        let n_ports = (hcsparams & 0x0F) as usize;
        let addr64 = (hccparams & 1) != 0;
        let op_base = mmio_base + caplength;

        println!(
            "[ehci] CAPLENGTH=0x{:x} HCIVERSION=0x{:04x} n_ports={} 64bit={}",
            caplength, hciversion, n_ports, addr64
        );

        // Halt and reset controller
        let cmd = mmio_read32(op_base + OP_USBCMD);
        mmio_write32(op_base + OP_USBCMD, cmd & !(CMD_RUN | CMD_ASYNC_EN | CMD_PERIODIC_EN));
        for _ in 0..200_000 {
            if (mmio_read32(op_base + OP_USBSTS) & STS_HCHALTED) != 0 {
                break;
            }
            core::hint::spin_loop();
        }
        mmio_write32(op_base + OP_USBCMD, CMD_HCRESET);
        for _ in 0..500_000 {
            if (mmio_read32(op_base + OP_USBCMD) & CMD_HCRESET) == 0 {
                break;
            }
            core::hint::spin_loop();
        }

        // DMA Page 0: Periodic Frame List (1024 x 4B links)
        // DMA Page 1: Async reclaim-head QH + work QH + qTDs
        // DMA Page 2: Bounce buffer (4 KiB)
        // DMA Page 3: Interrupt QH + Interrupt qTD + Interrupt buf
        let (per_v, per_p) = Self::dma_page(0);
        let (async_v, async_p) = Self::dma_page(1);
        let (bounce_v, bounce_p) = Self::dma_page(2);
        let (int_v, int_p) = Self::dma_page(3);
        if per_p == 0 || async_p == 0 || bounce_p == 0 || int_p == 0 {
            println!("[ehci] missing DMA physical page addresses");
            return None;
        }

        core::ptr::write_bytes(per_v as *mut u8, 0, 4096);
        core::ptr::write_bytes(async_v as *mut u8, 0, 4096);
        core::ptr::write_bytes(bounce_v as *mut u8, 0, 4096);
        core::ptr::write_bytes(int_v as *mut u8, 0, 4096);

        let fl = core::slice::from_raw_parts_mut(per_v as *mut u32, 1024);
        for e in fl.iter_mut() {
            *e = QTD_TERMINATE;
        }

        // Reclaim-head QH at offset 0 of DMA page 1, pointing to itself.
        let async_qh = &mut *(async_v as *mut EhciQh);
        async_qh.horiz_link = (async_p as u32) | 0x02;
        async_qh.ep_char = 1 << 15; // H=1 (Head of Reclamation List)
        async_qh.next_qtd = QTD_TERMINATE;
        async_qh.alt_next_qtd = QTD_TERMINATE;
        async_qh.token = QTD_STS_HALTED;

        let work_qh_vaddr = async_v + 128;
        let work_qh_paddr = async_p + 128;
        let qtd_base_vaddr = async_v + 256;
        let qtd_base_paddr = async_p + 256;

        let int_qh_vaddr = int_v;
        let int_qh_paddr = int_p;
        let int_qtd_vaddr = int_v + 128;
        let int_qtd_paddr = int_p + 128;
        let int_buf_vaddr = int_v + 512;
        let int_buf_paddr = int_p + 512;

        compiler_fence(Ordering::SeqCst);
        mmio_write32(op_base + OP_CTRLDSSEGMENT, 0);
        mmio_write32(op_base + OP_PERIODICLISTBASE, per_p as u32);
        mmio_write32(op_base + OP_ASYNCLISTADDR, async_p as u32);
        mmio_write32(op_base + OP_CONFIGFLAG, 1);
        mmio_write32(op_base + OP_USBCMD, (8 << 16) | CMD_RUN);
        for _ in 0..100_000 {
            if (mmio_read32(op_base + OP_USBSTS) & STS_HCHALTED) == 0 {
                break;
            }
            core::hint::spin_loop();
        }

        // Enable power on every root port when Port Power Control (PPC) is set
        if (hcsparams & (1 << 4)) != 0 {
            for p in 1..=n_ports {
                let reg = op_base + OP_PORTSC_BASE + (p - 1) * 4;
                let v = mmio_read32(reg);
                mmio_write32(reg, (v & !(EHCI_PORT_CSC)) | EHCI_PORT_POWER);
            }
            for _ in 0..200_000 {
                core::hint::spin_loop();
            }
        }

        println!(
            "[ehci] controller started USBSTS=0x{:08x} CONFIGFLAG={}",
            mmio_read32(op_base + OP_USBSTS),
            mmio_read32(op_base + OP_CONFIGFLAG)
        );

        Some(Self {
            mmio_base,
            op_base,
            n_ports,
            addr64,
            periodic_vaddr: per_v,
            periodic_paddr: per_p,
            async_qh_vaddr: async_v,
            async_qh_paddr: async_p,
            work_qh_vaddr,
            work_qh_paddr,
            qtd_base_vaddr,
            qtd_base_paddr,
            bounce_vaddr: bounce_v,
            bounce_paddr: bounce_p,
            int_qh_vaddr,
            int_qh_paddr,
            int_qtd_vaddr,
            int_qtd_paddr,
            int_buf_vaddr,
            int_buf_paddr,
            int_active: false,
            int_max_pkt: 8,
            int_toggle: 0,
            int_report: [0u8; 8],
        })
    }

    /// Read `PORTSC` register for 1-based root port `port`.
    // SAFETY: Caller must ensure valid mapped EHCI MMIO window for `read_portsc`.
    pub unsafe fn read_portsc(&self, port: usize) -> u32 {
        mmio_read32(self.op_base + OP_PORTSC_BASE + (port - 1) * 4)
    }

    /// Issue USB 2.0 EHCI port reset; returns true if port became enabled (High-Speed device present).
    // SAFETY: Caller must ensure valid mapped EHCI MMIO window for `reset_port`.
    pub unsafe fn reset_port(&mut self, port: usize) -> bool {
        let reg = self.op_base + OP_PORTSC_BASE + (port - 1) * 4;
        let sc = mmio_read32(reg);
        if (sc & EHCI_PORT_CCS) == 0 {
            return false;
        }
        // Full/Low speed companion check (LineStatus == 0b01 -> release ownership to companion)
        if (sc & EHCI_PORT_LINE_MASK) == (1 << 10) {
            mmio_write32(reg, sc | EHCI_PORT_OWNER);
            return false;
        }
        let val = (sc & !(EHCI_PORT_PE | EHCI_PORT_CSC)) | EHCI_PORT_RESET;
        mmio_write32(reg, val);
        for _ in 0..800_000 {
            core::hint::spin_loop();
        }
        mmio_write32(reg, mmio_read32(reg) & !EHCI_PORT_RESET);
        for _ in 0..400_000 {
            let after = mmio_read32(reg);
            if (after & EHCI_PORT_RESET) == 0 {
                return (after & EHCI_PORT_PE) != 0;
            }
            core::hint::spin_loop();
        }
        (mmio_read32(reg) & EHCI_PORT_PE) != 0
    }

    /// Execute a synchronous control transfer (`dir_in=true` => DATA IN, else DATA OUT/0-len) via Async QH.
    // SAFETY: Caller must ensure exclusive EHCI ownership and valid mapped DMA pages for `control_xfer`.
    unsafe fn control_xfer(
        &mut self,
        dev_addr: u8,
        max_pkt: u16,
        eps: u32,
        hub_addr: u8,
        hub_port: u8,
        bm_req: u8,
        b_req: u8,
        w_val: u16,
        w_idx: u16,
        w_len: u16,
        dir_in: bool,
    ) -> Option<&'static [u8]> {
        let len = (w_len as usize).min(2048);
        let setup_v = self.bounce_vaddr;
        let setup_p = self.bounce_paddr as u32;
        let data_v = self.bounce_vaddr + 64;
        let data_p = (self.bounce_paddr + 64) as u32;

        let setup_slice = core::slice::from_raw_parts_mut(setup_v as *mut u8, 8);
        setup_slice[0] = bm_req;
        setup_slice[1] = b_req;
        setup_slice[2..4].copy_from_slice(&w_val.to_le_bytes());
        setup_slice[4..6].copy_from_slice(&w_idx.to_le_bytes());
        setup_slice[6..8].copy_from_slice(&w_len.to_le_bytes());

        let q0 = &mut *(self.qtd_base_vaddr as *mut EhciQtd);
        let q1 = &mut *((self.qtd_base_vaddr + 64) as *mut EhciQtd);
        let q2 = &mut *((self.qtd_base_vaddr + 128) as *mut EhciQtd);
        *q0 = EhciQtd {
            next_qtd: QTD_TERMINATE,
            alt_next_qtd: QTD_TERMINATE,
            token: 0,
            buf: [0; 5],
            ext_buf: [0; 5],
        };
        *q1 = *q0;
        *q2 = *q0;

        let q1_p = (self.qtd_base_paddr + 64) as u32;
        let q2_p = (self.qtd_base_paddr + 128) as u32;

        // SETUP qTD (PID=2, toggle=0, 8 bytes)
        q0.next_qtd = if len > 0 { q1_p } else { q2_p };
        q0.alt_next_qtd = QTD_TERMINATE;
        q0.token = (8u32 << 16) | (3u32 << 10) | (2u32 << 8) | QTD_STS_ACTIVE;
        q0.buf[0] = setup_p;

        if len > 0 {
            let pid = if dir_in { 1u32 } else { 0u32 };
            q1.next_qtd = q2_p;
            q1.alt_next_qtd = QTD_TERMINATE;
            q1.token = (1u32 << 31) | ((len as u32) << 16) | (3u32 << 10) | (pid << 8) | QTD_STS_ACTIVE;
            q1.buf[0] = data_p;
        }

        // STATUS qTD (toggle=1, opposite PID, IOC=1)
        let status_pid = if len > 0 && dir_in { 0u32 } else { 1u32 };
        let status_qtd = if len > 0 { q2 } else { q2 };
        status_qtd.next_qtd = QTD_TERMINATE;
        status_qtd.alt_next_qtd = QTD_TERMINATE;
        status_qtd.token = (1u32 << 31) | (1u32 << 15) | (3u32 << 10) | (status_pid << 8) | QTD_STS_ACTIVE;

        let work_qh = &mut *(self.work_qh_vaddr as *mut EhciQh);
        let head_qh = &mut *(self.async_qh_vaddr as *mut EhciQh);
        *work_qh = EhciQh {
            horiz_link: (self.async_qh_paddr as u32) | 0x02,
            ep_char: (dev_addr as u32)
                | ((eps & 3) << 12)
                | (1 << 14) // dtc=1
                | (((max_pkt.max(8) as u32) & 0x7FF) << 16)
                | (if eps != 2 { 1 << 27 } else { 0 }), // C=1 for FS/LS control
            ep_caps: (1u32 << 30) | (((hub_addr as u32) & 0x7F) << 16) | (((hub_port as u32) & 0x7F) << 23),
            cur_qtd: 0,
            next_qtd: self.qtd_base_paddr as u32,
            alt_next_qtd: QTD_TERMINATE,
            token: 0,
            buf: [0; 5],
            ext_buf: [0; 5],
        };

        compiler_fence(Ordering::SeqCst);
        head_qh.horiz_link = (self.work_qh_paddr as u32) | 0x02;
        compiler_fence(Ordering::SeqCst);

        let cmd = mmio_read32(self.op_base + OP_USBCMD);
        mmio_write32(self.op_base + OP_USBCMD, cmd | CMD_ASYNC_EN);

        let mut ok = false;
        for _ in 0..800_000 {
            let tok = core::ptr::read_volatile(&status_qtd.token);
            if (tok & QTD_STS_ACTIVE) == 0 {
                ok = (tok & QTD_STS_HALTED) == 0;
                break;
            }
            core::hint::spin_loop();
        }

        head_qh.horiz_link = (self.async_qh_paddr as u32) | 0x02;
        compiler_fence(Ordering::SeqCst);
        if !ok {
            return None;
        }
        Some(core::slice::from_raw_parts(data_v as *const u8, len))
    }

    /// Issue an IN control request with explicit speed and hub split-transaction routing.
    // SAFETY: Caller must uphold hardware, capability, and pointer preconditions required by `control_in_dev`.
    pub unsafe fn control_in_dev(
        &mut self,
        dev_addr: u8,
        max_pkt: u16,
        eps: u32,
        hub_addr: u8,
        hub_port: u8,
        bm_req: u8,
        b_req: u8,
        w_val: u16,
        w_idx: u16,
        w_len: u16,
    ) -> Option<&'static [u8]> {
        self.control_xfer(
            dev_addr, max_pkt, eps, hub_addr, hub_port, bm_req, b_req, w_val, w_idx, w_len, true,
        )
    }

    /// Issue an OUT/no-data control request with explicit speed and hub split-transaction routing.
    // SAFETY: Caller must uphold hardware, capability, and pointer preconditions required by `control_out_dev`.
    pub unsafe fn control_out_dev(
        &mut self,
        dev_addr: u8,
        max_pkt: u16,
        eps: u32,
        hub_addr: u8,
        hub_port: u8,
        bm_req: u8,
        b_req: u8,
        w_val: u16,
        w_idx: u16,
    ) -> bool {
        self.control_xfer(
            dev_addr, max_pkt, eps, hub_addr, hub_port, bm_req, b_req, w_val, w_idx, 0, false,
        )
        .is_some()
    }

    /// Issue a standard IN control request (e.g. `GET_DESCRIPTOR`).
    // SAFETY: Caller must uphold hardware, capability, and pointer preconditions required by `control_in`.
    pub unsafe fn control_in(
        &mut self,
        dev_addr: u8,
        bm_req: u8,
        b_req: u8,
        w_val: u16,
        w_idx: u16,
        w_len: u16,
    ) -> Option<&'static [u8]> {
        self.control_xfer(dev_addr, 64, 2, 0, 0, bm_req, b_req, w_val, w_idx, w_len, true)
    }

    /// Issue a standard OUT/no-data control request (`SET_ADDRESS`, `SET_CONFIGURATION`, etc.).
    // SAFETY: Caller must uphold hardware, capability, and pointer preconditions required by `control_out`.
    pub unsafe fn control_out(
        &mut self,
        dev_addr: u8,
        bm_req: u8,
        b_req: u8,
        w_val: u16,
        w_idx: u16,
    ) -> bool {
        self.control_xfer(dev_addr, 64, 2, 0, 0, bm_req, b_req, w_val, w_idx, 0, false)
            .is_some()
    }

    /// Configure Periodic Schedule Interrupt IN QH + qTD for an EHCI/hub-routed HID endpoint.
    // SAFETY: Caller must uphold hardware, capability, and pointer preconditions required by `configure_interrupt_in`.
    pub unsafe fn configure_interrupt_in(
        &mut self,
        dev_addr: u8,
        ep_num: u8,
        max_pkt: u16,
        eps: u32,
        hub_addr: u8,
        hub_port: u8,
    ) {
        let len = (max_pkt as u32).clamp(1, 8);
        self.int_max_pkt = len as u16;
        self.int_toggle = 0;

        let qtd = &mut *(self.int_qtd_vaddr as *mut EhciQtd);
        *qtd = EhciQtd {
            next_qtd: QTD_TERMINATE,
            alt_next_qtd: QTD_TERMINATE,
            token: (len << 16) | (3 << 10) | (1 << 8) | QTD_STS_ACTIVE,
            buf: [self.int_buf_paddr as u32, 0, 0, 0, 0],
            ext_buf: [0; 5],
        };

        let cmask: u32 = if eps != 2 { 0x1C } else { 0 };
        let qh = &mut *(self.int_qh_vaddr as *mut EhciQh);
        *qh = EhciQh {
            horiz_link: QTD_TERMINATE,
            ep_char: (dev_addr as u32)
                | (((ep_num & 0x0F) as u32) << 8)
                | ((eps & 3) << 12)
                | (1 << 14) // dtc=1
                | (len << 16),
            ep_caps: (1u32 << 30)
                | 0x01u32 // S-mask microframe 0
                | (cmask << 8)
                | (((hub_addr as u32) & 0x7F) << 16)
                | (((hub_port as u32) & 0x7F) << 23),
            cur_qtd: 0,
            next_qtd: self.int_qtd_paddr as u32,
            alt_next_qtd: QTD_TERMINATE,
            token: 0,
            buf: [0; 5],
            ext_buf: [0; 5],
        };

        let fl = core::slice::from_raw_parts_mut(self.periodic_vaddr as *mut u32, 1024);
        let qh_link = (self.int_qh_paddr as u32) | 0x02;
        for idx in (0..1024).step_by(8) {
            fl[idx] = qh_link;
        }
        compiler_fence(Ordering::SeqCst);
        let cmd = mmio_read32(self.op_base + OP_USBCMD);
        mmio_write32(self.op_base + OP_USBCMD, cmd | CMD_PERIODIC_EN);
        self.int_active = true;
        println!(
            "[ehci] periodic Interrupt IN armed addr={} ep={} eps={} hub=({},{}) max_pkt={}",
            dev_addr, ep_num, eps, hub_addr, hub_port, len
        );
    }

    /// Poll active EHCI Interrupt IN qTD and re-arm on completion.
    // SAFETY: Caller must uphold hardware, capability, and pointer preconditions required by `poll_interrupt_in`.
    pub unsafe fn poll_interrupt_in(&mut self) -> Option<[u8; 8]> {
        if !self.int_active {
            return None;
        }
        let qtd = &mut *(self.int_qtd_vaddr as *mut EhciQtd);
        let tok = core::ptr::read_volatile(&qtd.token);
        if (tok & QTD_STS_ACTIVE) != 0 {
            return None;
        }
        let ok = (tok & QTD_STS_HALTED) == 0;
        let mut out = [0u8; 8];
        if ok {
            let src = core::slice::from_raw_parts(self.int_buf_vaddr as *const u8, 8);
            out.copy_from_slice(src);
            self.int_report = out;
            self.int_toggle ^= 1u32 << 31;
        }
        // Re-arm qTD + QH overlay
        let qh = &mut *(self.int_qh_vaddr as *mut EhciQh);
        qtd.next_qtd = QTD_TERMINATE;
        qtd.alt_next_qtd = QTD_TERMINATE;
        qtd.buf[0] = self.int_buf_paddr as u32;
        let len = (self.int_max_pkt as u32).clamp(1, 8);
        qtd.token = self.int_toggle | (len << 16) | (3 << 10) | (1 << 8) | QTD_STS_ACTIVE;
        qh.cur_qtd = 0;
        qh.token = 0;
        qh.next_qtd = self.int_qtd_paddr as u32;
        compiler_fence(Ordering::SeqCst);
        if ok { Some(out) } else { None }
    }
}
