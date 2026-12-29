//! KashOS Real xHCI (Extensible Host Controller Interface) Driver.
//! Direct MMIO control of xHCI hardware (QEMU `qemu-xhci` / real PC hardware).
//! Follows xHCI Specification Revision 1.2:
//! 1. Capability & Operational register discovery.
//! 2. BIOS Handover (`USBLEGSUP`).
//! 3. Controller Halt & Reset (`USBCMD.HCRST`, `USBSTS.CNR`).
//! 4. Ring allocation: DCBAA, Command Ring, Event Ring with ERST.
//! 5. Interrupter configuration & Doorbell dispatch.
//! 6. Port detection (`PORTSC`), Reset, Speed discovery.
//! 7. Slot allocation, Address Device, `GET_DESCRIPTOR` control transfers over Transfer Ring.


use pd_rt::println;
use pd_rt::syscall::sel4_x86_page_get_address;

pub const XHCI_MMIO_VADDR: usize = 0x3000_0000;
pub const XHCI_DMA_VADDR: usize = 0x3800_0000;

// Capability Register Offsets
pub const CAP_CAPLENGTH: usize = 0x00;
pub const CAP_HCIVERSION: usize = 0x02;
pub const CAP_HCSPARAMS1: usize = 0x04;
pub const CAP_HCSPARAMS2: usize = 0x08;
pub const CAP_HCSPARAMS3: usize = 0x0C;
pub const CAP_HCCPARAMS1: usize = 0x10;
pub const CAP_DBOFF: usize = 0x14;
pub const CAP_RTSOFF: usize = 0x18;

// Operational Register Offsets (relative to op_base)
pub const OP_USBCMD: usize = 0x00;
pub const OP_USBSTS: usize = 0x04;
pub const OP_PAGESIZE: usize = 0x08;
pub const OP_DNCTRL: usize = 0x14;
pub const OP_CRCR: usize = 0x18;
pub const OP_DCBAAP: usize = 0x30;
pub const OP_CONFIG: usize = 0x38;
pub const OP_PORTSC_BASE: usize = 0x400;

// USBCMD bits
pub const CMD_RUN: u32 = 1 << 0;
pub const CMD_HCRST: u32 = 1 << 1;
pub const CMD_INTE: u32 = 1 << 2;

// USBSTS bits
pub const STS_HCH: u32 = 1 << 0;
pub const STS_HSE: u32 = 1 << 2;
pub const STS_EINT: u32 = 1 << 3;
pub const STS_PCD: u32 = 1 << 4;
pub const STS_CNR: u32 = 1 << 11;

// PORTSC bits
pub const PORT_CCS: u32 = 1 << 0;
pub const PORT_PED: u32 = 1 << 1;
pub const PORT_PR: u32 = 1 << 4;
pub const PORT_PP: u32 = 1 << 9;
pub const PORT_CSC: u32 = 1 << 17;
pub const PORT_PEC: u32 = 1 << 18;
pub const PORT_PRC: u32 = 1 << 21;

// TRB Types
pub const TRB_NORMAL: u32 = 1;
pub const TRB_SETUP: u32 = 2;
pub const TRB_DATA: u32 = 3;
pub const TRB_STATUS: u32 = 4;
pub const TRB_LINK: u32 = 6;
pub const TRB_ENABLE_SLOT: u32 = 9;
pub const TRB_DISABLE_SLOT: u32 = 10;
pub const TRB_ADDRESS_DEVICE: u32 = 11;
pub const TRB_CONFIGURE_EP: u32 = 12;
pub const TRB_EVALUATE_CTX: u32 = 13;
pub const TRB_TRANSFER_EVENT: u32 = 32;
pub const TRB_CMD_COMPLETION: u32 = 33;
pub const TRB_PORT_STATUS_CHANGE: u32 = 34;

#[repr(C, align(16))]
#[derive(Clone, Copy, Default, Debug)]
pub struct Trb {
    pub parameter: u64,
    pub status: u32,
    pub control: u32,
}

#[repr(C, align(64))]
#[derive(Clone, Copy, Default)]
pub struct ErstEntry {
    pub ring_segment_base_address: u64,
    pub ring_segment_size: u16,
    pub rsvd: [u16; 3],
}

// SAFETY: Caller must ensure mapped CacheDisabled MMIO window is valid for `mmio_read32`.
#[inline(always)]
pub unsafe fn mmio_read32(addr: usize) -> u32 {
    core::ptr::read_volatile(addr as *const u32)
}

// SAFETY: Caller must ensure mapped CacheDisabled MMIO window is valid for `mmio_write32`.
#[inline(always)]
pub unsafe fn mmio_write32(addr: usize, val: u32) {
    core::ptr::write_volatile(addr as *mut u32, val);
}

// SAFETY: Caller must ensure mapped CacheDisabled MMIO window is valid for `mmio_read64`.
#[inline(always)]
pub unsafe fn mmio_read64(addr: usize) -> u64 {
    core::ptr::read_volatile(addr as *const u64)
}

// SAFETY: Caller must ensure mapped CacheDisabled MMIO window is valid for `mmio_write64`.
#[inline(always)]
pub unsafe fn mmio_write64(addr: usize, val: u64) {
    core::ptr::write_volatile(addr as *mut u64, val);
}

pub struct XhciController {
    pub mmio_base: usize,
    pub op_base: usize,
    pub rt_base: usize,
    pub db_base: usize,
    pub caplength: usize,
    pub max_slots: usize,
    pub max_ports: usize,
    pub max_intrs: usize,
    pub csz: usize, // 32 or 64 byte context size

    pub cmd_ring_vaddr: usize,
    pub cmd_ring_paddr: u64,
    pub cmd_cycle: u32,
    pub cmd_enqueue: usize,

    pub event_ring_vaddr: usize,
    pub event_ring_paddr: u64,
    pub event_cycle: u32,
    pub event_dequeue: usize,

    pub dcbaa_vaddr: usize,
    pub dcbaa_paddr: u64,

    pub bounce_vaddr: usize,
    pub bounce_paddr: u64,

    pub ep0_enqueue: [usize; 64],
    pub ep0_cycle: [u32; 64],
    pub ep1_enqueue: [usize; 64],
    pub ep1_cycle: [u32; 64],
    pub ep1_report_buf: [u8; 8],
    pub ep1_active: [bool; 64],
    pub bulk_out_enqueue: usize,
    pub bulk_out_cycle: u32,
    pub bulk_in_enqueue: usize,
    pub bulk_in_cycle: u32,
    pub bulk_tag: u32,
    pub deferred_hid: [(u8, [u8; 8]); 16],
    pub deferred_head: usize,
    pub deferred_tail: usize,
}

impl XhciController {
    /// Initialize xHCI hardware from MMIO and DMA pages.
    // SAFETY: Caller must uphold hardware, capability, and pointer preconditions required by `new`.
    pub unsafe fn new() -> Option<Self> {
        let mmio_base = XHCI_MMIO_VADDR;

        let b0 = core::ptr::read_volatile(mmio_base as *const u8);
        let b1 = core::ptr::read_volatile((mmio_base + 1) as *const u8);
        let b2 = core::ptr::read_volatile((mmio_base + 2) as *const u8);
        let b3 = core::ptr::read_volatile((mmio_base + 3) as *const u8);
        let caplength = b0 as usize;
        if caplength == 0 || caplength == 0xFF {
            println!("[xhci] controller not present at MMIO 0x{:08x} (bytes={:02x} {:02x} {:02x} {:02x})", mmio_base, b0, b1, b2, b3);
            return None;
        }

        let hciversion = core::ptr::read_volatile((mmio_base + CAP_HCIVERSION) as *const u16);
        let hcsparams1 = mmio_read32(mmio_base + CAP_HCSPARAMS1);
        let hcsparams2 = mmio_read32(mmio_base + CAP_HCSPARAMS2);
        let hcsparams3 = mmio_read32(mmio_base + CAP_HCSPARAMS3);
        let hccparams1 = mmio_read32(mmio_base + CAP_HCCPARAMS1);
        let dboff = mmio_read32(mmio_base + CAP_DBOFF) as usize;
        let rtsoff = mmio_read32(mmio_base + CAP_RTSOFF) as usize;

        let max_slots = (hcsparams1 & 0xFF) as usize;
        let max_intrs = ((hcsparams1 >> 8) & 0x7FF) as usize;
        let max_ports = ((hcsparams1 >> 24) & 0xFF) as usize;
        let csz = if (hccparams1 & 0x04) != 0 { 64 } else { 32 };
        let xecp = ((hccparams1 >> 16) & 0xFFFF) as usize;

        println!(
            "[xhci] cap len=0x{:02x} hciver=0x{:04x} hcsparams1=0x{:08x} (slots={} ports={} intrs={})",
            caplength, hciversion, hcsparams1, max_slots, max_ports, max_intrs
        );
        println!(
            "[xhci] hcsparams2=0x{:08x} hcsparams3=0x{:08x} hccparams1=0x{:08x} (csz={} xecp=0x{:x})",
            hcsparams2, hcsparams3, hccparams1, csz, xecp
        );

        let op_base = mmio_base + caplength;
        let rt_base = mmio_base + rtsoff;
        let db_base = mmio_base + dboff;

        // 1. BIOS Handover via USBLEGSUP
        if xecp != 0 {
            let legsup_addr = mmio_base + (xecp * 4);
            let legsup = mmio_read32(legsup_addr);
            let cap_id = (legsup & 0xFF) as u8;
            if cap_id == 1 {
                // USB Legacy Support
                let bios_owned = (legsup & (1 << 16)) != 0;
                println!(
                    "[xhci] USBLEGSUP capability at offset 0x{:x}: reg=0x{:08x} bios_owned={}",
                    xecp * 4, legsup, bios_owned
                );
                if bios_owned {
                    println!("[xhci] acquiring OS ownership from BIOS...");
                    mmio_write32(legsup_addr, legsup | (1 << 24)); // Set OS Owned Semaphore
                    let mut wait = 0usize;
                    while (mmio_read32(legsup_addr) & (1 << 16)) != 0 && wait < 100_000 {
                        core::hint::spin_loop();
                        wait += 1;
                    }
                    // Disable legacy SMIs
                    mmio_write32(legsup_addr + 4, 0);
                    println!("[xhci] BIOS handover complete: reg=0x{:08x}", mmio_read32(legsup_addr));
                }
            }
        }

        // 2. Halt controller if running
        let mut usbsts = mmio_read32(op_base + OP_USBSTS);
        if (usbsts & STS_HCH) == 0 {
            let cmd = mmio_read32(op_base + OP_USBCMD);
            mmio_write32(op_base + OP_USBCMD, cmd & !CMD_RUN);
            let mut wait = 0usize;
            while (mmio_read32(op_base + OP_USBSTS) & STS_HCH) == 0 && wait < 200_000 {
                core::hint::spin_loop();
                wait += 1;
            }
        }

        // 3. Controller Reset
        mmio_write32(op_base + OP_USBCMD, CMD_HCRST);
        let mut wait = 0usize;
        while (mmio_read32(op_base + OP_USBCMD) & CMD_HCRST) != 0 && wait < 500_000 {
            core::hint::spin_loop();
            wait += 1;
        }
        wait = 0;
        while (mmio_read32(op_base + OP_USBSTS) & STS_CNR) != 0 && wait < 500_000 {
            core::hint::spin_loop();
            wait += 1;
        }
        usbsts = mmio_read32(op_base + OP_USBSTS);
        println!("[xhci] reset ok usbsts=0x{:x}", usbsts);

        // 4. Resolve physical addresses of allocated DMA pages (slots 32..47)
        let page_paddr = |slot: usize| -> u64 {
            // SAFETY: VSpace / IOPort / IOSpace capability syscall within authorized driver or rootserver slots.
            unsafe { sel4_x86_page_get_address(32 + slot).unwrap_or(0) as u64 }
        };

        let paddr_p0 = page_paddr(0); // DCBAA
        let paddr_p1 = page_paddr(1); // Command Ring
        let paddr_p2 = page_paddr(2); // ERST + Event Ring
        let paddr_p4 = page_paddr(4); // Bounce Data Buffer (0..512 control, 512.. EP1 per-slot)

        if paddr_p0 == 0 || paddr_p1 == 0 || paddr_p2 == 0 {
            println!("[xhci] warning: DMA pages not mapped via seL4 caps, using identity fallback");
        }
        let dcbaa_paddr = if paddr_p0 != 0 { paddr_p0 } else { (XHCI_DMA_VADDR + 0 * 4096) as u64 };
        let cmd_ring_paddr = if paddr_p1 != 0 { paddr_p1 } else { (XHCI_DMA_VADDR + 1 * 4096) as u64 };
        let erst_paddr = if paddr_p2 != 0 { paddr_p2 } else { (XHCI_DMA_VADDR + 2 * 4096) as u64 };
        let event_ring_paddr = erst_paddr + 64;
        let bounce_paddr = if paddr_p4 != 0 { paddr_p4 } else { (XHCI_DMA_VADDR + 4 * 4096) as u64 };

        println!(
            "[xhci] dma memory: dcbaa=0x{:x} cmd_ring=0x{:x} event_ring=0x{:x} bounce=0x{:x}",
            dcbaa_paddr, cmd_ring_paddr, event_ring_paddr, bounce_paddr
        );

        let dcbaa_vaddr = XHCI_DMA_VADDR + 0 * 4096;
        let cmd_ring_vaddr = XHCI_DMA_VADDR + 1 * 4096;
        let erst_vaddr = XHCI_DMA_VADDR + 2 * 4096;
        let event_ring_vaddr = erst_vaddr + 64;
        let bounce_vaddr = XHCI_DMA_VADDR + 4 * 4096;

        // Zero out initial tables
        core::ptr::write_bytes(dcbaa_vaddr as *mut u8, 0, 4096);
        core::ptr::write_bytes(cmd_ring_vaddr as *mut u8, 0, 4096);
        core::ptr::write_bytes(erst_vaddr as *mut u8, 0, 4096);
        core::ptr::write_bytes(bounce_vaddr as *mut u8, 0, 4096);

        // Configure ERST entry 0
        let erst = erst_vaddr as *mut ErstEntry;
        (*erst).ring_segment_base_address = event_ring_paddr;
        (*erst).ring_segment_size = 256;

        // 5. Set MaxSlotsEn
        let enabled_slots = if max_slots > 8 { 8 } else { max_slots.max(1) };
        mmio_write32(op_base + OP_CONFIG, enabled_slots as u32);

        // 6. Set DCBAAP
        mmio_write64(op_base + OP_DCBAAP, dcbaa_paddr);

        // 7. Set CRCR (Command Ring Control Register with Cycle Bit = 1)
        mmio_write64(op_base + OP_CRCR, cmd_ring_paddr | 1);

        // 8. Configure Interrupter 0
        let rt_intr0 = rt_base + 0x20;
        mmio_write32(rt_intr0 + 0x08, 1); // ERSTSZ = 1
        mmio_write64(rt_intr0 + 0x18, event_ring_paddr | 0x08); // ERDP (clear EHB)
        mmio_write64(rt_intr0 + 0x10, erst_paddr); // ERSTBA
        mmio_write32(rt_intr0 + 0x00, 2); // IMAN: Interrupt Enable

        // 9. Run Controller (USBCMD.RS = 1, INTE = 1)
        mmio_write32(op_base + OP_USBCMD, CMD_RUN | CMD_INTE);

        let mut wait_run = 0usize;
        while (mmio_read32(op_base + OP_USBSTS) & STS_HCH) != 0 && wait_run < 200_000 {
            core::hint::spin_loop();
            wait_run += 1;
        }

        let sts_now = mmio_read32(op_base + OP_USBSTS);
        println!("[xhci] running usbsts=0x{:x}", sts_now);

        Some(Self {
            mmio_base,
            op_base,
            rt_base,
            db_base,
            caplength,
            max_slots: enabled_slots,
            max_ports,
            max_intrs,
            csz,
            cmd_ring_vaddr,
            cmd_ring_paddr,
            cmd_cycle: 1,
            cmd_enqueue: 0,
            event_ring_vaddr,
            event_ring_paddr,
            event_cycle: 1,
            event_dequeue: 0,
            dcbaa_vaddr,
            dcbaa_paddr,
            bounce_vaddr,
            bounce_paddr,
            ep0_enqueue: [0; 64],
            ep0_cycle: [1; 64],
            ep1_enqueue: [0; 64],
            ep1_cycle: [1; 64],
            ep1_report_buf: [0; 8],
            ep1_active: [false; 64],
            bulk_out_enqueue: 0,
            bulk_out_cycle: 1,
            bulk_in_enqueue: 0,
            bulk_in_cycle: 1,
            bulk_tag: 1,
            deferred_hid: [(0, [0; 8]); 16],
            deferred_head: 0,
            deferred_tail: 0,
        })
    }

    /// Submit a command TRB to Command Ring, ring Doorbell 0, and wait for completion.
    // SAFETY: Caller must uphold hardware, capability, and pointer preconditions required by `send_command`.
    pub unsafe fn send_command(&mut self, mut trb: Trb) -> Option<Trb> {
        let ring = self.cmd_ring_vaddr as *mut Trb;
        let idx = self.cmd_enqueue;

        trb.control = (trb.control & !1) | self.cmd_cycle;
        core::ptr::write_volatile(ring.add(idx), trb);

        self.cmd_enqueue += 1;
        if self.cmd_enqueue >= 255 {
            // Write Link TRB at end
            let link = ring.add(255);
            (*link).parameter = self.cmd_ring_paddr;
            (*link).status = 0;
            (*link).control = (TRB_LINK << 10) | (1 << 1) | self.cmd_cycle;
            self.cmd_enqueue = 0;
            self.cmd_cycle ^= 1;
        }

        // Ring Host Controller Doorbell (Slot 0, Target 0)
        mmio_write32(self.db_base, 0);

        // Wait for Command Completion Event on Event Ring
        self.wait_event(TRB_CMD_COMPLETION)
    }

    /// Poll Event Ring for a specific TRB event type
    // SAFETY: Caller must uphold hardware, capability, and pointer preconditions required by `wait_event`.
    pub unsafe fn wait_event(&mut self, target_type: u32) -> Option<Trb> {
        let ev_ring = self.event_ring_vaddr as *mut Trb;
        let rt_intr0 = self.rt_base + 0x20;
        if (mmio_read32(self.op_base + OP_USBSTS) & STS_EINT) != 0 {
            mmio_write32(self.op_base + OP_USBSTS, STS_EINT);
            mmio_write32(rt_intr0, 3);
        }
        // Clear pending EINT / IMAN.IP before scanning Event Ring
        if (mmio_read32(self.op_base + OP_USBSTS) & STS_EINT) != 0 {
            mmio_write32(self.op_base + OP_USBSTS, STS_EINT);
            mmio_write32(rt_intr0, 3); // W1C IP (bit 0), keep IE=1 (bit 1)
        }

        for _ in 0..200_000 {
            let trb = core::ptr::read_volatile(ev_ring.add(self.event_dequeue));
            let c = trb.control & 1;
            if c == self.event_cycle {
                let ev_type = (trb.control >> 10) & 0x3F;
                self.event_dequeue += 1;
                if self.event_dequeue >= 256 {
                    self.event_dequeue = 0;
                    self.event_cycle ^= 1;
                }
                // Advance ERDP
                let erdp_val = self.event_ring_paddr + (self.event_dequeue * 16) as u64;
                mmio_write64(rt_intr0 + 0x18, erdp_val | 0x08);

                if ev_type == target_type {
                    return Some(trb);
                }
            }
            core::hint::spin_loop();
        }
        None
    }

    /// Read Port Status and Control Register for a port (1-based)
    // SAFETY: Caller must uphold hardware, capability, and pointer preconditions required by `read_portsc`.
    pub unsafe fn read_portsc(&self, port: usize) -> u32 {
        let reg = self.op_base + OP_PORTSC_BASE + (port - 1) * 0x10;
        mmio_read32(reg)
    }

    /// Write Port Status and Control Register for a port (1-based)
    // SAFETY: Caller must uphold hardware, capability, and pointer preconditions required by `write_portsc`.
    pub unsafe fn write_portsc(&self, port: usize, val: u32) {
        let reg = self.op_base + OP_PORTSC_BASE + (port - 1) * 0x10;
        mmio_write32(reg, val);
    }

    /// Reset and initialize a connected USB port
    // SAFETY: Caller must uphold hardware, capability, and pointer preconditions required by `reset_port`.
    pub unsafe fn reset_port(&mut self, port: usize) -> bool {
        let mut portsc = self.read_portsc(port);
        // Preserve PP (bit 9), avoid clearing W1C bits
        let clean = portsc & !0x000E_0000;
        self.write_portsc(port, clean | PORT_PR | PORT_PP);

        let mut wait = 0usize;
        while (self.read_portsc(port) & PORT_PR) != 0 && wait < 200_000 {
            core::hint::spin_loop();
            wait += 1;
        }

        portsc = self.read_portsc(port);
        let ped = (portsc & PORT_PED) != 0;
        let speed = (portsc >> 10) & 0xF;
        let speed_str = match speed {
            1 => "Full (12 Mbps)",
            2 => "Low (1.5 Mbps)",
            3 => "High (480 Mbps)",
            4 => "Super (5 Gbps)",
            _ => "Unknown",
        };
        println!(
            "[xhci] port {} reset complete: ped={} speed={} ({})",
            port, ped, speed, speed_str
        );
        ped
    }

    /// Issue Enable Slot command to allocate a device slot
    // SAFETY: Caller must uphold hardware, capability, and pointer preconditions required by `enable_slot`.
    pub unsafe fn enable_slot(&mut self) -> Option<u8> {
        let trb = Trb {
            parameter: 0,
            status: 0,
            control: (TRB_ENABLE_SLOT << 10),
        };
        if let Some(resp) = self.send_command(trb) {
            let slot_id = (resp.control >> 24) as u8;
            let code = (resp.status >> 24) & 0xFF;
            if code == 1 && slot_id > 0 {
                return Some(slot_id);
            }
        }
        None
    }

    // SAFETY: Caller must ensure exclusive controller ownership and valid mapped MMIO/DMA/IOPort caps for `dma_page`.
    #[inline]
    unsafe fn dma_page(&self, page: usize) -> (usize, u64) {
        let vaddr = XHCI_DMA_VADDR + page * 4096;
        let paddr = sel4_x86_page_get_address(32 + page).unwrap_or(vaddr) as u64;
        (vaddr, paddr)
    }

    /// Disjoint 2 KiB Transfer Ring (128 TRBs) per slot_id (1..=6) across 3 pages.
    // SAFETY: Caller must ensure exclusive controller ownership and valid mapped MMIO/DMA/IOPort caps for `slot_ring`.
    #[inline]
    unsafe fn slot_ring(&self, base_page: usize, slot_id: u8) -> (usize, u64) {
        let s = slot_id.saturating_sub(1).min(5) as usize;
        let (pv, pp) = self.dma_page(base_page + (s / 2));
        let off = (s % 2) * 2048;
        (pv + off, pp + off as u64)
    }

    /// Disjoint 2 KiB Device Output Context per slot_id (1..=10) across pages 5..=9.
    // SAFETY: Caller must ensure exclusive controller ownership and valid mapped MMIO/DMA/IOPort caps for `slot_out_ctx`.
    #[inline]
    unsafe fn slot_out_ctx(&self, slot_id: u8) -> (usize, u64) {
        let s = slot_id.saturating_sub(1).min(9) as usize;
        let (pv, pp) = self.dma_page(5 + (s / 2));
        let off = (s % 2) * 2048;
        (pv + off, pp + off as u64)
    }

    #[inline]
    fn ep1_bounce_offset(slot_id: u8) -> usize {
        512 + (slot_id.saturating_sub(1).min(55) as usize) * 64
    }

    /// Address Device (BSR=0) with optional Hub Route String + TT routing for hub children.
    // SAFETY: Caller must uphold hardware, capability, and pointer preconditions required by `address_device_routed`.
    pub unsafe fn address_device_routed(
        &mut self,
        slot_id: u8,
        port: usize,
        route_str: u32,
        speed: u32,
        tt_hub_slot: u8,
        tt_port: u8,
    ) -> bool {
        let (in_ctx_vaddr, in_ctx_paddr) = self.dma_page(3);
        let (out_ctx_vaddr, out_ctx_paddr) = self.slot_out_ctx(slot_id);
        let (ep0_ring_vaddr, ep0_ring_paddr) = self.slot_ring(10, slot_id);

        core::ptr::write_bytes(in_ctx_vaddr as *mut u8, 0, 4096);
        core::ptr::write_bytes(out_ctx_vaddr as *mut u8, 0, 2048);
        core::ptr::write_bytes(ep0_ring_vaddr as *mut u8, 0, 2048);

        let dcbaa = self.dcbaa_vaddr as *mut u64;
        *dcbaa.add(slot_id as usize) = out_ctx_paddr;

        let in_ctrl = in_ctx_vaddr as *mut u32;
        *in_ctrl.add(1) = 0x03;

        let slot_ctx = (in_ctx_vaddr + self.csz) as *mut u32;
        *slot_ctx.add(0) = (1 << 27) | (speed << 20) | (route_str & 0xFFFFF);
        *slot_ctx.add(1) = (port as u32) << 16;
        if tt_hub_slot != 0 && speed < 3 {
            *slot_ctx.add(2) = (tt_hub_slot as u32) | ((tt_port as u32) << 8);
        }

        let ep0_ctx = (in_ctx_vaddr + 2 * self.csz) as *mut u32;
        let max_pkt: u32 = if speed == 4 { 512 } else if speed == 3 { 64 } else { 8 };
        *ep0_ctx.add(1) = (3 << 1) | (4 << 3) | (max_pkt << 16);
        let ep0_ptr = ep0_ctx.add(2) as *mut u64;
        *ep0_ptr = ep0_ring_paddr | 1;
        *ep0_ctx.add(4) = 8;

        if (slot_id as usize) < 64 {
            self.ep0_enqueue[slot_id as usize] = 0;
            self.ep0_cycle[slot_id as usize] = 1;
        }

        let trb = Trb {
            parameter: in_ctx_paddr,
            status: 0,
            control: (TRB_ADDRESS_DEVICE << 10) | ((slot_id as u32) << 24),
        };
        if let Some(resp) = self.send_command(trb) {
            let code = (resp.status >> 24) & 0xFF;
            return code == 1;
        }
        false
    }

    /// Configure Input Context and send Address Device command
    // SAFETY: Caller must uphold hardware, capability, and pointer preconditions required by `address_device`.
    pub unsafe fn address_device(&mut self, slot_id: u8, port: usize, speed: u32) -> bool {
        self.address_device_routed(slot_id, port, 0, speed, 0, 0)
    }

    /// Mark an addressed xHCI slot as a USB Hub (`Hub=1`, `NumberOfPorts=n_ports`) via Evaluate Context.
    // SAFETY: Caller must uphold hardware, capability, and pointer preconditions required by `configure_hub_slot`.
    pub unsafe fn configure_hub_slot(&mut self, slot_id: u8, port: usize, speed: u32, n_ports: u8) -> bool {
        let (in_ctx_vaddr, in_ctx_paddr) = self.dma_page(3);
        core::ptr::write_bytes(in_ctx_vaddr as *mut u8, 0, 4096);
        let in_ctrl = in_ctx_vaddr as *mut u32;
        *in_ctrl.add(1) = 0x01; // Slot Context only
        let slot_ctx = (in_ctx_vaddr + self.csz) as *mut u32;
        *slot_ctx.add(0) = (1 << 27) | (1 << 26) | (speed << 20);
        *slot_ctx.add(1) = ((port as u32) << 16) | ((n_ports as u32) << 24);
        let trb = Trb {
            parameter: in_ctx_paddr,
            status: 0,
            control: (TRB_EVALUATE_CTX << 10) | ((slot_id as u32) << 24),
        };
        self.send_command(trb).map(|r| ((r.status >> 24) & 0xFF) == 1).unwrap_or(false)
    }

    /// Execute arbitrary USB Control IN transfer (Setup -> Data IN -> Status OUT)
    // SAFETY: Caller must uphold hardware, capability, and pointer preconditions required by `control_in`.
    pub unsafe fn control_in(
        &mut self,
        slot_id: u8,
        req_type: u8,
        request: u8,
        value: u16,
        index: u16,
        length: u16,
    ) -> Option<&'static [u8]> {
        let (ep0_ring_vaddr, ep0_ring_paddr) = self.slot_ring(10, slot_id);
        let ep0_ring = ep0_ring_vaddr as *mut Trb;

        let slot_idx = (slot_id as usize).min(63);
        let mut idx = self.ep0_enqueue[slot_idx];
        let mut cycle = self.ep0_cycle[slot_idx];

        if idx + 3 >= 127 {
            let link = ep0_ring.add(idx);
            core::ptr::write_volatile(link, Trb {
                parameter: ep0_ring_paddr,
                status: 0,
                control: (TRB_LINK << 10) | (1 << 1) | cycle,
            });
            idx = 0;
            cycle ^= 1;
            self.ep0_cycle[slot_idx] = cycle;
        }

        core::ptr::write_bytes(self.bounce_vaddr as *mut u8, 0, (length as usize).min(512));

        let setup_val: u64 = (req_type as u64)
            | ((request as u64) << 8)
            | ((value as u64) << 16)
            | ((index as u64) << 32)
            | ((length as u64) << 48);

        let trb_setup = Trb {
            parameter: setup_val,
            status: 8,
            control: (TRB_SETUP << 10) | (3 << 16) | (1 << 6) | cycle,
        };

        let trb_data = Trb {
            parameter: self.bounce_paddr,
            status: length as u32,
            control: (TRB_DATA << 10) | (1 << 16) | cycle,
        };

        let trb_status = Trb {
            parameter: 0,
            status: 0,
            control: (TRB_STATUS << 10) | (1 << 5) | cycle,
        };

        core::ptr::write_volatile(ep0_ring.add(idx), trb_setup);
        core::ptr::write_volatile(ep0_ring.add(idx + 1), trb_data);
        core::ptr::write_volatile(ep0_ring.add(idx + 2), trb_status);

        self.ep0_enqueue[slot_idx] = idx + 3;

        let db_slot = self.db_base + (slot_id as usize * 4);
        mmio_write32(db_slot, 1);

        if let Some(resp) = self.wait_event(TRB_TRANSFER_EVENT) {
            let code = (resp.status >> 24) & 0xFF;
            if code == 1 || code == 13 {
                let slice = core::slice::from_raw_parts(self.bounce_vaddr as *const u8, length as usize);
                return Some(slice);
            }
        }
        None
    }

    /// Execute arbitrary USB Control OUT transfer without data stage (Setup -> Status IN)
    // SAFETY: Caller must uphold hardware, capability, and pointer preconditions required by `control_out`.
    pub unsafe fn control_out(
        &mut self,
        slot_id: u8,
        req_type: u8,
        request: u8,
        value: u16,
        index: u16,
    ) -> bool {
        let (ep0_ring_vaddr, ep0_ring_paddr) = self.slot_ring(10, slot_id);
        let ep0_ring = ep0_ring_vaddr as *mut Trb;

        let slot_idx = (slot_id as usize).min(63);
        let mut idx = self.ep0_enqueue[slot_idx];
        let mut cycle = self.ep0_cycle[slot_idx];

        if idx + 2 >= 127 {
            let link = ep0_ring.add(idx);
            core::ptr::write_volatile(link, Trb {
                parameter: ep0_ring_paddr,
                status: 0,
                control: (TRB_LINK << 10) | (1 << 1) | cycle,
            });
            idx = 0;
            cycle ^= 1;
            self.ep0_cycle[slot_idx] = cycle;
        }

        let setup_val: u64 = (req_type as u64)
            | ((request as u64) << 8)
            | ((value as u64) << 16)
            | ((index as u64) << 32);

        let trb_setup = Trb {
            parameter: setup_val,
            status: 8,
            control: (TRB_SETUP << 10) | (1 << 6) | cycle,
        };

        let trb_status = Trb {
            parameter: 0,
            status: 0,
            control: (TRB_STATUS << 10) | (1 << 16) | (1 << 5) | cycle,
        };

        core::ptr::write_volatile(ep0_ring.add(idx), trb_setup);
        core::ptr::write_volatile(ep0_ring.add(idx + 1), trb_status);

        self.ep0_enqueue[slot_idx] = idx + 2;

        let db_slot = self.db_base + (slot_id as usize * 4);
        mmio_write32(db_slot, 1);

        if let Some(resp) = self.wait_event(TRB_TRANSFER_EVENT) {
            let code = (resp.status >> 24) & 0xFF;
            return code == 1 || code == 13;
        }
        false
    }

    /// Execute USB GET_DESCRIPTOR control transfer on EP0 Transfer Ring
    // SAFETY: Caller must uphold hardware, capability, and pointer preconditions required by `get_descriptor`.
    pub unsafe fn get_descriptor(
        &mut self,
        slot_id: u8,
        desc_type: u8,
        desc_index: u8,
        length: u16,
    ) -> Option<&'static [u8]> {
        self.control_in(
            slot_id,
            0x80,
            0x06,
            ((desc_type as u16) << 8) | (desc_index as u16),
            0,
            length,
        )
    }

    /// Configure Endpoint 1 IN (Interrupt IN, DCI 3) with optional hub route/TT routing.
    // SAFETY: Caller must uphold hardware, capability, and pointer preconditions required by `configure_ep1_in_routed`.
    pub unsafe fn configure_ep1_in_routed(
        &mut self,
        slot_id: u8,
        port: usize,
        route_str: u32,
        speed: u32,
        tt_hub_slot: u8,
        tt_port: u8,
        max_pkt: u16,
    ) -> bool {
        let slot_idx = (slot_id as usize).min(63);
        let (in_ctx_vaddr, in_ctx_paddr) = self.dma_page(3);
        let (ep1_ring_vaddr, ep1_ring_paddr) = self.slot_ring(13, slot_id);
        let b_off = Self::ep1_bounce_offset(slot_id);

        core::ptr::write_bytes(ep1_ring_vaddr as *mut u8, 0, 2048);
        self.ep1_enqueue[slot_idx] = 0;
        self.ep1_cycle[slot_idx] = 1;

        core::ptr::write_bytes(in_ctx_vaddr as *mut u8, 0, 4096);

        let in_ctrl = in_ctx_vaddr as *mut u32;
        *in_ctrl.add(0) = 0;
        *in_ctrl.add(1) = (1 << 0) | (1 << 3);

        let slot_ctx = (in_ctx_vaddr + self.csz) as *mut u32;
        *slot_ctx.add(0) = (3 << 27) | (speed << 20) | (route_str & 0xFFFFF);
        *slot_ctx.add(1) = (port as u32) << 16;
        if tt_hub_slot != 0 && speed < 3 {
            *slot_ctx.add(2) = (tt_hub_slot as u32) | ((tt_port as u32) << 8);
        }

        // EP1 IN Context (offset 4 * self.csz for DCI 3): Interrupt IN
        let ep1_ctx = (in_ctx_vaddr + 4 * self.csz) as *mut u32;
        *ep1_ctx.add(0) = 3 << 16; // Interval = 3 (1 ms / 8 frames)
        *ep1_ctx.add(1) = (3 << 1) | (7 << 3) | ((max_pkt as u32) << 16); // CErr=3, EP Type=7 (Interrupt IN), MaxPacketSize
        let ep1_ptr = ep1_ctx.add(2) as *mut u64;
        *ep1_ptr = ep1_ring_paddr | 1; // DCS = 1
        *ep1_ctx.add(4) = (max_pkt as u32) | ((max_pkt as u32) << 16); // Average TRB length, Max ESIT Payload

        let trb = Trb {
            parameter: in_ctx_paddr,
            status: 0,
            control: (TRB_CONFIGURE_EP << 10) | ((slot_id as u32) << 24),
        };

        let conf_ok = if let Some(resp) = self.send_command(trb) {
            let code = (resp.status >> 24) & 0xFF;
            code == 1
        } else {
            false
        };

        println!(
            "[xhci] configure_ep1_in slot={} dci=3 ring=0x{:x} status={}",
            slot_id, ep1_ring_paddr, if conf_ok { "SUCCESS" } else { "FAILED" }
        );

        if conf_ok {
            // Enqueue initial Normal TRB on EP1 IN ring using slot's dedicated bounce slice
            let ep1_ring = ep1_ring_vaddr as *mut Trb;
            let buf_paddr = self.bounce_paddr + b_off as u64;
            core::ptr::write_bytes((self.bounce_vaddr + b_off) as *mut u8, 0, 16);
            let trb_norm = Trb {
                parameter: buf_paddr,
                status: max_pkt as u32,
                control: (TRB_NORMAL << 10) | (1 << 5) | (1 << 2) | self.ep1_cycle[slot_idx],
            };
            core::ptr::write_volatile(ep1_ring.add(0), trb_norm);
            self.ep1_enqueue[slot_idx] = 1;

            // Ring doorbell for slot_id, target 3 (DCI 3 = EP1 IN)
            let db_slot = self.db_base + (slot_id as usize * 4);
            mmio_write32(db_slot, 3);
            self.ep1_active[slot_idx] = true;
            return true;
        }
        false
    }

    /// Configure Endpoint 1 IN (Interrupt IN, DCI 3) for a root-port HID pointing device or keyboard.
    // SAFETY: Caller must uphold hardware, capability, and pointer preconditions required by `configure_ep1_in`.
    pub unsafe fn configure_ep1_in(&mut self, slot_id: u8, port: usize, speed: u32, max_pkt: u16) -> bool {
        self.configure_ep1_in_routed(slot_id, port, 0, speed, 0, 0, max_pkt)
    }

    /// Non-blocking poll for next incoming HID report on the shared xHCI Event Ring.
    /// Returns `(slot_id, report_slice)` for any active EP1 IN slot without dropping sibling slots' events.
    // SAFETY: Caller must uphold hardware, capability, and pointer preconditions required by `poll_next_ep1_in`.
    pub unsafe fn poll_next_ep1_in(&mut self) -> Option<(u8, &'static [u8])> {
        if self.deferred_head != self.deferred_tail {
            let (ds, buf) = self.deferred_hid[self.deferred_head];
            self.deferred_head = (self.deferred_head + 1) % 16;
            self.ep1_report_buf = buf;
            let slice = core::slice::from_raw_parts(self.ep1_report_buf.as_ptr(), 8);
            return Some((ds, slice));
        }
        let ev_ring = self.event_ring_vaddr as *mut Trb;
        let rt_intr0 = self.rt_base + 0x20;
        if (mmio_read32(self.op_base + OP_USBSTS) & STS_EINT) != 0 {
            mmio_write32(self.op_base + OP_USBSTS, STS_EINT);
            mmio_write32(rt_intr0, 3); // W1C IP (bit 0), keep IE=1 (bit 1)
        }

        for _ in 0..32 {
            let trb = core::ptr::read_volatile(ev_ring.add(self.event_dequeue));
            let c = trb.control & 1;
            if c != self.event_cycle {
                break;
            }
            let ev_type = (trb.control >> 10) & 0x3F;
            let ev_slot = (trb.control >> 24) as u8;
            let ev_ep = (trb.control >> 16) & 0x1F;

            self.event_dequeue += 1;
            if self.event_dequeue >= 256 {
                self.event_dequeue = 0;
                self.event_cycle ^= 1;
            }
            let erdp_val = self.event_ring_paddr + (self.event_dequeue * 16) as u64;
            mmio_write64(rt_intr0 + 0x18, erdp_val | 0x08);

            let slot_idx = (ev_slot as usize).min(63);
            if ev_type == TRB_TRANSFER_EVENT && ev_slot > 0 && ev_ep == 3 && self.ep1_active[slot_idx] {
                let code = (trb.status >> 24) & 0xFF;
                if code == 1 || code == 13 {
                    let b_off = Self::ep1_bounce_offset(ev_slot);
                    // Success or Short Packet: copy report from slot's dedicated bounce slice
                    let src = (self.bounce_vaddr + b_off) as *const u8;
                    for j in 0..8 {
                        self.ep1_report_buf[j] = core::ptr::read_volatile(src.add(j));
                    }

                    // Re-enqueue next Normal TRB on this slot's 2 KiB EP1 IN transfer ring
                    let (ep1_ring_vaddr, ep1_ring_paddr) = self.slot_ring(13, ev_slot);
                    let ep1_ring = ep1_ring_vaddr as *mut Trb;
                    let mut idx = self.ep1_enqueue[slot_idx];
                    let mut cycle = self.ep1_cycle[slot_idx];

                    if idx >= 126 {
                        let link = ep1_ring.add(idx);
                        core::ptr::write_volatile(link, Trb {
                            parameter: ep1_ring_paddr,
                            status: 0,
                            control: (TRB_LINK << 10) | (1 << 1) | cycle,
                        });
                        idx = 0;
                        cycle ^= 1;
                        self.ep1_cycle[slot_idx] = cycle;
                    }

                    core::ptr::write_bytes((self.bounce_vaddr + b_off) as *mut u8, 0, 16);
                    let trb_norm = Trb {
                        parameter: self.bounce_paddr + b_off as u64,
                        status: 8,
                        control: (TRB_NORMAL << 10) | (1 << 5) | (1 << 2) | cycle,
                    };
                    core::ptr::write_volatile(ep1_ring.add(idx), trb_norm);
                    self.ep1_enqueue[slot_idx] = idx + 1;

                    // Ring doorbell for ev_slot, target 3 (DCI 3)
                    let db_slot = self.db_base + (ev_slot as usize * 4);
                    mmio_write32(db_slot, 3);

                    let slice = core::slice::from_raw_parts(self.ep1_report_buf.as_ptr(), 8);
                    return Some((ev_slot, slice));
                } else {
                    println!(
                        "[xhci] EP1 IN transfer error slot={} code={} -> re-arming ring",
                        ev_slot, code
                    );
                    let (ep1_ring_vaddr, ep1_ring_paddr) = self.slot_ring(13, ev_slot);
                    let ep1_ring = ep1_ring_vaddr as *mut Trb;
                    let mut idx = self.ep1_enqueue[slot_idx];
                    let mut cycle = self.ep1_cycle[slot_idx];
                    if idx >= 126 {
                        let link = ep1_ring.add(idx);
                        core::ptr::write_volatile(link, Trb {
                            parameter: ep1_ring_paddr,
                            status: 0,
                            control: (TRB_LINK << 10) | (1 << 1) | cycle,
                        });
                        idx = 0;
                        cycle ^= 1;
                        self.ep1_cycle[slot_idx] = cycle;
                    }
                    let b_off = Self::ep1_bounce_offset(ev_slot);
                    core::ptr::write_bytes((self.bounce_vaddr + b_off) as *mut u8, 0, 16);
                    core::ptr::write_volatile(ep1_ring.add(idx), Trb {
                        parameter: self.bounce_paddr + b_off as u64,
                        status: 8,
                        control: (TRB_NORMAL << 10) | (1 << 5) | (1 << 2) | cycle,
                    });
                    self.ep1_enqueue[slot_idx] = idx + 1;
                    mmio_write32(self.db_base + (ev_slot as usize * 4), 3);
                }
            }
        }
        None
    }

    /// Configure Bulk OUT & Bulk IN endpoints on DMA pages 16 (OUT) and 17 (IN).
    // SAFETY: Caller must ensure valid xHCI slot, mapped 20+ DMA 4K pages, and exclusive controller access.
    pub unsafe fn configure_bulk_endpoints(
        &mut self,
        slot_id: u8,
        port: usize,
        speed: u32,
        in_ep: u8,
        in_mps: u16,
        out_ep: u8,
        out_mps: u16,
    ) -> Option<(usize, usize)> {
        let out_dci = ((out_ep & 0x0F) as usize) * 2;
        let in_dci = ((in_ep & 0x0F) as usize) * 2 + 1;
        if out_dci == 0 || in_dci == 0 || out_dci > 31 || in_dci > 31 {
            return None;
        }
        let (in_ctx_vaddr, in_ctx_paddr) = self.dma_page(3);
        let (out_ring_v, out_ring_p) = self.dma_page(16);
        let (in_ring_v, in_ring_p) = self.dma_page(17);

        core::ptr::write_bytes(in_ctx_vaddr as *mut u8, 0, 4096);
        core::ptr::write_bytes(out_ring_v as *mut u8, 0, 4096);
        core::ptr::write_bytes(in_ring_v as *mut u8, 0, 4096);
        self.bulk_out_enqueue = 0;
        self.bulk_out_cycle = 1;
        self.bulk_in_enqueue = 0;
        self.bulk_in_cycle = 1;

        let in_ctrl = in_ctx_vaddr as *mut u32;
        *in_ctrl.add(0) = 0;
        *in_ctrl.add(1) = (1 << 0) | (1u32 << out_dci) | (1u32 << in_dci);

        let max_dci = out_dci.max(in_dci) as u32;
        let slot_ctx = (in_ctx_vaddr + self.csz) as *mut u32;
        *slot_ctx.add(0) = (max_dci << 27) | (speed << 20);
        *slot_ctx.add(1) = (port as u32) << 16;

        let ep_out_ctx = (in_ctx_vaddr + (1 + out_dci) * self.csz) as *mut u32;
        *ep_out_ctx.add(0) = 0;
        *ep_out_ctx.add(1) = (3 << 1) | (2 << 3) | ((out_mps.max(64) as u32) << 16); // Bulk OUT (type 2)
        *(ep_out_ctx.add(2) as *mut u64) = out_ring_p | 1;
        *ep_out_ctx.add(4) = 512;

        let ep_in_ctx = (in_ctx_vaddr + (1 + in_dci) * self.csz) as *mut u32;
        *ep_in_ctx.add(0) = 0;
        *ep_in_ctx.add(1) = (3 << 1) | (6 << 3) | ((in_mps.max(64) as u32) << 16); // Bulk IN (type 6)
        *(ep_in_ctx.add(2) as *mut u64) = in_ring_p | 1;
        *ep_in_ctx.add(4) = 512;

        let trb = Trb {
            parameter: in_ctx_paddr,
            status: 0,
            control: (TRB_CONFIGURE_EP << 10) | ((slot_id as u32) << 24),
        };
        let resp = self.send_command(trb)?;
        let code = (resp.status >> 24) & 0xFF;
        if code == 1 {
            Some((in_dci, out_dci))
        } else {
            println!("[xhci] configure_bulk_endpoints failed code={}", code);
            None
        }
    }

    // SAFETY: Caller ensures `slot_id` and `dci` were configured via `configure_bulk_endpoints`.
    unsafe fn wait_bulk_transfer(&mut self, target_slot: u8, target_dci: usize) -> Option<u32> {
        let ev_ring = self.event_ring_vaddr as *mut Trb;
        let rt_intr0 = self.rt_base + 0x20;
        for _ in 0..2_000_000 {
            let trb = core::ptr::read_volatile(ev_ring.add(self.event_dequeue));
            let c = trb.control & 1;
            if c == self.event_cycle {
                let ev_type = (trb.control >> 10) & 0x3F;
                let ev_slot = (trb.control >> 24) as u8;
                let ev_ep = ((trb.control >> 16) & 0x1F) as usize;
                self.event_dequeue += 1;
                if self.event_dequeue >= 256 {
                    self.event_dequeue = 0;
                    self.event_cycle ^= 1;
                }
                let erdp_val = self.event_ring_paddr + (self.event_dequeue * 16) as u64;
                mmio_write64(rt_intr0 + 0x18, erdp_val | 0x08);

                if ev_type == TRB_TRANSFER_EVENT && ev_slot == target_slot && ev_ep == target_dci {
                    let code = (trb.status >> 24) & 0xFF;
                    return if code == 1 || code == 13 {
                        Some(trb.status & 0x00FF_FFFF)
                    } else {
                        println!("[xhci] bulk transfer error slot={} dci={} code={}", ev_slot, ev_ep, code);
                        None
                    };
                } else if ev_type == TRB_TRANSFER_EVENT && ev_slot > 0 && ev_ep == 3 && self.ep1_active[(ev_slot as usize).min(63)] {
                    // Preserve concurrent HID packet instead of dropping it
                    let code = (trb.status >> 24) & 0xFF;
                    if code == 1 || code == 13 {
                        let b_off = Self::ep1_bounce_offset(ev_slot);
                        let src = (self.bounce_vaddr + b_off) as *const u8;
                        let mut rep = [0u8; 8];
                        for j in 0..8 {
                            rep[j] = core::ptr::read_volatile(src.add(j));
                        }
                        let nxt = (self.deferred_tail + 1) % 16;
                        if nxt != self.deferred_head {
                            self.deferred_hid[self.deferred_tail] = (ev_slot, rep);
                            self.deferred_tail = nxt;
                        }
                        let slot_idx = (ev_slot as usize).min(63);
                        let (ep1_v, ep1_p) = self.slot_ring(13, ev_slot);
                        let ep1_ring = ep1_v as *mut Trb;
                        let mut idx = self.ep1_enqueue[slot_idx];
                        let mut cycle = self.ep1_cycle[slot_idx];
                        if idx >= 126 {
                            core::ptr::write_volatile(ep1_ring.add(idx), Trb {
                                parameter: ep1_p, status: 0, control: (TRB_LINK << 10) | (1 << 1) | cycle,
                            });
                            idx = 0;
                            cycle ^= 1;
                            self.ep1_cycle[slot_idx] = cycle;
                        }
                        core::ptr::write_volatile(ep1_ring.add(idx), Trb {
                            parameter: self.bounce_paddr + b_off as u64,
                            status: 8,
                            control: (TRB_NORMAL << 10) | (1 << 5) | (1 << 2) | cycle,
                        });
                        self.ep1_enqueue[slot_idx] = idx + 1;
                        mmio_write32(self.db_base + (ev_slot as usize * 4), 3);
                    }
                }
            }
            core::hint::spin_loop();
        }
        None
    }

    // SAFETY: Caller ensures valid Bulk ring DMA pages (16=OUT, 17=IN).
    unsafe fn submit_bulk_trb(&mut self, slot_id: u8, dci: usize, is_in: bool, paddr: u64, len: usize) -> Option<u32> {
        let (ring_v, ring_p) = if is_in { self.dma_page(17) } else { self.dma_page(16) };
        let ring = ring_v as *mut Trb;
        let (idx, cyc) = if is_in {
            if self.bulk_in_enqueue >= 250 {
                core::ptr::write_volatile(ring.add(self.bulk_in_enqueue), Trb {
                    parameter: ring_p, status: 0, control: (TRB_LINK << 10) | (1 << 1) | self.bulk_in_cycle,
                });
                self.bulk_in_enqueue = 0;
                self.bulk_in_cycle ^= 1;
            }
            let i = self.bulk_in_enqueue;
            self.bulk_in_enqueue += 1;
            (i, self.bulk_in_cycle)
        } else {
            if self.bulk_out_enqueue >= 250 {
                core::ptr::write_volatile(ring.add(self.bulk_out_enqueue), Trb {
                    parameter: ring_p, status: 0, control: (TRB_LINK << 10) | (1 << 1) | self.bulk_out_cycle,
                });
                self.bulk_out_enqueue = 0;
                self.bulk_out_cycle ^= 1;
            }
            let i = self.bulk_out_enqueue;
            self.bulk_out_enqueue += 1;
            (i, self.bulk_out_cycle)
        };
        let isp = if is_in { 1 << 2 } else { 0 };
        core::ptr::write_volatile(ring.add(idx), Trb {
            parameter: paddr,
            status: len as u32,
            control: (TRB_NORMAL << 10) | (1 << 5) | isp | cyc,
        });
        mmio_write32(self.db_base + (slot_id as usize * 4), dci as u32);
        self.wait_bulk_transfer(slot_id, dci)
    }

    /// Execute one USB Mass Storage Bulk-Only Transport SCSI IN command (`INQUIRY`, `READ CAPACITY`, `READ(10)`).
    // SAFETY: Caller ensures Bulk IN/OUT DCIs are configured and `out_buf.len() <= 4096`.
    pub unsafe fn bot_scsi_in(
        &mut self,
        slot_id: u8,
        in_dci: usize,
        out_dci: usize,
        cdb: &[u8],
        out_buf: &mut [u8],
    ) -> bool {
        let (data_v, data_p) = self.dma_page(18);
        let (ctl_v, ctl_p) = self.dma_page(19);
        let xfer_len = out_buf.len().min(4096);
        let tag = self.bulk_tag;
        self.bulk_tag = self.bulk_tag.wrapping_add(1).max(1);

        let cbw = core::slice::from_raw_parts_mut(ctl_v as *mut u8, 31);
        cbw.fill(0);
        cbw[0..4].copy_from_slice(&0x4342_5355u32.to_le_bytes()); // "USBC"
        cbw[4..8].copy_from_slice(&tag.to_le_bytes());
        cbw[8..12].copy_from_slice(&(xfer_len as u32).to_le_bytes());
        cbw[12] = if xfer_len > 0 { 0x80 } else { 0x00 };
        cbw[13] = 0; // LUN 0
        let clen = cdb.len().min(16);
        cbw[14] = clen as u8;
        cbw[15..15 + clen].copy_from_slice(&cdb[..clen]);

        if self.submit_bulk_trb(slot_id, out_dci, false, ctl_p, 31).is_none() {
            return false;
        }
        if xfer_len > 0 {
            core::ptr::write_bytes(data_v as *mut u8, 0, xfer_len);
            if self.submit_bulk_trb(slot_id, in_dci, true, data_p, xfer_len).is_none() {
                return false;
            }
            for i in 0..xfer_len {
                out_buf[i] = core::ptr::read_volatile((data_v + i) as *const u8);
            }
        }
        let csw_v = ctl_v + 64;
        let csw_p = ctl_p + 64;
        core::ptr::write_bytes(csw_v as *mut u8, 0, 13);
        if self.submit_bulk_trb(slot_id, in_dci, true, csw_p, 13).is_none() {
            return false;
        }
        let csw = core::slice::from_raw_parts(csw_v as *const u8, 13);
        let sig = u32::from_le_bytes([csw[0], csw[1], csw[2], csw[3]]);
        let rtag = u32::from_le_bytes([csw[4], csw[5], csw[6], csw[7]]);
        sig == 0x5342_5355 && rtag == tag && csw[12] == 0
    }
}
