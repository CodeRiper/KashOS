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

#[inline(always)]
pub unsafe fn mmio_read32(addr: usize) -> u32 {
    core::ptr::read_volatile(addr as *const u32)
}

#[inline(always)]
pub unsafe fn mmio_write32(addr: usize, val: u32) {
    core::ptr::write_volatile(addr as *mut u32, val);
}

#[inline(always)]
pub unsafe fn mmio_read64(addr: usize) -> u64 {
    core::ptr::read_volatile(addr as *const u64)
}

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
}

impl XhciController {
    /// Initialize xHCI hardware from MMIO and DMA pages.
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
            unsafe { sel4_x86_page_get_address(32 + slot).unwrap_or(0) as u64 }
        };

        let paddr_p0 = page_paddr(0); // DCBAA
        let paddr_p1 = page_paddr(1); // Command Ring
        let paddr_p2 = page_paddr(2); // ERST + Event Ring
        let paddr_p10 = page_paddr(10); // Bounce Data Buffer

        if paddr_p0 == 0 || paddr_p1 == 0 || paddr_p2 == 0 {
            println!("[xhci] warning: DMA pages not mapped via seL4 caps, using identity fallback");
        }
        let dcbaa_paddr = if paddr_p0 != 0 { paddr_p0 } else { (XHCI_DMA_VADDR + 0 * 4096) as u64 };
        let cmd_ring_paddr = if paddr_p1 != 0 { paddr_p1 } else { (XHCI_DMA_VADDR + 1 * 4096) as u64 };
        let erst_paddr = if paddr_p2 != 0 { paddr_p2 } else { (XHCI_DMA_VADDR + 2 * 4096) as u64 };
        let event_ring_paddr = erst_paddr + 64;
        let bounce_paddr = if paddr_p10 != 0 { paddr_p10 } else { (XHCI_DMA_VADDR + 10 * 4096) as u64 };

        println!(
            "[xhci] dma memory: dcbaa=0x{:x} cmd_ring=0x{:x} event_ring=0x{:x} bounce=0x{:x}",
            dcbaa_paddr, cmd_ring_paddr, event_ring_paddr, bounce_paddr
        );

        let dcbaa_vaddr = XHCI_DMA_VADDR + 0 * 4096;
        let cmd_ring_vaddr = XHCI_DMA_VADDR + 1 * 4096;
        let erst_vaddr = XHCI_DMA_VADDR + 2 * 4096;
        let event_ring_vaddr = erst_vaddr + 64;
        let bounce_vaddr = XHCI_DMA_VADDR + 10 * 4096;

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
        })
    }

    /// Submit a command TRB to Command Ring, ring Doorbell 0, and wait for completion.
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
    pub unsafe fn wait_event(&mut self, target_type: u32) -> Option<Trb> {
        let ev_ring = self.event_ring_vaddr as *mut Trb;
        let rt_intr0 = self.rt_base + 0x20;

        for _ in 0..500_000 {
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
    pub unsafe fn read_portsc(&self, port: usize) -> u32 {
        let reg = self.op_base + OP_PORTSC_BASE + (port - 1) * 0x10;
        mmio_read32(reg)
    }

    /// Write Port Status and Control Register for a port (1-based)
    pub unsafe fn write_portsc(&self, port: usize, val: u32) {
        let reg = self.op_base + OP_PORTSC_BASE + (port - 1) * 0x10;
        mmio_write32(reg, val);
    }

    /// Reset and initialize a connected USB port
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

    /// Configure Input Context and send Address Device command
    pub unsafe fn address_device(&mut self, slot_id: u8, port: usize, speed: u32) -> bool {
        let page_idx = 3 + (slot_id as usize - 1) * 3;
        let in_ctx_vaddr = XHCI_DMA_VADDR + page_idx * 4096;
        let out_ctx_vaddr = XHCI_DMA_VADDR + (page_idx + 1) * 4096;
        let ep0_ring_vaddr = XHCI_DMA_VADDR + (page_idx + 2) * 4096;

        let in_ctx_paddr = sel4_x86_page_get_address(32 + page_idx).unwrap_or(in_ctx_vaddr) as u64;
        let out_ctx_paddr = sel4_x86_page_get_address(32 + page_idx + 1).unwrap_or(out_ctx_vaddr) as u64;
        let ep0_ring_paddr = sel4_x86_page_get_address(32 + page_idx + 2).unwrap_or(ep0_ring_vaddr) as u64;

        core::ptr::write_bytes(in_ctx_vaddr as *mut u8, 0, 4096);
        core::ptr::write_bytes(out_ctx_vaddr as *mut u8, 0, 4096);
        core::ptr::write_bytes(ep0_ring_vaddr as *mut u8, 0, 4096);

        // Put Output Device Context physical address into DCBAA
        let dcbaa = self.dcbaa_vaddr as *mut u64;
        *dcbaa.add(slot_id as usize) = out_ctx_paddr;

        // Input Control Context (offset 0): Add Slot (bit 0) and EP0 (bit 1)
        let in_ctrl = in_ctx_vaddr as *mut u32;
        *in_ctrl.add(1) = 0x03; // Add flags: slot + ep0

        // Slot Context (offset 32): 1 context entry, speed, root port
        let slot_ctx = (in_ctx_vaddr + 32) as *mut u32;
        *slot_ctx.add(0) = (1 << 27) | (speed << 20); // context entries = 1, speed
        *slot_ctx.add(1) = (port as u32) << 16;       // root port

        // EP0 Context (offset 64): Control bidirectional
        let ep0_ctx = (in_ctx_vaddr + 64) as *mut u32;
        let max_pkt: u32 = if speed == 4 { 512 } else if speed == 3 { 64 } else { 8 };
        *ep0_ctx.add(1) = (3 << 1) | (4 << 3) | (max_pkt << 16); // CErr=3, EP Type=4 (Control), MaxPacketSize
        let ep0_ptr = ep0_ctx.add(2) as *mut u64;
        *ep0_ptr = ep0_ring_paddr | 1; // DCS = 1
        *ep0_ctx.add(4) = 8; // Average TRB length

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

    /// Execute USB GET_DESCRIPTOR control transfer on EP0 Transfer Ring
    pub unsafe fn get_descriptor(
        &mut self,
        slot_id: u8,
        desc_type: u8,
        desc_index: u8,
        length: u16,
    ) -> Option<&'static [u8]> {
        let page_idx = 3 + (slot_id as usize - 1) * 3;
        let ep0_ring_vaddr = XHCI_DMA_VADDR + (page_idx + 2) * 4096;
        let ep0_ring = ep0_ring_vaddr as *mut Trb;

        let slot_idx = (slot_id as usize).min(63);
        let mut idx = self.ep0_enqueue[slot_idx];
        let mut cycle = self.ep0_cycle[slot_idx];

        if idx + 3 >= 255 {
            let link = ep0_ring.add(idx);
            let ep0_ring_paddr = sel4_x86_page_get_address(32 + page_idx + 2).unwrap_or(ep0_ring_vaddr) as u64;
            core::ptr::write_volatile(link, Trb {
                parameter: ep0_ring_paddr,
                status: 0,
                control: (TRB_LINK << 10) | (1 << 1) | cycle,
            });
            idx = 0;
            cycle ^= 1;
            self.ep0_cycle[slot_idx] = cycle;
        }

        // Clean bounce buffer
        core::ptr::write_bytes(self.bounce_vaddr as *mut u8, 0, (length as usize).min(4096));

        // 1. Setup Stage TRB
        // USB Setup: bmRequestType=0x80 (Dev to Host), bRequest=0x06 (GET_DESCRIPTOR)
        let setup_val: u64 = 0x80u64
            | ((0x06u64) << 8)
            | (((desc_type as u64) << 8 | (desc_index as u64)) << 16)
            | ((length as u64) << 48);

        let trb_setup = Trb {
            parameter: setup_val,
            status: 8, // Setup packet is 8 bytes
            control: (TRB_SETUP << 10) | (3 << 16) | (1 << 6) | cycle, // Type 2, IN data, IDT=1, cycle
        };

        // 2. Data Stage TRB
        let trb_data = Trb {
            parameter: self.bounce_paddr,
            status: length as u32,
            control: (TRB_DATA << 10) | (1 << 16) | cycle, // Type 3, DIR=IN, cycle
        };

        // 3. Status Stage TRB
        let trb_status = Trb {
            parameter: 0,
            status: 0,
            control: (TRB_STATUS << 10) | (1 << 5) | cycle, // Type 4, DIR=OUT, IOC=1, cycle
        };

        core::ptr::write_volatile(ep0_ring.add(idx), trb_setup);
        core::ptr::write_volatile(ep0_ring.add(idx + 1), trb_data);
        core::ptr::write_volatile(ep0_ring.add(idx + 2), trb_status);

        self.ep0_enqueue[slot_idx] = idx + 3;

        // Ring Device Slot Doorbell (Target = 1 for EP0)
        let db_slot = self.db_base + (slot_id as usize * 4);
        mmio_write32(db_slot, 1);

        // Wait for Transfer Event
        if let Some(resp) = self.wait_event(TRB_TRANSFER_EVENT) {
            let code = (resp.status >> 24) & 0xFF;
            if code == 1 || code == 13 {
                // Success or Short Packet
                let slice = core::slice::from_raw_parts(self.bounce_vaddr as *const u8, length as usize);
                return Some(slice);
            }
        }
        None
    }
}
