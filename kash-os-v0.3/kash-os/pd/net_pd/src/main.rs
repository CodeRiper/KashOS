//! KashOS Unprivileged Network Driver Protection Domain (`net-pd`).
//! Supports real hardware drivers:
//! - Intel e1000 Gigabit Ethernet (BAR0 MMIO + 64x4K DMA ring)
//! - Realtek RTL8139 Fast Ethernet (BAR0 I/O ports + DMA Rx/Tx rings)
//! Holds ONLY device frames, DMA frames, I/O ports, and EP_FRAME_TX.
//! Zero TCP/IP, zero WireGuard keys, zero DNS logic. Accepts TX/RX IPC from `gateway-pd` only.

#![no_std]
#![no_main]

mod rtl8139;

use core::panic::PanicInfo;
use core::sync::atomic::{compiler_fence, Ordering};
use pd_rt::println;
use pd_rt::proto::*;
use pd_rt::syscall::{
    message_info_label, message_info_new, sel4_recv, sel4_reply, sel4_x86_ioport_in32,
    sel4_x86_ioport_out32, sel4_x86_page_get_address,
};
use rtl8139::Rtl8139Driver;

#[global_allocator]
static ALLOC: pd_rt::heap::FreeListAllocator = pd_rt::heap::FreeListAllocator::new();

const EP_FRAME_TX: usize = 1;
const IOPORT_PCI: usize = 10; // 0xCF8..=0xCFF
const IOPORT_RTL: usize = 11; // RTL8139 I/O base
const SHARED_FRAME_VADDR: usize = 0x3400_0000;
const MMIO_VADDR: usize = 0x3000_0000;
const DMA_VADDR: usize = 0x3800_0000;
const DMA_SLOT_BASE: usize = 32;
const DMA_PAGES: usize = 64;

enum ActiveNic {
    E1000(NicState),
    Rtl8139(Rtl8139Driver),
    None,
}

const E1000_REG_CTRL: u32 = 0x0000;
const E1000_REG_STATUS: u32 = 0x0008;
const E1000_REG_IMC: u32 = 0x00D8;
const E1000_REG_RCTL: u32 = 0x0100;
const E1000_REG_TCTL: u32 = 0x0400;
const E1000_REG_TIPG: u32 = 0x0410;
const E1000_REG_RDBAL: u32 = 0x2800;
const E1000_REG_RDBAH: u32 = 0x2804;
const E1000_REG_RDLEN: u32 = 0x2808;
const E1000_REG_RDH: u32 = 0x2810;
const E1000_REG_RDT: u32 = 0x2818;
const E1000_REG_TDBAL: u32 = 0x3800;
const E1000_REG_TDBAH: u32 = 0x3804;
const E1000_REG_TDLEN: u32 = 0x3808;
const E1000_REG_TDH: u32 = 0x3810;
const E1000_REG_TDT: u32 = 0x3818;
const E1000_REG_TPT: u32 = 0x40D4;
const E1000_REG_MTA_BASE: u32 = 0x5200;
const E1000_REG_RAL0: u32 = 0x5400;
const E1000_REG_RAH0: u32 = 0x5404;

#[panic_handler]
fn panic(info: &PanicInfo<'_>) -> ! {
    pd_rt::panic_halt("net-pd", info)
}

#[repr(C, align(16))]
#[derive(Clone, Copy)]
struct DmaTxDesc {
    addr: u64,
    length: u16,
    cso: u8,
    cmd: u8,
    status: u8,
    css: u8,
    special: u16,
}

#[repr(C, align(16))]
#[derive(Clone, Copy)]
struct DmaRxDesc {
    addr: u64,
    length: u16,
    csum: u16,
    status: u8,
    errors: u8,
    special: u16,
}

// SAFETY: Caller must ensure mapped CacheDisabled MMIO window is valid for `mmio_read`.
#[inline(always)]
unsafe fn mmio_read(reg: u32) -> u32 {
    // SAFETY: MMIO_VADDR holds mapped e1000 BAR0 CacheDisabled frames.
    unsafe { core::ptr::read_volatile((MMIO_VADDR + reg as usize) as *const u32) }
}

#[inline(always)]
unsafe fn mmio_write(reg: u32, val: u32) {
    // SAFETY: MMIO_VADDR holds mapped e1000 BAR0 CacheDisabled frames.
    unsafe { core::ptr::write_volatile((MMIO_VADDR + reg as usize) as *mut u32, val) }
}

#[inline(always)]
fn pci_cfg_addr(bus: u8, dev: u8, func: u8, off: u8) -> u32 {
    0x8000_0000u32
        | ((bus as u32) << 16)
        | ((dev as u32) << 11)
        | ((func as u32) << 8)
        | ((off as u32) & 0xFC)
}

// SAFETY: Caller must ensure exclusive controller ownership and valid mapped MMIO/DMA/IOPort caps for `pci_read32`.
unsafe fn pci_read32(bus: u8, dev: u8, func: u8, off: u8) -> Result<u32, usize> {
    // SAFETY: Slot 10 holds 0xCF8..=0xCFF PCI config IOPorts.
    unsafe {
        sel4_x86_ioport_out32(IOPORT_PCI, 0xCF8, pci_cfg_addr(bus, dev, func, off))?;
        sel4_x86_ioport_in32(IOPORT_PCI, 0xCFC)
    }
}

// SAFETY: Caller must ensure exclusive controller ownership and valid mapped MMIO/DMA/IOPort caps for `pci_write32`.
unsafe fn pci_write32(bus: u8, dev: u8, func: u8, off: u8, val: u32) -> Result<(), usize> {
    // SAFETY: Slot 10 holds 0xCF8..=0xCFF PCI config IOPorts.
    unsafe {
        sel4_x86_ioport_out32(IOPORT_PCI, 0xCF8, pci_cfg_addr(bus, dev, func, off))?;
        sel4_x86_ioport_out32(IOPORT_PCI, 0xCFC, val)
    }
}

struct NicState {
    has_mmio: bool,
    initialized: bool,
    dma_paddrs: [usize; DMA_PAGES],
    rx_buf_vaddrs: [usize; 8],
    tx_tail: usize,
    rx_next: usize,
    rx_packets: usize,
    pci_bus: u8,
    pci_dev: u8,
    pci_func: u8,
    vid: u16,
    did: u16,
    bar0: u32,
    bar1: u32,
}

impl NicState {
    const fn new() -> Self {
        Self {
            has_mmio: false,
            initialized: false,
            dma_paddrs: [0; DMA_PAGES],
            rx_buf_vaddrs: [0; 8],
            tx_tail: 0,
            rx_next: 0,
            rx_packets: 0,
            pci_bus: 0,
            pci_dev: 0,
            pci_func: 0,
            vid: 0,
            did: 0,
            bar0: 0,
            bar1: 0,
        }
    }

    // SAFETY: Caller must uphold hardware, capability, and pointer preconditions required by `probe_pci`.
    unsafe fn probe_pci(&mut self) -> bool {
        for dev in 0..32u8 {
            // SAFETY: PCI config reads via slot 10.
            let Ok(id_val) = (unsafe { pci_read32(0, dev, 0, 0x00) }) else {
                continue;
            };
            if (id_val & 0xFFFF) == 0xFFFF {
                continue;
            }
            // SAFETY: PCI config read via slot 10.
            let hdr_type = ((unsafe { pci_read32(0, dev, 0, 0x0C) }.unwrap_or(0) >> 16) & 0xFF) as u8;
            let max_func = if (hdr_type & 0x80) != 0 { 8u8 } else { 1u8 };
            for func in 0..max_func {
                // SAFETY: PCI config reads via slot 10.
                let Ok(v) = (unsafe { pci_read32(0, dev, func, 0x00) }) else {
                    continue;
                };
                let vid = (v & 0xFFFF) as u16;
                let did = ((v >> 16) & 0xFFFF) as u16;
                if vid == 0x8086 && (did == 0x100E || did == 0x1004 || did == 0x100F || did == 0x1539 || did == 0x10D3) {
                    // SAFETY: PCI config reads via slot 10.
                    let bar0 = unsafe { pci_read32(0, dev, func, 0x10) }.unwrap_or(0);
                    let bar1 = unsafe { pci_read32(0, dev, func, 0x14) }.unwrap_or(0);
                    self.pci_bus = 0;
                    self.pci_dev = dev;
                    self.pci_func = func;
                    self.vid = vid;
                    self.did = did;
                    self.bar0 = bar0;
                    self.bar1 = bar1;
                    return true;
                }
            }
        }
        false
    }

    // SAFETY: Caller must ensure exclusive controller ownership and valid mapped MMIO/DMA/IOPort caps for `init_e1000`.
    unsafe fn init_e1000(&mut self, mac: &[u8; 6]) -> Result<u32, ()> {
        if !self.has_mmio || self.vid == 0 {
            return Err(());
        }
        for i in 0..DMA_PAGES {
            // SAFETY: Slots DMA_SLOT_BASE.. hold our own moved 4K DMA page caps.
            self.dma_paddrs[i] = unsafe { sel4_x86_page_get_address(DMA_SLOT_BASE + i) }.map_err(|_| ())?;
            // SAFETY: DMA_VADDR + i * 4096 is mapped RW exclusively to net-pd.
            unsafe {
                core::ptr::write_bytes((DMA_VADDR + i * 4096) as *mut u8, 0, 4096);
            }
        }

        // Enable PCI IO + Memory Space + Bus Master DMA
        // SAFETY: Slot 10 holds PCI config IOPorts 0xCF8..=0xCFF.
        unsafe {
            let cmd = pci_read32(self.pci_bus, self.pci_dev, self.pci_func, 0x04).unwrap_or(0) & 0xFFFF;
            let _ = pci_write32(self.pci_bus, self.pci_dev, self.pci_func, 0x04, cmd | 0x0007);
        }

        let tx_paddr = self.dma_paddrs[0];
        let rx_desc_vaddr = DMA_VADDR + 4096;
        let rx_desc_paddr = self.dma_paddrs[1];

        for i in 0..8usize {
            let page_idx = 4 + (i / 2);
            let half_off = (i & 1) * 2048;
            self.rx_buf_vaddrs[i] = DMA_VADDR + page_idx * 4096 + half_off;
            // SAFETY: Page 1 holds 8 RxDesc entries (128 bytes total < 4096).
            unsafe {
                let desc_ptr = (rx_desc_vaddr as *mut DmaRxDesc).add(i);
                core::ptr::write_volatile(
                    desc_ptr,
                    DmaRxDesc {
                        addr: (self.dma_paddrs[page_idx] + half_off) as u64,
                        length: 0,
                        csum: 0,
                        status: 0,
                        errors: 0,
                        special: 0,
                    },
                );
            }
        }

        // SAFETY: MMIO_VADDR mapped CacheDisabled over e1000 BAR0 registers.
        unsafe {
            mmio_write(E1000_REG_IMC, 0xFFFF_FFFF);
            mmio_write(E1000_REG_CTRL, 1 << 26); // RST
            for _ in 0..100_000 {
                if (mmio_read(E1000_REG_CTRL) & (1 << 26)) == 0 {
                    break;
                }
                core::hint::spin_loop();
            }
            mmio_write(E1000_REG_CTRL, (1 << 6) | (1 << 5) | 1); // FD | ASDE | SLU
            mmio_write(E1000_REG_IMC, 0xFFFF_FFFF);
            for mta in 0..128u32 {
                mmio_write(E1000_REG_MTA_BASE + mta * 4, 0);
            }

            let ral0 = u32::from_le_bytes([mac[0], mac[1], mac[2], mac[3]]);
            let rah0 = (u16::from_le_bytes([mac[4], mac[5]]) as u32) | 0x8000_0000;
            mmio_write(E1000_REG_RAL0, ral0);
            mmio_write(E1000_REG_RAH0, rah0);

            mmio_write(E1000_REG_TDBAL, tx_paddr as u32);
            mmio_write(E1000_REG_TDBAH, (tx_paddr >> 32) as u32);
            mmio_write(E1000_REG_TDLEN, 128);
            mmio_write(E1000_REG_TDH, 0);
            mmio_write(E1000_REG_TDT, 0);
            mmio_write(E1000_REG_TIPG, 0x0060_200A);
            mmio_write(E1000_REG_TCTL, 0x0104_00FA);

            mmio_write(E1000_REG_RDBAL, rx_desc_paddr as u32);
            mmio_write(E1000_REG_RDBAH, (rx_desc_paddr >> 32) as u32);
            mmio_write(E1000_REG_RDLEN, 128);
            mmio_write(E1000_REG_RDH, 0);
            mmio_write(E1000_REG_RCTL, (1 << 1) | (1 << 15) | (1 << 26)); // EN | BAM | SECRC
            mmio_write(E1000_REG_RDT, 7);

            let st = mmio_read(E1000_REG_STATUS);
            let _ = mmio_read(E1000_REG_TPT);
            self.tx_tail = 0;
            self.rx_next = 0;
            self.rx_packets = 0;
            self.initialized = true;
            Ok(st)
        }
    }

    // SAFETY: Caller must ensure exclusive controller ownership and valid mapped MMIO/DMA/IOPort caps for `tx_frame`.
    unsafe fn tx_frame(&mut self, frame: &[u8]) -> bool {
        if !self.initialized || frame.len() > 2048 || frame.is_empty() {
            return false;
        }
        let idx = self.tx_tail & 7;
        // Dedicated TX packet page at DMA page 2 (contiguous 4 KiB frame)
        let pkt_vaddr = DMA_VADDR + 2 * 4096;
        let pkt_paddr = self.dma_paddrs[2] as u64;
        // SAFETY: DMA page 0 (ring) and page 2 (packet) are mapped RW exclusively to net-pd.
        unsafe {
            core::ptr::copy_nonoverlapping(frame.as_ptr(), pkt_vaddr as *mut u8, frame.len());
            let desc_ptr = (DMA_VADDR as *mut DmaTxDesc).add(idx);
            core::ptr::write_volatile(
                desc_ptr,
                DmaTxDesc {
                    addr: pkt_paddr,
                    length: frame.len() as u16,
                    cso: 0,
                    cmd: 0x0B, // EOP | IFCS | RS
                    status: 0,
                    css: 0,
                    special: 0,
                },
            );
            core::arch::asm!("mfence", options(nostack));
            self.tx_tail = (self.tx_tail + 1) & 7;
            mmio_write(E1000_REG_TDT, self.tx_tail as u32);
            for _ in 0..500_000 {
                let st = core::ptr::read_volatile(&(*desc_ptr).status);
                if (st & 0x01) != 0 {
                    return true;
                }
                core::hint::spin_loop();
            }
        }
        false
    }

    // SAFETY: Caller must ensure exclusive controller ownership and valid mapped MMIO/DMA/IOPort caps for `poll_rx`.
    unsafe fn poll_rx(&mut self, out: &mut [u8], max_tsc_wait: u64) -> Option<usize> {
        if !self.initialized || out.len() < 2048 {
            return None;
        }
        // SAFETY: `_rdtsc` unprivileged instruction; MMIO & DMA pages belong to net-pd.
        unsafe {
            let start = core::arch::x86_64::_rdtsc();
            let mut iter = 0usize;
            loop {
                let idx = self.rx_next & 7;
                let desc_ptr = ((DMA_VADDR + 4096) as *mut DmaRxDesc).add(idx);
                core::arch::asm!("lfence", options(nostack));
                let st = core::ptr::read_volatile(&(*desc_ptr).status);
                if (st & 0x01) != 0 {
                    let len = (core::ptr::read_volatile(&(*desc_ptr).length) as usize).min(2048);
                    core::ptr::copy_nonoverlapping(
                        self.rx_buf_vaddrs[idx] as *const u8,
                        out.as_mut_ptr(),
                        len,
                    );
                    core::ptr::write_volatile(&mut (*desc_ptr).status, 0);
                    core::ptr::write_volatile(&mut (*desc_ptr).errors, 0);
                    core::arch::asm!("mfence", options(nostack));
                    mmio_write(E1000_REG_RDT, idx as u32);
                    self.rx_next = (idx + 1) & 7;
                    self.rx_packets += 1;
                    return Some(len);
                }
                if (iter & 0x3FF) == 0 {
                    let _ = mmio_read(E1000_REG_STATUS);
                    if core::arch::x86_64::_rdtsc().wrapping_sub(start) >= max_tsc_wait {
                        return None;
                    }
                }
                iter += 1;
                core::hint::spin_loop();
            }
        }
    }
}

#[inline(never)]
fn trigger_real_de_fault() -> ! {
    // SAFETY: Deliberate #DE fault inside unprivileged net-pd on supervisor TEST_FAULT command.
    unsafe {
        let divisor: u64 = 0;
        let _q: u64;
        core::arch::asm!(
            "xor rdx, rdx",
            "mov rax, 1",
            "div {d}",
            d = in(reg) divisor,
            out("rax") _q,
            out("rdx") _,
        );
    }
    loop {
        core::hint::spin_loop();
    }
}

fn read_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn write_u32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start(nic_mode: usize, boot_gen: usize, arg_rdx: usize) -> ! {
    if boot_gen == 0 {
        if nic_mode == 1 {
            println!(
                "[net-pd] started (e1000 BAR0 MMIO=0x30000000, DMA=64x4K@0x38000000, PCI 0xCF8..=0xCFF)"
            );
        } else if nic_mode == 2 {
            println!(
                "[net-pd] started (RTL8139 I/O=0x{:x}, DMA=64x4K@0x38000000, slot 11)",
                arg_rdx
            );
        } else {
            println!("[net-pd] started (no NIC provisioned)");
        }
    } else {
        println!("[net-pd] restarted (generation={})", boot_gen);
    }

    // SAFETY: rootserver mapped shared 4 KiB IPC frame RW at SHARED_FRAME_VADDR.
    let shared = unsafe { core::slice::from_raw_parts_mut(SHARED_FRAME_VADDR as *mut u8, 4096) };
    let mut nic_driver = match nic_mode {
        1 => {
            let mut nic = NicState::new();
            nic.has_mmio = true;
            ActiveNic::E1000(nic)
        }
        2 => {
            let rtl = Rtl8139Driver::new(arg_rdx as u16, IOPORT_RTL);
            ActiveNic::Rtl8139(rtl)
        }
        _ => ActiveNic::None,
    };

    loop {
        // SAFETY: Slot 1 holds EP_FRAME_TX Receive cap.
        let (badge, info, mr0, _mr1, _mr2, _mr3) = unsafe { sel4_recv(EP_FRAME_TX) };
        let req_label = message_info_label(info) as u32;

        if badge != BADGE_GW_TO_NET && badge != BADGE_NET_SUPERVISOR {
            println!("[net-pd] unauthorized sender badge={} -> DENIED", badge);
            // SAFETY: Valid reply slot.
            unsafe {
                sel4_reply(message_info_new(NET_STATUS_DENIED as usize, 0, 0, 0), 0, 0, 0, 0);
            }
            continue;
        }

        if req_label == NET_OP_PING {
            // SAFETY: Valid reply slot.
            unsafe {
                sel4_reply(message_info_new(0, 0, 0, 2), 0x4F4B, boot_gen, 0, 0);
            }
            continue;
        }
        if badge == BADGE_NET_SUPERVISOR && req_label == NET_OP_GET_STATS {
            let (tpt, rx_p, tx_t, mac48) = match &nic_driver {
                ActiveNic::E1000(nic) => {
                    let t = if nic.has_mmio {
                        // SAFETY: Driver device operation using exclusively owned CacheDisabled MMIO / DMA / IOPort capabilities.
                        unsafe { mmio_read(E1000_REG_TPT) as usize }
                    } else {
                        0
                    };
                    let mac = if nic.has_mmio {
                        // SAFETY: Driver device operation using exclusively owned CacheDisabled MMIO / DMA / IOPort capabilities.
                        let ral = unsafe { mmio_read(E1000_REG_RAL0) as usize };
                        // SAFETY: Driver device operation using exclusively owned CacheDisabled MMIO / DMA / IOPort capabilities.
                        let rah = (unsafe { mmio_read(E1000_REG_RAH0) } & 0xFFFF) as usize;
                        ral | (rah << 32)
                    } else {
                        0
                    };
                    (t, nic.rx_packets as usize, nic.tx_tail, mac)
                }
                ActiveNic::Rtl8139(rtl) => (rtl.tx_packets, rtl.rx_packets, rtl.tx_cur, 0),
                ActiveNic::None => (0, 0, 0, 0),
            };
            // SAFETY: Valid reply slot.
            unsafe {
                sel4_reply(
                    message_info_new(NET_STATUS_OK as usize, 0, 0, 4),
                    tpt,
                    rx_p,
                    tx_t,
                    mac48,
                );
            }
            continue;
        }
        if req_label == NET_OP_TEST_FAULT {
            if badge == BADGE_NET_SUPERVISOR {
                trigger_real_de_fault();
            } else {
                // SAFETY: Valid reply slot.
                unsafe {
                    sel4_reply(message_info_new(NET_STATUS_DENIED as usize, 0, 0, 0), 0, 0, 0, 0);
                }
                continue;
            }
        }

        compiler_fence(Ordering::SeqCst);
        if read_u32(shared, 0) != NET_MAGIC {
            // SAFETY: Valid reply slot.
            unsafe {
                sel4_reply(message_info_new(NET_STATUS_ERR_IO as usize, 0, 0, 0), 0, 0, 0, 0);
            }
            continue;
        }

        let op = read_u32(shared, 4);
        let len = read_u32(shared, 8) as usize;
        let _ = mr0;

        let mut r0 = 0usize;
        let mut r1 = 0usize;
        let mut r2 = 0usize;
        let mut r3 = 0usize;
        let status = match op {
            NET_OP_PROBE => match &mut nic_driver {
                ActiveNic::E1000(nic) => {
                    // SAFETY: Driver device operation using exclusively owned CacheDisabled MMIO / DMA / IOPort capabilities.
                    if unsafe { nic.probe_pci() } {
                        r0 = ((nic.vid as usize) << 16) | (nic.did as usize);
                        r1 = ((nic.pci_bus as usize) << 16)
                            | ((nic.pci_dev as usize) << 8)
                            | (nic.pci_func as usize);
                        r2 = nic.bar0 as usize;
                        r3 = nic.bar1 as usize;
                        NET_STATUS_OK
                    } else {
                        NET_STATUS_NO_NIC
                    }
                }
                ActiveNic::Rtl8139(rtl) => {
                    r0 = (0x10EC << 16) | 0x8139;
                    r1 = 0;
                    r2 = rtl.io_base as usize;
                    r3 = 0;
                    NET_STATUS_OK
                }
                ActiveNic::None => NET_STATUS_NO_NIC,
            },
            NET_OP_INIT_NIC => {
                let mut mac = [0u8; 6];
                mac.copy_from_slice(&shared[16..22]);
                match &mut nic_driver {
                    // SAFETY: Driver device operation using exclusively owned CacheDisabled MMIO / DMA / IOPort capabilities.
                    ActiveNic::E1000(nic) => match unsafe {
                        if nic.vid == 0 {
                            let _ = nic.probe_pci();
                        }
                        nic.init_e1000(&mac)
                    } {
                        Ok(nic_st) => {
                            r0 = nic_st as usize;
                            r1 = nic.dma_paddrs[0];
                            NET_STATUS_OK
                        }
                        Err(()) => NET_STATUS_ERR_IO,
                    },
                    // SAFETY: Driver device operation using exclusively owned CacheDisabled MMIO / DMA / IOPort capabilities.
                    ActiveNic::Rtl8139(rtl) => match unsafe { rtl.init(&mac) } {
                        Ok(()) => {
                            shared[16..22].copy_from_slice(&rtl.mac);
                            r0 = 1;
                            r1 = rtl.paddr_rx;
                            NET_STATUS_OK
                        }
                        Err(()) => NET_STATUS_ERR_IO,
                    },
                    ActiveNic::None => NET_STATUS_NO_NIC,
                }
            }
            NET_OP_TX_FRAME => {
                if len == 0 || len > NET_MAX_FRAME_LEN {
                    NET_STATUS_ERR_IO
                } else {
                    let sent = match &mut nic_driver {
                        ActiveNic::E1000(nic) => {
                            // SAFETY: Driver device operation using exclusively owned CacheDisabled MMIO / DMA / IOPort capabilities.
                            unsafe { nic.tx_frame(&shared[NET_DATA_OFFSET..NET_DATA_OFFSET + len]) }
                        }
                        ActiveNic::Rtl8139(rtl) => {
                            // SAFETY: Driver device operation using exclusively owned CacheDisabled MMIO / DMA / IOPort capabilities.
                            unsafe { rtl.tx_frame(&shared[NET_DATA_OFFSET..NET_DATA_OFFSET + len]) }
                        }
                        ActiveNic::None => false,
                    };
                    if sent {
                        NET_STATUS_OK
                    } else {
                        NET_STATUS_ERR_IO
                    }
                }
            }
            NET_OP_POLL_RX => {
                let wait_cycles = if len > 0 {
                    (len as u64).min(500) * 1_000_000
                } else {
                    200_000_000
                };
                let rx_res = match &mut nic_driver {
                    // SAFETY: Driver device operation using exclusively owned CacheDisabled MMIO / DMA / IOPort capabilities.
                    ActiveNic::E1000(nic) => unsafe {
                        nic.poll_rx(
                            &mut shared[NET_DATA_OFFSET..NET_DATA_OFFSET + NET_MAX_FRAME_LEN],
                            wait_cycles,
                        )
                    },
                    // SAFETY: Driver device operation using exclusively owned CacheDisabled MMIO / DMA / IOPort capabilities.
                    ActiveNic::Rtl8139(rtl) => unsafe {
                        rtl.poll_rx(
                            &mut shared[NET_DATA_OFFSET..NET_DATA_OFFSET + NET_MAX_FRAME_LEN],
                            wait_cycles,
                        )
                    },
                    ActiveNic::None => None,
                };
                if let Some(rx_len) = rx_res {
                    write_u32(shared, 8, rx_len as u32);
                    r0 = rx_len;
                    NET_STATUS_OK
                } else {
                    write_u32(shared, 8, 0);
                    NET_STATUS_NO_RX
                }
            }
            NET_OP_GET_STATS => match &nic_driver {
                ActiveNic::E1000(nic) => {
                    if nic.has_mmio {
                        // SAFETY: Driver device operation using exclusively owned CacheDisabled MMIO / DMA / IOPort capabilities.
                        r0 = unsafe { mmio_read(E1000_REG_TPT) } as usize;
                        // SAFETY: Driver device operation using exclusively owned CacheDisabled MMIO / DMA / IOPort capabilities.
                        r1 = unsafe { mmio_read(E1000_REG_STATUS) } as usize;
                        r2 = nic.tx_tail;
                        r3 = nic.rx_packets;
                        NET_STATUS_OK
                    } else {
                        NET_STATUS_NO_NIC
                    }
                }
                ActiveNic::Rtl8139(rtl) => {
                    r0 = rtl.tx_packets;
                    r1 = 0;
                    r2 = rtl.tx_cur;
                    r3 = rtl.rx_packets;
                    NET_STATUS_OK
                }
                ActiveNic::None => NET_STATUS_NO_NIC,
            },
            _ => NET_STATUS_ERR_IO,
        };

        write_u32(shared, 12, status);
        compiler_fence(Ordering::SeqCst);
        // SAFETY: Valid kernel reply slot.
        unsafe {
            sel4_reply(message_info_new(status as usize, 0, 0, 4), r0, r1, r2, r3);
        }
    }
}
