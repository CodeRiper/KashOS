//! Real RTL8139 Fast Ethernet PCI controller driver for `net-pd`.
//! Uses I/O ports at BAR0 and pinned DMA frames at 0x3800_0000.
//! Handles packet transmit via TSAD/TSD descriptor ring and receive via RBSTART ring buffer.

use core::sync::atomic::{compiler_fence, Ordering};
use pd_rt::println;
use pd_rt::syscall::{
    sel4_x86_ioport_in16, sel4_x86_ioport_in32, sel4_x86_ioport_in8, sel4_x86_ioport_out16,
    sel4_x86_ioport_out32, sel4_x86_ioport_out8, sel4_x86_page_get_address,
};

const DMA_VADDR: usize = 0x3800_0000;
const DMA_SLOT_BASE: usize = 32;

// RTL8139 I/O register offsets
const REG_IDR: u16 = 0x00;     // IDR0..IDR5 (MAC Address)
const REG_TSD0: u16 = 0x10;    // Transmit Status of Descriptors 0..3 (step 4)
const REG_TSAD0: u16 = 0x20;   // Transmit Start Address of Descriptors 0..3 (step 4)
const REG_RBSTART: u16 = 0x30; // Receive Buffer Start Address
const REG_CR: u16 = 0x37;      // Command Register
const REG_CAPR: u16 = 0x38;    // Current Address of Packet Read
const _REG_CBA: u16 = 0x3A;     // Current Buffer Address
const REG_IMR: u16 = 0x3C;     // Interrupt Mask Register
const _REG_ISR: u16 = 0x3E;     // Interrupt Status Register
const _REG_TCR: u16 = 0x40;     // Transmit Configuration Register
const REG_RCR: u16 = 0x44;     // Receive Configuration Register
const REG_CONFIG1: u16 = 0x52; // Configuration Register 1

// CR flags
const CR_BUFE: u8 = 0x01; // Rx buffer empty
const CR_TE: u8 = 0x04;   // Transmitter Enable
const CR_RE: u8 = 0x08;   // Receiver Enable
const CR_RST: u8 = 0x10;  // Reset

// RCR flags
// AAP (1), APM (2), AM (4), AB (8), WRAP (0x80)
const RCR_CONFIG: u32 = 0x0000_008F;

pub struct Rtl8139Driver {
    pub io_base: u16,
    pub ioport_cap: usize,
    pub paddr_rx: usize,
    pub paddr_tx: [usize; 4],
    pub mac: [u8; 6],
    pub tx_cur: usize,
    pub rx_offset: usize,
    pub tx_packets: usize,
    pub rx_packets: usize,
}

impl Rtl8139Driver {
    pub const fn new(io_base: u16, ioport_cap: usize) -> Self {
        Self {
            io_base,
            ioport_cap,
            paddr_rx: 0,
            paddr_tx: [0; 4],
            mac: [0; 6],
            tx_cur: 0,
            rx_offset: 0,
            tx_packets: 0,
            rx_packets: 0,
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

    // SAFETY: Caller must hold the corresponding IOPort capability or ring-0 IOPL privilege for `_in16`.
    #[inline(always)]
    unsafe fn _in16(&self, reg: u16) -> u16 {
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
    pub unsafe fn init(&mut self, mac_override: &[u8; 6]) -> Result<(), ()> {
        // Query DMA page physical addresses
        // RX buffer: 8 KiB (2 pages, slots 32 and 33)
        self.paddr_rx = sel4_x86_page_get_address(DMA_SLOT_BASE).map_err(|_| ())?;
        for i in 0..4 {
            // TX buffers: slots 34, 35, 36, 37
            self.paddr_tx[i] = sel4_x86_page_get_address(DMA_SLOT_BASE + 2 + i).map_err(|_| ())?;
        }

        // Clear RX DMA frames (8 KiB)
        core::ptr::write_bytes(DMA_VADDR as *mut u8, 0, 8192);

        // Power on chip (CONFIG1 = 0)
        self.out8(REG_CONFIG1, 0x00);

        // Software reset
        self.out8(REG_CR, CR_RST);
        for _ in 0..100_000 {
            if (self.in8(REG_CR) & CR_RST) == 0 {
                break;
            }
            core::hint::spin_loop();
        }

        // Read hardware MAC address from IDR0..5
        for i in 0..6 {
            self.mac[i] = self.in8(REG_IDR + (i as u16));
        }

        let is_valid_mac = self.mac.iter().any(|&b| b != 0);
        if !is_valid_mac && mac_override.iter().any(|&b| b != 0) {
            self.mac.copy_from_slice(mac_override);
            for i in 0..6 {
                self.out8(REG_IDR + (i as u16), self.mac[i]);
            }
        }

        // Set Receive Buffer Start physical address
        self.out32(REG_RBSTART, self.paddr_rx as u32);

        // Set IMR = 0 (polling mode)
        self.out16(REG_IMR, 0x0000);

        // Set RCR (Receive Configuration Register)
        self.out32(REG_RCR, RCR_CONFIG);

        // Enable transmitter and receiver
        self.out8(REG_CR, CR_TE | CR_RE);

        println!(
            "[rtl8139] initialized: MAC={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} io_base=0x{:x}",
            self.mac[0], self.mac[1], self.mac[2], self.mac[3], self.mac[4], self.mac[5],
            self.io_base
        );

        Ok(())
    }

    // SAFETY: Caller must ensure exclusive controller ownership and valid mapped MMIO/DMA/IOPort caps for `tx_frame`.
    pub unsafe fn tx_frame(&mut self, frame: &[u8]) -> bool {
        if frame.is_empty() || frame.len() > 1792 {
            return false;
        }

        let desc = self.tx_cur % 4;
        let dma_slot_off = 2 + desc;
        let vaddr = (DMA_VADDR + dma_slot_off * 4096) as *mut u8;

        // Copy frame into DMA memory
        core::ptr::copy_nonoverlapping(frame.as_ptr(), vaddr, frame.len());

        // Zero-pad to minimum Ethernet frame size (60 bytes without FCS)
        let send_len = if frame.len() < 60 {
            core::ptr::write_bytes(vaddr.add(frame.len()), 0, 60 - frame.len());
            60
        } else {
            frame.len()
        };

        compiler_fence(Ordering::SeqCst);

        // Write physical address to TSAD
        let tsad_reg = REG_TSAD0 + ((desc as u16) * 4);
        self.out32(tsad_reg, self.paddr_tx[desc] as u32);

        // Write length to TSD to start transmission (clears OWN bit)
        let tsd_reg = REG_TSD0 + ((desc as u16) * 4);
        self.out32(tsd_reg, send_len as u32);

        compiler_fence(Ordering::SeqCst);

        // Poll for transmission completion (bit 15 = TOK)
        for _ in 0..200_000 {
            let status = self.in32(tsd_reg);
            if (status & (1 << 15)) != 0 {
                self.tx_cur = self.tx_cur.wrapping_add(1);
                self.tx_packets = self.tx_packets.saturating_add(1);
                return true;
            }
            core::hint::spin_loop();
        }

        false
    }

    // SAFETY: Caller must ensure exclusive controller ownership and valid mapped MMIO/DMA/IOPort caps for `poll_rx`.
    pub unsafe fn poll_rx(&mut self, out: &mut [u8], max_cycles: u64) -> Option<usize> {
        let mut cycles = 0u64;
        let rx_buf = core::slice::from_raw_parts(DMA_VADDR as *const u8, 8192);

        while cycles < max_cycles {
            let cr = self.in8(REG_CR);
            if (cr & CR_BUFE) == 0 {
                // Packet available in buffer
                compiler_fence(Ordering::SeqCst);

                let off = self.rx_offset % 8192;
                let status = u16::from_le_bytes([rx_buf[off], rx_buf[(off + 1) % 8192]]);
                let pkt_len = u16::from_le_bytes([rx_buf[(off + 2) % 8192], rx_buf[(off + 3) % 8192]]) as usize;

                if (status & 1) != 0 && pkt_len >= 4 && pkt_len <= 1600 {
                    let payload_len = pkt_len - 4; // exclude 4-byte CRC
                    let copy_len = payload_len.min(out.len());
                    let payload_start = (off + 4) % 8192;

                    for i in 0..copy_len {
                        out[i] = rx_buf[(payload_start + i) % 8192];
                    }

                    // Advance rx_offset: aligned to 4-byte boundary
                    self.rx_offset = (self.rx_offset + pkt_len + 4 + 3) & !3;
                    self.rx_offset %= 8192;

                    // Update CAPR with hardware offset quirk (-0x10)
                    let capr_val = (self.rx_offset + 8192 - 0x10) % 8192;
                    self.out16(REG_CAPR, capr_val as u16);

                    self.rx_packets = self.rx_packets.saturating_add(1);
                    compiler_fence(Ordering::SeqCst);
                    return Some(copy_len);
                } else {
                    // Malformed packet or wrap error: advance past empty
                    self.rx_offset = (self.rx_offset + 4) % 8192;
                    self.out16(REG_CAPR, ((self.rx_offset + 8192 - 0x10) % 8192) as u16);
                }
            }

            cycles += 1;
            core::hint::spin_loop();
        }

        None
    }
}
