//! Real AHCI SATA controller driver for `storage-pd`.
//! Uses MMIO ABAR mapped at 0x3000_0000 and pinned DMA frames at 0x3800_0000.
//! Interacts with SATA disks via Command FIS 0x27, IDENTIFY (0xEC), READ DMA EXT (0x25),
//! and WRITE DMA EXT (0x35).

use core::sync::atomic::{compiler_fence, Ordering};
use pd_rt::println;
use pd_rt::syscall::sel4_x86_page_get_address;

const MMIO_VADDR: usize = 0x3000_0000;
const DMA_VADDR: usize = 0x3800_0000;
const DMA_SLOT_BASE: usize = 32;

// AHCI Generic Host Control (GHC) offsets
const AHCI_CAP: usize = 0x00;
const AHCI_GHC: usize = 0x04;
const AHCI_PI: usize = 0x0C;
const AHCI_VS: usize = 0x10;

// Port 0 offsets (relative to port base 0x100 + port * 0x80)
const PORT_CLB: usize = 0x00;
const PORT_CLBU: usize = 0x04;
const PORT_FB: usize = 0x08;
const PORT_FBU: usize = 0x0C;
const PORT_IS: usize = 0x10;
const PORT_CMD: usize = 0x18;
const PORT_TFD: usize = 0x20;
const PORT_SSTS: usize = 0x28;
const PORT_CI: usize = 0x38;

// SAFETY: Caller must ensure mapped CacheDisabled MMIO window is valid for `mmio_read32`.
#[inline(always)]
unsafe fn mmio_read32(off: usize) -> u32 {
    core::ptr::read_volatile((MMIO_VADDR + off) as *const u32)
}

// SAFETY: Caller must ensure mapped CacheDisabled MMIO window is valid for `mmio_write32`.
#[inline(always)]
unsafe fn mmio_write32(off: usize, val: u32) {
    core::ptr::write_volatile((MMIO_VADDR + off) as *mut u32, val);
}

pub struct AhciDriver {
    pub active_port: usize,
    pub port_base: usize,
    pub second_port: Option<usize>,
    pub second_port_base: usize,
    pub second_total_sectors: u64,
    pub paddr_dma0: usize,
    pub paddr_dma1: usize,
    pub total_sectors: u64,
    pub model: [u8; 40],
    pub model_len: usize,
}

impl AhciDriver {
    pub const fn new() -> Self {
        Self {
            active_port: 0,
            port_base: 0x100,
            second_port: None,
            second_port_base: 0,
            second_total_sectors: 0,
            paddr_dma0: 0,
            paddr_dma1: 0,
            total_sectors: 0,
            model: [b' '; 40],
            model_len: 0,
        }
    }

    // SAFETY: Caller must ensure exclusive controller ownership and valid mapped MMIO/DMA/IOPort caps for `init`.
    pub unsafe fn init(&mut self) -> Result<(), ()> {
        let vs = mmio_read32(AHCI_VS);
        let pi = mmio_read32(AHCI_PI);
        let cap = mmio_read32(AHCI_CAP);
        let _ = cap;

        // Query physical addresses for DMA frames
        self.paddr_dma0 = sel4_x86_page_get_address(DMA_SLOT_BASE).map_err(|_| ())?;
        self.paddr_dma1 = sel4_x86_page_get_address(DMA_SLOT_BASE + 1).map_err(|_| ())?;

        // Enable AHCI mode (GHC.AE = 1)
        let ghc = mmio_read32(AHCI_GHC);
        mmio_write32(AHCI_GHC, ghc | (1 << 31));

        // Find first two active SATA disk ports (SATA_SIG_ATA = 0x00000101)
        let mut found_port: Option<usize> = None;
        let mut second_port: Option<usize> = None;
        for p in 0..32 {
            if (pi & (1 << p)) != 0 {
                let p_base = 0x100 + p * 0x80;
                let ssts = mmio_read32(p_base + PORT_SSTS);
                let det = ssts & 0x0F;
                if det == 3 {
                    let sig = mmio_read32(p_base + 0x24); // PORT_SIG
                    if sig == 0x0000_0101 {
                        if found_port.is_none() {
                            found_port = Some(p);
                        } else if second_port.is_none() {
                            second_port = Some(p);
                            break;
                        }
                    }
                }
            }
        }

        let Some(port) = found_port else {
            return Err(());
        };
        self.active_port = port;
        self.port_base = 0x100 + port * 0x80;

        let vs_major = (vs >> 16) & 0xFFFF;
        let vs_minor = vs & 0xFFFF;
        println!(
            "[ahci] HBA detected: version={}.{:02x} ports_impl=0x{:x} active_port={} dma0=0x{:x} dma1=0x{:x}",
            vs_major, vs_minor, pi, port, self.paddr_dma0, self.paddr_dma1
        );

        // Stop port command engine before configuring base addresses
        self.stop_port();

        // Layout in DMA frame 0:
        // offset 0..1024: Command List (32 headers * 32 B)
        // offset 1024..1280: Received FIS (256 B)
        // offset 1280..2048: Command Table for Slot 0 (128 B + PRDT)
        let dma_base = DMA_VADDR as *mut u8;
        core::ptr::write_bytes(dma_base, 0, 4096);

        // Program Port Command List Base and FIS Base
        mmio_write32(self.port_base + PORT_CLB, self.paddr_dma0 as u32);
        mmio_write32(self.port_base + PORT_CLBU, (self.paddr_dma0 >> 32) as u32);
        mmio_write32(self.port_base + PORT_FB, (self.paddr_dma0 + 1024) as u32);
        mmio_write32(self.port_base + PORT_FBU, ((self.paddr_dma0 + 1024) >> 32) as u32);

        // Clear interrupt and error registers
        mmio_write32(self.port_base + PORT_IS, 0xFFFF_FFFF);
        mmio_write32(self.port_base + 0x30, 0xFFFF_FFFF); // SERR

        // Start port command engine (FRE = 1, ST = 1)
        self.start_port();

        // Execute IDENTIFY DEVICE (0xEC) on primary port.
        self.identify()?;

        // Initialize secondary SATA disk port (drive=1, e.g. Linux VM ext4 rootfs) if present!
        if let Some(p2) = second_port {
            let p2_base = 0x100 + p2 * 0x80;
            // Stop p2 command engine
            let mut cmd = mmio_read32(p2_base + PORT_CMD);
            cmd &= !((1 << 0) | (1 << 4));
            mmio_write32(p2_base + PORT_CMD, cmd);
            for _ in 0..100_000 {
                if (mmio_read32(p2_base + PORT_CMD) & ((1 << 14) | (1 << 15))) == 0 { break; }
                core::hint::spin_loop();
            }
            // Use upper half of DMA frame 0 (CLB@+2048, FB@+3072, CTBA@+3328 — all aligned!).
            mmio_write32(p2_base + PORT_CLB, (self.paddr_dma0 + 2048) as u32);
            mmio_write32(p2_base + PORT_CLBU, ((self.paddr_dma0 + 2048) >> 32) as u32);
            mmio_write32(p2_base + PORT_FB, (self.paddr_dma0 + 3072) as u32);
            mmio_write32(p2_base + PORT_FBU, ((self.paddr_dma0 + 3072) >> 32) as u32);
            mmio_write32(p2_base + PORT_IS, 0xFFFF_FFFF);
            mmio_write32(p2_base + 0x30, 0xFFFF_FFFF);
            let mut c2 = mmio_read32(p2_base + PORT_CMD);
            c2 |= 1 << 4;
            mmio_write32(p2_base + PORT_CMD, c2);
            c2 |= 1 << 0;
            mmio_write32(p2_base + PORT_CMD, c2);
            self.second_port = Some(p2);
            self.second_port_base = p2_base;
            let buf_ptr = (DMA_VADDR + 4096) as *mut u8;
            core::ptr::write_bytes(buf_ptr, 0, 512);
            if self.exec_cmd_on(p2_base, 2048, 3328, false, 0xEC, 0, 1, self.paddr_dma1).is_ok() {
                let id_u16 = (DMA_VADDR + 4096) as *const u16;
                let s28 = ((*id_u16.add(61) as u64) << 16) | (*id_u16.add(60) as u64);
                let s48 = ((*id_u16.add(103) as u64) << 48)
                    | ((*id_u16.add(102) as u64) << 32)
                    | ((*id_u16.add(101) as u64) << 16)
                    | (*id_u16.add(100) as u64);
                self.second_total_sectors = if s48 > 0 { s48 } else { s28 };
                println!("[ahci] port {} secondary disk detected: sectors={} ({} MB)", p2, self.second_total_sectors, self.second_total_sectors * 512 / (1024 * 1024));
            }
        }
        Ok(())
    }

    // SAFETY: Caller must ensure exclusive controller ownership and valid mapped MMIO/DMA/IOPort caps for `stop_port`.
    unsafe fn stop_port(&self) {
        let mut cmd = mmio_read32(self.port_base + PORT_CMD);
        cmd &= !1; // Clear ST
        mmio_write32(self.port_base + PORT_CMD, cmd);

        for _ in 0..100_000 {
            if (mmio_read32(self.port_base + PORT_CMD) & (1 << 15)) == 0 {
                break;
            }
            core::hint::spin_loop();
        }

        cmd &= !(1 << 4); // Clear FRE
        mmio_write32(self.port_base + PORT_CMD, cmd);

        for _ in 0..100_000 {
            if (mmio_read32(self.port_base + PORT_CMD) & (1 << 14)) == 0 {
                break;
            }
            core::hint::spin_loop();
        }
    }

    // SAFETY: Caller must ensure exclusive controller ownership and valid mapped MMIO/DMA/IOPort caps for `start_port`.
    unsafe fn start_port(&self) {
        let mut cmd = mmio_read32(self.port_base + PORT_CMD);
        cmd |= 1 << 4; // FRE
        mmio_write32(self.port_base + PORT_CMD, cmd);

        for _ in 0..100_000 {
            if (mmio_read32(self.port_base + PORT_CMD) & (1 << 14)) != 0 {
                break;
            }
            core::hint::spin_loop();
        }

        cmd = mmio_read32(self.port_base + PORT_CMD);
        cmd |= 1; // ST
        mmio_write32(self.port_base + PORT_CMD, cmd);
    }

    // SAFETY: Caller must ensure exclusive controller ownership and valid mapped MMIO/DMA/IOPort caps for `exec_cmd`.
    unsafe fn exec_cmd(
        &self,
        is_write: bool,
        ata_cmd: u8,
        lba: u64,
        count: u16,
        buf_paddr: usize,
    ) -> Result<(), ()> {
        let cmd_tbl_vaddr = DMA_VADDR + 1280;
        let cfis_ptr = cmd_tbl_vaddr as *mut u8;
        let prdt_ptr = (cmd_tbl_vaddr + 128) as *mut u32;

        // Populate Command FIS (20 bytes, Register Host-to-Device)
        core::ptr::write_bytes(cfis_ptr, 0, 128);
        *cfis_ptr.add(0) = 0x27; // FIS_TYPE_REG_H2D
        *cfis_ptr.add(1) = 0x80; // Command bit set
        *cfis_ptr.add(2) = ata_cmd;
        *cfis_ptr.add(3) = 0;    // Features (low)
        *cfis_ptr.add(4) = (lba & 0xFF) as u8;
        *cfis_ptr.add(5) = ((lba >> 8) & 0xFF) as u8;
        *cfis_ptr.add(6) = ((lba >> 16) & 0xFF) as u8;
        *cfis_ptr.add(7) = 0x40; // Device register: LBA mode
        *cfis_ptr.add(8) = ((lba >> 24) & 0xFF) as u8;
        *cfis_ptr.add(9) = ((lba >> 32) & 0xFF) as u8;
        *cfis_ptr.add(10) = ((lba >> 40) & 0xFF) as u8;
        *cfis_ptr.add(11) = 0;   // Features (high)
        *cfis_ptr.add(12) = (count & 0xFF) as u8;
        *cfis_ptr.add(13) = ((count >> 8) & 0xFF) as u8;

        // Populate PRDT entry 0
        let byte_count = ((count as u32) * 512).saturating_sub(1);
        *prdt_ptr.add(0) = buf_paddr as u32;
        *prdt_ptr.add(1) = (buf_paddr >> 32) as u32;
        *prdt_ptr.add(2) = 0;
        *prdt_ptr.add(3) = byte_count | (1 << 31); // Interrupt on completion flag

        // Populate Command Header 0 (at DMA_VADDR)
        let cmd_hdr = DMA_VADDR as *mut u32;
        let cfl = 5u32; // 5 DWORDs = 20 bytes FIS
        let w_bit = if is_write { 1u32 << 6 } else { 0u32 };
        let prdtl = 1u32 << 16;
        *cmd_hdr.add(0) = cfl | w_bit | prdtl;
        *cmd_hdr.add(1) = 0; // PRD Byte Count transferred
        let ctba = (self.paddr_dma0 + 1280) as u64;
        *cmd_hdr.add(2) = ctba as u32;
        *cmd_hdr.add(3) = (ctba >> 32) as u32;

        compiler_fence(Ordering::SeqCst);

        // Wait until port is ready to accept commands
        for _ in 0..200_000 {
            if (mmio_read32(self.port_base + PORT_TFD) & 0x88) == 0 {
                break;
            }
            core::hint::spin_loop();
        }

        // Issue command slot 0
        mmio_write32(self.port_base + PORT_CI, 1);

        // Poll for completion
        for i in 0..50_000 {
            let ci = mmio_read32(self.port_base + PORT_CI);
            if (ci & 1) == 0 {
                compiler_fence(Ordering::SeqCst);
                let tfd = mmio_read32(self.port_base + PORT_TFD);
                if (tfd & 0x01) != 0 {
                    println!("[ahci] command error tfd=0x{:x}", tfd);
                    return Err(());
                }
                return Ok(());
            }
            if i == 49_999 {
                let tfd = mmio_read32(self.port_base + PORT_TFD);
                let is = mmio_read32(self.port_base + PORT_IS);
                let serr = mmio_read32(self.port_base + 0x30);
                println!("[ahci] command timeout ci=0x{:x} tfd=0x{:x} is=0x{:x} serr=0x{:x}", ci, tfd, is, serr);
            }
            core::hint::spin_loop();
        }

        Err(())
    }

    // SAFETY: Caller must ensure exclusive controller ownership and valid mapped MMIO/DMA/IOPort caps for `identify`.
    pub unsafe fn identify(&mut self) -> Result<(), ()> {
        let buf_ptr = (DMA_VADDR + 4096) as *mut u8;
        core::ptr::write_bytes(buf_ptr, 0, 512);

        self.exec_cmd(false, 0xEC, 0, 1, self.paddr_dma1)?;

        let id_u16 = (DMA_VADDR + 4096) as *const u16;
        let mut model = [b' '; 40];
        for (i, w_idx) in (27..47).enumerate() {
            let w = *id_u16.add(w_idx);
            model[i * 2] = (w >> 8) as u8;
            model[i * 2 + 1] = (w & 0xFF) as u8;
        }

        let mut mlen = 40;
        while mlen > 0 && (model[mlen - 1] == b' ' || model[mlen - 1] == 0) {
            mlen -= 1;
        }

        let sectors_28 = ((*id_u16.add(61) as u64) << 16) | (*id_u16.add(60) as u64);
        let sectors_48 = ((*id_u16.add(103) as u64) << 48)
            | ((*id_u16.add(102) as u64) << 32)
            | ((*id_u16.add(101) as u64) << 16)
            | (*id_u16.add(100) as u64);

        let total = if sectors_48 > 0 { sectors_48 } else { sectors_28 };
        self.total_sectors = total;
        self.model = model;
        self.model_len = mlen;

        println!(
            "[ahci] port {} detected: SATA SSD/HDD model='{}' sectors={} ({} MB)",
            self.active_port,
            core::str::from_utf8(&self.model[..self.model_len]).unwrap_or("SATA Disk"),
            total,
            total * 512 / (1024 * 1024)
        );

        Ok(())
    }

    // SAFETY: Caller must ensure exclusive controller ownership and valid mapped MMIO/DMA/IOPort caps for `exec_cmd_on`.
    unsafe fn exec_cmd_on(
        &self,
        p_base: usize,
        clb_off: usize,
        ctba_off: usize,
        is_write: bool,
        ata_cmd: u8,
        lba: u64,
        count: u16,
        buf_paddr: usize,
    ) -> Result<(), ()> {
        let cfis_ptr = (DMA_VADDR + ctba_off) as *mut u8;
        let prdt_ptr = (DMA_VADDR + ctba_off + 128) as *mut u32;
        core::ptr::write_bytes(cfis_ptr, 0, 128);
        *cfis_ptr.add(0) = 0x27;
        *cfis_ptr.add(1) = 0x80;
        *cfis_ptr.add(2) = ata_cmd;
        *cfis_ptr.add(4) = (lba & 0xFF) as u8;
        *cfis_ptr.add(5) = ((lba >> 8) & 0xFF) as u8;
        *cfis_ptr.add(6) = ((lba >> 16) & 0xFF) as u8;
        *cfis_ptr.add(7) = 0x40;
        *cfis_ptr.add(8) = ((lba >> 24) & 0xFF) as u8;
        *cfis_ptr.add(9) = ((lba >> 32) & 0xFF) as u8;
        *cfis_ptr.add(10) = ((lba >> 40) & 0xFF) as u8;
        *cfis_ptr.add(12) = (count & 0xFF) as u8;
        *cfis_ptr.add(13) = ((count >> 8) & 0xFF) as u8;

        let byte_count = ((count as u32) * 512).saturating_sub(1);
        *prdt_ptr.add(0) = buf_paddr as u32;
        *prdt_ptr.add(1) = (buf_paddr >> 32) as u32;
        *prdt_ptr.add(2) = 0;
        *prdt_ptr.add(3) = byte_count | (1 << 31);

        let cmd_hdr = (DMA_VADDR + clb_off) as *mut u32;
        let w_bit = if is_write { 1u32 << 6 } else { 0u32 };
        *cmd_hdr.add(0) = 5u32 | w_bit | (1u32 << 16);
        *cmd_hdr.add(1) = 0;
        let ctba = (self.paddr_dma0 + ctba_off) as u64;
        *cmd_hdr.add(2) = ctba as u32;
        *cmd_hdr.add(3) = (ctba >> 32) as u32;

        compiler_fence(Ordering::SeqCst);
        for _ in 0..200_000 {
            if (mmio_read32(p_base + PORT_TFD) & 0x88) == 0 { break; }
            core::hint::spin_loop();
        }
        mmio_write32(p_base + PORT_CI, 1);
        for _ in 0..50_000 {
            if (mmio_read32(p_base + PORT_CI) & 1) == 0 {
                compiler_fence(Ordering::SeqCst);
                if (mmio_read32(p_base + PORT_TFD) & 0x01) != 0 { return Err(()); }
                return Ok(());
            }
            core::hint::spin_loop();
        }
        Err(())
    }

    // SAFETY: Caller must ensure exclusive controller ownership and valid mapped MMIO/DMA/IOPort caps for `read_sectors_slave`.
    pub unsafe fn read_sectors_slave(&self, lba: u64, count: usize, out: &mut [u8]) -> Result<(), ()> {
        if self.second_port.is_none() || count == 0 || out.len() < count * 512 {
            return Err(());
        }
        self.exec_cmd_on(self.second_port_base, 2048, 3328, false, 0x25, lba, count as u16, self.paddr_dma1)?;
        let src = core::slice::from_raw_parts((DMA_VADDR + 4096) as *const u8, count * 512);
        out[..count * 512].copy_from_slice(src);
        Ok(())
    }

    // SAFETY: Caller must ensure exclusive controller ownership and valid mapped MMIO/DMA/IOPort caps for `read_sectors`.
    pub unsafe fn read_sectors(&self, lba: u64, count: usize, out: &mut [u8]) -> Result<(), ()> {
        if count == 0 || out.len() < count * 512 {
            return Err(());
        }
        self.exec_cmd(false, 0x25, lba, count as u16, self.paddr_dma1)?;
        let src = core::slice::from_raw_parts((DMA_VADDR + 4096) as *const u8, count * 512);
        out[..count * 512].copy_from_slice(src);
        Ok(())
    }

    // SAFETY: Caller must ensure exclusive controller ownership and valid mapped MMIO/DMA/IOPort caps for `write_sectors`.
    pub unsafe fn write_sectors(&self, lba: u64, count: usize, data: &[u8]) -> Result<(), ()> {
        if count == 0 || data.len() < count * 512 {
            return Err(());
        }
        let dst = core::slice::from_raw_parts_mut((DMA_VADDR + 4096) as *mut u8, count * 512);
        dst.copy_from_slice(&data[..count * 512]);
        self.exec_cmd(true, 0x35, lba, count as u16, self.paddr_dma1)?;
        Ok(())
    }
}
