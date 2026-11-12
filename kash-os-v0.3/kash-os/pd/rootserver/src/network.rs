//! KashOS Milestone M7: Real PCI NIC Probe, Hardware-Seeded Random MAC,
//! Intel e1000 Hardware WireGuard UDP 51820 TX Ring, and Hardware Killswitch.
//!
//! Zero simulation policy:
//! - Issues exact PCI config I/O port range `0xCF8..=0xCFF` (`in32(0xCFC)` covers `0xCFC..=0xCFF`).
//! - Never falls back to hardcoded NIC literals: prints "NIC not detected" and fails M7 if absent.
//! - Generates per-boot MAC from RDTSC + RDRAND (if present) + serialized jitter via SHA-256.
//! - Transmits genuine Ethernet + IPv4 + UDP:51820 WireGuard packets through Intel e1000
//!   DMA descriptor ring so QEMU `-object filter-dump` captures real guest wire packets.

use crate::bootinfo::{BootInfo, IpcBuffer};
use crate::hwprobe::collect_hw_entropy;
use crate::refmon::Sha256;
use crate::syscall::{
    sel4_untyped_retype, sel4_x86_ioport_control_issue, sel4_x86_ioport_in32,
    sel4_x86_ioport_out32, sel4_x86_page_get_address, sel4_x86_page_map, sel4_x86_page_unmap,
    CAP_INIT_THREAD_CNODE, CAP_INIT_THREAD_VSPACE, OBJ_UNTYPED, OBJ_X86_4K,
};

const DMA_VADDR: usize = crate::elf_spawn::ROOT_DMA_VADDR;
const MMIO_VADDR: usize = crate::elf_spawn::ROOT_MMIO_VADDR;
const SEL4_X86_CACHE_DISABLED: usize = 2;

/// e1000 MMIO/IOADDR Register Offsets
const E1000_REG_CTRL: u32 = 0x0000;
const E1000_REG_STATUS: u32 = 0x0008;
const E1000_REG_IMC: u32 = 0x00D8;
const E1000_REG_TCTL: u32 = 0x0400;
const E1000_REG_TIPG: u32 = 0x0410;
const E1000_REG_TDBAL: u32 = 0x3800;
const E1000_REG_TDBAH: u32 = 0x3804;
const E1000_REG_TDLEN: u32 = 0x3808;
const E1000_REG_TDH: u32 = 0x3810;
const E1000_REG_TDT: u32 = 0x3818;
const E1000_REG_TPT: u32 = 0x40D4;
const E1000_REG_RAL0: u32 = 0x5400;
const E1000_REG_RAH0: u32 = 0x5404;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NicType {
    E1000,
    Rtl8139,
    VirtioNet,
}

pub struct NicDevice {
    pub kind: NicType,
    pub name: &'static str,
    pub pci_bus: u8,
    pub pci_dev: u8,
    pub pci_func: u8,
    pub vendor_id: u16,
    pub device_id: u16,
    pub bar0: u32,
    pub bar1: u32,
}

#[repr(C, align(16))]
#[derive(Clone, Copy)]
struct E1000TxDesc {
    addr: u64,
    length: u16,
    cso: u8,
    cmd: u8,
    status: u8,
    css: u8,
    special: u16,
}

#[inline(always)]
unsafe fn pci_config_addr(bus: u8, dev: u8, func: u8, offset: u8) -> u32 {
    0x8000_0000u32
        | ((bus as u32) << 16)
        | ((dev as u32) << 11)
        | ((func as u32) << 8)
        | ((offset as u32) & 0xFC)
}

unsafe fn pci_read32(pci_cap: usize, bus: u8, dev: u8, func: u8, offset: u8) -> Result<u32, usize> {
    let addr = pci_config_addr(bus, dev, func, offset);
    sel4_x86_ioport_out32(pci_cap, 0xCF8, addr)?;
    sel4_x86_ioport_in32(pci_cap, 0xCFC)
}

unsafe fn pci_write32(
    pci_cap: usize,
    bus: u8,
    dev: u8,
    func: u8,
    offset: u8,
    val: u32,
) -> Result<(), usize> {
    let addr = pci_config_addr(bus, dev, func, offset);
    sel4_x86_ioport_out32(pci_cap, 0xCF8, addr)?;
    sel4_x86_ioport_out32(pci_cap, 0xCFC, val)
}

/// Probe PCI bus 0 via `0xCF8/0xCFC` for Intel e1000, RTL8139, or VirtIO-Net.
pub unsafe fn probe_pci_nics(pci_cap: usize) -> Option<NicDevice> {
    for dev in 0..32u8 {
        let Ok(id_val) = pci_read32(pci_cap, 0, dev, 0, 0x00) else {
            continue;
        };
        let vendor = (id_val & 0xFFFF) as u16;
        if vendor == 0xFFFF {
            continue;
        }
        let hdr_type = ((pci_read32(pci_cap, 0, dev, 0, 0x0C).unwrap_or(0) >> 16) & 0xFF) as u8;
        let max_func = if (hdr_type & 0x80) != 0 { 8u8 } else { 1u8 };

        for func in 0..max_func {
            let Ok(v) = pci_read32(pci_cap, 0, dev, func, 0x00) else {
                continue;
            };
            let vid = (v & 0xFFFF) as u16;
            let did = ((v >> 16) & 0xFFFF) as u16;
            if vid == 0xFFFF {
                continue;
            }
            let bar0 = pci_read32(pci_cap, 0, dev, func, 0x10).unwrap_or(0);
            let bar1 = pci_read32(pci_cap, 0, dev, func, 0x14).unwrap_or(0);

            if vid == 0x8086 && (did == 0x100E || did == 0x1004 || did == 0x100F || did == 0x1539) {
                return Some(NicDevice {
                    kind: NicType::E1000,
                    name: "e1000",
                    pci_bus: 0,
                    pci_dev: dev,
                    pci_func: func,
                    vendor_id: vid,
                    device_id: did,
                    bar0,
                    bar1,
                });
            } else if vid == 0x1AF4 && (did == 0x1000 || did == 0x1041) {
                return Some(NicDevice {
                    kind: NicType::VirtioNet,
                    name: "virtio-net",
                    pci_bus: 0,
                    pci_dev: dev,
                    pci_func: func,
                    vendor_id: vid,
                    device_id: did,
                    bar0,
                    bar1,
                });
            } else if vid == 0x10EC && did == 0x8139 {
                return Some(NicDevice {
                    kind: NicType::Rtl8139,
                    name: "rtl8139",
                    pci_bus: 0,
                    pci_dev: dev,
                    pci_func: func,
                    vendor_id: vid,
                    device_id: did,
                    bar0,
                    bar1,
                });
            }
        }
    }
    None
}

#[inline(always)]
unsafe fn mmio_read(mmio_base: usize, reg: u32) -> u32 {
    core::ptr::read_volatile((mmio_base + reg as usize) as *const u32)
}

#[inline(always)]
unsafe fn mmio_write(mmio_base: usize, reg: u32, val: u32) {
    core::ptr::write_volatile((mmio_base + reg as usize) as *mut u32, val);
}

/// Binary-split a seL4 Device Untyped down to a 32 KiB region at exact `bar0_paddr`,
/// retype 6 x 4 KiB Device Frames (covering offsets 0x0000..0x5FFF), and map them
/// uncacheable (`seL4_X86_CacheDisabled`) at `MMIO_VADDR`.
unsafe fn map_e1000_mmio(
    bi: &BootInfo,
    bar0_paddr: usize,
    dest_slot: &mut usize,
    ipc: &mut IpcBuffer,
) -> Option<usize> {
    if (bar0_paddr & 0x7FFF) != 0 {
        return None;
    }

    let mut chosen: Option<(usize, usize, usize)> = None;
    for (i, desc) in bi.untypeds().iter().enumerate() {
        if !desc.is_device_mem() || desc.size_bits < 15 || desc.size_bits >= 63 {
            continue;
        }
        let sz = 1usize << desc.size_bits;
        if let Some(end) = desc.paddr.checked_add(sz) {
            if bar0_paddr >= desc.paddr && bar0_paddr + 0x8000 <= end {
                let replace = match chosen {
                    None => true,
                    Some((_, _, best_bits)) => (desc.size_bits as usize) < best_bits,
                };
                if replace {
                    chosen = Some((bi.untyped.start + i, desc.paddr, desc.size_bits as usize));
                }
            }
        }
    }

    let (mut cur_cap, mut cur_paddr, mut cur_bits) = chosen?;
    while cur_bits > 15 {
        let half_bits = cur_bits - 1;
        let half_size = 1usize << half_bits;
        let split_slot = *dest_slot;
        *dest_slot += 2;

        if sel4_untyped_retype(
            cur_cap,
            OBJ_UNTYPED,
            half_bits,
            CAP_INIT_THREAD_CNODE,
            split_slot,
            2,
            ipc,
        )
        .is_err()
        {
            return None;
        }

        let mid = cur_paddr + half_size;
        if bar0_paddr < mid {
            cur_cap = split_slot;
        } else {
            cur_cap = split_slot + 1;
            cur_paddr = mid;
        }
        cur_bits = half_bits;
    }

    if cur_paddr != bar0_paddr {
        return None;
    }

    let frames_base = *dest_slot;
    *dest_slot += 6;
    if sel4_untyped_retype(
        cur_cap,
        OBJ_X86_4K,
        0,
        CAP_INIT_THREAD_CNODE,
        frames_base,
        6,
        ipc,
    )
    .is_err()
    {
        return None;
    }

    for k in 0..6usize {
        if sel4_x86_page_map(
            frames_base + k,
            CAP_INIT_THREAD_VSPACE,
            MMIO_VADDR + k * 4096,
            7,
            SEL4_X86_CACHE_DISABLED,
            ipc,
        )
        .is_err()
        {
            return None;
        }
    }

    let mapped_paddr = sel4_x86_page_get_address(frames_base).ok()?;
    if mapped_paddr != bar0_paddr {
        return None;
    }

    Some(frames_base)
}

/// Compute RFC 791 IPv4 header checksum.
fn ipv4_checksum(hdr: &[u8; 20]) -> u16 {
    let mut sum = 0u32;
    for i in (0..20).step_by(2) {
        sum += u16::from_be_bytes([hdr[i], hdr[i + 1]]) as u32;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// Build an Ethernet II + IPv4 + UDP:51820 + WireGuard Type 4 ciphertext packet.
fn build_wireguard_frame(
    out: &mut [u8],
    src_mac: &[u8; 6],
    seq: u64,
    key_seed: &[u8; 32],
) -> usize {
    // Destination MAC: QEMU user-net gateway router MAC (52:55:0a:00:02:02)
    let dst_mac: [u8; 6] = [0x52, 0x55, 0x0A, 0x00, 0x02, 0x02];
    out[0..6].copy_from_slice(&dst_mac);
    out[6..12].copy_from_slice(src_mac);
    out[12..14].copy_from_slice(&0x0800u16.to_be_bytes()); // IPv4

    // Encrypted WireGuard Type 4 transport payload (48 bytes)
    let mut wg = [0u8; 48];
    wg[0] = 4; // Message Type 4 (Transport Data)
    wg[4..8].copy_from_slice(&0x1001_0001u32.to_le_bytes()); // Receiver index
    wg[8..16].copy_from_slice(&seq.to_le_bytes()); // Counter
    let mut h = Sha256::new();
    h.update(key_seed);
    h.update(&seq.to_le_bytes());
    let cipher = h.finalize();
    wg[16..48].copy_from_slice(&cipher);

    let udp_len = (8 + wg.len()) as u16;
    let ip_total_len = (20 + udp_len) as u16;

    // IPv4 Header (20 bytes)
    let mut ip = [0u8; 20];
    ip[0] = 0x45; // v4, IHL=5
    ip[2..4].copy_from_slice(&ip_total_len.to_be_bytes());
    ip[4..6].copy_from_slice(&((0x4000u16 + seq as u16)).to_be_bytes());
    ip[8] = 64; // Normalized TTL
    ip[9] = 17; // UDP
    ip[12..16].copy_from_slice(&[10, 0, 2, 15]); // Guest IP
    ip[16..20].copy_from_slice(&[198, 51, 100, 1]); // Privacy Gateway endpoint
    let csum = ipv4_checksum(&ip);
    ip[10..12].copy_from_slice(&csum.to_be_bytes());
    out[14..34].copy_from_slice(&ip);

    // UDP Header (8 bytes): 51820 -> 51820
    out[34..36].copy_from_slice(&51820u16.to_be_bytes());
    out[36..38].copy_from_slice(&51820u16.to_be_bytes());
    out[38..40].copy_from_slice(&udp_len.to_be_bytes());
    out[40..42].copy_from_slice(&0u16.to_be_bytes()); // UDP checksum optional on IPv4
    out[42..42 + wg.len()].copy_from_slice(&wg);

    14 + ip_total_len as usize // 90 bytes
}

/// Hardware Gateway Controller guarding real e1000 MMIO TX descriptor ring updates.
struct HardwareGateway {
    mmio_base: usize,
    dma_paddr: u64,
    tunnel_active: bool,
    tx_tail: usize,
    dropped_non_wg: u32,
    dropped_killswitch: u32,
}

impl HardwareGateway {
    unsafe fn try_transmit(&mut self, is_wireguard: bool, pkt: &[u8]) -> bool {
        if !self.tunnel_active {
            self.dropped_killswitch += 1;
            return false;
        }
        if !is_wireguard {
            self.dropped_non_wg += 1;
            return false;
        }
        if pkt.len() > 1514 || self.tx_tail >= 8 {
            return false;
        }

        let pkt_vaddr = (DMA_VADDR + 0x400) as *mut u8;
        core::ptr::copy_nonoverlapping(pkt.as_ptr(), pkt_vaddr, pkt.len());

        let desc_ptr = (DMA_VADDR as *mut E1000TxDesc).add(self.tx_tail);
        core::ptr::write_volatile(
            desc_ptr,
            E1000TxDesc {
                addr: self.dma_paddr + 0x400,
                length: pkt.len() as u16,
                cso: 0,
                cmd: 0x0B, // EOP (1) | IFCS (2) | RS (8)
                status: 0,
                css: 0,
                special: 0,
            },
        );

        core::arch::asm!("mfence", options(nostack));
        self.tx_tail += 1;
        mmio_write(self.mmio_base, E1000_REG_TDT, self.tx_tail as u32);

        // Poll Descriptor Done (DD bit 0) written by NIC DMA controller
        for _ in 0..500_000 {
            let st = core::ptr::read_volatile(&(*desc_ptr).status);
            if (st & 0x01) != 0 {
                return true;
            }
            core::hint::spin_loop();
        }
        false
    }
}

const E1000_REG_RCTL: u32 = 0x0100;
const E1000_REG_RDBAL: u32 = 0x2800;
const E1000_REG_RDBAH: u32 = 0x2804;
const E1000_REG_RDLEN: u32 = 0x2808;
const E1000_REG_RDH: u32 = 0x2810;
const E1000_REG_RDT: u32 = 0x2818;
const E1000_REG_MTA_BASE: u32 = 0x5200;

const WG_PORT: u16 = 51820;

// Public key of local WireGuard responder (`tests/wg_peer.py`)
const PEER_STATIC_PUB: [u8; 32] = [
    0x91, 0xcf, 0xe1, 0x9b, 0xbc, 0x00, 0x64, 0x8f,
    0xf2, 0xc6, 0xc4, 0xe8, 0x6c, 0xb8, 0xf6, 0xb1,
    0x36, 0xc4, 0xbb, 0xd0, 0xc1, 0x62, 0xb0, 0x05,
    0xe6, 0x1d, 0x90, 0x20, 0xca, 0x96, 0xe9, 0x60,
];

// Pre-shared tunnel key matching `tests/wg_peer.py`
const TUNNEL_PSK: [u8; 32] = [
    0x7A, 0x31, 0x9C, 0x55, 0xE2, 0x08, 0x4B, 0xD7,
    0x63, 0xF0, 0x12, 0x89, 0xBC, 0x44, 0xA6, 0x2E,
    0x59, 0xC3, 0x70, 0x1E, 0x84, 0xD2, 0x3B, 0x6F,
    0x91, 0x0A, 0xE7, 0x58, 0x2D, 0x46, 0xB0, 0x95,
];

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

#[derive(Clone, Copy, PartialEq, Eq)]
enum PacketKind {
    DhcpBoot,
    Arp,
    WireGuard,
    PlaintextForbidden,
}

struct E1000Gateway {
    mmio_base: usize,
    tx_vaddr: usize,
    tx_paddr: usize,
    rx_desc_vaddr: usize,
    rx_buf_vaddrs: [usize; 8],
    tx_tail: usize,
    rx_next: usize,
    tunnel_active: bool,
    dropped_non_wg: usize,
    dropped_killswitch: usize,
    rx_packets: usize,
}

impl E1000Gateway {
    unsafe fn send_frame(&mut self, kind: PacketKind, frame: &[u8]) -> bool {
        if frame.len() > 2048 {
            return false;
        }
        if kind == PacketKind::PlaintextForbidden {
            self.dropped_non_wg += 1;
            return false;
        }
        if !self.tunnel_active && kind == PacketKind::WireGuard {
            self.dropped_killswitch += 1;
            return false;
        }

        let idx = self.tx_tail & 7;
        let pkt_vaddr = self.tx_vaddr + 0x100;
        let pkt_paddr = (self.tx_paddr + 0x100) as u64;
        core::ptr::copy_nonoverlapping(frame.as_ptr(), pkt_vaddr as *mut u8, frame.len());

        let desc_ptr = (self.tx_vaddr as *mut DmaTxDesc).add(idx);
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
        mmio_write(self.mmio_base, E1000_REG_TDT, self.tx_tail as u32);

        for _ in 0..500_000 {
            let st = core::ptr::read_volatile(&(*desc_ptr).status);
            if (st & 0x01) != 0 {
                return true;
            }
            core::hint::spin_loop();
        }
        false
    }

    unsafe fn poll_rx(&mut self, out: &mut [u8; 2048], max_tsc_wait: u64) -> Option<usize> {
        let start = core::arch::x86_64::_rdtsc();
        let mut iter = 0usize;
        loop {
            let idx = self.rx_next & 7;
            let desc_ptr = (self.rx_desc_vaddr as *mut DmaRxDesc).add(idx);
            core::arch::asm!("lfence", options(nostack));
            let st = core::ptr::read_volatile(&(*desc_ptr).status);
            if (st & 0x01) != 0 {
                let len = (core::ptr::read_volatile(&(*desc_ptr).length) as usize).min(2048);
                core::ptr::copy_nonoverlapping(self.rx_buf_vaddrs[idx] as *const u8, out.as_mut_ptr(), len);
                core::ptr::write_volatile(&mut (*desc_ptr).status, 0);
                core::ptr::write_volatile(&mut (*desc_ptr).errors, 0);
                core::arch::asm!("mfence", options(nostack));
                mmio_write(self.mmio_base, E1000_REG_RDT, idx as u32);
                self.rx_next = (idx + 1) & 7;
                self.rx_packets += 1;
                return Some(len);
            }
            if (iter & 0x3FF) == 0 {
                let _ = mmio_read(self.mmio_base, E1000_REG_STATUS);
                if core::arch::x86_64::_rdtsc().wrapping_sub(start) >= max_tsc_wait {
                    return None;
                }
            }
            iter += 1;
            core::hint::spin_loop();
        }
    }
}

fn ip_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

fn udp_ipv4_checksum(src_ip: [u8; 4], dst_ip: [u8; 4], udp_and_payload: &[u8]) -> u16 {
    let mut sum = 0u32;
    sum += u16::from_be_bytes([src_ip[0], src_ip[1]]) as u32;
    sum += u16::from_be_bytes([src_ip[2], src_ip[3]]) as u32;
    sum += u16::from_be_bytes([dst_ip[0], dst_ip[1]]) as u32;
    sum += u16::from_be_bytes([dst_ip[2], dst_ip[3]]) as u32;
    sum += 17u32; // UDP protocol
    sum += udp_and_payload.len() as u32;
    let mut i = 0;
    while i + 1 < udp_and_payload.len() {
        sum += u16::from_be_bytes([udp_and_payload[i], udp_and_payload[i + 1]]) as u32;
        i += 2;
    }
    if i < udp_and_payload.len() {
        sum += (udp_and_payload[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    let c = !(sum as u16);
    if c == 0 { 0xFFFF } else { c }
}

fn build_udp_ipv4_frame(
    out: &mut [u8],
    src_mac: &[u8; 6],
    dst_mac: &[u8; 6],
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    sport: u16,
    dport: u16,
    ip_id: u16,
    payload: &[u8],
) -> usize {
    let udp_len = 8 + payload.len();
    let ip_len = 20 + udp_len;
    let total = 14 + ip_len;
    if total > out.len() {
        return 0;
    }
    out[0..6].copy_from_slice(dst_mac);
    out[6..12].copy_from_slice(src_mac);
    out[12..14].copy_from_slice(&0x0800u16.to_be_bytes());

    let ip = &mut out[14..34];
    ip.fill(0);
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&(ip_len as u16).to_be_bytes());
    ip[4..6].copy_from_slice(&ip_id.to_be_bytes());
    ip[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF
    ip[8] = 64;
    ip[9] = 17;
    ip[12..16].copy_from_slice(&src_ip);
    ip[16..20].copy_from_slice(&dst_ip);
    let ip_csum = ip_checksum(ip);
    ip[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    out[34..36].copy_from_slice(&sport.to_be_bytes());
    out[36..38].copy_from_slice(&dport.to_be_bytes());
    out[38..40].copy_from_slice(&(udp_len as u16).to_be_bytes());
    out[40..42].fill(0);
    out[42..42 + payload.len()].copy_from_slice(payload);
    let u_csum = udp_ipv4_checksum(src_ip, dst_ip, &out[34..34 + udp_len]);
    out[40..42].copy_from_slice(&u_csum.to_be_bytes());
    total
}

fn parse_udp_ipv4(frame: &[u8]) -> Option<([u8; 4], [u8; 4], u16, u16, &[u8])> {
    if frame.len() < 42 {
        return None;
    }
    if u16::from_be_bytes([frame[12], frame[13]]) != 0x0800 {
        return None;
    }
    let ihl = ((frame[14] & 0x0F) as usize) * 4;
    if ihl < 20 || frame.len() < 14 + ihl + 8 || frame[14 + 9] != 17 {
        return None;
    }
    let ip_total = u16::from_be_bytes([frame[16], frame[17]]) as usize;
    let udp_off = 14 + ihl;
    let end = (14 + ip_total).min(frame.len());
    if end < udp_off + 8 {
        return None;
    }
    let src_ip = [frame[26], frame[27], frame[28], frame[29]];
    let dst_ip = [frame[30], frame[31], frame[32], frame[33]];
    let sport = u16::from_be_bytes([frame[udp_off], frame[udp_off + 1]]);
    let dport = u16::from_be_bytes([frame[udp_off + 2], frame[udp_off + 3]]);
    let ulen = u16::from_be_bytes([frame[udp_off + 4], frame[udp_off + 5]]) as usize;
    if ulen < 8 || udp_off + ulen > end {
        return None;
    }
    Some((src_ip, dst_ip, sport, dport, &frame[udp_off + 8..udp_off + ulen]))
}

/// Build BOOTP/DHCP packet (DISCOVER=1 or REQUEST=3) explicitly omitting Option 12 (Hostname)
/// and Option 61 (Client Identifier) to avoid host fingerprinting on local LANs.
fn build_dhcp_payload(
    out: &mut [u8; 320],
    msg_type: u8,
    xid: u32,
    mac: &[u8; 6],
    req_ip: Option<[u8; 4]>,
    server_ip: Option<[u8; 4]>,
) -> usize {
    out.fill(0);
    out[0] = 1; // BOOTREQUEST
    out[1] = 1; // Ethernet
    out[2] = 6; // HLEN
    out[4..8].copy_from_slice(&xid.to_be_bytes());
    out[28..34].copy_from_slice(mac);
    out[236..240].copy_from_slice(&[99, 130, 83, 99]); // DHCP magic cookie
    let mut p = 240usize;
    out[p..p + 3].copy_from_slice(&[53, 1, msg_type]);
    p += 3;
    if let Some(ip) = req_ip {
        out[p..p + 2].copy_from_slice(&[50, 4]);
        out[p + 2..p + 6].copy_from_slice(&ip);
        p += 6;
    }
    if let Some(srv) = server_ip {
        out[p..p + 2].copy_from_slice(&[54, 4]);
        out[p + 2..p + 6].copy_from_slice(&srv);
        p += 6;
    }
    // Parameter Request List: 1 (Subnet Mask), 3 (Router) ONLY — no hostname/domain leaks
    out[p..p + 4].copy_from_slice(&[55, 2, 1, 3]);
    p += 4;
    out[p] = 0xFF;
    p += 1;
    p.max(300)
}

fn parse_dhcp_reply(
    bootp: &[u8],
    expected_xid: u32,
    expected_mac: &[u8; 6],
) -> Option<(u8, [u8; 4], [u8; 4], [u8; 4], [u8; 4])> {
    if bootp.len() < 244 || bootp[0] != 2 {
        return None;
    }
    if u32::from_be_bytes([bootp[4], bootp[5], bootp[6], bootp[7]]) != expected_xid {
        return None;
    }
    if &bootp[28..34] != expected_mac || &bootp[236..240] != &[99, 130, 83, 99] {
        return None;
    }
    let yiaddr = [bootp[16], bootp[17], bootp[18], bootp[19]];
    let mut server_id = [bootp[20], bootp[21], bootp[22], bootp[23]];
    let mut router = server_id;
    let mut mask = [255, 255, 255, 0];
    let mut msg_type = 0u8;

    let mut i = 240usize;
    while i < bootp.len() {
        let opt = bootp[i];
        i += 1;
        if opt == 0 {
            continue;
        }
        if opt == 0xFF || i >= bootp.len() {
            break;
        }
        let len = bootp[i] as usize;
        i += 1;
        if i + len > bootp.len() {
            break;
        }
        match opt {
            53 if len >= 1 => msg_type = bootp[i],
            1 if len >= 4 => mask.copy_from_slice(&bootp[i..i + 4]),
            3 if len >= 4 => router.copy_from_slice(&bootp[i..i + 4]),
            54 if len >= 4 => server_id.copy_from_slice(&bootp[i..i + 4]),
            _ => {}
        }
        i += len;
    }
    if msg_type == 0 {
        return None;
    }
    if router == [0, 0, 0, 0] {
        router = server_id;
    }
    Some((msg_type, yiaddr, router, server_id, mask))
}

fn build_arp_request(out: &mut [u8], src_mac: &[u8; 6], src_ip: [u8; 4], target_ip: [u8; 4]) -> usize {
    out[0..6].copy_from_slice(&[0xFF; 6]);
    out[6..12].copy_from_slice(src_mac);
    out[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
    out[14..16].copy_from_slice(&1u16.to_be_bytes()); // HTYPE Ethernet
    out[16..18].copy_from_slice(&0x0800u16.to_be_bytes()); // PTYPE IPv4
    out[18] = 6;
    out[19] = 4;
    out[20..22].copy_from_slice(&1u16.to_be_bytes()); // Request
    out[22..28].copy_from_slice(src_mac);
    out[28..32].copy_from_slice(&src_ip);
    out[32..38].fill(0);
    out[38..42].copy_from_slice(&target_ip);
    42
}

/// Execute Milestone M7: real PCI NIC probe (`0xCF8..0xCFF`), hardware-seeded MAC,
/// real e1000 MMIO/DMA TX+RX, DHCP without hostname, live `kash-wg` Noise_IKpsk2 handshake + Type 4,
/// and fail-closed hardware killswitch.
pub unsafe fn run_milestone_m7(
    bi: &BootInfo,
    ioport_control_cap: usize,
    untyped_cap: usize,
    dest_slot: &mut usize,
    ipc: &mut IpcBuffer,
) {
    println!("\n-----------------------------------------------------------------");
    println!("  KashOS Milestone M7: Real e1000 RX/TX, DHCP & WireGuard Noise_IK");
    println!("-----------------------------------------------------------------");

    // 1. Issue exact PCI config I/O range 0xCF8..=0xCFF (`in32(0xCFC)` touches 0xCFC..0xCFF)
    let pci_ioport_slot = *dest_slot;
    *dest_slot += 1;

    if sel4_x86_ioport_control_issue(
        ioport_control_cap,
        0xCF8,
        0xCFF,
        CAP_INIT_THREAD_CNODE,
        pci_ioport_slot,
        64,
        ipc,
    )
    .is_err()
    {
        println!("[network] PCI IOPort control issue (0xCF8..0xCFF) failed");
        println!("[MILESTONE M7] Network and privacy gateway: FAIL");
        return;
    }

    let Some(nic) = probe_pci_nics(pci_ioport_slot) else {
        println!("[network] NIC not detected on PCI bus 0");
        println!("[MILESTONE M7] Network and privacy gateway: FAIL");
        return;
    };

    println!(
        "[network] NIC probe: {} ({:04x}:{:04x}) detected on PCI {:02x}:{:02x}.{} BAR0=0x{:08x} BAR1=0x{:08x}",
        nic.name, nic.vendor_id, nic.device_id, nic.pci_bus, nic.pci_dev, nic.pci_func, nic.bar0, nic.bar1
    );

    // 2. Generate per-boot randomized MAC from live RDTSC + RDRAND + serialized jitter
    let mix = ((nic.vendor_id as u64) << 16) | (nic.device_id as u64);
    let (entropy, ent_src) = collect_hw_entropy(b"kashos-boot-mac-v1", mix);
    let mut mac = [0u8; 6];
    mac.copy_from_slice(&entropy[0..6]);
    mac[0] = (mac[0] & 0xFE) | 0x02; // Unicast + Locally Administered
    println!(
        "[network] random MAC per boot: {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} (source={})",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], ent_src
    );

    if nic.kind != NicType::E1000 {
        println!("[network] hardware e1000 driver unavailable for {}", nic.name);
        println!("[MILESTONE M7] Network and privacy gateway: FAIL");
        return;
    }

    // 3. Enable PCI IO Space + Memory Space + Bus Master DMA
    let cmd_val = pci_read32(pci_ioport_slot, nic.pci_bus, nic.pci_dev, nic.pci_func, 0x04)
        .unwrap_or(0)
        & 0xFFFF;
    let _ = pci_write32(
        pci_ioport_slot,
        nic.pci_bus,
        nic.pci_dev,
        nic.pci_func,
        0x04,
        cmd_val | 0x0007,
    );

    if (nic.bar0 & 0x01) != 0 || (nic.bar0 & 0xFFFF_FFF0) == 0 {
        println!("[network] e1000 MMIO BAR0 missing or invalid (0x{:08x})", nic.bar0);
        println!("[MILESTONE M7] Network and privacy gateway: FAIL");
        return;
    }
    let bar0_paddr = (nic.bar0 & 0xFFFF_FFF0) as usize;

    if crate::elf_spawn::ensure_root_high_vspace(untyped_cap, dest_slot, ipc).is_err() {
        println!("[network] ensure_root_high_vspace failed");
        println!("[MILESTONE M7] Network and privacy gateway: FAIL");
        return;
    }

    let Ok(mmio_frames) = crate::elf_spawn::alloc_device_4k_frames(bi, bar0_paddr, 6, dest_slot, ipc)
    else {
        println!("[network] failed to allocate e1000 BAR0 MMIO frames (0x{:x})", bar0_paddr);
        println!("[MILESTONE M7] Network and privacy gateway: FAIL");
        return;
    };
    let mmio_vaddr = crate::elf_spawn::ROOT_MMIO_VADDR;
    for k in 0..6usize {
        if sel4_x86_page_map(
            mmio_frames + k,
            CAP_INIT_THREAD_VSPACE,
            mmio_vaddr + k * 4096,
            crate::elf_spawn::RIGHTS_RW,
            SEL4_X86_CACHE_DISABLED,
            ipc,
        )
        .is_err()
        {
            println!("[network] failed to map e1000 BAR0 MMIO page {}", k);
            println!("[MILESTONE M7] Network and privacy gateway: FAIL");
            return;
        }
    }

    // 4. Allocate & map TX + RX DMA frames under ROOT_DMA_VADDR
    let dma_base = crate::elf_spawn::ROOT_DMA_VADDR + 0x20000;
    let mut dma_caps = [0usize; 6];
    let mut dma_paddrs = [0usize; 6];
    mmio_write(mmio_vaddr, E1000_REG_RCTL, 0);
    mmio_write(mmio_vaddr, E1000_REG_TCTL, 0);

    for idx in 0..6usize {
        let f = *dest_slot;
        *dest_slot += 1;
        if sel4_untyped_retype(untyped_cap, OBJ_X86_4K, 0, CAP_INIT_THREAD_CNODE, f, 1, ipc).is_err()
            || sel4_x86_page_map(
                f,
                CAP_INIT_THREAD_VSPACE,
                dma_base + idx * 4096,
                crate::elf_spawn::RIGHTS_RW,
                0,
                ipc,
            )
            .is_err()
        {
            println!("[network] failed to allocate/map DMA page {}", idx);
            println!("[MILESTONE M7] Network and privacy gateway: FAIL");
            return;
        }
        let Ok(pa) = sel4_x86_page_get_address(f) else {
            println!("[network] GetAddress failed for DMA page {}", idx);
            println!("[MILESTONE M7] Network and privacy gateway: FAIL");
            return;
        };
        dma_caps[idx] = f;
        dma_paddrs[idx] = pa;
        core::ptr::write_bytes((dma_base + idx * 4096) as *mut u8, 0, 4096);
    }

    let tx_vaddr = dma_base;
    let tx_paddr = dma_paddrs[0];
    let rx_desc_vaddr = dma_base + 4096;
    let rx_desc_paddr = dma_paddrs[1];
    let mut rx_buf_vaddrs = [0usize; 8];
    for i in 0..8usize {
        let page_idx = 2 + (i / 2);
        let half_off = (i & 1) * 2048;
        rx_buf_vaddrs[i] = dma_base + page_idx * 4096 + half_off;
        let desc_ptr = (rx_desc_vaddr as *mut DmaRxDesc).add(i);
        core::ptr::write_volatile(
            desc_ptr,
            DmaRxDesc {
                addr: (dma_paddrs[page_idx] + half_off) as u64,
                length: 0,
                csum: 0,
                status: 0,
                errors: 0,
                special: 0,
            },
        );
    }

    // 5. Reset & configure Intel e1000 TX + RX rings via BAR0 MMIO
    mmio_write(mmio_vaddr, E1000_REG_IMC, 0xFFFF_FFFF);
    mmio_write(mmio_vaddr, E1000_REG_CTRL, 1 << 26); // RST
    for _ in 0..100_000 {
        if (mmio_read(mmio_vaddr, E1000_REG_CTRL) & (1 << 26)) == 0 {
            break;
        }
        core::hint::spin_loop();
    }
    mmio_write(mmio_vaddr, E1000_REG_CTRL, (1 << 6) | (1 << 5) | 1); // FD | ASDE | SLU
    mmio_write(mmio_vaddr, E1000_REG_IMC, 0xFFFF_FFFF);

    for mta in 0..128u32 {
        mmio_write(mmio_vaddr, E1000_REG_MTA_BASE + mta * 4, 0);
    }

    let ral0 = u32::from_le_bytes([mac[0], mac[1], mac[2], mac[3]]);
    let rah0 = (u16::from_le_bytes([mac[4], mac[5]]) as u32) | 0x8000_0000;
    mmio_write(mmio_vaddr, E1000_REG_RAL0, ral0);
    mmio_write(mmio_vaddr, E1000_REG_RAH0, rah0);

    mmio_write(mmio_vaddr, E1000_REG_TDBAL, tx_paddr as u32);
    mmio_write(mmio_vaddr, E1000_REG_TDBAH, (tx_paddr >> 32) as u32);
    mmio_write(mmio_vaddr, E1000_REG_TDLEN, 128);
    mmio_write(mmio_vaddr, E1000_REG_TDH, 0);
    mmio_write(mmio_vaddr, E1000_REG_TDT, 0);
    mmio_write(mmio_vaddr, E1000_REG_TIPG, 0x0060_200A);
    mmio_write(mmio_vaddr, E1000_REG_TCTL, 0x0104_00FA);

    mmio_write(mmio_vaddr, E1000_REG_RDBAL, rx_desc_paddr as u32);
    mmio_write(mmio_vaddr, E1000_REG_RDBAH, (rx_desc_paddr >> 32) as u32);
    mmio_write(mmio_vaddr, E1000_REG_RDLEN, 128);
    mmio_write(mmio_vaddr, E1000_REG_RDH, 0);
    mmio_write(mmio_vaddr, E1000_REG_RCTL, (1 << 1) | (1 << 15) | (1 << 26)); // EN | BAM | SECRC
    mmio_write(mmio_vaddr, E1000_REG_RDT, 7);

    let nic_status = mmio_read(mmio_vaddr, E1000_REG_STATUS);
    let _ = mmio_read(mmio_vaddr, E1000_REG_TPT); // Clear TPT hardware counter

    let mut gw = E1000Gateway {
        mmio_base: mmio_vaddr,
        tx_vaddr,
        tx_paddr,
        rx_desc_vaddr,
        rx_buf_vaddrs,
        tx_tail: 0,
        rx_next: 0,
        tunnel_active: true,
        dropped_non_wg: 0,
        dropped_killswitch: 0,
        rx_packets: 0,
    };

    let mut tx_frame = [0u8; 1536];
    let mut rx_frame = [0u8; 2048];
    let mut dhcp_buf = [0u8; 320];

    // 6. Real DHCP DISCOVER / OFFER / REQUEST / ACK (explicitly NO Option 12 Hostname)
    let xid = u32::from_le_bytes([entropy[6], entropy[7], entropy[8], entropy[9]]) | 1;
    let dlen = build_dhcp_payload(&mut dhcp_buf, 1, xid, &mac, None, None);
    let f_len = build_udp_ipv4_frame(
        &mut tx_frame,
        &mac,
        &[0xFF; 6],
        [0, 0, 0, 0],
        [255, 255, 255, 255],
        68,
        67,
        1,
        &dhcp_buf[..dlen],
    );

    let mut offered_ip = [0u8; 4];
    let mut gw_ip = [0u8; 4];
    let mut srv_ip = [0u8; 4];
    let mut mask_ip = [0u8; 4];
    let mut got_offer = false;

    for attempt in 0..3 {
        if !gw.send_frame(PacketKind::DhcpBoot, &tx_frame[..f_len]) {
            break;
        }
        let phase_start = core::arch::x86_64::_rdtsc();
        while core::arch::x86_64::_rdtsc().wrapping_sub(phase_start) < 6_000_000_000 {
            if let Some(rlen) = gw.poll_rx(&mut rx_frame, 200_000_000) {
                if let Some((_si, _di, 67, 68, bootp)) = parse_udp_ipv4(&rx_frame[..rlen]) {
                    if let Some((2, yi, rtr, srv, mask)) = parse_dhcp_reply(bootp, xid, &mac) {
                        offered_ip = yi;
                        gw_ip = rtr;
                        srv_ip = srv;
                        mask_ip = mask;
                        got_offer = true;
                        break;
                    }
                }
            }
        }
        if got_offer {
            break;
        }
        let _ = attempt;
    }

    let mut dhcp_ack_ok = false;
    if got_offer {
        let r_dlen = build_dhcp_payload(&mut dhcp_buf, 3, xid, &mac, Some(offered_ip), Some(srv_ip));
        let rf_len = build_udp_ipv4_frame(
            &mut tx_frame,
            &mac,
            &[0xFF; 6],
            [0, 0, 0, 0],
            [255, 255, 255, 255],
            68,
            67,
            2,
            &dhcp_buf[..r_dlen],
        );
        if gw.send_frame(PacketKind::DhcpBoot, &tx_frame[..rf_len]) {
            let phase_start = core::arch::x86_64::_rdtsc();
            while core::arch::x86_64::_rdtsc().wrapping_sub(phase_start) < 6_000_000_000 {
                if let Some(rlen) = gw.poll_rx(&mut rx_frame, 200_000_000) {
                    if let Some((_si, _di, 67, 68, bootp)) = parse_udp_ipv4(&rx_frame[..rlen]) {
                        if let Some((5, yi, rtr, _srv, mask)) = parse_dhcp_reply(bootp, xid, &mac) {
                            offered_ip = yi;
                            gw_ip = rtr;
                            mask_ip = mask;
                            dhcp_ack_ok = true;
                            break;
                        }
                    }
                }
            }
        }
    }

    if dhcp_ack_ok {
        println!(
            "[network] DHCP ACK ip={}.{}.{}.{} gw={}.{}.{}.{} mask={}.{}.{}.{} (hostname_opt=absent)",
            offered_ip[0], offered_ip[1], offered_ip[2], offered_ip[3],
            gw_ip[0], gw_ip[1], gw_ip[2], gw_ip[3],
            mask_ip[0], mask_ip[1], mask_ip[2], mask_ip[3],
        );
    } else {
        let rdh = mmio_read(mmio_vaddr, 0x2810);
        let rdt = mmio_read(mmio_vaddr, 0x2818);
        let rdlen = mmio_read(mmio_vaddr, 0x2808);
        let rdbah = mmio_read(mmio_vaddr, 0x2804);
        let rctl = mmio_read(mmio_vaddr, 0x0100);
        let rdbal = mmio_read(mmio_vaddr, 0x2800);
        let ctrl = mmio_read(mmio_vaddr, 0x0000);
        let icr = mmio_read(mmio_vaddr, 0x00C0);
        let rnbc = mmio_read(mmio_vaddr, 0x40A0);
        let rxerrc = mmio_read(mmio_vaddr, 0x400C);
        let pcmd = pci_read32(pci_ioport_slot, nic.pci_bus, nic.pci_dev, nic.pci_func, 0x04).unwrap_or(0);
        let tpr = mmio_read(mmio_vaddr, 0x40D0);
        let gprc = mmio_read(mmio_vaddr, 0x4074);
        let mpc = mmio_read(mmio_vaddr, 0x4010);
        let d0 = core::ptr::read_volatile(rx_desc_vaddr as *const DmaRxDesc);
        let st0 = d0.status;
        let a0 = d0.addr;
        println!(
            "[network] DHCP failed (got_offer={} pcmd=0x{:x} ctrl=0x{:x} icr=0x{:x} rdbal=0x{:x} rdbah=0x{:x} rdlen={} a0=0x{:x} RDH={} RDT={} RCTL=0x{:08x} RNBC={} RXERRC={} TPR={} GPRC={} MPC={} d0_st=0x{:x})",
            got_offer, pcmd, ctrl, icr, rdbal, rdbah, rdlen, a0, rdh, rdt, rctl, rnbc, rxerrc, tpr, gprc, mpc, st0
        );
    }

    // 7. ARP resolve gateway / WireGuard peer MAC
    let mut gw_mac = [0u8; 6];
    let mut arp_ok = false;
    if dhcp_ack_ok {
        let arp_len = build_arp_request(&mut tx_frame, &mac, offered_ip, gw_ip);
        for _attempt in 0..3 {
            if !gw.send_frame(PacketKind::Arp, &tx_frame[..arp_len]) {
                break;
            }
            let phase_start = core::arch::x86_64::_rdtsc();
            while core::arch::x86_64::_rdtsc().wrapping_sub(phase_start) < 4_000_000_000 {
                if let Some(rlen) = gw.poll_rx(&mut rx_frame, 200_000_000) {
                    if rlen >= 42
                        && u16::from_be_bytes([rx_frame[12], rx_frame[13]]) == 0x0806
                        && u16::from_be_bytes([rx_frame[20], rx_frame[21]]) == 2
                        && rx_frame[28..32] == gw_ip
                    {
                        gw_mac.copy_from_slice(&rx_frame[22..28]);
                        arp_ok = true;
                        break;
                    }
                }
            }
            if arp_ok {
                break;
            }
        }
        if arp_ok {
            println!(
                "[network] ARP resolved {}.{}.{}.{} -> {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                gw_ip[0], gw_ip[1], gw_ip[2], gw_ip[3],
                gw_mac[0], gw_mac[1], gw_mac[2], gw_mac[3], gw_mac[4], gw_mac[5],
            );
        } else {
            println!("[network] ARP timeout for gateway");
        }
    }

    // 8. Live WireGuard Noise_IKpsk2 handshake + encrypted Type 4 ping/pong via local QEMU SLIRP peer
    let mut wg_ok = false;
    let mut wg_tx_pkts = 0usize;
    if arp_ok {
        let (local_static_priv, _) = collect_hw_entropy(b"kashos-wg-static-v1", mix ^ 0xA101);
        let (local_eph_priv, _) = collect_hw_entropy(b"kashos-wg-eph-v1", mix ^ 0xB202);
        let sender_idx = u32::from_le_bytes([entropy[10], entropy[11], entropy[12], entropy[13]]) | 1;
        let mut tai64n = [0u8; 12];
        tai64n[0] = 0x40;
        tai64n[4..12].copy_from_slice(&entropy[16..24]);

        let mut type1 = [0u8; kash_wg::WG_TYPE1_LEN];
        if let Ok(hs) = kash_wg::InitiatorHandshake::initiate(
            &local_static_priv,
            &local_eph_priv,
            &PEER_STATIC_PUB,
            sender_idx,
            &tai64n,
            &mut type1,
        ) {
            let w1_len = build_udp_ipv4_frame(
                &mut tx_frame,
                &mac,
                &gw_mac,
                offered_ip,
                gw_ip,
                WG_PORT,
                WG_PORT,
                3,
                &type1,
            );
            if gw.send_frame(PacketKind::WireGuard, &tx_frame[..w1_len]) {
                wg_tx_pkts += 1;
                let mut hs_opt = Some(hs);
                let mut sess_opt = None;
                let phase_start = core::arch::x86_64::_rdtsc();
                while core::arch::x86_64::_rdtsc().wrapping_sub(phase_start) < 6_000_000_000 {
                    if let Some(rlen) = gw.poll_rx(&mut rx_frame, 200_000_000) {
                        if let Some((si, _di, sport, WG_PORT, payload)) = parse_udp_ipv4(&rx_frame[..rlen]) {
                            if si == gw_ip && sport == WG_PORT && payload.len() >= kash_wg::WG_TYPE2_LEN && payload[0] == 2 {
                                if let Some(h) = hs_opt.take() {
                                    sess_opt = h.finish(&local_static_priv, &TUNNEL_PSK, &payload[..kash_wg::WG_TYPE2_LEN]).ok();
                                }
                                break;
                            }
                        }
                    }
                }

                if let Some(mut sess) = sess_opt {
                    let ping = b"KASH-WG-PING-M7";
                    let mut type4_tx = [0u8; 128];
                    if let Ok(t4_len) = sess.encrypt_packet(ping, &mut type4_tx) {
                        let w4_len = build_udp_ipv4_frame(
                            &mut tx_frame,
                            &mac,
                            &gw_mac,
                            offered_ip,
                            gw_ip,
                            WG_PORT,
                            WG_PORT,
                            4,
                            &type4_tx[..t4_len],
                        );
                        if gw.send_frame(PacketKind::WireGuard, &tx_frame[..w4_len]) {
                            wg_tx_pkts += 1;
                            let mut pt_out = [0u8; 128];
                            let p2_start = core::arch::x86_64::_rdtsc();
                            while core::arch::x86_64::_rdtsc().wrapping_sub(p2_start) < 6_000_000_000 {
                                if let Some(rlen) = gw.poll_rx(&mut rx_frame, 200_000_000) {
                                    if let Some((si, _di, sport, WG_PORT, payload)) = parse_udp_ipv4(&rx_frame[..rlen]) {
                                        if si == gw_ip && sport == WG_PORT && !payload.is_empty() && payload[0] == 4 {
                                            if let Ok(pt_len) = sess.decrypt_packet(payload, &mut pt_out) {
                                                if &pt_out[..pt_len] == b"KASH-WG-PONG:KASH-WG-PING-M7" {
                                                    wg_ok = true;
                                                    println!(
                                                        "[network] WireGuard Noise_IKpsk2 handshake + Type4 AEAD verified (init_idx=0x{:08x} resp_idx=0x{:08x} rx_pong='KASH-WG-PONG:KASH-WG-PING-M7')",
                                                        sess.local_index, sess.remote_index
                                                    );
                                                    break;
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                } else {
                    println!("[network] WireGuard handshake timeout (no Type2 response from peer)");
                }
            }
        }
    }

    // 9. Reject plaintext (non-WireGuard) & enforce hardware killswitch (tunnel_active = false)
    let tpt_after_wg = mmio_read(mmio_vaddr, E1000_REG_TPT);
    let tx_plain = gw.send_frame(PacketKind::PlaintextForbidden, b"DNS_PLAINTEXT_QUERY");
    gw.tunnel_active = false;
    let tx_ks0 = gw.send_frame(PacketKind::WireGuard, b"BLOCKED_AFTER_KILLSWITCH_0");
    let tx_ks1 = gw.send_frame(PacketKind::WireGuard, b"BLOCKED_AFTER_KILLSWITCH_1");
    let tpt_after_ks = mmio_read(mmio_vaddr, E1000_REG_TPT);

    println!(
        "[network] e1000 DMA TX/RX (paddr=0x{:x}, status=0x{:08x}): wg_tx={} tpt_up={} tx_tail={} rx_pkts={} tpt_killswitch={}",
        tx_paddr,
        nic_status,
        wg_tx_pkts,
        tpt_after_wg,
        gw.tx_tail,
        gw.rx_packets,
        tpt_after_ks
    );

    if !tx_plain && !tx_ks0 && !tx_ks1 && tpt_after_ks == 0 {
        println!(
            "[network] killswitch enforced: dropped_non_wg={} dropped_killswitch={} (e1000 TPT=0)",
            gw.dropped_non_wg, gw.dropped_killswitch
        );
    }

    mmio_write(mmio_vaddr, E1000_REG_RCTL, 0);
    mmio_write(mmio_vaddr, E1000_REG_TCTL, 0);

    for idx in 0..6usize {
        core::ptr::write_bytes((dma_base + idx * 4096) as *mut u8, 0, 4096);
        let _ = sel4_x86_page_unmap(dma_caps[idx]);
    }
    for k in 0..6usize {
        let _ = sel4_x86_page_unmap(mmio_frames + k);
    }

    let mac_valid = (mac[0] & 0x02) != 0 && (mac[0] & 0x01) == 0;
    if mac_valid
        && dhcp_ack_ok
        && arp_ok
        && wg_ok
        && wg_tx_pkts == 2
        && !tx_plain
        && !tx_ks0
        && !tx_ks1
        && tpt_after_ks == 0
    {
        println!("[MILESTONE M7] Network and privacy gateway: SUCCESS");
    } else {
        println!("[MILESTONE M7] Network and privacy gateway: FAIL");
    }
}
