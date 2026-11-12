//! KashOS Unprivileged Network & WireGuard Privacy Gateway PD (`gateway-pd`).
//! Holds ZERO PCI IOPorts, ZERO e1000 MMIO frames, ZERO DMA frames!
//! Communicates exclusively via `EP_FRAME_TX` (slot 1) + shared 4 KiB IPC frame (0x3400_0000)
//! with `net-pd`, performing hardware-seeded MAC generation, DHCP (without Opt 12/61),
//! ARP, Noise_IKpsk2 handshake + Type 4 AEAD ping/pong, and fail-closed killswitch gating.

#![no_std]
#![no_main]

use core::panic::PanicInfo;
use core::sync::atomic::{compiler_fence, Ordering};
use pd_rt::entropy::{fill_hw_entropy, has_rdrand};
use pd_rt::heap::FreeListAllocator;
use pd_rt::println;
use pd_rt::proto::*;
use pd_rt::syscall::{message_info_label, message_info_new, sel4_call, sel4_recv, sel4_reply};

#[global_allocator]
static ALLOC: FreeListAllocator = FreeListAllocator::new();
static mut GW_HEAP: [u8; 65536] = [0; 65536];

const EP_FRAME_TX: usize = 1;
const EP_GW_CTL: usize = 2;
const SHARED_FRAME_VADDR: usize = 0x3400_0000;
const WG_PORT: u16 = 51820;

const PEER_STATIC_PUB: [u8; 32] = [
    0x91, 0xcf, 0xe1, 0x9b, 0xbc, 0x00, 0x64, 0x8f,
    0xf2, 0xc6, 0xc4, 0xe8, 0x6c, 0xb8, 0xf6, 0xb1,
    0x36, 0xc4, 0xbb, 0xd0, 0xc1, 0x62, 0xb0, 0x05,
    0xe6, 0x1d, 0x90, 0x20, 0xca, 0x96, 0xe9, 0x60,
];

const TUNNEL_PSK: [u8; 32] = [
    0x7A, 0x31, 0x9C, 0x55, 0xE2, 0x08, 0x4B, 0xD7,
    0x63, 0xF0, 0x12, 0x89, 0xBC, 0x44, 0xA6, 0x2E,
    0x59, 0xC3, 0x70, 0x1E, 0x84, 0xD2, 0x3B, 0x6F,
    0x91, 0x0A, 0xE7, 0x58, 0x2D, 0x46, 0xB0, 0x95,
];

#[panic_handler]
fn panic(info: &PanicInfo<'_>) -> ! {
    pd_rt::panic_halt("gateway-pd", info)
}

fn shared_mut() -> &'static mut [u8] {
    // SAFETY: rootserver mapped shared 4 KiB IPC frame RW at SHARED_FRAME_VADDR.
    unsafe { core::slice::from_raw_parts_mut(SHARED_FRAME_VADDR as *mut u8, 4096) }
}

fn write_u32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

unsafe fn net_call(op: u32, len: u32, mac: Option<&[u8; 6]>) -> (u32, usize, usize, usize, usize) {
    let shm = shared_mut();
    write_u32(shm, 0, NET_MAGIC);
    write_u32(shm, 4, op);
    write_u32(shm, 8, len);
    write_u32(shm, 12, NET_STATUS_ERR_IO);
    if let Some(m) = mac {
        shm[16..22].copy_from_slice(m);
    }
    compiler_fence(Ordering::SeqCst);
    // SAFETY: EP_FRAME_TX (slot 1) holds badged Call capability to net-pd.
    let (_d, rinfo, r0, r1, r2, r3) =
        unsafe { sel4_call(EP_FRAME_TX, message_info_new(op as usize, 0, 0, 2), op as usize, len as usize, 0, 0) };
    compiler_fence(Ordering::SeqCst);
    (message_info_label(rinfo) as u32, r0, r1, r2, r3)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PacketKind {
    DhcpBoot,
    Arp,
    WireGuard,
    PlaintextForbidden,
}

struct GatewayPolicy {
    tunnel_active: bool,
    dropped_non_wg: usize,
    dropped_killswitch: usize,
}

impl GatewayPolicy {
    unsafe fn send_frame(&mut self, kind: PacketKind, frame: &[u8]) -> bool {
        if frame.len() > NET_MAX_FRAME_LEN {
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
        let shm = shared_mut();
        shm[NET_DATA_OFFSET..NET_DATA_OFFSET + frame.len()].copy_from_slice(frame);
        // SAFETY: Calls net-pd over EP_FRAME_TX.
        let (st, _, _, _, _) = unsafe { net_call(NET_OP_TX_FRAME, frame.len() as u32, None) };
        st == NET_STATUS_OK
    }

    unsafe fn poll_rx(&self, out: &mut [u8; 2048], max_tsc_wait: u64) -> Option<usize> {
        // SAFETY: Unprivileged _rdtsc loop bounded by max_tsc_wait.
        let start = unsafe { core::arch::x86_64::_rdtsc() };
        loop {
            // SAFETY: Calls net-pd over EP_FRAME_TX.
            let (st, rx_len, _, _, _) = unsafe { net_call(NET_OP_POLL_RX, 0, None) };
            if st == NET_STATUS_OK && rx_len > 0 && rx_len <= 2048 {
                let shm = shared_mut();
                out[..rx_len].copy_from_slice(&shm[NET_DATA_OFFSET..NET_DATA_OFFSET + rx_len]);
                return Some(rx_len);
            }
            // SAFETY: Unprivileged _rdtsc read.
            if unsafe { core::arch::x86_64::_rdtsc() }.wrapping_sub(start) >= max_tsc_wait {
                return None;
            }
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
    sum += 17u32;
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
    ip[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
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
    if frame.len() < 42 || u16::from_be_bytes([frame[12], frame[13]]) != 0x0800 {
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

fn build_dhcp_payload(
    out: &mut [u8; 320],
    msg_type: u8,
    xid: u32,
    mac: &[u8; 6],
    req_ip: Option<[u8; 4]>,
    server_ip: Option<[u8; 4]>,
) -> usize {
    out.fill(0);
    out[0] = 1;
    out[1] = 1;
    out[2] = 6;
    out[4..8].copy_from_slice(&xid.to_be_bytes());
    out[28..34].copy_from_slice(mac);
    out[236..240].copy_from_slice(&[99, 130, 83, 99]);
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
    // Parameter Request List: Subnet Mask (1), Router (3) ONLY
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
    out[14..16].copy_from_slice(&1u16.to_be_bytes());
    out[16..18].copy_from_slice(&0x0800u16.to_be_bytes());
    out[18] = 6;
    out[19] = 4;
    out[20..22].copy_from_slice(&1u16.to_be_bytes());
    out[22..28].copy_from_slice(src_mac);
    out[28..32].copy_from_slice(&src_ip);
    out[32..38].fill(0);
    out[38..42].copy_from_slice(&target_ip);
    42
}

unsafe fn run_m7_gateway_flow() -> bool {
    println!("\n-----------------------------------------------------------------");
    println!("  KashOS Milestone M7: Unprivileged gateway-pd -> net-pd IPC");
    println!("-----------------------------------------------------------------");

    // 1. Ask net-pd to probe PCI bus 0 via its own IOPort 0xCF8..=0xCFF cap
    // SAFETY: IPC call to net-pd over EP_FRAME_TX.
    let (pst, id_word, bdf_word, bar0, bar1) = unsafe { net_call(NET_OP_PROBE, 0, None) };
    if pst != NET_STATUS_OK {
        println!("[network] NIC not detected on PCI bus 0");
        println!("[MILESTONE M7] Network and privacy gateway: FAIL");
        return false;
    }
    let vid = ((id_word >> 16) & 0xFFFF) as u16;
    let did = (id_word & 0xFFFF) as u16;
    let bus = ((bdf_word >> 16) & 0xFF) as u8;
    let dev = ((bdf_word >> 8) & 0xFF) as u8;
    let func = (bdf_word & 0xFF) as u8;
    println!(
        "[network] NIC probe: e1000 ({:04x}:{:04x}) detected on PCI {:02x}:{:02x}.{} BAR0=0x{:08x} BAR1=0x{:08x}",
        vid, did, bus, dev, func, bar0, bar1
    );

    // 2. Per-boot hardware-seeded randomized MAC
    let mut entropy = [0u8; 32];
    fill_hw_entropy(&mut entropy, b"kashos-boot-mac-v1");
    let ent_src = if has_rdrand() { "rdrand+rdtsc+jitter" } else { "rdtsc+jitter" };
    let mut mac = [0u8; 6];
    mac.copy_from_slice(&entropy[0..6]);
    mac[0] = (mac[0] & 0xFE) | 0x02;
    println!(
        "[network] random MAC per boot: {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} (source={})",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], ent_src
    );

    // 3. Instruct net-pd to initialize e1000 BAR0 MMIO + 64x4K DMA ring with our MAC
    // SAFETY: IPC call to net-pd over EP_FRAME_TX.
    let (ist, nic_status, tx_paddr, _, _) = unsafe { net_call(NET_OP_INIT_NIC, 0, Some(&mac)) };
    if ist != NET_STATUS_OK {
        println!("[network] net-pd e1000 init failed (status={})", ist);
        println!("[MILESTONE M7] Network and privacy gateway: FAIL");
        return false;
    }

    let mut gw = GatewayPolicy {
        tunnel_active: true,
        dropped_non_wg: 0,
        dropped_killswitch: 0,
    };

    let mut tx_frame = [0u8; 1536];
    let mut rx_frame = [0u8; 2048];
    let mut dhcp_buf = [0u8; 320];

    // 4. DHCP DISCOVER / OFFER / REQUEST / ACK (without Option 12 Hostname)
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

    for _attempt in 0..3 {
        // SAFETY: IPC TX/RX through net-pd.
        if !unsafe { gw.send_frame(PacketKind::DhcpBoot, &tx_frame[..f_len]) } {
            break;
        }
        // SAFETY: Unprivileged _rdtsc loop bounded at 6B cycles.
        let phase_start = unsafe { core::arch::x86_64::_rdtsc() };
        while unsafe { core::arch::x86_64::_rdtsc() }.wrapping_sub(phase_start) < 6_000_000_000 {
            if let Some(rlen) = unsafe { gw.poll_rx(&mut rx_frame, 200_000_000) } {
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
        // SAFETY: IPC TX/RX through net-pd.
        if unsafe { gw.send_frame(PacketKind::DhcpBoot, &tx_frame[..rf_len]) } {
            let phase_start = unsafe { core::arch::x86_64::_rdtsc() };
            while unsafe { core::arch::x86_64::_rdtsc() }.wrapping_sub(phase_start) < 6_000_000_000 {
                if let Some(rlen) = unsafe { gw.poll_rx(&mut rx_frame, 200_000_000) } {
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
        println!("[network] DHCP failed (got_offer={})", got_offer);
    }

    // 5. ARP resolve gateway
    let mut gw_mac = [0u8; 6];
    let mut arp_ok = false;
    if dhcp_ack_ok {
        let arp_len = build_arp_request(&mut tx_frame, &mac, offered_ip, gw_ip);
        for _attempt in 0..3 {
            // SAFETY: IPC TX/RX through net-pd.
            if !unsafe { gw.send_frame(PacketKind::Arp, &tx_frame[..arp_len]) } {
                break;
            }
            let phase_start = unsafe { core::arch::x86_64::_rdtsc() };
            while unsafe { core::arch::x86_64::_rdtsc() }.wrapping_sub(phase_start) < 4_000_000_000 {
                if let Some(rlen) = unsafe { gw.poll_rx(&mut rx_frame, 200_000_000) } {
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

    // 6. WireGuard Noise_IKpsk2 handshake + encrypted Type 4 ping/pong
    let mut wg_ok = false;
    let mut wg_tx_pkts = 0usize;
    if arp_ok {
        let mut local_static_priv = [0u8; 32];
        let mut local_eph_priv = [0u8; 32];
        fill_hw_entropy(&mut local_static_priv, b"kashos-wg-static-v1");
        fill_hw_entropy(&mut local_eph_priv, b"kashos-wg-eph-v1");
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
            // SAFETY: IPC TX/RX through net-pd.
            if unsafe { gw.send_frame(PacketKind::WireGuard, &tx_frame[..w1_len]) } {
                wg_tx_pkts += 1;
                let mut hs_opt = Some(hs);
                let mut sess_opt = None;
                let phase_start = unsafe { core::arch::x86_64::_rdtsc() };
                while unsafe { core::arch::x86_64::_rdtsc() }.wrapping_sub(phase_start) < 6_000_000_000 {
                    if let Some(rlen) = unsafe { gw.poll_rx(&mut rx_frame, 200_000_000) } {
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
                        // SAFETY: IPC TX/RX through net-pd.
                        if unsafe { gw.send_frame(PacketKind::WireGuard, &tx_frame[..w4_len]) } {
                            wg_tx_pkts += 1;
                            let mut pt_out = [0u8; 128];
                            let p2_start = unsafe { core::arch::x86_64::_rdtsc() };
                            while unsafe { core::arch::x86_64::_rdtsc() }.wrapping_sub(p2_start) < 6_000_000_000 {
                                if let Some(rlen) = unsafe { gw.poll_rx(&mut rx_frame, 200_000_000) } {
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

    // 7. Reject plaintext & verify hardware e1000 TPT=0 killswitch via net-pd IPC
    // SAFETY: IPC stats read on net-pd.
    let (_st1, tpt_after_wg, _, _, _) = unsafe { net_call(NET_OP_GET_STATS, 0, None) };
    // SAFETY: Blocked in GatewayPolicy.
    let tx_plain = unsafe { gw.send_frame(PacketKind::PlaintextForbidden, b"DNS_PLAINTEXT_QUERY") };
    gw.tunnel_active = false;
    // SAFETY: Blocked by killswitch.
    let tx_ks0 = unsafe { gw.send_frame(PacketKind::WireGuard, b"BLOCKED_AFTER_KILLSWITCH_0") };
    let tx_ks1 = unsafe { gw.send_frame(PacketKind::WireGuard, b"BLOCKED_AFTER_KILLSWITCH_1") };
    // SAFETY: IPC stats read on net-pd.
    let (_st2, tpt_after_ks, _, tx_tail, rx_packets) = unsafe { net_call(NET_OP_GET_STATS, 0, None) };

    println!(
        "[network] e1000 DMA TX/RX (paddr=0x{:x}, status=0x{:08x}): wg_tx={} tpt_up={} tx_tail={} rx_pkts={} tpt_killswitch={}",
        tx_paddr,
        nic_status,
        wg_tx_pkts,
        tpt_after_wg,
        tx_tail,
        rx_packets,
        tpt_after_ks
    );

    if !tx_plain && !tx_ks0 && !tx_ks1 && tpt_after_ks == 0 {
        println!(
            "[network] killswitch enforced: dropped_non_wg={} dropped_killswitch={} (e1000 TPT=0)",
            gw.dropped_non_wg, gw.dropped_killswitch
        );
    }

    let mac_valid = (mac[0] & 0x02) != 0 && (mac[0] & 0x01) == 0;
    let ok = mac_valid
        && dhcp_ack_ok
        && arp_ok
        && wg_ok
        && wg_tx_pkts == 2
        && !tx_plain
        && !tx_ks0
        && !tx_ks1
        && tpt_after_ks == 0;
    if ok {
        println!("[MILESTONE M7] Network and privacy gateway: SUCCESS");
    } else {
        println!("[MILESTONE M7] Network and privacy gateway: FAIL");
    }
    ok
}

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start() -> ! {
    // SAFETY: GW_HEAP is static 64 KiB BSS owned exclusively by gateway-pd.
    unsafe {
        ALLOC.init(core::ptr::addr_of_mut!(GW_HEAP) as usize, 65536);
    }
    println!("[gateway-pd] online (0 PCI/MMIO/DMA caps, using EP_FRAME_TX -> net-pd)");
    loop {
        // SAFETY: Slot 2 holds EP_GW_CTL Receive cap.
        let (_badge, _info, cmd, _, _, _) = unsafe { sel4_recv(EP_GW_CTL) };
        let ok = if cmd == 1 {
            // SAFETY: Runs M7 privacy gateway flow strictly over IPC to net-pd.
            unsafe { run_m7_gateway_flow() }
        } else {
            false
        };
        // SAFETY: Valid kernel reply slot.
        unsafe {
            sel4_reply(message_info_new(if ok { 0 } else { 1 }, 0, 0, 1), ok as usize, 0, 0, 0);
        }
    }
}
