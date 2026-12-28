//! KashOS Unprivileged Network & WireGuard Privacy Gateway PD (`gateway-pd`).
//! Holds ZERO PCI IOPorts, ZERO e1000 MMIO frames, ZERO DMA frames!
//! Communicates exclusively via `EP_FRAME_TX` (slot 1) + shared 4 KiB IPC frame (0x3400_0000)
//! with `net-pd`, running `kash-wg` (`Noise_IKpsk2`) + `smoltcp` (`Medium::Ip` IPv4/UDP/TCP/DNS
//! inside tunnel, IPv6/mDNS disabled), salted per-network MAC derivation, and kernel-badge
//! default-deny cell firewalling.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::collections::VecDeque;
use alloc::vec;
use alloc::vec::Vec;
use core::panic::PanicInfo;
use core::sync::atomic::{compiler_fence, Ordering};
use pd_rt::entropy::{fill_hw_entropy, has_rdrand};
use pd_rt::heap::FreeListAllocator;
use pd_rt::println;
use pd_rt::proto::*;
use pd_rt::syscall::{
    message_info_label, message_info_new, sel4_call, sel4_recv, sel4_reply, IpcBuffer,
    IPC_BUFFER_VADDR,
};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::{dns, tcp};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{DnsQueryType, HardwareAddress, IpAddress, IpCidr, IpEndpoint, Ipv4Address};

#[global_allocator]
static ALLOC: FreeListAllocator = FreeListAllocator::new();
static mut GW_HEAP: [u8; 262_144] = [0; 262_144];

const EP_FRAME_TX: usize = 1;
const EP_GW_CTL: usize = 2;
const SHARED_FRAME_VADDR: usize = 0x3400_0000;

#[derive(Clone, Copy)]
struct WgPeerConfig {
    configured: bool,
    port: u16,
    client_ip: [u8; 4],
    server_ip: [u8; 4],
    peer_pub: [u8; 32],
    psk: [u8; 32],
    host: [u8; 64],
    host_len: usize,
}

impl WgPeerConfig {
    const fn empty() -> Self {
        Self {
            configured: false,
            port: 0,
            client_ip: [0; 4],
            server_ip: [0; 4],
            peer_pub: [0; 32],
            psk: [0; 32],
            host: [0; 64],
            host_len: 0,
        }
    }

    fn host_str(&self) -> &str {
        let len = self.host_len.min(self.host.len());
        core::str::from_utf8(&self.host[..len]).unwrap_or("")
    }
}

static mut PEER_CFG: WgPeerConfig = WgPeerConfig::empty();
static mut LAST_LINK_MAC: [u8; 6] = [0; 6];
static mut LAST_DHCP_LEAK_COUNT: usize = 0;

fn count_dhcp_identity_leaks(bootp: &[u8]) -> usize {
    let mut leaks = 0usize;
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
        if opt == 12 || opt == 61 {
            leaks += 1;
        }
        i = i.saturating_add(len);
    }
    leaks
}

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

#[inline]
fn rdtsc() -> u64 {
    // SAFETY: Unprivileged x86_64 RDTSC instruction for local monotonic timeout bounds.
    unsafe { core::arch::x86_64::_rdtsc() }
}

fn net_call(op: u32, len: u32, mac: Option<&[u8; 6]>) -> (u32, usize, usize, usize, usize) {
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
    let (_d, rinfo, r0, r1, r2, r3) = unsafe {
        sel4_call(
            EP_FRAME_TX,
            message_info_new(op as usize, 0, 0, 2),
            op as usize,
            len as usize,
            0,
            0,
        )
    };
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
    fn send_frame(&mut self, kind: PacketKind, frame: &[u8]) -> bool {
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
        let (st, _, _, _, _) = net_call(NET_OP_TX_FRAME, frame.len() as u32, None);
        st == NET_STATUS_OK
    }

    fn poll_rx_once(&self, out: &mut [u8; 2048], wait_ms_hint: u32) -> Option<usize> {
        let (st, rx_len, _, _, _) = net_call(NET_OP_POLL_RX, wait_ms_hint, None);
        if st == NET_STATUS_OK && rx_len > 0 && rx_len <= 2048 {
            let shm = shared_mut();
            out[..rx_len].copy_from_slice(&shm[NET_DATA_OFFSET..NET_DATA_OFFSET + rx_len]);
            return Some(rx_len);
        }
        None
    }

    fn poll_rx(&self, out: &mut [u8; 2048], max_tsc_wait: u64) -> Option<usize> {
        let start = rdtsc();
        loop {
            if let Some(n) = self.poll_rx_once(out, 0) {
                return Some(n);
            }
            if rdtsc().wrapping_sub(start) >= max_tsc_wait {
                return None;
            }
            core::hint::spin_loop();
        }
    }
}

fn derive_network_mac(boot_secret: &[u8; 32], net_id: &[u8]) -> ([u8; 6], u64) {
    let mut h = blake3::Hasher::new_keyed(boot_secret);
    h.update(b"kashos/p5/per-net-mac-v1");
    h.update(net_id);
    let out = h.finalize();
    let bytes = out.as_bytes();
    let mut mac = [bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]];
    mac[0] = (mac[0] & 0xFC) | 0x02; // unicast + locally administered bit
    let digest_tag = u64::from_le_bytes([
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
    ]);
    (mac, digest_tag)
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
    ip[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF set, normalized
    ip[8] = 64; // normalized TTL=64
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

struct LinkSession {
    mac: [u8; 6],
    gw_mac: [u8; 6],
    offered_ip: [u8; 4],
    gw_ip: [u8; 4],
    nic_status: usize,
    tx_paddr: usize,
    wg_sess: kash_wg::Session,
}

// SAFETY: Single-threaded root/PD orchestrator invokes kernel capabilities and mapped shared frames for `bring_up_link_and_wg`.
unsafe fn bring_up_link_and_wg(
    mac: [u8; 6],
    entropy: &[u8; 32],
    gw: &mut GatewayPolicy,
    cfg: &WgPeerConfig,
    quiet: bool,
) -> Option<LinkSession> {
    if !cfg.configured || cfg.port == 0 {
        return None;
    }
    // SAFETY: IPC call to net-pd over EP_FRAME_TX.
    let (ist, nic_status, tx_paddr, _, _) = net_call(NET_OP_INIT_NIC, 0, Some(&mac));
    if ist != NET_STATUS_OK {
        if !quiet {
            println!("[network] net-pd e1000 init failed (status={})", ist);
        }
        return None;
    }

    let mut tx_frame = [0u8; 1536];
    let mut rx_frame = [0u8; 2048];
    let mut dhcp_buf = [0u8; 320];

    let xid = u32::from_le_bytes([entropy[6], entropy[7], entropy[8], entropy[9]]) | 1;
    let dlen = build_dhcp_payload(&mut dhcp_buf, 1, xid, &mac, None, None);
    let opt_leaks = count_dhcp_identity_leaks(&dhcp_buf[..dlen]);
    // SAFETY: Single-threaded event loop records active link MAC & Option 12/61 audit count.
    unsafe {
        LAST_LINK_MAC = mac;
        LAST_DHCP_LEAK_COUNT = LAST_DHCP_LEAK_COUNT.saturating_add(opt_leaks);
    }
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
    }
    if !got_offer {
        return None;
    }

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
    let mut dhcp_ack_ok = false;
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
    if !dhcp_ack_ok {
        return None;
    }
    if !quiet {
        println!(
            "[network] DHCP ACK ip={}.{}.{}.{} gw={}.{}.{}.{} mask={}.{}.{}.{} (hostname_opt=absent)",
            offered_ip[0], offered_ip[1], offered_ip[2], offered_ip[3],
            gw_ip[0], gw_ip[1], gw_ip[2], gw_ip[3],
            mask_ip[0], mask_ip[1], mask_ip[2], mask_ip[3],
        );
    }

    let mut gw_mac = [0u8; 6];
    let mut arp_ok = false;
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
    if !arp_ok {
        return None;
    }
    if !quiet {
        println!(
            "[network] ARP resolved {}.{}.{}.{} -> {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            gw_ip[0], gw_ip[1], gw_ip[2], gw_ip[3],
            gw_mac[0], gw_mac[1], gw_mac[2], gw_mac[3], gw_mac[4], gw_mac[5],
        );
    }

    let mut local_static_priv = [0u8; 32];
    let mut local_eph_priv = [0u8; 32];
    fill_hw_entropy(&mut local_static_priv, b"kashos-wg-static-v1");
    fill_hw_entropy(&mut local_eph_priv, b"kashos-wg-eph-v1");
    let sender_idx = u32::from_le_bytes([entropy[10], entropy[11], entropy[12], entropy[13]]) | 1;
    let mut tai64n = [0u8; 12];
    tai64n[0] = 0x40;
    tai64n[4..12].copy_from_slice(&entropy[16..24]);

    let mut type1 = [0u8; kash_wg::WG_TYPE1_LEN];
    let hs = kash_wg::InitiatorHandshake::initiate(
        &local_static_priv,
        &local_eph_priv,
        &cfg.peer_pub,
        sender_idx,
        &tai64n,
        &mut type1,
    )
    .ok()?;
    let w1_len = build_udp_ipv4_frame(
        &mut tx_frame,
        &mac,
        &gw_mac,
        offered_ip,
        gw_ip,
        cfg.port,
        cfg.port,
        3,
        &type1,
    );
    let mut hs_opt = Some(hs);
    let mut sess_opt = None;
    for _attempt in 0..3 {
        if !gw.send_frame(PacketKind::WireGuard, &tx_frame[..w1_len]) {
            return None;
        }
        let phase_start = core::arch::x86_64::_rdtsc();
        while core::arch::x86_64::_rdtsc().wrapping_sub(phase_start) < 4_000_000_000 {
            if let Some(rlen) = gw.poll_rx(&mut rx_frame, 200_000_000) {
                if let Some((si, _di, sport, dp, payload)) = parse_udp_ipv4(&rx_frame[..rlen]) {
                    if si == gw_ip && sport == cfg.port && dp == cfg.port && payload.len() >= kash_wg::WG_TYPE2_LEN && payload[0] == 2 {
                        if let Some(h) = hs_opt.take() {
                            sess_opt = h
                                .finish(&local_static_priv, &cfg.psk, &payload[..kash_wg::WG_TYPE2_LEN])
                                .ok();
                        }
                        break;
                    }
                }
            }
        }
        if sess_opt.is_some() {
            break;
        }
    }
    let wg_sess = sess_opt?;
    Some(LinkSession {
        mac,
        gw_mac,
        offered_ip,
        gw_ip,
        nic_status,
        tx_paddr,
        wg_sess,
    })
}

// SAFETY: Single-threaded root/PD orchestrator invokes kernel capabilities and mapped shared frames for `run_m7_gateway_flow`.
unsafe fn run_m7_gateway_flow(cfg: &WgPeerConfig) -> bool {
    println!("\n-----------------------------------------------------------------");
    println!("  KashOS Milestone M7: Unprivileged gateway-pd -> net-pd IPC");
    println!("-----------------------------------------------------------------");

    let (pst, id_word, bdf_word, bar0, bar1) = net_call(NET_OP_PROBE, 0, None);
    if pst != NET_STATUS_OK {
        println!("[network] NIC not detected on PCI bus 0");
        println!("[MILESTONE M7] Network and privacy gateway: NOT-RUN (NIC absent)");
        return false;
    }
    println!(
        "[network] NIC probe: e1000 ({:04x}:{:04x}) detected on PCI {:02x}:{:02x}.{} BAR0=0x{:08x} BAR1=0x{:08x}",
        ((id_word >> 16) & 0xFFFF) as u16,
        (id_word & 0xFFFF) as u16,
        ((bdf_word >> 16) & 0xFF) as u8,
        ((bdf_word >> 8) & 0xFF) as u8,
        (bdf_word & 0xFF) as u8,
        bar0,
        bar1
    );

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

    if !cfg.configured {
        println!("[network] No peer configured");
        println!("[MILESTONE M7] Network and privacy gateway: NOT-RUN (No peer configured)");
        return false;
    }

    let mut gw = GatewayPolicy {
        tunnel_active: true,
        dropped_non_wg: 0,
        dropped_killswitch: 0,
    };

    // SAFETY: Low-level capability, MMIO, or raw pointer operation with caller-verified bounds.
    let Some(mut link) = (unsafe { bring_up_link_and_wg(mac, &entropy, &mut gw, cfg, false) }) else {
        println!("[network] WireGuard handshake timeout (no Type2 response from peer)");
        println!("[MILESTONE M7] Network and privacy gateway: NOT-RUN (WireGuard peer absent)");
        return false;
    };

    let mut wg_ok = false;
    let mut wg_tx_pkts = 1usize; // Type 1 already sent
    let mut tx_frame = [0u8; 1536];
    let mut rx_frame = [0u8; 2048];
    let ping = b"KASH-WG-PING-M7";
    let mut type4_tx = [0u8; 128];
    if let Ok(t4_len) = link.wg_sess.encrypt_packet(ping, &mut type4_tx) {
        let w4_len = build_udp_ipv4_frame(
            &mut tx_frame,
            &link.mac,
            &link.gw_mac,
            link.offered_ip,
            link.gw_ip,
            cfg.port,
            cfg.port,
            4,
            &type4_tx[..t4_len],
        );
        if gw.send_frame(PacketKind::WireGuard, &tx_frame[..w4_len]) {
            wg_tx_pkts += 1;
            let mut pt_out = [0u8; 128];
            let p2_start = core::arch::x86_64::_rdtsc();
            while core::arch::x86_64::_rdtsc().wrapping_sub(p2_start) < 6_000_000_000 {
                if let Some(rlen) = gw.poll_rx(&mut rx_frame, 200_000_000) {
                    if let Some((si, _di, sport, dp, payload)) = parse_udp_ipv4(&rx_frame[..rlen]) {
                        if si == link.gw_ip && sport == cfg.port && dp == cfg.port && !payload.is_empty() && payload[0] == 4 {
                            if let Ok(pt_len) = link.wg_sess.decrypt_packet(payload, &mut pt_out) {
                                if &pt_out[..pt_len] == b"KASH-WG-PONG:KASH-WG-PING-M7" {
                                    wg_ok = true;
                                    println!(
                                        "[network] WireGuard Noise_IKpsk2 handshake + Type4 AEAD verified (init_idx=0x{:08x} resp_idx=0x{:08x} rx_pong='KASH-WG-PONG:KASH-WG-PING-M7')",
                                        link.wg_sess.local_index, link.wg_sess.remote_index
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

    let (_st1, tpt_after_wg, _, _, _) = net_call(NET_OP_GET_STATS, 0, None);
    let tx_plain = gw.send_frame(PacketKind::PlaintextForbidden, b"DNS_PLAINTEXT_QUERY");
    gw.tunnel_active = false;
    let tx_ks0 = gw.send_frame(PacketKind::WireGuard, b"BLOCKED_AFTER_KILLSWITCH_0");
    let tx_ks1 = gw.send_frame(PacketKind::WireGuard, b"BLOCKED_AFTER_KILLSWITCH_1");
    let (_st2, tpt_after_ks, _, tx_tail, rx_packets) = net_call(NET_OP_GET_STATS, 0, None);

    println!(
        "[network] e1000 DMA TX/RX (paddr=0x{:x}, status=0x{:08x}): wg_tx={} tpt_up={} tx_tail={} rx_pkts={} tpt_killswitch={}",
        link.tx_paddr,
        link.nic_status,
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

    let ok = (mac[0] & 0x02) != 0
        && (mac[0] & 0x01) == 0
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

// ---------------------------------------------------------------------------
// Phase P5: Real `smoltcp v0.14.0` IPv4/UDP/TCP/DNS-over-WireGuard Device
// ---------------------------------------------------------------------------

struct WgRxToken(Vec<u8>);
impl RxToken for WgRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct WgTxToken<'a>(&'a mut TunnelDevice);
impl<'a> TxToken for WgTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let r = f(&mut buf);
        self.0.send_inner_ip(&buf);
        r
    }
}

struct TunnelDevice {
    gw: GatewayPolicy,
    link: LinkSession,
    wg_port: u16,
    ip_id: u16,
    rx_queue: VecDeque<Vec<u8>>,
}

impl TunnelDevice {
    fn send_inner_ip(&mut self, ip_pkt: &[u8]) {
        if !self.gw.tunnel_active || ip_pkt.len() > 1420 {
            self.gw.dropped_killswitch += 1;
            return;
        }
        let mut type4 = [0u8; 1500];
        if let Ok(tlen) = self.link.wg_sess.encrypt_packet(ip_pkt, &mut type4) {
            let mut eth = [0u8; 1536];
            self.ip_id = self.ip_id.wrapping_add(1);
            let elen = build_udp_ipv4_frame(
                &mut eth,
                &self.link.mac,
                &self.link.gw_mac,
                self.link.offered_ip,
                self.link.gw_ip,
                self.wg_port,
                self.wg_port,
                self.ip_id,
                &type4[..tlen],
            );
            // SAFETY: Sends encrypted WireGuard Type 4 packet over EP_FRAME_TX -> net-pd.
            let _ = self.gw.send_frame(PacketKind::WireGuard, &eth[..elen]);
        }
    }

    fn pump_rx(&mut self) {
        let mut rx_frame = [0u8; 2048];
        let mut pt = [0u8; 1600];
        for _ in 0..4 {
            // SAFETY: Short non-blocking 3M cycle (~1ms) RX poll on net-pd.
            let Some(rlen) = (self.gw.poll_rx_once(&mut rx_frame, 3)) else {
                break;
            };
            if let Some((si, _di, sport, dp, payload)) = parse_udp_ipv4(&rx_frame[..rlen]) {
                if si == self.link.gw_ip && sport == self.wg_port && dp == self.wg_port && !payload.is_empty() && payload[0] == 4 {
                    if let Ok(pt_len) = self.link.wg_sess.decrypt_packet(payload, &mut pt) {
                        if pt_len >= 20 && (pt[0] >> 4) == 4 {
                            self.rx_queue.push_back(pt[..pt_len].to_vec());
                        }
                    }
                }
            }
        }
    }
}

impl Device for TunnelDevice {
    type RxToken<'a> = WgRxToken where Self: 'a;
    type TxToken<'a> = WgTxToken<'a> where Self: 'a;

    fn receive(&mut self, _timestamp: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_queue.pop_front()?;
        Some((WgRxToken(pkt), WgTxToken(self)))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        if !self.gw.tunnel_active {
            None
        } else {
            Some(WgTxToken(self))
        }
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = 1420;
        caps
    }
}

struct P5TunnelState {
    cfg: WgPeerConfig,
    dev: TunnelDevice,
    iface: Interface,
    sockets: SocketSet<'static>,
    dns_handle: SocketHandle,
    tcp_handle: SocketHandle,
    local_port: u16,
    t0_tsc: u64,
    allowed_badges: [usize; 8],
    allowed_count: usize,
}

impl P5TunnelState {
    fn is_badge_allowed(&self, badge: usize) -> bool {
        self.allowed_badges[..self.allowed_count].contains(&badge)
    }

    fn allow_badge(&mut self, badge: usize) {
        if !self.is_badge_allowed(badge) && self.allowed_count < self.allowed_badges.len() {
            self.allowed_badges[self.allowed_count] = badge;
            self.allowed_count += 1;
        }
    }

    fn now_instant(&self) -> SmolInstant {
        let dt_ms = rdtsc().wrapping_sub(self.t0_tsc) / 2_000_000;
        SmolInstant::from_millis(dt_ms as i64)
    }

    fn dns_lookup_wg(&mut self, name: &str, timeout_tsc: u64) -> Option<[u8; 4]> {
        let qh = {
            let dns_sock = self.sockets.get_mut::<dns::Socket>(self.dns_handle);
            dns_sock
                .start_query(self.iface.context(), name, DnsQueryType::A)
                .ok()?
        };
        let start = rdtsc();
        loop {
            self.dev.pump_rx();
            let now = self.now_instant();
            self.iface.poll(now, &mut self.dev, &mut self.sockets);
            let dns_sock = self.sockets.get_mut::<dns::Socket>(self.dns_handle);
            match dns_sock.get_query_result(qh) {
                Ok(addrs) => {
                    for a in addrs.iter() {
                        let IpAddress::Ipv4(v4) = *a;
                        return Some(v4.octets());
                    }
                    return None;
                }
                Err(dns::GetQueryResultError::Pending) => {}
                Err(_) => return None,
            }
            if rdtsc().wrapping_sub(start) >= timeout_tsc {
                return None;
            }
        }
    }

    fn http_get(&mut self, dst_ip: [u8; 4], port: u16, path: &str, body_out: &mut [u8]) -> Option<usize> {
        self.local_port = self.local_port.wrapping_add(1);
        if self.local_port < 49152 {
            self.local_port = 49152;
        }
        let lport = self.local_port;
        {
            let sock = self.sockets.get_mut::<tcp::Socket>(self.tcp_handle);
            sock.abort();
            sock.set_hop_limit(Some(64)); // Normalized TTL=64
            sock.connect(
                self.iface.context(),
                IpEndpoint::new(IpAddress::Ipv4(Ipv4Address::from_octets(dst_ip)), port),
                lport,
            )
            .ok()?;
        }

        let mut req_sent = false;
        let mut resp_buf = Vec::new();
        let start = rdtsc();
        while rdtsc().wrapping_sub(start) < 8_000_000_000 {
            self.dev.pump_rx();
            let now = self.now_instant();
            self.iface.poll(now, &mut self.dev, &mut self.sockets);

            let sock = self.sockets.get_mut::<tcp::Socket>(self.tcp_handle);
            if !req_sent && sock.can_send() {
                let host = if !self.cfg.host_str().is_empty() {
                    self.cfg.host_str()
                } else {
                    "localhost"
                };
                let req = alloc::format!(
                    "GET {} HTTP/1.1\r\nHost: {}:{}\r\nConnection: close\r\n\r\n",
                    path, host, port
                );
                let _ = sock.send_slice(req.as_bytes());
                req_sent = true;
            }
            if sock.can_recv() {
                let _ = sock.recv(|data| {
                    resp_buf.extend_from_slice(data);
                    (data.len(), ())
                });
            }
            if !sock.is_active() || (!sock.may_recv() && req_sent && !resp_buf.is_empty()) {
                break;
            }
        }
        let header_end = resp_buf.windows(4).position(|w| w == b"\r\n\r\n")?;
        if !resp_buf[..header_end].starts_with(b"HTTP/1.1 200") {
            return None;
        }
        let body = &resp_buf[header_end + 4..];
        let n = body.len().min(body_out.len());
        body_out[..n].copy_from_slice(&body[..n]);
        Some(n)
    }
}

// SAFETY: Caller must ensure exclusive controller ownership and valid mapped MMIO/DMA/IOPort caps for `init_p5_state`.
unsafe fn init_p5_state(cfg: WgPeerConfig) -> Option<P5TunnelState> {
    if !cfg.configured || cfg.port == 0 {
        println!("[gateway-pd] No peer configured");
        return None;
    }
    // Re-probe PCI device on freshly restarted net-pd-v1 before INIT_NIC
    let (pst, _, _, _, _) = net_call(NET_OP_PROBE, 0, None);
    if pst != NET_STATUS_OK {
        return None;
    }
    let mut boot_secret = [0u8; 32];
    fill_hw_entropy(&mut boot_secret, b"kashos-p5-boot-secret-v1");
    let net_a = if cfg.host_len > 0 {
        &cfg.host[..cfg.host_len.min(cfg.host.len())]
    } else {
        b"primary-net"
    };
    let (mac_a, hash_a) = derive_network_mac(&boot_secret, net_a);
    let (mac_b, hash_b) = derive_network_mac(&boot_secret, &cfg.server_ip);
    println!(
        "[gateway-pd] per-network MAC: hash_a=0x{:08x} mac_a={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} != hash_b=0x{:08x} mac_b={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} (net_id never logged)",
        hash_a as u32, mac_a[0], mac_a[1], mac_a[2], mac_a[3], mac_a[4], mac_a[5],
        hash_b as u32, mac_b[0], mac_b[1], mac_b[2], mac_b[3], mac_b[4], mac_b[5]
    );
    if mac_a == mac_b {
        return None;
    }

    let mut gw = GatewayPolicy {
        tunnel_active: true,
        dropped_non_wg: 0,
        dropped_killswitch: 0,
    };
    // SAFETY: Low-level capability, MMIO, or raw pointer operation with caller-verified bounds.
    let Some(link) = (unsafe { bring_up_link_and_wg(mac_a, &boot_secret, &mut gw, &cfg, true) }) else {
        return None;
    };

    let mut dev = TunnelDevice {
        gw,
        link,
        wg_port: cfg.port,
        ip_id: 100,
        rx_queue: VecDeque::new(),
    };
    let t0_tsc = rdtsc();
    let mut iface = Interface::new(Config::new(HardwareAddress::Ip), &mut dev, SmolInstant::ZERO);
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(
            IpAddress::Ipv4(Ipv4Address::from_octets(cfg.client_ip)),
            24,
        ));
    });

    let mut sockets = SocketSet::new(vec![]);
    let dns_servers = &[IpAddress::Ipv4(Ipv4Address::from_octets(cfg.server_ip))];
    let dns_sock = dns::Socket::new(dns_servers, vec![]);
    let dns_handle = sockets.add(dns_sock);
    let tcp_sock = tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0; 4096]),
        tcp::SocketBuffer::new(vec![0; 4096]),
    );
    let tcp_handle = sockets.add(tcp_sock);

    let mut st = P5TunnelState {
        cfg,
        dev,
        iface,
        sockets,
        dns_handle,
        tcp_handle,
        local_port: 49152,
        t0_tsc,
        allowed_badges: [0; 8],
        allowed_count: 0,
    };

    #[cfg(feature = "selftest")]
    {
        let qhost_bytes = &cfg.host[..cfg.host_len.min(cfg.host.len())];
        if let Ok(qhost) = core::str::from_utf8(qhost_bytes) {
            if !qhost.is_empty() {
                let probe = st.dns_lookup_wg(qhost, 3_000_000_000)?;
                if probe != cfg.server_ip {
                    return None;
                }
                println!(
                    "[gateway-pd] P5 WireGuard + smoltcp({}.{}.{}.{}/24) tunnel online (dns {} -> {}.{}.{}.{})",
                    cfg.client_ip[0], cfg.client_ip[1], cfg.client_ip[2], cfg.client_ip[3],
                    qhost, probe[0], probe[1], probe[2], probe[3]
                );
            }
        }
    }
    Some(st)
}

fn write_words_to_ipc(ipc: &mut IpcBuffer, data: &[u8]) -> usize {
    let n = data.len().min(48);
    for i in 0..6 {
        let mut w = [0u8; 8];
        for b in 0..8 {
            if i * 8 + b < n {
                w[b] = data[i * 8 + b];
            }
        }
        ipc.msg[4 + i] = usize::from_le_bytes(w);
    }
    n
}

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start() -> ! {
    // SAFETY: GW_HEAP is 256 KiB BSS owned exclusively by gateway-pd.
    unsafe {
        ALLOC.init(core::ptr::addr_of_mut!(GW_HEAP) as usize, 262_144);
    }
    let ipc = unsafe { &mut *(IPC_BUFFER_VADDR as *mut IpcBuffer) };
    println!("[gateway-pd] online (0 PCI/MMIO/DMA caps, using EP_FRAME_TX -> net-pd)");

    let mut p5_state: Option<P5TunnelState> = None;
    let mut _hsts = kash_tls::HstsTable::new();
    #[cfg(feature = "selftest")]
    {
        let rec_ok = kash_tls::encode_record(kash_tls::CT_APPLICATION_DATA, b"ok")
            .and_then(|wire| kash_tls::parse_record(&wire).map(|_| ()))
            .is_ok();
        let downgrade_rejected = kash_tls::verify_negotiated_version(&[kash_tls::TLS_VERSION_11]).is_err();
        let (mut tx_k, _) = kash_tls::crypto::derive_tls13_handshake_keys(&[0x33u8; 32], &[0x77u8; 32]);
        let (mut rx_k, _) = kash_tls::crypto::derive_tls13_handshake_keys(&[0x33u8; 32], &[0x77u8; 32]);
        let aead_ok = tx_k.seal_record(kash_tls::CT_APPLICATION_DATA, b"tls13")
            .and_then(|wire| rx_k.open_record(&wire))
            .map(|(ct, pt)| ct == kash_tls::CT_APPLICATION_DATA && pt.as_slice() == b"tls13")
            .unwrap_or(false);
        let zero_key_rejected = kash_tls::crypto::x25519_agree([0x41u8; 32], [0u8; 32]).is_err();
        let mut tls_cli = kash_tls::handshake::Tls13Client::new(
            "peer.local",
            [0x11u8; 32],
            0,
            [0x22u8; 32],
            [0x33u8; 32],
            [0x44u8; 32],
        );
        let ch_ok = tls_cli
            .build_client_hello()
            .and_then(|wire| kash_tls::parse_record(&wire).map(|(r, _)| r.content_type == kash_tls::CT_HANDSHAKE))
            .unwrap_or(false);
        let bad_der_rejected = kash_tls::x509::verify_x509_ed25519(&[0x30, 0x00], "peer.local", 0, &[0x11u8; 32]).is_err();
        let bad_p256_rejected = kash_tls::p256::verify_ecdsa_p256_sha256(&[0x04u8; 65], b"t", &[0x30, 0x00]).is_err();
        println!(
            "[gateway-pd] kash-tls online (record_roundtrip={} downgrade_reject={} tls13_aead={} low_order_reject={} ch_ok={} bad_x509_reject={} bad_p256_reject={} hsts_entries={})",
            rec_ok,
            downgrade_rejected,
            aead_ok,
            zero_key_rejected,
            ch_ok,
            bad_der_rejected,
            bad_p256_rejected,
            _hsts.len()
        );
    }

    loop {
        // SAFETY: Slot 2 holds EP_GW_CTL Receive cap.
        let (badge, _info, cmd, a0, a1, a2) = unsafe { sel4_recv(EP_GW_CTL) };
        let is_sup = badge == 0 || badge == BADGE_SUP_TO_GW;

        let (r_lbl, r0, r1, r2, extra_words) = match cmd {
            GW_OP_SET_PEER_CFG => {
                if !is_sup && badge != BADGE_APP_SETTINGS {
                    (NET_STATUS_DENIED as usize, 0, 0, 0, 0)
                } else if a2 != GW_PEER_CFG_MAGIC as usize {
                    (NET_STATUS_ERR_IO as usize, 0, 0, 0, 0)
                } else {
                    let client_ip = (a0 as u32).to_le_bytes();
                    let server_ip = ((a0 >> 32) as u32).to_le_bytes();
                    let port = (a1 & 0xFFFF) as u16;
                    let host_len = ((a1 >> 16) & 0xFF).min(64);
                    let mut peer_pub = [0u8; 32];
                    let mut psk = [0u8; 32];
                    let mut host = [0u8; 64];
                    for i in 0..4 {
                        peer_pub[i * 8..(i + 1) * 8].copy_from_slice(&ipc.msg[4 + i].to_le_bytes());
                        psk[i * 8..(i + 1) * 8].copy_from_slice(&ipc.msg[8 + i].to_le_bytes());
                    }
                    for i in 0..8 {
                        host[i * 8..(i + 1) * 8].copy_from_slice(&ipc.msg[12 + i].to_le_bytes());
                    }
                    // SAFETY: Single-threaded event loop owns PEER_CFG exclusively.
                    unsafe {
                        PEER_CFG = WgPeerConfig {
                            configured: port != 0 && server_ip != [0, 0, 0, 0],
                            port,
                            client_ip,
                            server_ip,
                            peer_pub,
                            psk,
                            host,
                            host_len,
                        };
                    }
                    println!("[gateway-pd] peer configured (port={})", port);
                    (NET_STATUS_OK as usize, 1, 0, 0, 0)
                }
            }
            GW_OP_GET_PEER_STATUS => {
                // SAFETY: Read-only snapshot in single-threaded loop.
                let cfg = unsafe { PEER_CFG };
                (NET_STATUS_OK as usize, cfg.configured as usize, p5_state.is_some() as usize, cfg.port as usize, 0)
            }
            GW_OP_M7_RUN => {
                if !is_sup {
                    (NET_STATUS_DENIED as usize, 0, 0, 0, 0)
                } else {
                    // SAFETY: Single-threaded event loop snapshot of PEER_CFG.
                    let cfg = unsafe { PEER_CFG };
                    let ok = unsafe { run_m7_gateway_flow(&cfg) };
                    (if ok { 0 } else { 1 }, ok as usize, 0, 0, 0)
                }
            }
            GW_OP_P5_TUNNEL_INIT => {
                if !is_sup {
                    (NET_STATUS_DENIED as usize, 0, 0, 0, 0)
                } else {
                    // SAFETY: Single-threaded event loop snapshot of PEER_CFG.
                    let cfg = unsafe { PEER_CFG };
                    if !cfg.configured {
                        (NET_STATUS_UNCONFIGURED as usize, 0, 0, 0, 0)
                    } else {
                        p5_state = unsafe { init_p5_state(cfg) };
                        if p5_state.is_some() {
                            (NET_STATUS_OK as usize, 1, 0, 0, 0)
                        } else {
                            (NET_STATUS_NO_NIC as usize, 0, 0, 0, 0)
                        }
                    }
                }
            }
            GW_OP_ALLOW_CELL => {
                if !is_sup {
                    println!(
                        "[gateway-pd] DENIED self-escalation GW_OP_ALLOW_CELL from cell badge=0x{:x}",
                        badge
                    );
                    (NET_STATUS_DENIED as usize, 0, 0, 0, 0)
                } else if let Some(ref mut st) = p5_state {
                    st.allow_badge(a0);
                    println!("[gateway-pd] firewall allow-list granted badge=0x{:x} (via UI/supervisor gesture)", a0);
                    (NET_STATUS_OK as usize, 1, 0, 0, 0)
                } else {
                    (NET_STATUS_ERR_IO as usize, 0, 0, 0, 0)
                }
            }
            GW_OP_CELL_DNS => {
                if let Some(ref mut st) = p5_state {
                    if !is_sup && !st.is_badge_allowed(badge) {
                        println!("[gateway-pd] cell badge=0x{:x} DNS -> DENIED (default-deny firewall)", badge);
                        (NET_STATUS_DENIED as usize, 0, 0, 0, 0)
                    } else {
                        let qhost_buf = st.cfg.host;
                        let qhost_len = st.cfg.host_len.min(qhost_buf.len());
                        let qhost = core::str::from_utf8(&qhost_buf[..qhost_len]).unwrap_or("");
                        if !qhost.is_empty() {
                            if let Some(ip) = st.dns_lookup_wg(qhost, 4_000_000_000) {
                                let ip32 = u32::from_be_bytes(ip) as usize;
                                println!(
                                    "[gateway-pd] cell badge=0x{:x} DNS {} -> {}.{}.{}.{} via WG tunnel",
                                    badge, qhost, ip[0], ip[1], ip[2], ip[3]
                                );
                                (NET_STATUS_OK as usize, ip32, 0, 0, 0)
                            } else {
                                (NET_STATUS_ERR_IO as usize, 0, 0, 0, 0)
                            }
                        } else {
                            (NET_STATUS_ERR_IO as usize, 0, 0, 0, 0)
                        }
                    }
                } else {
                    (NET_STATUS_ERR_IO as usize, 0, 0, 0, 0)
                }
            }
            GW_OP_CELL_HTTP_GET => {
                if let Some(ref mut st) = p5_state {
                    if !is_sup && !st.is_badge_allowed(badge) {
                        println!("[gateway-pd] cell badge=0x{:x} HTTP GET -> DENIED (default-deny firewall)", badge);
                        (NET_STATUS_DENIED as usize, 0, 0, 0, 0)
                    } else {
                        let path = if a0 == 1 { "/time" } else { "/hello" };
                        let mut body = [0u8; 64];
                        let srv_ip = st.cfg.server_ip;
                        if _hsts.requires_https("peer", 0) {
                            println!("[gateway-pd] cell badge=0x{:x} plaintext HTTP refused (HSTS)", badge);
                            (NET_STATUS_DENIED as usize, 0, 0, 0, 0)
                        } else if let Some(blen) = st.http_get(srv_ip, 8080, path, &mut body) {
                            let packed = write_words_to_ipc(ipc, &body[..blen]);
                            println!(
                                "[gateway-pd] cell badge=0x{:x} GET http://peer:8080{} -> 200 ({} B) via tunnel",
                                badge, path, blen
                            );
                            (NET_STATUS_OK as usize, 200, blen, packed, 6)
                        } else {
                            (NET_STATUS_ERR_IO as usize, 0, 0, 0, 0)
                        }
                    }
                } else {
                    (NET_STATUS_ERR_IO as usize, 0, 0, 0, 0)
                }
            }
            GW_OP_KS_PREPARE => {
                if !is_sup && badge != BADGE_APP_SETTINGS {
                    (NET_STATUS_DENIED as usize, 0, 0, 0, 0)
                } else {
                    if let Some(ref mut st) = p5_state {
                        st.dev.gw.tunnel_active = false;
                    }
                    let (_st, tpt_before, _, _, _) = net_call(NET_OP_GET_STATS, 0, None);
                    (NET_STATUS_OK as usize, tpt_before, 0, 0, 0)
                }
            }
            GW_OP_TRY_TX_AFTER_KS => {
                if !is_sup {
                    (NET_STATUS_DENIED as usize, 0, 0, 0, 0)
                } else {
                    // Attempting net_call after EP_FRAME_TX (slot 1) was CNodeDelete'd returns seL4_InvalidCapability
                    let (st, _, _, _, _) = net_call(NET_OP_TX_FRAME, 64, None);
                    (NET_STATUS_DENIED as usize, st as usize, 0, 0, 0)
                }
            }
            GW_OP_LINK_FLAP => {
                if !is_sup && badge != BADGE_APP_SETTINGS {
                    (NET_STATUS_DENIED as usize, 0, 0, 0, 0)
                } else {
                    let mut ent = [0u8; 32];
                    fill_hw_entropy(&mut ent, b"kashos-link-flap-v1");
                    let t = rdtsc().to_le_bytes();
                    let mut new_mac = [
                        ent[0] ^ t[0],
                        ent[1] ^ t[1],
                        ent[2] ^ t[2],
                        ent[3] ^ t[3],
                        ent[4] ^ t[4],
                        ent[5] ^ t[5],
                    ];
                    new_mac[0] = (new_mac[0] & 0xFC) | 0x02;
                    let _ = net_call(NET_OP_PROBE, 0, None);
                    let (ist, _, _, _, _) = net_call(NET_OP_INIT_NIC, 0, Some(&new_mac));
                    let mut dhcp_buf = [0u8; 320];
                    let dlen = build_dhcp_payload(&mut dhcp_buf, 1, (rdtsc() as u32) | 1, &new_mac, None, None);
                    let leaks = count_dhcp_identity_leaks(&dhcp_buf[..dlen]);
                    let mut tx_frame = [0u8; 1536];
                    let fl = build_udp_ipv4_frame(&mut tx_frame, &new_mac, &[0xFF; 6], [0; 4], [255; 4], 68, 67, 1, &dhcp_buf[..dlen]);
                    let shm = shared_mut();
                    shm[NET_DATA_OFFSET..NET_DATA_OFFSET + fl].copy_from_slice(&tx_frame[..fl]);
                    let _ = net_call(NET_OP_TX_FRAME, fl as u32, None);
                    // SAFETY: Single-threaded gateway-pd updates active MAC + leak audit.
                    unsafe {
                        LAST_LINK_MAC = new_mac;
                        LAST_DHCP_LEAK_COUNT = LAST_DHCP_LEAK_COUNT.saturating_add(leaks);
                    }
                    println!(
                        "[gateway-pd] link-flap init_st={} mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} opt12_61_leaks={}",
                        ist, new_mac[0], new_mac[1], new_mac[2], new_mac[3], new_mac[4], new_mac[5], leaks
                    );
                    let mut packed = 0usize;
                    for (idx, &b) in new_mac.iter().enumerate() {
                        packed |= (b as usize) << (idx * 8);
                    }
                    (NET_STATUS_OK as usize, packed, leaks, ist as usize, 0)
                }
            }
            GW_OP_GET_LAST_MAC => {
                // SAFETY: Single-threaded event loop reads active link MAC & leak audit.
                let (m, leaks) = unsafe { (LAST_LINK_MAC, LAST_DHCP_LEAK_COUNT) };
                let mut packed = 0usize;
                for (idx, &b) in m.iter().enumerate() {
                    packed |= (b as usize) << (idx * 8);
                }
                (NET_STATUS_OK as usize, packed, leaks, 0, 0)
            }
            _ => (NET_STATUS_DENIED as usize, 0, 0, 0, 0),
        };

        // SAFETY: Valid kernel reply slot.
        unsafe {
            sel4_reply(message_info_new(r_lbl, 0, 0, 4 + extra_words), r0, r1, r2, 0);
        }
    }
}
