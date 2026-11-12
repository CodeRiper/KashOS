//! Real host WireGuard (`Noise_IKpsk2`) + `smoltcp` IP/DNS/HTTP responder peer for Phase P5.
//! Listens on UDP `127.0.0.1:51820` (or `--port`), terminates WireGuard handshakes & Type 4
//! encrypted IPv4 packets, and serves real DNS (`10.77.0.1:53`) + HTTP/1.1 (`10.77.0.1:8080`)
//! inside the encrypted tunnel.

use std::collections::{HashMap, VecDeque};
use std::io::Write;
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use kash_wg::{x25519_public, ResponderHandshake, Session, WG_TYPE1_LEN, WG_TYPE2_LEN};
use smoltcp::iface::{Config, Interface, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::{tcp, udp};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr};

const RESP_STATIC_PRIV: [u8; 32] = [
    0x48, 0x91, 0xA2, 0x3F, 0x7C, 0x10, 0x5E, 0x8B,
    0x24, 0xD3, 0x67, 0x9A, 0x0F, 0xE1, 0x52, 0xB8,
    0xC4, 0x39, 0x71, 0x86, 0xA5, 0x1D, 0x60, 0x4E,
    0x93, 0x2B, 0xDF, 0x54, 0x88, 0x19, 0xC2, 0x6A,
];

const TUNNEL_PSK: [u8; 32] = [
    0x7A, 0x31, 0x9C, 0x55, 0xE2, 0x08, 0x4B, 0xD7,
    0x63, 0xF0, 0x12, 0x89, 0xBC, 0x44, 0xA6, 0x2E,
    0x59, 0xC3, 0x70, 0x1E, 0x84, 0xD2, 0x3B, 0x6F,
    0x91, 0x0A, 0xE7, 0x58, 0x2D, 0x46, 0xB0, 0x95,
];

struct MemRxToken(Vec<u8>);
impl RxToken for MemRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct MemTxToken<'a>(&'a mut VecDeque<Vec<u8>>);
impl<'a> TxToken for MemTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let r = f(&mut buf);
        self.0.push_back(buf);
        r
    }
}

struct TunnelIpDev {
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
}

impl TunnelIpDev {
    fn new() -> Self {
        Self {
            rx_queue: VecDeque::new(),
            tx_queue: VecDeque::new(),
        }
    }
}

impl Device for TunnelIpDev {
    type RxToken<'a> = MemRxToken where Self: 'a;
    type TxToken<'a> = MemTxToken<'a> where Self: 'a;

    fn receive(&mut self, _timestamp: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_queue.pop_front()?;
        Some((MemRxToken(pkt), MemTxToken(&mut self.tx_queue)))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(MemTxToken(&mut self.tx_queue))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = 1420;
        caps
    }
}

fn build_dns_a_response(query: &[u8]) -> Option<Vec<u8>> {
    if query.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([*query.get(4)?, *query.get(5)?]);
    if qdcount == 0 {
        return None;
    }
    let mut labels = Vec::new();
    let mut pos = 12usize;
    loop {
        let l = *query.get(pos)? as usize;
        pos += 1;
        if l == 0 {
            break;
        }
        let part = query.get(pos..pos + l)?;
        if !labels.is_empty() {
            labels.push(b'.');
        }
        labels.extend_from_slice(part);
        pos += l;
    }
    if pos + 4 > query.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([*query.get(pos)?, *query.get(pos + 1)?]);
    let qend = pos + 4;
    let qname = String::from_utf8_lossy(&labels).to_ascii_lowercase();
    let answer_ip = match qname.as_str() {
        "wg.kashos.test" if qtype == 1 => [10u8, 77, 0, 1],
        _ => return None,
    };

    let mut resp = Vec::with_capacity(qend + 16);
    resp.extend_from_slice(&query[..2]);
    resp.extend_from_slice(&0x8180u16.to_be_bytes()); // standard response, no error
    resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    resp.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&query[12..qend]);
    // Answer RR: pointer to offset 12 (0xC00C), Type A, Class IN, TTL 60, RDLEN 4
    resp.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01]);
    resp.extend_from_slice(&60u32.to_be_bytes());
    resp.extend_from_slice(&4u16.to_be_bytes());
    resp.extend_from_slice(&answer_ip);
    println!("wg_peer(host): dns A {} -> 10.77.0.1", qname);
    Some(resp)
}

fn fill_eph(seed: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        let mix = seed.wrapping_mul(6364136223846793005).wrapping_add(i as u64 + 0x9E37_79B9);
        *b = ((mix >> 24) ^ (mix >> 8)) as u8;
    }
    out[0] &= 248;
    out[31] = (out[31] & 127) | 64;
    out
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut port: u16 = 51820;
    let mut log_path: Option<String> = None;
    let mut token = String::from("kashp5");
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--port" => {
                if let Some(v) = args.next() {
                    if let Ok(p) = v.parse::<u16>() {
                        port = p;
                    }
                }
            }
            "--log" => {
                log_path = args.next();
            }
            "--token" => {
                if let Some(v) = args.next() {
                    token = v;
                }
            }
            _ => {}
        }
    }

    let mut log_file = log_path
        .as_ref()
        .and_then(|p| std::fs::File::create(p).ok());
    let mut emit = |line: &str| {
        println!("{}", line);
        if let Some(f) = log_file.as_mut() {
            let _ = writeln!(f, "{}", line);
            let _ = f.flush();
        }
    };

    let sock = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], port)))?;
    sock.set_read_timeout(Some(Duration::from_millis(2)))?;

    let pub_key = x25519_public(&RESP_STATIC_PRIV);
    let pub_hex: String = pub_key.iter().map(|b| format!("{:02x}", b)).collect();
    emit(&format!(
        "[wg-peer] Noise_IKpsk2 + smoltcp(10.77.0.1/24) listening 127.0.0.1:{} pub={}",
        port, pub_hex
    ));

    let mut dev = TunnelIpDev::new();
    let cfg = Config::new(HardwareAddress::Ip);
    let start = Instant::now();
    let mut iface = Interface::new(cfg, &mut dev, SmolInstant::ZERO);
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(IpAddress::v4(10, 77, 0, 1), 24));
    });

    let mut sockets = SocketSet::new(vec![]);

    let udp_rx_meta = vec![udp::PacketMetadata::EMPTY; 8];
    let udp_tx_meta = vec![udp::PacketMetadata::EMPTY; 8];
    let mut dns_sock = udp::Socket::new(
        udp::PacketBuffer::new(udp_rx_meta, vec![0; 2048]),
        udp::PacketBuffer::new(udp_tx_meta, vec![0; 2048]),
    );
    let _ = dns_sock.bind(53);
    let dns_handle = sockets.add(dns_sock);

    let mut tcp_slots: Vec<(smoltcp::iface::SocketHandle, Vec<u8>, bool)> = Vec::new();
    for _ in 0..4 {
        let mut s = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; 4096]),
            tcp::SocketBuffer::new(vec![0; 4096]),
        );
        let _ = s.listen(8080);
        let h = sockets.add(s);
        tcp_slots.push((h, Vec::new(), false));
    }

    let mut sessions: HashMap<u32, (Session, SocketAddr)> = HashMap::new();
    let mut last_peer: Option<(u32, SocketAddr)> = None;
    let mut next_idx: u32 = 0x5182_0001;
    let mut udp_buf = [0u8; 2048];

    loop {
        if let Ok((n, src)) = sock.recv_from(&mut udp_buf) {
            let pkt = &udp_buf[..n];
            if pkt.len() >= WG_TYPE1_LEN && pkt.first() == Some(&1) {
                let mut type2 = [0u8; WG_TYPE2_LEN];
                let eph = fill_eph(next_idx as u64 ^ start.elapsed().as_nanos() as u64);
                let resp_idx = next_idx;
                next_idx = next_idx.wrapping_add(1);
                if let Ok((sess, _init_pub, _tai)) = ResponderHandshake::accept(
                    &RESP_STATIC_PRIV,
                    None,
                    &eph,
                    &TUNNEL_PSK,
                    resp_idx,
                    &pkt[..WG_TYPE1_LEN],
                    &mut type2,
                ) {
                    let _ = sock.send_to(&type2, src);
                    emit(&format!(
                        "wg_peer(host): handshake complete peer=KashOS rx=148 tx=92 resp_idx=0x{:08x}",
                        resp_idx
                    ));
                    sessions.insert(resp_idx, (sess, src));
                    last_peer = Some((resp_idx, src));
                }
            } else if pkt.len() >= 32 && pkt.first() == Some(&4) {
                let rx_idx = u32::from_le_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]);
                if let Some((sess, peer_addr)) = sessions.get_mut(&rx_idx) {
                    *peer_addr = src;
                    last_peer = Some((rx_idx, src));
                    let mut pt = [0u8; 1600];
                    if let Ok(pt_len) = sess.decrypt_packet(pkt, &mut pt) {
                        let inner = &pt[..pt_len];
                        if inner == b"KASH-WG-PING-M7" {
                            let pong = b"KASH-WG-PONG:KASH-WG-PING-M7";
                            let mut wire = [0u8; 256];
                            if let Ok(wlen) = sess.encrypt_packet(pong, &mut wire) {
                                let _ = sock.send_to(&wire[..wlen], src);
                            }
                        } else if !inner.is_empty() && (inner[0] >> 4) == 4 && inner.len() >= 20 {
                            dev.rx_queue.push_back(inner.to_vec());
                        }
                    }
                }
            }
        }

        let now = SmolInstant::from_millis(start.elapsed().as_millis() as i64);
        iface.poll(now, &mut dev, &mut sockets);

        // Handle DNS socket (:53)
        {
            let dns = sockets.get_mut::<udp::Socket>(dns_handle);
            while let Ok((payload, meta)) = dns.recv() {
                if let Some(resp) = build_dns_a_response(payload) {
                    emit(&format!(
                        "wg_peer(host): dns A wg.kashos.test -> 10.77.0.1 ({} B)",
                        resp.len()
                    ));
                    let _ = dns.send_slice(&resp, meta);
                }
            }
        }

        // Handle pool of HTTP TCP sockets (:8080)
        for (tcp_handle, http_req_buf, http_sent) in tcp_slots.iter_mut() {
            let tcp_s = sockets.get_mut::<tcp::Socket>(*tcp_handle);
            if tcp_s.can_recv() {
                let _ = tcp_s.recv(|data| {
                    http_req_buf.extend_from_slice(data);
                    (data.len(), ())
                });
            }
            if !*http_sent && http_req_buf.windows(4).any(|w| w == b"\r\n\r\n") && tcp_s.can_send() {
                let req_str = String::from_utf8_lossy(http_req_buf);
                let path = if req_str.starts_with("GET /time") { "/time" } else { "/hello" };
                let body = if path == "/time" {
                    format!("KASHOS-WG-TIME epoch_s=1794400000 token={}\n", token)
                } else {
                    format!("KashOS-P5-HTTP-200-OK token={}\n", token)
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = tcp_s.send_slice(resp.as_bytes());
                tcp_s.close();
                *http_sent = true;
                emit(&format!(
                    "wg_peer(host): http GET {} -> 200 ({} B) over WireGuard Type4",
                    path,
                    body.len()
                ));
            }
            if !tcp_s.is_open() || matches!(tcp_s.state(), tcp::State::Closed | tcp::State::TimeWait) {
                http_req_buf.clear();
                *http_sent = false;
                if matches!(tcp_s.state(), tcp::State::TimeWait) {
                    tcp_s.abort();
                }
                if !tcp_s.is_listening() {
                    let _ = tcp_s.listen(8080);
                }
            }
        }

        iface.poll(now, &mut dev, &mut sockets);
        while let Some(ip_pkt) = dev.tx_queue.pop_front() {
            if let Some((idx, peer_addr)) = last_peer {
                if let Some((sess, _)) = sessions.get_mut(&idx) {
                    let mut wire = [0u8; 1600];
                    if let Ok(wlen) = sess.encrypt_packet(&ip_pkt, &mut wire) {
                        let _ = sock.send_to(&wire[..wlen], peer_addr);
                    }
                }
            }
        }
    }
}
