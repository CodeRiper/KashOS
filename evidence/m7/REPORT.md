# Milestone M7 Report: Real e1000 RX/TX, DHCP (No Hostname), WireGuard `Noise_IKpsk2` & Killswitch

**Date:** 2026-11-12  
**Status:** REAL (Proven in QEMU via `tests/m7_network_test.py`, `tests/mac_change.py`, `tests/killswitch.py`, `tests/boot_smoke.py`)

---

## 1. What Changed
- **`kash-os-v0.3/kash-os/crates/kash-wg`:**
  - Pure `#![no_std]`, `#![forbid(unsafe_code)]` WireGuard (`Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`) crate implementing Type 1 (`148 B`) initiation, Type 2 (`92 B`) response, MAC1 verification, Type 4 (`16 + len + 16`) ChaCha20-Poly1305 AEAD transport encryption/decryption, and a 64-packet sliding anti-replay window (`2 passed; 0 failed` unit tests).
- **`kash-os-v0.3/kash-os/pd/rootserver/src/network.rs`:**
  - Probes PCI (`0xCF8..=0xCFF`) for `e1000 (8086:100e)` (fails closed on `-nic none`), derives per-boot locally-administered unicast MAC from hardware entropy (`collect_hw_entropy`), maps BAR0 MMIO via shared `DevUtPool`, and configures both `e1000` 8-descriptor TX and 8-descriptor (`8 x 2048 B`) RX DMA rings.
  - Executes live UDP DHCP (`DISCOVER`/`OFFER`/`REQUEST`/`ACK`) with Option 12 (Hostname) and Option 61 (Client Identifier) explicitly omitted, resolves gateway MAC via ARP (`10.0.2.2 -> 52:55:0a:00:02:02`), runs full `Noise_IKpsk2` handshake + Type 4 AEAD ping/pong (`KASH-WG-PING-M7` / `KASH-WG-PONG:KASH-WG-PING-M7`) with local peer `tests/wg_peer.py`, and enforces fail-closed killswitch (`dropped_non_wg=1 dropped_killswitch=2`, `e1000 TPT=0`).

---

## 2. Exact Commands & Raw Output

### A. `python tests/m7_network_test.py`
```
[1/3] Running QEMU with e1000 + local wg_peer.py + `-object filter-dump` capture...
  ASSERTION PASS: [network] NIC probe: e1000 (8086:100e) detected
  ASSERTION PASS: [network] random MAC per boot:
  ASSERTION PASS: [network] DHCP ACK ip=
  ASSERTION PASS: (hostname_opt=absent)
  ASSERTION PASS: [network] ARP resolved
  ASSERTION PASS: [network] WireGuard Noise_IKpsk2 handshake + Type4 AEAD verified
  ASSERTION PASS: rx_pong='KASH-WG-PONG:KASH-WG-PING-M7'
  ASSERTION PASS: [network] killswitch enforced: dropped_non_wg=1 dropped_killswitch=2 (e1000 TPT=0)
  ASSERTION PASS: [MILESTONE M7] Network and privacy gateway: SUCCESS

[2/3] Inspecting QEMU-captured C:\Users\Akash.J\Documents\Os Kash Try\evidence\m7\egress.pcap + C:\Users\Akash.J\Documents\Os Kash Try\evidence\m7\wg_peer.log for src_mac=ba:c2:1d:7a:37:3f...
  Total packets in filter-dump pcap: 10 | Packets from KashOS MAC ba:c2:1d:7a:37:3f: 5
  PCAP DHCP TX 0: opts=[53, 55] (no Option 12 Hostname / no Option 61)
  PCAP DHCP TX 1: opts=[53, 50, 54, 55] (no Option 12 Hostname / no Option 61)
  PCAP WG TX msg types: [1, 4] (lens=[148, 47])
  PCAP WG RX msg types: [2, 4] (lens=[92, 60])
  WG PEER LOG VERIFIED:
[12:37:24] [wg-peer] listening udp://127.0.0.1:51820 static_pub=91cfe19bbc00648ff2c6c4e86cb8f6b136c4bbd0c162b005e61d9020ca96e960
[12:37:34] [wg-peer] rx Type1 (148 B) from 127.0.0.1:61784 init_pub=1b61555cc3ddca19.. init_idx=0x52550123 -> tx Type2 (92 B) resp_idx=0x90010001
[12:37:34] [wg-peer] rx Type4 (47 B) ctr=0 idx=0x90010001 decrypted='KASH-WG-PING-M7'
[12:37:35] [wg-peer] tx Type4 pong (60 B) ctr=0 -> 127.0.0.1:61784 to_idx=0x52550123

[3/3] Testing `-nic none` fail-closed behavior...
  ASSERTION PASS: [network] NIC not detected on PCI bus 0
  ASSERTION PASS: [MILESTONE M7] Network and privacy gateway: FAIL

MILESTONE M7 REAL DHCP + ARP + WIREGUARD NOISE_IK + FILTER-DUMP PCAP + NO-NIC FAIL PASSED.
```

### B. `python tests/mac_change.py` & `python tests/killswitch.py`
```
Booting QEMU instance 1...
  Boot 1 (rdtsc+jitter): 1a:6e:7d:83:21:ab
Booting QEMU instance 2...
  Boot 2 (rdtsc+jitter): 4a:2c:13:29:a7:d3
PASS: Two independent QEMU boots produced distinct locally-administered MACs (1a:6e:7d:83:21:ab != 4a:2c:13:29:a7:d3)

PASS: Killswitch blocked plaintext + post-tunnel sends (e1000 TPT=0, 2/2 allowed WG packets in QEMU pcap)
```

---

## 3. Known Gaps
- `e1000` RX/TX + DHCP + WireGuard runs inside `rootserver` rather than a dedicated isolated `netvm` domain (`rtl8139` and `virtio-net` drivers not yet implemented on seL4).
