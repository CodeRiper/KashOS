# Phase P5 Report — Per-Cell `smoltcp` + WireGuard Tunnel, Firewall & Capability-Revoke Killswitch

- **Date:** 2026-11-12
- **Kernel:** `seL4 17.0.0 + local patches` (debug build, `KernelVerificationBuild=OFF`, `KernelIOMMU=OFF`, NOT upstream verified)
- **Status:** PASS

## 1. What Changed
1. **`gateway-pd` upgraded to real `#![no_std]` `smoltcp v0.14.0` + `kash-wg` tunnel (`pd/gateway_pd/src/main.rs`):**
   - Compiled `smoltcp v0.14.0` offline (`medium-ip`, `proto-ipv4`, `proto-dns`, `socket-tcp`, `socket-udp`, `socket-dns`, `socket-tcp-reno`; `proto-ipv6` and `socket-mdns` explicitly omitted).
   - `TunnelDevice` (`10.77.0.2/24`, MTU `1420`) encrypts inner IPv4 packets inside `kash-wg` `Noise_IKpsk2` Type 4 packets over normalized Ethernet+IPv4+UDP (`TTL=64`, `DF=1`, port `51820`) via `net-pd` `EP_FRAME_TX`.
   - Enforces kernel-badge-keyed default-deny firewall across cells: rejects `untrusted-cell` (`badge=0xc004`) HTTP GET and self-allow-list escalation (`GW_OP_ALLOW_CELL`), rejects `work-cell` (`badge=0xc003`) before UI/supervisor authorization, and serves `smoltcp` DNS (`wg.kashos.test -> 10.77.0.1`) + TCP HTTP/1.1 (`GET /hello`, `GET /time`) through the tunnel once authorized.
   - Derives salted per-network locally-administered unicast MACs via keyed BLAKE3 (`hash_a != hash_b`, raw `net_id` never logged).
2. **Real host WireGuard + `smoltcp` tunnel peer & KAT vectors (`crates/kash-wg`):**
   - **Rule R6 Host Peer Disclosure:** Native `wg(8)` and `wireguard-go` binaries are absent on this offline Windows host; built a real host responder (`crates/kash-wg/examples/wg_tunnel_peer.rs`) running independent `kash-wg` `Noise_IKpsk2` + `smoltcp` (`10.77.0.1/24` DNS `:53` + 4-socket TCP HTTP/1.1 `:8080`) with per-run random tokens, and added `rfc7748_and_noise_ikpsk2_kat_vector` byte-for-byte unit test cross-verified against independent stdlib RFC 7748 / RFC 8439 / BLAKE2s Python code (`3 passed` in `kash-wg`).
3. **Kernel capability-revoke killswitch (`pd/rootserver/src/p5_net.rs`, `pd/net_pd/src/main.rs`, `pd/cell_pd/src/main.rs`):**
   - `work-cell` and `untrusted-cell` hold ONLY `EP_COORD` and badged `SLOT_CELL_GW` (`EP_GW_CTL`), zero NIC/MMIO/DMA/PCI caps.
   - On killswitch, `p5_net.rs` calls `seL4_CNode_Delete` on `work-cell` `SLOT_CELL_GW` (slot `3`) and `gateway-pd` `EP_FRAME_TX` (slot `1`); subsequent calls return `seL4_InvalidCapability` (`err=2`) from `decodeInvocation`.
   - `net-pd` exposes register-only `BADGE_NET_SUPERVISOR` readback of hardware Intel 82540EM `E1000_REG_TPT` (`0x40D4`, read-to-clear: `pre_ks=12`, then `post_10s_tx=0` after a 10-second TSC dwell).

## 2. Exact Verification Commands & Observed Results
- `cargo test --manifest-path "kash-os-v0.3/kash-os/Cargo.toml" --offline` -> PASS (`243 passed` across workspace incl. `3 passed` in `kash-wg`)
- `cargo test --manifest-path "kash-ui/kash-ui/Cargo.toml" --offline` -> PASS (`149 passed`)
- `python tools/no_fake_check.py` -> PASS (`Scanned 124 source/test files (31531 lines)`)
- `python tests/p5_network_test.py` -> PASS:
  - Peer log (`evidence/p5/wg_peer.log`): `handshake complete`, `dns A wg.kashos.test -> 10.77.0.1 (48 B)`, `http GET /hello -> 200 (37 B)`, `http GET /time -> 200 (49 B)`.
  - Serial (`evidence/p5/qemu_serial.log`): `KashOS-P5-HTTP-200-OK token=f9ff0ea7`, `KASHOS-WG-TIME epoch_s=1794400000 token=f9ff0ea7`, `[killswitch] work-cell endpoint revoked (CNodeDelete slot=3) -> kernel denied (err=2, seL4_InvalidCapability)`, `[killswitch] gateway-pd EP_FRAME_TX revoked (CNodeDelete slot=1) -> kernel denied (err=2, seL4_InvalidCapability)`, `post_10s_tx=0`.
  - PCAP audit (`evidence/p5/egress.pcap`): `17` guest TX packets (`12` P5 packets on `mac=52:40:34:1f:20:55`), `TTL=64`, `DF=1`, `0` DHCP Option `12`/`61`, `0` IPv6/mDNS/LLMNR/NetBIOS/SSDP/plaintext-DNS/HTTP leaks, `TPT delta=0` across 10s post-cap-revoke window.

## 3. PASS / FAIL Regression Table

| Suite | Result | Raw Proof Path |
|---|---|---|
| `kash-os` host unit tests | PASS (`243` passed) | — |
| `kash-ui` host unit tests | PASS (`149` passed) | — |
| `python tools/no_fake_check.py` | PASS (`124` files) | — |
| `python tests/p5_network_test.py` | PASS | `evidence/p5/qemu_serial.log`, `evidence/p5/wg_peer.log`, `evidence/p5/egress.pcap` |
| `python tests/m7_network_test.py` | PASS | `evidence/m7/qemu_serial.log`, `evidence/m7/egress.pcap`, `evidence/m7/wg_peer.log` |
| `python tests/mac_change.py` | PASS | `evidence/m7/boot1_serial.log`, `evidence/m7/boot2_serial.log` |
| `python tests/killswitch.py` | PASS (`e1000 TPT=0`) | `evidence/m7/killswitch_serial.log`, `evidence/m7/killswitch_egress.pcap` |
| `python tests/p2_boot_flow_test.py` | PASS (5/5 sub-tests) | `evidence/p2/install_serial.log`, `evidence/p2/unlock_serial.log`, `evidence/p2/desktop.png` |
| `python tests/install_boot_test.py` | PASS | `evidence/m5/qemu_serial.log`, `evidence/m5/reboot_serial.log` |
| `python tests/p1_privilege_test.py` | PASS | `evidence/p1/qemu_serial.log` |
| `python tests/m6_ui_input_test.py` | PASS | `evidence/m6/before.png`, `evidence/m6/after.png`, `evidence/m6/qemu_serial.log` |
| `python tests/driver_crash_recovery.py` | PASS | `evidence/m9/qemu_serial.log` |
| `python tests/boot_smoke.py` | PASS | `evidence/phase-1/qemu_serial.log` |
| `python tests/boot_bios_smoke.py` | PASS | `evidence/m4/qemu_bios_serial.log` |

## 4. Known Gaps (Scoped to Subsequent Phases P3–P12)
- External peer is `kash-wg` + `smoltcp` (`examples/wg_tunnel_peer.rs`) on localhost UDP `51820` due to absence of `wg`/`wireguard-go` on the Windows host.
- Only e1000 (`8086:100e`) NIC is wired; `rtl8139` / `virtio-net` are scoped to Phase P9, and persistent user-facing cells/browser app are scoped to Phases P3/P4/P8.
