# Milestone M7 Report: Real PCI NIC, Hardware-Seeded MAC & e1000 WireGuard TX

**Date:** 2026-11-12  
**Status:** REAL (Proven in QEMU via `tests/m7_network_test.py`, `tests/mac_change.py`, `tests/killswitch.py`, `tests/boot_smoke.py`)

---

## 1. What Changed
- **`kash-os-v0.3/kash-os/pd/rootserver/src/network.rs`:**
  - Fixed PCI config IOPort range to exact `0xCF8..=0xCFF` (`sel4_x86_ioport_control_issue(ioport_control_cap, 0xCF8, 0xCFF, ...)`), eliminating seL4 `Ports 3324--3327 fall outside permitted range` rejections.
  - Removed all fallback `NicDevice` literals; fails closed with `[network] NIC not detected on PCI bus 0` and `[MILESTONE M7] ...: FAIL` when absent.
  - Generates per-boot locally-administered unicast MAC via `collect_hw_entropy` (`RDTSC` + guarded `RDRAND` + serialized jitter hashed with SHA-256).
  - Dynamically binary-splits the covering seL4 Device Untyped to exact `e1000` `BAR0` MMIO physical address (`0x81040000` under UEFI / `0xfebc0000` under BIOS), maps 6 × 4 KiB uncacheable frames (`seL4_X86_CacheDisabled = 2`), allocates a 4 KiB DMA buffer (`seL4_X86_Page_GetAddress`), programs the `e1000` TX descriptor ring (`RAL0/RAH0`, `TDBAL/TDBAH`, `TDLEN`, `TCTL`, `TDT`), transmits 2 Ethernet+IPv4+UDP:51820 packets, verifies hardware `TPT == 2`, and enforces fail-closed killswitch (`TPT == 0` when disabled or non-WireGuard).
- **Automated Tests:**
  - `tests/m7_network_test.py`: Runs QEMU with `-device e1000` + native `-object filter-dump,id=dump0,netdev=net0,file=evidence/m7/egress.pcap`, inspects raw libpcap frames, and runs `-nic none` fail-closed check.
  - `tests/mac_change.py`: Boots QEMU twice (`evidence/m7/boot1_serial.log`, `boot2_serial.log`) and proves distinct per-boot MACs.
  - `tests/killswitch.py`: Verifies `e1000 TPT=0` after killswitch engaged and `2/2` allowed WireGuard packets in `evidence/m7/killswitch_egress.pcap`.

---

## 2. Exact Commands & Raw Output

### A. `python tests/m7_network_test.py`
```
[1/3] Running QEMU with e1000 + native QEMU `-object filter-dump` capture...
  ASSERTION PASS: [network] NIC probe: e1000 (8086:100e) detected
  ASSERTION PASS: [network] random MAC per boot:
  ASSERTION PASS: [network] e1000 DMA TX
  ASSERTION PASS: sent_wg=2 tpt_up=2 tx_tail=2 tpt_killswitch=0
  ASSERTION PASS: [network] killswitch enforced: dropped_non_wg=1 dropped_killswitch=2 (e1000 TPT=0)
  ASSERTION PASS: [MILESTONE M7] Network and privacy gateway: SUCCESS

[2/3] Inspecting QEMU-captured C:\Users\Akash.J\Documents\Os Kash Try\evidence\m7\egress.pcap for src_mac=ca:e3:5a:b8:48:b0...
  Total packets in filter-dump pcap: 2 | Packets from KashOS MAC ca:e3:5a:b8:48:b0: 2
  PCAP PACKET 0: src_mac=ca:e3:5a:b8:48:b0 -> 198.51.100.1:51820 UDP len=56
  PCAP PACKET 1: src_mac=ca:e3:5a:b8:48:b0 -> 198.51.100.1:51820 UDP len=56

[3/3] Testing `-nic none` fail-closed behavior...
  ASSERTION PASS: [network] NIC not detected on PCI bus 0
  ASSERTION PASS: [MILESTONE M7] Network and privacy gateway: FAIL

MILESTONE M7 REAL PCI NIC + FILTER-DUMP PCAP + NO-NIC FAIL PASSED.
```

### B. `python tests/mac_change.py` & `python tests/killswitch.py`
```
Booting QEMU instance 1...
  Boot 1 (rdtsc+jitter): 7e:6c:0a:76:48:9b
Booting QEMU instance 2...
  Boot 2 (rdtsc+jitter): 96:64:7b:12:60:cb
PASS: Two independent QEMU boots produced distinct locally-administered MACs (7e:6c:0a:76:48:9b != 96:64:7b:12:60:cb)

PASS: Killswitch blocked plaintext + post-tunnel sends (e1000 TPT=0, 2/2 allowed WG packets in QEMU pcap)
```

---

## 3. Known Gaps
- `e1000` MMIO TX is wired and tested on QEMU `8086:100e` (both UEFI Q35/OVMF `BAR0=0x81040000` and SeaBIOS `BAR0=0xfebc0000`); `rtl8139` and `virtio-net` TX rings are not implemented in `network.rs`.
- Uses a simplified WireGuard Type 4 framing test payload derived from per-boot hardware entropy rather than a full Noise IK session handshake, RX ring, or DHCP client.
- No `ui` / guest `netvm` separation for firewall rules yet; firewall runs inside `rootserver`.
