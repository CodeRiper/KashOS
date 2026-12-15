#!/usr/bin/env python3
"""
KashOS Milestone M7 Acceptance Test:
- Real PCI NIC + random MAC per boot
- Real e1000 DMA RX+TX: DHCP (without Option 12 Hostname) + ARP + WireGuard Noise_IKpsk2
- Local Python WireGuard peer (`tests/wg_peer.py`) logging Type1/Type2/Type4 decryption
- QEMU `-object filter-dump` PCAP verification + `-nic none` fail-closed + hardware TPT=0 killswitch
"""

import os
import re
import socket
import struct
import subprocess
import sys
import time

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT_DIR, "tests"))
from wg_test_cfg import write_wg_peer_cfg

EVIDENCE_DIR = os.path.join(ROOT_DIR, "evidence", "m7")
os.makedirs(EVIDENCE_DIR, exist_ok=True)
WG_CFG_BIN = os.path.join(EVIDENCE_DIR, "wg_peer_cfg.bin")

QEMU_BIN = os.path.expanduser(r"C:\Users\Akash.J\qemu\qemu-system-x86_64.exe")
OVMF_CODE = os.path.expanduser(r"C:\Users\Akash.J\qemu\share\edk2-x86_64-code.fd")
UEFI_DISK = os.path.join(ROOT_DIR, "kashos-uefi.img")

SERIAL_LOG = os.path.join(EVIDENCE_DIR, "qemu_serial.log")
DEBUG_LOG = os.path.join(EVIDENCE_DIR, "qemu_debug.log")
PCAP_PATH = os.path.join(EVIDENCE_DIR, "egress.pcap")
WG_PEER_LOG = os.path.join(EVIDENCE_DIR, "wg_peer.log")


def parse_pcap_packets(pcap_path):
    """Parse standard libpcap (QEMU filter-dump) file and return decoded Ethernet/IP/UDP packets."""
    with open(pcap_path, "rb") as f:
        data = f.read()

    if len(data) < 24:
        return []
    magic = struct.unpack("<I", data[0:4])[0]
    if magic != 0xA1B2C3D4:
        raise ValueError(f"Unexpected PCAP magic: 0x{magic:08x}")

    pos = 24
    pkts = []
    while pos + 16 <= len(data):
        _ts_sec, _ts_usec, incl_len, _orig_len = struct.unpack("<IIII", data[pos : pos + 16])
        pos += 16
        frame = data[pos : pos + incl_len]
        pos += incl_len
        if len(frame) < 14:
            continue
        dst_mac = ":".join(f"{b:02x}" for b in frame[0:6])
        src_mac = ":".join(f"{b:02x}" for b in frame[6:12])
        ethertype = struct.unpack(">H", frame[12:14])[0]
        pkt = {"src_mac": src_mac, "dst_mac": dst_mac, "ethertype": ethertype, "raw": frame}
        if ethertype == 0x0800 and len(frame) >= 34:
            ihl = (frame[14] & 0x0F) * 4
            proto = frame[23]
            src_ip = socket.inet_ntoa(frame[26:30])
            dst_ip = socket.inet_ntoa(frame[30:34])
            pkt.update({"proto": proto, "src_ip": src_ip, "dst_ip": dst_ip})
            if proto == 17 and len(frame) >= 14 + ihl + 8:
                uoff = 14 + ihl
                sport, dport, ulen = struct.unpack(">HHH", frame[uoff : uoff + 6])
                payload = frame[uoff + 8 : uoff + ulen]
                pkt.update({"sport": sport, "dport": dport, "ulen": ulen, "udp_payload": payload})
        pkts.append(pkt)
    return pkts


def parse_dhcp_options(bootp_payload):
    """Extract DHCP option tag numbers from a BOOTP payload."""
    if len(bootp_payload) < 240 or bootp_payload[236:240] != b"\x63\x82\x53\x63":
        return []
    opts = []
    i = 240
    while i < len(bootp_payload):
        opt = bootp_payload[i]
        i += 1
        if opt == 0:
            continue
        if opt == 0xFF or i >= len(bootp_payload):
            break
        olen = bootp_payload[i]
        i += 1
        opts.append((opt, bootp_payload[i : i + olen]))
        i += olen
    return opts


def run_qemu_capture(with_nic=True, serial_out=SERIAL_LOG, debug_out=DEBUG_LOG, pcap_out=PCAP_PATH, with_peer=True, with_fw_cfg=True):
    for p in (serial_out, debug_out, pcap_out):
        if p and os.path.exists(p):
            os.remove(p)

    peer_proc = None
    if with_nic and with_peer:
        if os.path.exists(WG_PEER_LOG):
            os.remove(WG_PEER_LOG)
        peer_proc = subprocess.Popen(
            [sys.executable, os.path.join(ROOT_DIR, "tests", "wg_peer.py"),
             "--bind", "127.0.0.1", "--port", "51820", "--log", WG_PEER_LOG, "--timeout", "90"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        time.sleep(0.35)

    cmd = [
        QEMU_BIN,
        "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF_CODE}",
        "-drive", f"file={UEFI_DISK},format=raw,if=ide",
        "-m", "512",
        "-serial", f"file:{serial_out}",
        "-d", "guest_errors,cpu_reset",
        "-no-reboot",
        "-D", debug_out,
        "-display", "none",
    ]
    if with_fw_cfg:
        write_wg_peer_cfg(WG_CFG_BIN)
        cmd.extend(["-fw_cfg", f"name=opt/kashos.wg_peer,file={WG_CFG_BIN}"])
    if with_nic:
        cmd.extend([
            "-netdev", "user,id=net0",
            "-device", "e1000,netdev=net0,mac=52:54:00:aa:bb:cc",
            "-object", f"filter-dump,id=dump0,netdev=net0,file={pcap_out}",
        ])
    else:
        cmd.extend(["-nic", "none"])

    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    deadline = time.time() + 90
    markers = (
        "[MILESTONE M7] Network and privacy gateway: SUCCESS",
        "[MILESTONE M7] Network and privacy gateway: NOT-RUN",
        "[MILESTONE M7] Network and privacy gateway: FAIL",
        re.compile(r"\[ROOTSERVER\]\s+KashOS Root Task operational"),
    )
    try:
        while time.time() < deadline:
            if proc.poll() is not None:
                break
            if os.path.exists(serial_out):
                with open(serial_out, "r", encoding="utf-8", errors="ignore") as f:
                    txt = f.read()
                if any(m.search(txt) if hasattr(m, "search") else m in txt for m in markers):
                    time.sleep(0.5)
                    break
            time.sleep(0.3)
    finally:
        try:
            proc.terminate()
            proc.wait(timeout=3)
        except Exception:
            proc.kill()
        if peer_proc:
            try:
                peer_proc.terminate()
                peer_proc.wait(timeout=3)
            except Exception:
                peer_proc.kill()

    with open(serial_out, "r", encoding="utf-8", errors="ignore") as f:
        return f.read()


def main():
    print("[1/3] Running QEMU with e1000 + local wg_peer.py + `-object filter-dump` capture...")
    serial = run_qemu_capture(with_nic=True, with_peer=True)

    if "Ports 3324--3327 fall outside permitted range" in serial:
        print("FAIL: Kernel rejected PCI IOPort 0xCFC..0xCFF!")
        sys.exit(1)

    for req in (
        "[network] NIC probe: e1000 (8086:100e) detected",
        "[network] random MAC per boot:",
        "[network] DHCP ACK ip=",
        "(hostname_opt=absent)",
        "[network] ARP resolved ",
        "[network] WireGuard Noise_IKpsk2 handshake + Type4 AEAD verified",
        "rx_pong='KASH-WG-PONG:KASH-WG-PING-M7'",
        "[network] killswitch enforced: dropped_non_wg=1 dropped_killswitch=2 (e1000 TPT=0)",
        "[MILESTONE M7] Network and privacy gateway: SUCCESS",
    ):
        if req not in serial:
            print(f"FAIL: Missing '{req}' in {SERIAL_LOG}")
            print(serial[-2000:])
            sys.exit(1)
        print(f"  ASSERTION PASS: {req}")

    m = re.search(r"\[network\] random MAC per boot:\s*([0-9a-f]{2}(?::[0-9a-f]{2}){5})", serial)
    if not m:
        print("FAIL: Could not extract MAC from serial log")
        sys.exit(1)
    boot_mac = m.group(1)

    print(f"\n[2/3] Inspecting QEMU-captured {PCAP_PATH} + {WG_PEER_LOG} for src_mac={boot_mac}...")
    pkts = parse_pcap_packets(PCAP_PATH)
    guest_pkts = [p for p in pkts if p["src_mac"] == boot_mac]
    print(f"  Total packets in filter-dump pcap: {len(pkts)} | Packets from KashOS MAC {boot_mac}: {len(guest_pkts)}")

    dhcp_pkts = [p for p in guest_pkts if p.get("proto") == 17 and p.get("dport") == 67]
    arp_pkts = [p for p in guest_pkts if p.get("ethertype") == 0x0806]
    wg_tx_pkts = [p for p in guest_pkts if p.get("proto") == 17 and p.get("dport") == 51820]
    wg_rx_pkts = [p for p in pkts if p["dst_mac"] == boot_mac and p.get("proto") == 17 and p.get("sport") == 51820]

    assert len(dhcp_pkts) >= 2, f"Expected >=2 DHCP requests (DISCOVER+REQUEST), got {len(dhcp_pkts)}"
    for i, dp in enumerate(dhcp_pkts):
        opt_nums = [tag for tag, _ in parse_dhcp_options(dp["udp_payload"])]
        assert 12 not in opt_nums, f"PRIVACY VIOLATION: DHCP Option 12 (Hostname) present in packet {i}: {opt_nums}"
        assert 61 not in opt_nums, f"PRIVACY VIOLATION: DHCP Option 61 (Client ID) present in packet {i}: {opt_nums}"
        print(f"  PCAP DHCP TX {i}: opts={opt_nums} (no Option 12 Hostname / no Option 61)")

    assert len(arp_pkts) >= 1, "Expected >=1 ARP packet"
    wg_tx_types = [p["udp_payload"][0] for p in wg_tx_pkts if p.get("udp_payload")]
    wg_rx_types = [p["udp_payload"][0] for p in wg_rx_pkts if p.get("udp_payload")]
    print(f"  PCAP WG TX msg types: {wg_tx_types} (lens={[len(p['udp_payload']) for p in wg_tx_pkts]})")
    print(f"  PCAP WG RX msg types: {wg_rx_types} (lens={[len(p['udp_payload']) for p in wg_rx_pkts]})")
    assert wg_tx_types == [1, 4], f"Expected WG TX [Type1, Type4], got {wg_tx_types}"
    assert wg_rx_types == [2, 4], f"Expected WG RX [Type2, Type4], got {wg_rx_types}"

    for p in pkts:
        if p.get("dport") in (53, 5353, 5355, 137, 138) and p["src_mac"] == boot_mac:
            print(f"FAIL: Plaintext leak packet from KashOS MAC: {p}")
            sys.exit(1)

    assert os.path.exists(WG_PEER_LOG), f"Missing peer log {WG_PEER_LOG}"
    with open(WG_PEER_LOG, "r", encoding="utf-8") as f:
        peer_log = f.read()
    for peer_req in (
        "rx Type1 (148 B)",
        "-> tx Type2 (92 B)",
        "decrypted='KASH-WG-PING-M7'",
        "tx Type4 pong",
    ):
        assert peer_req in peer_log, f"Missing '{peer_req}' in {WG_PEER_LOG}:\n{peer_log}"
    print(f"  WG PEER LOG VERIFIED:\n{peer_log.strip()}")

    print("\n[3/4] Testing `-nic none` fail-closed behavior...")
    no_nic_log = os.path.join(EVIDENCE_DIR, "no_nic_serial.log")
    no_nic_dbg = os.path.join(EVIDENCE_DIR, "no_nic_debug.log")
    no_nic_serial = run_qemu_capture(with_nic=False, serial_out=no_nic_log, debug_out=no_nic_dbg, pcap_out=None)
    for req in (
        "[network] NIC not detected on PCI bus 0",
        "[MILESTONE M7] Network and privacy gateway: NOT-RUN (NIC absent)",
    ):
        if req not in no_nic_serial:
            print(f"FAIL: Missing '{req}' in {no_nic_log}")
            sys.exit(1)
        print(f"  ASSERTION PASS: {req}")

    print("\n[4/4] Testing no peer configured behavior (no fw_cfg peer -> zero hardcoded endpoints)...")
    no_peer_log = os.path.join(EVIDENCE_DIR, "no_peer_serial.log")
    no_peer_dbg = os.path.join(EVIDENCE_DIR, "no_peer_debug.log")
    no_peer_pcap = os.path.join(EVIDENCE_DIR, "no_peer_egress.pcap")
    no_peer_serial = run_qemu_capture(with_nic=True, serial_out=no_peer_log, debug_out=no_peer_dbg, pcap_out=no_peer_pcap, with_peer=False, with_fw_cfg=False)
    for req in (
        "[network] No peer configured",
        "[MILESTONE M7] Network and privacy gateway: NOT-RUN (No peer configured)",
    ):
        if req not in no_peer_serial:
            print(f"FAIL: Missing '{req}' in {no_peer_log}")
            sys.exit(1)
        print(f"  ASSERTION PASS: {req}")

    print("\nMILESTONE M7 REAL DHCP + ARP + WIREGUARD NOISE_IK + FILTER-DUMP PCAP + NO-NIC/NO-PEER FAIL PASSED.")


if __name__ == "__main__":
    main()
