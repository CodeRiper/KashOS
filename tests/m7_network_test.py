#!/usr/bin/env python3
"""
KashOS Milestone M7 Acceptance Test: Real PCI NIC, Hardware MAC, QEMU filter-dump PCAP, & No-NIC Fail
"""

import os
import re
import socket
import struct
import subprocess
import sys
import time

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
EVIDENCE_DIR = os.path.join(ROOT_DIR, "evidence", "m7")
os.makedirs(EVIDENCE_DIR, exist_ok=True)

QEMU_BIN = os.path.expanduser(r"C:\Users\Akash.J\qemu\qemu-system-x86_64.exe")
OVMF_CODE = os.path.expanduser(r"C:\Users\Akash.J\qemu\share\edk2-x86_64-code.fd")
UEFI_DISK = os.path.join(ROOT_DIR, "kashos-uefi.img")

SERIAL_LOG = os.path.join(EVIDENCE_DIR, "qemu_serial.log")
DEBUG_LOG = os.path.join(EVIDENCE_DIR, "qemu_debug.log")
PCAP_PATH = os.path.join(EVIDENCE_DIR, "egress.pcap")


def parse_pcap_packets(pcap_path):
    """Parse standard libpcap (QEMU filter-dump) file and return decoded UDP/IP packets."""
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
            proto = frame[23]
            src_ip = socket.inet_ntoa(frame[26:30])
            dst_ip = socket.inet_ntoa(frame[30:34])
            pkt.update({"proto": proto, "src_ip": src_ip, "dst_ip": dst_ip})
            if proto == 17 and len(frame) >= 42:
                sport, dport, ulen = struct.unpack(">HHH", frame[34:40])
                pkt.update({"sport": sport, "dport": dport, "ulen": ulen})
        pkts.append(pkt)
    return pkts


def run_qemu_capture(with_nic=True, serial_out=SERIAL_LOG, debug_out=DEBUG_LOG, pcap_out=PCAP_PATH):
    for p in (serial_out, debug_out, pcap_out):
        if p and os.path.exists(p):
            os.remove(p)

    cmd = [
        QEMU_BIN,
        "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF_CODE}",
        "-drive", f"file={UEFI_DISK},format=raw,if=ide",
        "-m", "512",
        "-serial", f"file:{serial_out}",
        "-d", "int,cpu_reset",
        "-no-reboot",
        "-D", debug_out,
        "-display", "none",
    ]
    if with_nic:
        cmd.extend([
            "-netdev", "user,id=net0",
            "-device", "e1000,netdev=net0,mac=52:54:00:aa:bb:cc",
            "-object", f"filter-dump,id=dump0,netdev=net0,file={pcap_out}",
        ])
    else:
        cmd.extend(["-nic", "none"])

    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    deadline = time.time() + 25
    markers = (
        "[MILESTONE M7] Network and privacy gateway: SUCCESS",
        "[MILESTONE M7] Network and privacy gateway: FAIL",
        "[ROOTSERVER] KashOS Root Task operational",
    )
    while time.time() < deadline:
        if proc.poll() is not None:
            break
        if os.path.exists(serial_out):
            with open(serial_out, "r", encoding="utf-8", errors="ignore") as f:
                txt = f.read()
            if any(m in txt for m in markers):
                time.sleep(0.5)  # allow filter-dump flush
                break
        time.sleep(0.4)

    try:
        proc.terminate()
        proc.wait(timeout=3)
    except Exception:
        proc.kill()

    with open(serial_out, "r", encoding="utf-8", errors="ignore") as f:
        return f.read()


def main():
    print("[1/3] Running QEMU with e1000 + native QEMU `-object filter-dump` capture...")
    serial = run_qemu_capture(with_nic=True)

    if "Ports 3324--3327 fall outside permitted range" in serial:
        print("FAIL: Kernel rejected PCI IOPort 0xCFC..0xCFF!")
        sys.exit(1)

    for req in (
        "[network] NIC probe: e1000 (8086:100e) detected",
        "[network] random MAC per boot:",
        "[network] e1000 DMA TX",
        "sent_wg=2 tpt_up=2 tx_tail=2 tpt_killswitch=0",
        "[network] killswitch enforced: dropped_non_wg=1 dropped_killswitch=2 (e1000 TPT=0)",
        "[MILESTONE M7] Network and privacy gateway: SUCCESS",
    ):
        if req not in serial:
            print(f"FAIL: Missing '{req}' in {SERIAL_LOG}")
            sys.exit(1)
        print(f"  ASSERTION PASS: {req}")

    m = re.search(r"\[network\] random MAC per boot:\s*([0-9a-f]{2}(?::[0-9a-f]{2}){5})", serial)
    if not m:
        print("FAIL: Could not extract MAC from serial log")
        sys.exit(1)
    boot_mac = m.group(1)

    print(f"\n[2/3] Inspecting QEMU-captured {PCAP_PATH} for src_mac={boot_mac}...")
    pkts = parse_pcap_packets(PCAP_PATH)
    guest_pkts = [p for p in pkts if p["src_mac"] == boot_mac]
    print(f"  Total packets in filter-dump pcap: {len(pkts)} | Packets from KashOS MAC {boot_mac}: {len(guest_pkts)}")

    if len(guest_pkts) != 2:
        print(f"FAIL: Expected 2 WireGuard UDP packets from {boot_mac}, got {len(guest_pkts)}")
        sys.exit(1)

    for i, p in enumerate(guest_pkts):
        if p.get("proto") != 17 or p.get("dst_ip") != "198.51.100.1" or p.get("dport") != 51820:
            print(f"FAIL: Packet {i} is not UDP 198.51.100.1:51820: {p}")
            sys.exit(1)
        print(f"  PCAP PACKET {i}: src_mac={p['src_mac']} -> {p['dst_ip']}:{p['dport']} UDP len={p['ulen']}")

    for p in pkts:
        if p.get("dport") in (53, 5353, 5355, 137, 138) and p["src_mac"] == boot_mac:
            print(f"FAIL: Plaintext leak packet from KashOS MAC: {p}")
            sys.exit(1)

    print("\n[3/3] Testing `-nic none` fail-closed behavior...")
    no_nic_log = os.path.join(EVIDENCE_DIR, "no_nic_serial.log")
    no_nic_dbg = os.path.join(EVIDENCE_DIR, "no_nic_debug.log")
    no_nic_serial = run_qemu_capture(with_nic=False, serial_out=no_nic_log, debug_out=no_nic_dbg, pcap_out=None)
    for req in (
        "[network] NIC not detected on PCI bus 0",
        "[MILESTONE M7] Network and privacy gateway: FAIL",
    ):
        if req not in no_nic_serial:
            print(f"FAIL: Missing '{req}' in {no_nic_log}")
            sys.exit(1)
        print(f"  ASSERTION PASS: {req}")

    print("\nMILESTONE M7 REAL PCI NIC + FILTER-DUMP PCAP + NO-NIC FAIL PASSED.")


if __name__ == "__main__":
    main()
