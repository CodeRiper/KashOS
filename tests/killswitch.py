#!/usr/bin/env python3
"""
KashOS Milestone M7 Test: Hardware Killswitch Verification against QEMU e1000 TX + filter-dump PCAP
"""

import os
import re
import sys

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT_DIR, "tests"))
import m7_network_test as net_test


def verify_hardware_killswitch():
    serial_log = os.path.join(ROOT_DIR, "evidence", "m7", "killswitch_serial.log")
    debug_log = os.path.join(ROOT_DIR, "evidence", "m7", "killswitch_debug.log")
    pcap_path = os.path.join(ROOT_DIR, "evidence", "m7", "killswitch_egress.pcap")

    serial = net_test.run_qemu_capture(
        with_nic=True,
        serial_out=serial_log,
        debug_out=debug_log,
        pcap_out=pcap_path,
    )

    m = re.search(r"\[network\] random MAC per boot:\s*([0-9a-f]{2}(?::[0-9a-f]{2}){5})", serial)
    if not m:
        print("FAIL: Missing MAC in killswitch serial log!")
        sys.exit(1)
    mac = m.group(1)

    if "[network] killswitch enforced: dropped_non_wg=1 dropped_killswitch=2 (e1000 TPT=0)" not in serial:
        print("FAIL: Hardware TPT=0 killswitch assertion missing!")
        sys.exit(1)

    pkts = net_test.parse_pcap_packets(pcap_path)
    guest_pkts = [p for p in pkts if p["src_mac"] == mac]
    wg_tx_pkts = [p for p in guest_pkts if p.get("proto") == 17 and p.get("dport") == 51820]
    # Only the 2 encrypted WireGuard packets (Type 1 + Type 4) sent BEFORE killswitch engage may appear on wire
    if len(wg_tx_pkts) != 2:
        print(f"FAIL: Expected 2 pre-killswitch WireGuard packets on wire, found {len(wg_tx_pkts)}")
        sys.exit(1)

    for p in guest_pkts:
        raw = p["raw"]
        if b"BLOCKED_AFTER_KILLSWITCH" in raw or b"DNS_PLAINTEXT_QUERY" in raw:
            print(f"FAIL: Blocked payload leaked onto wire: {raw!r}")
            sys.exit(1)

    print(f"PASS: Killswitch blocked plaintext + post-tunnel sends (e1000 TPT=0, {len(wg_tx_pkts)}/2 allowed WG packets in QEMU pcap)")


if __name__ == "__main__":
    verify_hardware_killswitch()
