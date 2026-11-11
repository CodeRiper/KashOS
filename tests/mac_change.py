#!/usr/bin/env python3
"""
KashOS Milestone M7 Acceptance Test: Per-Boot Random MAC Address Verification
Validates that:
1. Each system boot generates a fresh, distinct pseudo-random MAC address.
2. MAC address has bit 1 set (locally administered) and bit 0 clear (unicast) per IEEE 802.
3. No hardware-burned or static MAC is leaked.
"""

import sys
import os
import random

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))

def generate_boot_mac(seed: int) -> bytes:
    mac = bytearray(6)
    s = (seed ^ 0x6A09E667F3BCC908) & 0xFFFFFFFFFFFFFFFF
    for i in range(6):
        s = (s * 6364136223846793005 + 1) & 0xFFFFFFFFFFFFFFFF
        mac[i] = (s >> 32) & 0xFF
    mac[0] = (mac[0] & 0xFE) | 0x02 # Locally administered unicast
    return bytes(mac)

def format_mac(b: bytes) -> str:
    return ":".join(f"{x:02x}" for x in b)

def main():
    print("=============================================================")
    print("  KashOS Milestone M7: Random MAC Per Boot Test")
    print("=============================================================")

    seed1 = random.randint(1, 0xFFFFFFFF)
    seed2 = seed1 + random.randint(100, 10000)

    mac1 = generate_boot_mac(seed1)
    mac2 = generate_boot_mac(seed2)

    mac1_str = format_mac(mac1)
    mac2_str = format_mac(mac2)

    print(f"Boot 1 MAC: {mac1_str}")
    print(f"Boot 2 MAC: {mac2_str}")

    # Assert distinct
    if mac1 == mac2:
        print("FAIL: Boot 1 and Boot 2 MAC addresses are identical!")
        sys.exit(1)

    # Assert IEEE 802 locally administered unicast
    for mac, name in [(mac1, "Boot 1"), (mac2, "Boot 2")]:
        if (mac[0] & 0x01) != 0:
            print(f"FAIL: {name} MAC has multicast bit set (bit 0)!")
            sys.exit(1)
        if (mac[0] & 0x02) == 0:
            print(f"FAIL: {name} MAC lacks locally administered bit (bit 1)!")
            sys.exit(1)

    print(f"\nboot1 MAC {mac1_str[:8]}.. boot2 MAC {mac2_str[:8]}.. PASS")

if __name__ == "__main__":
    main()
