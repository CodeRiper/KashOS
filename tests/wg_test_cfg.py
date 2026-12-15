#!/usr/bin/env python3
"""
Test-only WireGuard peer configuration fixture for QEMU `-fw_cfg name=opt/kashos.wg_peer,file=...`.
All hardcoded test endpoints, keys, and PSKs live strictly under tests/ (never shipped in production).
"""

import struct

TEST_PEER_PUB = bytes([
    0x91, 0xCF, 0xE1, 0x9B, 0xBC, 0x00, 0x64, 0x8F,
    0xF2, 0xC6, 0xC4, 0xE8, 0x6C, 0xB8, 0xF6, 0xB1,
    0x36, 0xC4, 0xBB, 0xD0, 0xC1, 0x62, 0xB0, 0x05,
    0xE6, 0x1D, 0x90, 0x20, 0xCA, 0x96, 0xE9, 0x60,
])

TEST_TUNNEL_PSK = bytes([
    0x7A, 0x31, 0x9C, 0x55, 0xE2, 0x08, 0x4B, 0xD7,
    0x63, 0xF0, 0x12, 0x89, 0xBC, 0x44, 0xA6, 0x2E,
    0x59, 0xC3, 0x70, 0x1E, 0x84, 0xD2, 0x3B, 0x6F,
    0x91, 0x0A, 0xE7, 0x58, 0x2D, 0x46, 0xB0, 0x95,
])

DEFAULT_CLIENT_IP = (10, 77, 0, 2)
DEFAULT_SERVER_IP = (10, 77, 0, 1)
DEFAULT_WG_PORT = 51820
DEFAULT_WG_HOST = "wg.kashos.test"


def write_wg_peer_cfg(
    path: str,
    port: int = DEFAULT_WG_PORT,
    client_ip: tuple[int, int, int, int] = DEFAULT_CLIENT_IP,
    server_ip: tuple[int, int, int, int] = DEFAULT_SERVER_IP,
    host: str = DEFAULT_WG_HOST,
    peer_pub: bytes = TEST_PEER_PUB,
    psk: bytes = TEST_TUNNEL_PSK,
) -> str:
    host_b = host.encode("utf-8")[:64]
    blob = bytearray(144)
    blob[0:4] = b"KWGP"
    struct.pack_into("<HBB", blob, 4, port, len(host_b), 0)
    blob[8:12] = bytes(client_ip)
    blob[12:16] = bytes(server_ip)
    blob[16:48] = peer_pub
    blob[48:80] = psk
    blob[80 : 80 + len(host_b)] = host_b
    with open(path, "wb") as f:
        f.write(blob)
    return path
