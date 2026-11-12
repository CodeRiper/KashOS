#!/usr/bin/env python3
"""
Local WireGuard (Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s) Test Responder Peer for KashOS M7.
Zero external dependencies (pure Python stdlib: RFC 7748 X25519, RFC 8439 ChaCha20-Poly1305, hashlib.blake2s).

Matches `crates/kash-wg` byte-for-byte on UDP port 51820 (or `--port`).
"""

import argparse
import hashlib
import hmac
import os
import socket
import struct
import sys
import time

CONSTRUCTION = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"
IDENTIFIER = b"WireGuard v1 zx2c4 Jason@zx2c4.com"
LABEL_MAC1 = b"mac1----"

# Responder static private key (32 bytes) -> corresponds 1:1 with PEER_STATIC_PUB in network.rs
RESP_STATIC_PRIV = bytes([
    0x48, 0x91, 0xA2, 0x3F, 0x7C, 0x10, 0x5E, 0x8B,
    0x24, 0xD3, 0x67, 0x9A, 0x0F, 0xE1, 0x52, 0xB8,
    0xC4, 0x39, 0x71, 0x86, 0xA5, 0x1D, 0x60, 0x4E,
    0x93, 0x2B, 0xDF, 0x54, 0x88, 0x19, 0xC2, 0x6A,
])

# Shared tunnel PSK configured on both KashOS and test responder
TUNNEL_PSK = bytes([
    0x7A, 0x31, 0x9C, 0x55, 0xE2, 0x08, 0x4B, 0xD7,
    0x63, 0xF0, 0x12, 0x89, 0xBC, 0x44, 0xA6, 0x2E,
    0x59, 0xC3, 0x70, 0x1E, 0x84, 0xD2, 0x3B, 0x6F,
    0x91, 0x0A, 0xE7, 0x58, 0x2D, 0x46, 0xB0, 0x95,
])

# --- RFC 7748 X25519 ---
P25519 = (1 << 255) - 19
A24 = 121665


def _cswap(swap: int, a: int, b: int):
    mask = -swap
    diff = mask & (a ^ b)
    return a ^ diff, b ^ diff


def x25519(scalar_bytes: bytes, u_bytes: bytes) -> bytes:
    assert len(scalar_bytes) == 32 and len(u_bytes) == 32
    k_arr = bytearray(scalar_bytes)
    k_arr[0] &= 248
    k_arr[31] &= 127
    k_arr[31] |= 64
    k = int.from_bytes(k_arr, "little")

    u_arr = bytearray(u_bytes)
    u_arr[31] &= 127
    u = int.from_bytes(u_arr, "little")

    x1 = u
    x2, z2 = 1, 0
    x3, z3 = u, 1
    swap = 0

    for t in range(254, -1, -1):
        kt = (k >> t) & 1
        swap ^= kt
        x2, x3 = _cswap(swap, x2, x3)
        z2, z3 = _cswap(swap, z2, z3)
        swap = kt

        A = (x2 + z2) % P25519
        AA = (A * A) % P25519
        B = (x2 - z2) % P25519
        BB = (B * B) % P25519
        E = (AA - BB) % P25519
        C = (x3 + z3) % P25519
        D = (x3 - z3) % P25519
        DA = (D * A) % P25519
        CB = (C * B) % P25519
        x3 = pow(DA + CB, 2, P25519)
        z3 = (x1 * pow(DA - CB, 2, P25519)) % P25519
        x2 = (AA * BB) % P25519
        z2 = (E * ((AA + A24 * E) % P25519)) % P25519

    x2, x3 = _cswap(swap, x2, x3)
    z2, z3 = _cswap(swap, z2, z3)
    res = (x2 * pow(z2, P25519 - 2, P25519)) % P25519
    return res.to_bytes(32, "little")


def x25519_public(priv: bytes) -> bytes:
    base = b"\x09" + b"\x00" * 31
    return x25519(priv, base)


# --- RFC 8439 ChaCha20-Poly1305 ---
def _rotl32(v: int, c: int) -> int:
    return ((v << c) & 0xFFFFFFFF) | (v >> (32 - c))


def _qr(st, a, b, c, d):
    st[a] = (st[a] + st[b]) & 0xFFFFFFFF; st[d] = _rotl32(st[d] ^ st[a], 16)
    st[c] = (st[c] + st[d]) & 0xFFFFFFFF; st[b] = _rotl32(st[b] ^ st[c], 12)
    st[a] = (st[a] + st[b]) & 0xFFFFFFFF; st[d] = _rotl32(st[d] ^ st[a], 8)
    st[c] = (st[c] + st[d]) & 0xFFFFFFFF; st[b] = _rotl32(st[b] ^ st[c], 7)


def chacha20_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    state = list(
        struct.unpack("<4I8I1I3I", b"expand 32-byte k" + key + struct.pack("<I", counter) + nonce)
    )
    work = state[:]
    for _ in range(10):
        _qr(work, 0, 4, 8, 12); _qr(work, 1, 5, 9, 13)
        _qr(work, 2, 6, 10, 14); _qr(work, 3, 7, 11, 15)
        _qr(work, 0, 5, 10, 15); _qr(work, 1, 6, 11, 12)
        _qr(work, 2, 7, 8, 13); _qr(work, 3, 4, 9, 14)
    return struct.pack("<16I", *[(work[i] + state[i]) & 0xFFFFFFFF for i in range(16)])


def chacha20_xor(key: bytes, counter: int, nonce: bytes, data: bytes) -> bytes:
    out = bytearray(len(data))
    for i in range(0, len(data), 64):
        blk = chacha20_block(key, counter + (i // 64), nonce)
        chunk = data[i : i + 64]
        for j, b in enumerate(chunk):
            out[i + j] = b ^ blk[j]
    return bytes(out)


def poly1305_mac(key32: bytes, msg: bytes) -> bytes:
    r = int.from_bytes(key32[0:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key32[16:32], "little")
    p = (1 << 130) - 5
    acc = 0
    for i in range(0, len(msg), 16):
        blk = msg[i : i + 16]
        n = int.from_bytes(blk + b"\x01", "little")
        acc = ((acc + n) * r) % p
    tag = (acc + s) & ((1 << 128) - 1)
    return tag.to_bytes(16, "little")


def _poly_pad16(x: bytes) -> bytes:
    rem = len(x) % 16
    return b"\x00" * ((16 - rem) % 16)


def aead_seal(key: bytes, counter: int, plaintext: bytes, aad: bytes) -> bytes:
    nonce = b"\x00\x00\x00\x00" + struct.pack("<Q", counter)
    otk = chacha20_block(key, 0, nonce)[:32]
    ct = chacha20_xor(key, 1, nonce, plaintext)
    mac_data = aad + _poly_pad16(aad) + ct + _poly_pad16(ct) + struct.pack("<QQ", len(aad), len(ct))
    tag = poly1305_mac(otk, mac_data)
    return ct + tag


def aead_open(key: bytes, counter: int, ct_tag: bytes, aad: bytes) -> bytes:
    if len(ct_tag) < 16:
        raise ValueError("short ciphertext")
    ct, tag = ct_tag[:-16], ct_tag[-16:]
    nonce = b"\x00\x00\x00\x00" + struct.pack("<Q", counter)
    otk = chacha20_block(key, 0, nonce)[:32]
    mac_data = aad + _poly_pad16(aad) + ct + _poly_pad16(ct) + struct.pack("<QQ", len(aad), len(ct))
    expected_tag = poly1305_mac(otk, mac_data)
    if not hmac.compare_digest(tag, expected_tag):
        raise ValueError("AEAD authentication failed")
    return chacha20_xor(key, 1, nonce, ct)


# --- BLAKE2s / WireGuard KDF ---
def b2s(data: bytes) -> bytes:
    return hashlib.blake2s(data, digest_size=32).digest()


def b2s2(a: bytes, b: bytes) -> bytes:
    return hashlib.blake2s(a + b, digest_size=32).digest()


def mac16(key: bytes, msg: bytes) -> bytes:
    return hashlib.blake2s(msg, digest_size=16, key=key).digest()


def hmac_b2s(key: bytes, data: bytes) -> bytes:
    if len(key) > 64:
        key = b2s(key)
    key = key + b"\x00" * (64 - len(key))
    ipad = bytes(b ^ 0x36 for b in key)
    opad = bytes(b ^ 0x5C for b in key)
    return b2s2(opad, b2s2(ipad, data))


def kdf1(key: bytes, inp: bytes) -> bytes:
    t0 = hmac_b2s(key, inp)
    return hmac_b2s(t0, b"\x01")


def kdf2(key: bytes, inp: bytes):
    t0 = hmac_b2s(key, inp)
    t1 = hmac_b2s(t0, b"\x01")
    t2 = hmac_b2s(t0, t1 + b"\x02")
    return t1, t2


def kdf3(key: bytes, inp: bytes):
    t0 = hmac_b2s(key, inp)
    t1 = hmac_b2s(t0, b"\x01")
    t2 = hmac_b2s(t0, t1 + b"\x02")
    t3 = hmac_b2s(t0, t2 + b"\x03")
    return t1, t2, t3


def accept_type1(type1: bytes, psk: bytes, responder_index: int):
    if len(type1) < 148 or type1[0] != 1 or type1[1:4] != b"\x00\x00\x00":
        raise ValueError("invalid WireGuard Type 1 header/length")

    local_pub = x25519_public(RESP_STATIC_PRIV)
    m1_key = b2s2(LABEL_MAC1, local_pub)
    if not hmac.compare_digest(mac16(m1_key, type1[:116]), type1[116:132]):
        raise ValueError("Type 1 MAC1 mismatch")

    init_idx = struct.unpack("<I", type1[4:8])[0]
    eph_i = type1[8:40]

    c = b2s(CONSTRUCTION)
    h = b2s2(b2s2(c, IDENTIFIER), local_pub)
    h = b2s2(h, eph_i)
    c = kdf1(c, eph_i)

    dh_es = x25519(RESP_STATIC_PRIV, eph_i)
    c, k1 = kdf2(c, dh_es)
    peer_static_pub = aead_open(k1, 0, type1[40:88], h)
    h = b2s2(h, type1[40:88])

    dh_ss = x25519(RESP_STATIC_PRIV, peer_static_pub)
    c, k2 = kdf2(c, dh_ss)
    tai64n = aead_open(k2, 0, type1[88:116], h)
    h = b2s2(h, type1[88:116])

    eph_r_priv = os.urandom(32)
    eph_r_pub = x25519_public(eph_r_priv)

    out2 = bytearray(92)
    out2[0] = 2
    out2[4:8] = struct.pack("<I", responder_index)
    out2[8:12] = struct.pack("<I", init_idx)
    out2[12:44] = eph_r_pub

    h = b2s2(h, eph_r_pub)
    c = kdf1(c, eph_r_pub)
    c = kdf1(c, x25519(eph_r_priv, eph_i))
    c = kdf1(c, x25519(eph_r_priv, peer_static_pub))
    c, tau, k3 = kdf3(c, psk)
    h = b2s2(h, tau)

    out2[44:60] = aead_seal(k3, 0, b"", h)
    m1_resp_key = b2s2(LABEL_MAC1, peer_static_pub)
    out2[60:76] = mac16(m1_resp_key, bytes(out2[:60]))

    rx_key, tx_key = kdf2(c, b"")  # (key_init_tx, key_resp_tx)
    return bytes(out2), {
        "local_idx": responder_index,
        "remote_idx": init_idx,
        "rx_key": rx_key,
        "tx_key": tx_key,
        "tx_counter": 0,
        "rx_seen": set(),
        "peer_static_pub": peer_static_pub,
        "tai64n": tai64n,
    }


def self_test():
    # RFC 7748 X25519 test vector
    a_priv = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    a_pub_exp = bytes.fromhex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
    assert x25519_public(a_priv) == a_pub_exp, "RFC 7748 vector mismatch"
    # AEAD roundtrip
    k = b"\x11" * 32
    ct = aead_seal(k, 7, b"kash-wg-selftest", b"aad")
    assert aead_open(k, 7, ct, b"aad") == b"kash-wg-selftest"
    print(f"wg_peer self_test OK; RESP_STATIC_PUB={x25519_public(RESP_STATIC_PRIV).hex()}")


def serve(bind_ip: str, port: int, log_path: str, timeout: float):
    pub = x25519_public(RESP_STATIC_PRIV)
    lines = []

    def log(msg: str):
        ts = time.strftime("%H:%M:%S")
        line = f"[{ts}] {msg}"
        lines.append(line)
        print(line, flush=True)
        if log_path:
            os.makedirs(os.path.dirname(os.path.abspath(log_path)), exist_ok=True)
            with open(log_path, "w", encoding="utf-8") as f:
                f.write("\n".join(lines) + "\n")

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((bind_ip, port))
    sock.settimeout(0.5)
    log(f"[wg-peer] listening udp://{bind_ip}:{port} static_pub={pub.hex()}")

    sessions = {}
    next_idx = 0x9001_0001
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            pkt, addr = sock.recvfrom(4096)
        except socket.timeout:
            continue

        if not pkt:
            continue
        mtype = pkt[0]
        if mtype == 1:
            try:
                resp_idx = next_idx
                next_idx += 1
                type2, sess = accept_type1(pkt, TUNNEL_PSK, resp_idx)
                sessions[resp_idx] = sess
                sock.sendto(type2, addr)
                log(
                    f"[wg-peer] rx Type1 ({len(pkt)} B) from {addr[0]}:{addr[1]} "
                    f"init_pub={sess['peer_static_pub'][:8].hex()}.. init_idx=0x{sess['remote_idx']:08x} "
                    f"-> tx Type2 ({len(type2)} B) resp_idx=0x{resp_idx:08x}"
                )
            except Exception as exc:
                log(f"[wg-peer] rejected Type1 from {addr}: {exc}")
        elif mtype == 4 and len(pkt) >= 32:
            rx_idx = struct.unpack("<I", pkt[4:8])[0]
            counter = struct.unpack("<Q", pkt[8:16])[0]
            sess = sessions.get(rx_idx)
            if not sess:
                log(f"[wg-peer] unknown Type4 idx=0x{rx_idx:08x} from {addr}")
                continue
            try:
                if counter in sess["rx_seen"]:
                    raise ValueError("replay rejected")
                pt = aead_open(sess["rx_key"], counter, pkt[16:], b"")
                sess["rx_seen"].add(counter)
                pt_str = pt.decode("utf-8", errors="replace")
                log(
                    f"[wg-peer] rx Type4 ({len(pkt)} B) ctr={counter} idx=0x{rx_idx:08x} "
                    f"decrypted='{pt_str}'"
                )
                reply_pt = b"KASH-WG-PONG:" + pt
                tx_ctr = sess["tx_counter"]
                sess["tx_counter"] += 1
                ct_tag = aead_seal(sess["tx_key"], tx_ctr, reply_pt, b"")
                type4_reply = (
                    b"\x04\x00\x00\x00"
                    + struct.pack("<I", sess["remote_idx"])
                    + struct.pack("<Q", tx_ctr)
                    + ct_tag
                )
                sock.sendto(type4_reply, addr)
                log(
                    f"[wg-peer] tx Type4 pong ({len(type4_reply)} B) ctr={tx_ctr} "
                    f"-> {addr[0]}:{addr[1]} to_idx=0x{sess['remote_idx']:08x}"
                )
            except Exception as exc:
                log(f"[wg-peer] Type4 decrypt error: {exc}")
        else:
            log(f"[wg-peer] ignored msg type={mtype} len={len(pkt)} from {addr}")

    sock.close()


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--bind", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=51820)
    ap.add_argument("--log", default="evidence/m7/wg_peer.log")
    ap.add_argument("--timeout", type=float, default=30.0)
    args = ap.parse_args()
    if args.self_test:
        self_test()
    else:
        serve(args.bind, args.port, args.log, args.timeout)
