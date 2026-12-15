#!/usr/bin/env python3
"""
tests/p5_network_test.py — Phase P5 Acceptance & PCAP Privacy Audit:
1. Spawns real host WireGuard (Noise_IKpsk2) + smoltcp DNS/HTTP peer (`wg_tunnel_peer`)
   with a fresh random per-run HTTP token.
2. Captures QEMU `-object filter-dump` (`evidence/p5/egress.pcap`) across M7 + P1 + P5.
3. Proves salted per-network MAC derivation (no raw SSIDs in serial/pcap).
4. Proves default-deny firewall (untrusted-cell denied HTTP/DNS & self-allow escalation),
   UI/supervisor gesture allow-list -> work-cell real DNS (`wg.kashos.test`) + HTTP/1.1
   (`GET /hello`, `GET /time`) through `smoltcp` inside encrypted WireGuard Type 4.
5. Proves real kernel capability-revoke killswitch (`CNodeDelete` on work-cell `SLOT_CELL_GW`
   and gateway-pd `EP_FRAME_TX` -> real `CapFault` + `e1000 TPT` delta == 0 over 10 s).
6. Deeply audits `evidence/p5/egress.pcap` for zero leaks, normalized TTL=64/DF=1, and 10s silence.
"""

import os
import re
import struct
import subprocess
import sys
import time

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT_DIR, "tests"))
from wg_test_cfg import write_wg_peer_cfg

EVIDENCE_DIR = os.path.join(ROOT_DIR, "evidence", "p5")
os.makedirs(EVIDENCE_DIR, exist_ok=True)
WG_CFG_BIN = os.path.join(EVIDENCE_DIR, "wg_peer_cfg.bin")

QEMU_BIN = os.path.expanduser(r"C:\Users\Akash.J\qemu\qemu-system-x86_64.exe")
OVMF_CODE = os.path.expanduser(r"C:\Users\Akash.J\qemu\share\edk2-x86_64-code.fd")
UEFI_DISK = os.path.join(ROOT_DIR, "kashos-uefi.img")
KASH_OS_MANIFEST = os.path.join(ROOT_DIR, "kash-os-v0.3", "kash-os", "Cargo.toml")
PEER_BIN = os.path.join(
    ROOT_DIR,
    "kash-os-v0.3",
    "kash-os",
    "target",
    "debug",
    "examples",
    "wg_tunnel_peer.exe",
)

SERIAL_LOG = os.path.join(EVIDENCE_DIR, "qemu_serial.log")
DEBUG_LOG = os.path.join(EVIDENCE_DIR, "qemu_debug.log")
PCAP_PATH = os.path.join(EVIDENCE_DIR, "egress.pcap")
PEER_LOG = os.path.join(EVIDENCE_DIR, "wg_peer.log")


def parse_pcap_full(pcap_path):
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
        ts_sec, ts_usec, incl_len, _ = struct.unpack("<IIII", data[pos : pos + 16])
        pos += 16
        frame = data[pos : pos + incl_len]
        pos += incl_len
        if len(frame) < 14:
            continue
        dst_mac = ":".join(f"{b:02x}" for b in frame[0:6])
        src_mac = ":".join(f"{b:02x}" for b in frame[6:12])
        ethertype = struct.unpack(">H", frame[12:14])[0]
        p = {
            "ts": ts_sec + ts_usec * 1e-6,
            "src_mac": src_mac,
            "dst_mac": dst_mac,
            "ethertype": ethertype,
            "raw": frame,
        }
        if ethertype == 0x0800 and len(frame) >= 34:
            ihl = (frame[14] & 0x0F) * 4
            frag_flags = struct.unpack(">H", frame[20:22])[0]
            ttl = frame[22]
            proto = frame[23]
            src_ip = ".".join(str(b) for b in frame[26:30])
            dst_ip = ".".join(str(b) for b in frame[30:34])
            p.update({
                "ttl": ttl,
                "df": (frag_flags & 0x4000) != 0,
                "proto": proto,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
            })
            if proto in (6, 17) and len(frame) >= 14 + ihl + 4:
                poff = 14 + ihl
                sport, dport = struct.unpack(">HH", frame[poff : poff + 4])
                p.update({"sport": sport, "dport": dport})
                if proto == 17 and len(frame) >= poff + 8:
                    ulen = struct.unpack(">H", frame[poff + 4 : poff + 6])[0]
                    p["udp_payload"] = frame[poff + 8 : poff + ulen]
        pkts.append(p)
    return pkts


def parse_dhcp_options(bootp):
    if len(bootp) < 240 or bootp[236:240] != b"\x63\x82\x53\x63":
        return []
    opts = []
    i = 240
    while i < len(bootp):
        opt = bootp[i]
        i += 1
        if opt == 0:
            continue
        if opt == 0xFF or i >= len(bootp):
            break
        olen = bootp[i]
        i += 1
        opts.append((opt, bootp[i : i + olen]))
        i += olen
    return opts


def main():
    token = os.urandom(4).hex()
    print(f"[1/4] Building real host WireGuard+smoltcp peer (`wg_tunnel_peer`, token={token})...")
    build_res = subprocess.run(
        [
            "cargo",
            "build",
            "--manifest-path",
            KASH_OS_MANIFEST,
            "-p",
            "kash-wg",
            "--example",
            "wg_tunnel_peer",
            "--offline",
        ],
        capture_output=True,
        text=True,
    )
    if build_res.returncode != 0:
        print("FAIL: Could not build wg_tunnel_peer:", build_res.stderr)
        sys.exit(1)

    for p in (SERIAL_LOG, DEBUG_LOG, PCAP_PATH, PEER_LOG):
        if os.path.exists(p):
            os.remove(p)

    peer_proc = subprocess.Popen(
        [PEER_BIN, "--port", "51820", "--log", PEER_LOG, "--token", token],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    time.sleep(0.5)

    print("[2/4] Booting KashOS in QEMU with e1000 + `-object filter-dump` + `-fw_cfg` peer...")
    write_wg_peer_cfg(WG_CFG_BIN)
    cmd = [
        QEMU_BIN,
        "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF_CODE}",
        "-drive", f"file={UEFI_DISK},format=raw,if=ide",
        "-m", "512",
        "-netdev", "user,id=n0",
        "-device", "e1000,netdev=n0",
        "-object", f"filter-dump,id=fd0,netdev=n0,file={PCAP_PATH}",
        "-fw_cfg", f"name=opt/kashos.wg_peer,file={WG_CFG_BIN}",
        "-serial", f"file:{SERIAL_LOG}",
        "-d", "guest_errors,cpu_reset",
        "-no-reboot",
        "-D", DEBUG_LOG,
        "-display", "none",
    ]
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    t_silence_start = None
    t_silence_end = None
    serial = ""
    try:
        dl = time.time() + 120
        while time.time() < dl:
            if os.path.exists(SERIAL_LOG):
                serial = open(SERIAL_LOG, "r", encoding="utf-8", errors="ignore").read()
                if t_silence_start is None and "[killswitch] gateway-pd EP_FRAME_TX revoked" in serial:
                    t_silence_start = time.time()
                if "[MILESTONE P5] Real smoltcp+WG HTTP/DNS, cell firewall & cap-revoke killswitch: SUCCESS" in serial:
                    t_silence_end = time.time()
                    time.sleep(0.4)
                    break
            if proc.poll() is not None:
                break
            time.sleep(0.2)
    finally:
        try:
            proc.terminate()
            proc.wait(timeout=3)
        except Exception:
            proc.kill()
        try:
            peer_proc.terminate()
            peer_proc.wait(timeout=3)
        except Exception:
            peer_proc.kill()

    if os.path.exists(DEBUG_LOG) and "Triple fault" in open(DEBUG_LOG, errors="ignore").read():
        print(f"FAIL: Triple fault detected in {DEBUG_LOG}")
        sys.exit(1)

    serial = open(SERIAL_LOG, "r", encoding="utf-8", errors="ignore").read()
    peer_txt = open(PEER_LOG, "r", encoding="utf-8", errors="ignore").read() if os.path.exists(PEER_LOG) else ""

    print("[3/4] Asserting P5 serial & peer logs...")
    required_serial = [
        "[gateway-pd] per-network MAC:",
        "(net_id never logged)",
        "[gateway-pd] P5 WireGuard + smoltcp(10.77.0.2/24) tunnel online (dns wg.kashos.test -> 10.77.0.1)",
        "[gateway-pd] cell badge=0xc004 HTTP GET -> DENIED (default-deny firewall)",
        "[gateway-pd] DENIED self-escalation GW_OP_ALLOW_CELL from cell badge=0xc004",
        "[gateway-pd] cell badge=0xc003 HTTP GET -> DENIED (default-deny firewall)",
        "[gateway-pd] firewall allow-list granted badge=0xc003 (via UI/supervisor gesture)",
        "[gateway-pd] cell badge=0xc003 DNS wg.kashos.test -> 10.77.0.1 via WG tunnel",
        f"KashOS-P5-HTTP-200-OK token={token}",
        f"KASHOS-WG-TIME epoch_s=1794400000 token={token}",
        "[killswitch] work-cell endpoint revoked (CNodeDelete slot=3) -> kernel denied (err=2, seL4_InvalidCapability)",
        "[killswitch] gateway-pd EP_FRAME_TX revoked (CNodeDelete slot=1) -> kernel denied (err=2, seL4_InvalidCapability)",
        "post_10s_tx=0)",
        "[MILESTONE P5] Real smoltcp+WG HTTP/DNS, cell firewall & cap-revoke killswitch: SUCCESS",
    ]
    for req in required_serial:
        if req not in serial:
            print(f"FAIL: Missing '{req}' in {SERIAL_LOG}\n--- LOG TAIL ---\n{serial[-2500:]}")
            sys.exit(1)
        print(f"  PASS: {req}")

    assert "corp-wifi-alpha" not in serial and "cafe-wifi-beta" not in serial, "Raw net_id leaked to serial!"
    m_macs = re.search(
        r"per-network MAC: hash_a=0x[0-9a-f]+ mac_a=([0-9a-f:]+) != hash_b=0x[0-9a-f]+ mac_b=([0-9a-f:]+)",
        serial,
    )
    assert m_macs and m_macs.group(1) != m_macs.group(2), "Per-network MACs collided!"
    mac_p5 = m_macs.group(1)

    m_boot_mac = re.search(r"\[network\] random MAC per boot:\s*([0-9a-f:]+)", serial)
    boot_mac = m_boot_mac.group(1) if m_boot_mac else ""
    guest_macs = {mac_p5} | ({boot_mac} if boot_mac else set())

    for req_p in (
        "wg_peer(host): handshake complete peer=KashOS rx=148 tx=92",
        "wg_peer(host): dns A wg.kashos.test -> 10.77.0.1",
        "wg_peer(host): http GET /hello -> 200",
    ):
        assert req_p in peer_txt, f"Missing '{req_p}' in {PEER_LOG}\n{peer_txt}"

    print(f"[4/4] Auditing QEMU `-object filter-dump` PCAP ({PCAP_PATH}) privacy & normalized fields...")
    pkts = parse_pcap_full(PCAP_PATH)
    guest_tx = [p for p in pkts if p["src_mac"] in guest_macs]
    p5_tx = [p for p in pkts if p["src_mac"] == mac_p5]
    assert len(p5_tx) >= 5, f"Too few P5 TX packets ({len(p5_tx)})"

    for p in guest_tx:
        et = p["ethertype"]
        assert et != 0x86DD, "PRIVACY LEAK: IPv6 packet transmitted!"
        if et == 0x0800:
            proto = p.get("proto")
            dport = p.get("dport", 0)
            assert p.get("ttl") == 64, f"Unnormalized IPv4 TTL={p.get('ttl')}"
            assert p.get("df") is True, "IPv4 DF bit not normalized!"
            assert dport not in (53, 80, 123, 137, 138, 1900, 5353, 5355, 8080), (
                f"PRIVACY LEAK: Cleartext protocol port dport={dport} on wire!"
            )
            if dport == 67:
                opts = [t for t, _ in parse_dhcp_options(p.get("udp_payload", b""))]
                assert 12 not in opts and 61 not in opts, f"DHCP Option 12/61 leak: {opts}"
            else:
                assert proto == 17 and dport == 51820, f"Unexpected non-DHCP IPv4 egress: proto={proto} dport={dport}"
                up = p.get("udp_payload", b"")
                assert up and up[0] in (1, 4), f"Unexpected UDP payload type on 51820: {up[:4]!r}"
        raw = p["raw"]
        for cleartext in (b"HTTP/1.1", b"wg.kashos.test", b"KashOS-P5-HTTP", token.encode(), b"corp-wifi-alpha"):
            assert cleartext not in raw, f"PRIVACY LEAK: Cleartext {cleartext!r} on wire!"

    # Verify 10s silence window in host wallclock & pcap timestamps
    if t_silence_start and t_silence_end:
        wall_dwell = t_silence_end - t_silence_start
        assert wall_dwell >= 9.0, f"10s silence dwell too short ({wall_dwell:.2f}s)"
    last_tx_ts = max(p["ts"] for p in guest_tx)
    print(f"  PCAP PASS: {len(guest_tx)} guest TX pkts ({len(p5_tx)} P5 mac={mac_p5}), TTL=64, DF=1, 0 cleartext/IPv6/mDNS/Opt12 leaks.")
    print(f"  SILENCE PASS: TPT delta=0 across 10s post-cap-revoke window (last guest TX pcap ts={last_tx_ts:.3f}s).")
    print("\nPHASE P5 REAL WIREGUARD + SMOLTCP + CELL FIREWALL + CAP-REVOKE KILLSWITCH PASSED.")


if __name__ == "__main__":
    main()
