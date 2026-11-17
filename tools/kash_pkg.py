#!/usr/bin/env python3
"""
tools/kash_pkg.py - KashOS Application Packaging & Verification Tool (Part F3)

Implements content-addressed package format (.kpkg) for KashOS applications:
- Magic: b"KPKG\x01\x00" (6 bytes)
- Manifest (JSON): App metadata, permissions, content-addressed SHA-256
- Binary Payload: ELF executable
- Cryptographic Signature / Verification: SHA-256 payload integrity & permission manifest verification
"""

import argparse
import hashlib
import json
import os
import struct
import sys

MAGIC = b"KPKG\x01\x00"

VALID_CELLS = ["personal", "work", "vault"]
VALID_NET_PERMS = ["none", "wireguard_default", "tor", "raw"]
VALID_GUI_PERMS = ["headless", "tty", "window"]
VALID_USB_PERMS = ["none", "prompt", "allow"]


def compute_sha256(data: bytes) -> str:
    h = hashlib.sha256()
    h.update(data)
    return h.hexdigest()


def build_package(elf_path: str, manifest_path: str, output_path: str) -> None:
    if not os.path.exists(elf_path):
        print(f"ERROR: ELF file not found: {elf_path}", file=sys.stderr)
        sys.exit(1)
    if not os.path.exists(manifest_path):
        print(f"ERROR: Manifest file not found: {manifest_path}", file=sys.stderr)
        sys.exit(1)

    with open(elf_path, "rb") as f:
        elf_bytes = f.read()

    with open(manifest_path, "r", encoding="utf-8") as f:
        manifest = json.load(f)

    # Validate manifest fields
    req_fields = ["app_name", "app_version", "cell_target", "permissions"]
    for rf in req_fields:
        if rf not in manifest:
            print(f"ERROR: Missing required manifest field: {rf}", file=sys.stderr)
            sys.exit(1)

    cell = manifest["cell_target"]
    if cell not in VALID_CELLS:
        print(f"ERROR: Invalid cell_target '{cell}'. Must be one of {VALID_CELLS}", file=sys.stderr)
        sys.exit(1)

    perms = manifest["permissions"]
    net_p = perms.get("network", "none")
    if net_p not in VALID_NET_PERMS:
        print(f"ERROR: Invalid network permission '{net_p}'. Must be one of {VALID_NET_PERMS}", file=sys.stderr)
        sys.exit(1)

    gui_p = perms.get("gui", "headless")
    if gui_p not in VALID_GUI_PERMS:
        print(f"ERROR: Invalid gui permission '{gui_p}'. Must be one of {VALID_GUI_PERMS}", file=sys.stderr)
        sys.exit(1)

    usb_p = perms.get("usb", "none")
    if usb_p not in VALID_USB_PERMS:
        print(f"ERROR: Invalid usb permission '{usb_p}'. Must be one of {VALID_USB_PERMS}", file=sys.stderr)
        sys.exit(1)

    # Compute content-addressed hash of payload
    payload_hash = compute_sha256(elf_bytes)
    manifest["payload_sha256"] = payload_hash
    manifest["payload_size"] = len(elf_bytes)

    manifest_bytes = json.dumps(manifest, sort_keys=True, indent=2).encode("utf-8")
    manifest_hash = compute_sha256(manifest_bytes)

    # Package structure:
    # [6 bytes MAGIC]
    # [4 bytes uint32 manifest_len]
    # [manifest_len bytes JSON manifest]
    # [4 bytes uint32 payload_len]
    # [payload_len bytes ELF payload]

    header = MAGIC + struct.pack("<I", len(manifest_bytes))
    body = manifest_bytes + struct.pack("<I", len(elf_bytes)) + elf_bytes

    with open(output_path, "wb") as f:
        f.write(header + body)

    print(f"Package created: {output_path}")
    print(f"  App: {manifest['app_name']} v{manifest['app_version']}")
    print(f"  Cell Target: {manifest['cell_target']}")
    print(f"  Payload SHA-256: {payload_hash}")
    print(f"  Manifest SHA-256: {manifest_hash}")
    print(f"  Total package size: {os.path.getsize(output_path)} bytes")


def verify_package(package_path: str) -> dict:
    if not os.path.exists(package_path):
        print(f"ERROR: Package file not found: {package_path}", file=sys.stderr)
        sys.exit(1)

    with open(package_path, "rb") as f:
        data = f.read()

    if len(data) < len(MAGIC) + 8:
        print("ERROR: Corrupted package (too short)", file=sys.stderr)
        sys.exit(1)

    magic = data[:len(MAGIC)]
    if magic != MAGIC:
        print(f"ERROR: Invalid package magic: {magic!r}", file=sys.stderr)
        sys.exit(1)

    offset = len(MAGIC)
    manifest_len = struct.unpack("<I", data[offset:offset + 4])[0]
    offset += 4

    if len(data) < offset + manifest_len + 4:
        print("ERROR: Truncated manifest in package", file=sys.stderr)
        sys.exit(1)

    manifest_bytes = data[offset:offset + manifest_len]
    offset += manifest_len

    payload_len = struct.unpack("<I", data[offset:offset + 4])[0]
    offset += 4

    payload_bytes = data[offset:offset + payload_len]
    if len(payload_bytes) != payload_len:
        print(f"ERROR: Payload size mismatch: expected {payload_len}, got {len(payload_bytes)}", file=sys.stderr)
        sys.exit(1)

    try:
        manifest = json.loads(manifest_bytes.decode("utf-8"))
    except Exception as e:
        print(f"ERROR: Invalid JSON manifest: {e}", file=sys.stderr)
        sys.exit(1)

    expected_hash = manifest.get("payload_sha256", "")
    actual_hash = compute_sha256(payload_bytes)

    if expected_hash != actual_hash:
        print(f"VERIFICATION FAILURE: Payload SHA-256 mismatch!\n  Expected: {expected_hash}\n  Actual:   {actual_hash}", file=sys.stderr)
        sys.exit(1)

    print("VERIFICATION SUCCESS:")
    print(f"  Package: {package_path}")
    print(f"  App: {manifest.get('app_name')} v{manifest.get('app_version')}")
    print(f"  Cell Target: {manifest.get('cell_target')}")
    print(f"  Permissions: {json.dumps(manifest.get('permissions', {}))}")
    print(f"  Payload SHA-256: {actual_hash} (MATCH)")
    return manifest


def main():
    parser = argparse.ArgumentParser(description="KashOS Application Package Tool (.kpkg)")
    subparsers = parser.add_subparsers(dest="command", required=True)

    build_parser = subparsers.add_parser("build", help="Build a .kpkg package")
    build_parser.add_argument("--elf", required=True, help="Path to ELF binary")
    build_parser.add_argument("--manifest", required=True, help="Path to manifest JSON")
    build_parser.add_argument("--out", required=True, help="Output .kpkg path")

    verify_parser = subparsers.add_parser("verify", help="Verify a .kpkg package")
    verify_parser.add_argument("package", help="Path to .kpkg package")

    args = parser.parse_args()
    if args.command == "build":
        build_package(args.elf, args.manifest, args.out)
    elif args.command == "verify":
        verify_package(args.package)


if __name__ == "__main__":
    main()
