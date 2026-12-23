#!/usr/bin/env python3
"""
tools/kash_deb_install.py — Real Debian `.deb` -> KashOS `.kapp` Capsule Converter & Permission Prompt CLI.

Parses real `.deb` (`ar` format) archives:
- Reads `debian-binary`, `control.tar.*` (`Package`, `Version`, `Architecture`, `Depends`, `Description`)
- Lists executable binaries inside `data.tar.*` (e.g. `usr/bin/*`)
- Computes SHA-256 of the source `.deb`
- Emits a `.kapp` v2 `linux-vm` capsule manifest (`manifest.json`) with default-DENY
  per-permission approvals requested one by one (`kashfs:own_zone`, `net:host`, `clipboard:gesture`,
  `usb:mass_storage`, `audio`; `camera`/`mic` stay `UNSUPPORTED`).
- Never executes host binaries directly or fakes Linux execution: clearly marks runtime
  execution as requiring the R17-2 VT-x Linux VM cell.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import sys
import tarfile
from datetime import datetime, timezone


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for ch in iter(lambda: f.read(65536), b""):
            h.update(ch)
    return h.hexdigest()


def parse_ar(data: bytes) -> list[tuple[str, bytes]]:
    if not data.startswith(b"!<arch>\n"):
        raise ValueError("Not a valid Unix ar archive (missing !<arch>\\n header)")
    entries = []
    pos = 8
    while pos + 60 <= len(data):
        hdr = data[pos : pos + 60]
        if hdr[58:60] != b"`\n":
            raise ValueError(f"Corrupt ar member trailer at offset {pos}")
        name = hdr[0:16].decode("ascii", errors="ignore").strip().rstrip("/")
        size = int(hdr[48:58].decode("ascii").strip())
        pos += 60
        payload = data[pos : pos + size]
        if len(payload) != size:
            raise ValueError(f"Truncated ar member '{name}'")
        entries.append((name, payload))
        pos += size + (size % 2)
    return entries


def parse_deb(deb_path: str) -> dict:
    raw = open(deb_path, "rb").read()
    members = parse_ar(raw)
    member_names = [m[0] for m in members]
    control_fields: dict[str, str] = {}
    bins: list[str] = []
    for name, payload in members:
        if name.startswith("control.tar"):
            with tarfile.open(fileobj=io.BytesIO(payload), mode="r:*") as tf:
                for ti in tf.getmembers():
                    if os.path.basename(ti.name) == "control" and ti.isfile():
                        txt = tf.extractfile(ti).read().decode("utf-8", errors="replace")
                        cur_key = None
                        for ln in txt.splitlines():
                            if ln.startswith((" ", "\t")) and cur_key:
                                control_fields[cur_key] += " " + ln.strip()
                            elif ":" in ln:
                                k, v = ln.split(":", 1)
                                cur_key = k.strip()
                                control_fields[cur_key] = v.strip()
        elif name.startswith("data.tar"):
            with tarfile.open(fileobj=io.BytesIO(payload), mode="r:*") as tf:
                for ti in tf.getmembers():
                    norm = ti.name.lstrip("./")
                    if ti.isfile() and norm.startswith(("usr/bin/", "bin/", "usr/games/")):
                        bins.append("/" + norm)
    if "Package" not in control_fields:
        raise ValueError("Missing Package field in control archive")
    return {
        "ar_members": member_names,
        "control": control_fields,
        "executables": sorted(bins)[:20],
        "deb_sha256": sha256_file(deb_path),
        "deb_bytes": len(raw),
    }


def build_manifest(parsed: dict, grants: dict[str, bool], mem_mib: int = 512) -> dict:
    ctrl = parsed["control"]
    pkg = ctrl["Package"]
    return {
        "schema": "kapp-v2",
        "kind": "linux-vm",
        "app_id": f"deb.{pkg}",
        "display_name": pkg,
        "version": ctrl.get("Version", "0.0.0"),
        "architecture": ctrl.get("Architecture", "unknown"),
        "description": ctrl.get("Description", ""),
        "source_deb_sha256": parsed["deb_sha256"],
        "source_deb_bytes": parsed["deb_bytes"],
        "entry_candidates": parsed["executables"],
        "mem_quota_kib": mem_mib * 1024,
        "permissions": {
            "kashfs:own_zone": "ALLOW" if grants.get("kashfs:own_zone") else "DENY",
            "net:host": "ALLOW" if grants.get("net:host") else "DENY",
            "clipboard:gesture": "ALLOW" if grants.get("clipboard:gesture") else "DENY",
            "usb:mass_storage": "ALLOW" if grants.get("usb:mass_storage") else "DENY",
            "audio": "ALLOW" if grants.get("audio") else "DENY",
            "camera": "UNSUPPORTED",
            "mic": "UNSUPPORTED",
        },
        "runtime_status": "NOT-RUN (requires R17-2 VT-x/EPT Linux VM cell)",
        "generated_utc": datetime.now(timezone.utc).isoformat(),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Convert a Debian .deb package into a permission-gated KashOS .kapp v2 capsule manifest")
    ap.add_argument("deb_file", help="Path to real .deb package")
    ap.add_argument("--out", default=None, help="Output manifest.json path")
    ap.add_argument("--default-deny-all", action="store_true", help="Non-interactive mode: deny all optional permissions")
    ap.add_argument("--grant", action="append", default=[], help="Grant a single named permission (repeatable)")
    ap.add_argument("--mem-mib", type=int, default=512, help="VM cell memory quota in MiB")
    args = ap.parse_args()

    parsed = parse_deb(args.deb_file)
    perm_keys = ["kashfs:own_zone", "net:host", "clipboard:gesture", "usb:mass_storage", "audio"]
    grants: dict[str, bool] = {}
    if args.default_deny_all or args.grant:
        gset = set(args.grant)
        for pk in perm_keys:
            grants[pk] = pk in gset
    else:
        print(f"=== KashOS Capsule Installer: {parsed['control']['Package']} ({parsed['control'].get('Version', '?')}) ===")
        print("Default policy: DENY. Approve permissions one by one:")
        for pk in perm_keys:
            ans = input(f"  Allow '{pk}'? [y/N]: ").strip().lower()
            grants[pk] = ans in ("y", "yes")

    manifest = build_manifest(parsed, grants, mem_mib=args.mem_mib)
    out_path = args.out or (os.path.splitext(args.deb_file)[0] + ".kapp.manifest.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)
    print(f"[kash_deb_install] Wrote capsule manifest -> {out_path}")
    print(json.dumps(manifest, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
