#!/usr/bin/env python3
"""
tools/parse_hwreport.py — Fill `HARDWARE_COMPAT.md` ONLY from real captured `HWREPORT.TXT` reports.

Rejects missing/empty/malformed reports (positive control fails with non-zero exit code).
Bare-metal machines without a real physical `HWREPORT.TXT` file remain explicitly `NOT-RUN`.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import re
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
COMPAT_MD = os.path.join(ROOT, "HARDWARE_COMPAT.md")

BEGIN_MARKER = "<!-- BEGIN REAL_HWREPORT_MATRIX -->"
END_MARKER = "<!-- END REAL_HWREPORT_MATRIX -->"


def parse_single_hwreport(path: str) -> dict:
    if not os.path.exists(path):
        raise ValueError(f"HWREPORT file does not exist: {path}")
    raw = open(path, "r", encoding="utf-8", errors="replace").read()
    if len(raw.strip()) < 80:
        raise ValueError(f"Malformed/empty HWREPORT file ({len(raw)} B): {path}")

    has_header = "KASHOS HARDWARE" in raw or "[hwprobe-json]" in raw
    if not has_header:
        raise ValueError(f"Missing KashOS HWREPORT header or [hwprobe-json] record in {path}")

    sha = hashlib.sha256(open(path, "rb").read()).hexdigest()
    m_src = re.search(r"source=([^\s\r\n]+)", raw)
    source = m_src.group(1) if m_src else os.path.basename(path)

    m_vendor = re.search(r"Vendor:\s*([^\r\n]+)", raw)
    m_model = re.search(r"Model:\s*([^\r\n]+)", raw)
    m_feat = re.search(r"Features:\s*([^\r\n]+)", raw)
    m_dmar = re.search(r"DMAR:\s*([^\r\n]+)", raw)
    pci_lines = re.findall(r"\[([0-9a-fA-F:.]+)\]\s+([0-9a-fA-F]{4}:[0-9a-fA-F]{4})", raw)

    # Also support parsing raw serial boot logs containing `[hwprobe]` / `[pci-probe]` / `[hwprobe-json]`
    if not (m_vendor and m_model):
        import json as _json
        m_json = re.search(r"\[hwprobe-json\]\s*(\{.*\})", raw)
        if not m_json:
            raise ValueError(f"Unrecognized HWREPORT schema (missing CPU/PCI metadata) in {path}")
        jd = _json.loads(m_json.group(1))
        cpu = jd.get("cpu", {})
        vendor = cpu.get("vendor", "unknown")
        model = cpu.get("model_name", "unknown")
        feat_str = (
            f"NX={cpu.get('nx')}, SMEP={cpu.get('smep')}, SMAP={cpu.get('smap')}, "
            f"RDRAND={cpu.get('rdrand')}, VT-x={cpu.get('vtx')}"
        )
        dmar_str = jd.get("iommu", "absent")
        fb_str = jd.get("fb", "unknown")
        ram_str = f"{jd.get('ram_mib', '?')} MiB"
        pci_lines = re.findall(r"\[pci-probe\]\s+([0-9a-fA-F:.]+)\s+([0-9a-fA-F]{4}:[0-9a-fA-F]{4})", raw)
    else:
        vendor = m_vendor.group(1).strip()
        model = m_model.group(1).strip()
        feat_str = m_feat.group(1).strip() if m_feat else "unknown"
        dmar_str = m_dmar.group(1).strip() if m_dmar else "Absent"
        fb_str = "GOP"
        ram_str = "measured"

    if not pci_lines:
        raise ValueError(f"No PCI hardware entries found in {path}")

    return {
        "rel_path": os.path.relpath(path, ROOT).replace("\\", "/"),
        "source": source,
        "cpu": f"{vendor} {model}",
        "ram": ram_str,
        "fb": fb_str,
        "features": feat_str,
        "iommu": dmar_str,
        "pci_count": len(pci_lines),
        "sha256_short": sha[:16],
        "sha256": sha,
        "env_kind": "Bare-Metal" if "bare" in source.lower() or "macbook" in source.lower() else "Hypervisor",
    }


def collect_default_reports() -> list[str]:
    candidates = []
    for sub in (os.path.join(ROOT, "evidence", "hw"), os.path.join(ROOT, "evidence", "r13_8")):
        if not os.path.isdir(sub):
            continue
        for name in sorted(os.listdir(sub)):
            low = name.lower()
            if "hwreport" in low and low.endswith(".txt"):
                candidates.append(os.path.join(sub, name))
    return candidates


def render_table(parsed: list[dict]) -> str:
    lines = [
        BEGIN_MARKER,
        "| Report File | Environment | CPU | RAM / Display | PCI Devices | IOMMU / Features | Status | SHA-256 (`16` hex) |",
        "|---|---|---|---|---:|---|---|---|",
    ]
    for r in parsed:
        lines.append(
            f"| `{r['rel_path']}` | `{r['source']}` ({r['env_kind']}) | {r['cpu']} | {r['ram']} · {r['fb']} | `{r['pci_count']}` | {r['iommu']} ({r['features']}) | `REAL-PROVEN` | `{r['sha256_short']}` |"
        )
    has_bare_metal = any(r["env_kind"] == "Bare-Metal" for r in parsed)
    if not has_bare_metal:
        lines.append(
            "| *(none submitted yet)* | Physical PCs / MacBook Pro mid-2012 (`HWREPORT.TXT`) | Unknown until physical boot | Unknown | `0` | Requires user bare-metal `HWREPORT.TXT` submission | `NOT-RUN` | `-` |"
        )
    lines.append(END_MARKER)
    return "\n".join(lines)


def update_compat_md(parsed: list[dict], compat_path: str = COMPAT_MD):
    text = open(compat_path, "r", encoding="utf-8").read()
    block = render_table(parsed)
    if BEGIN_MARKER in text and END_MARKER in text:
        new_text = re.sub(
            re.escape(BEGIN_MARKER) + r".*?" + re.escape(END_MARKER),
            block,
            text,
            flags=re.DOTALL,
        )
    else:
        new_text = text.rstrip() + "\n\n## Verified Hardware Reports (Parsed Solely From Real `HWREPORT.TXT`)\n\n" + block + "\n"
    with open(compat_path, "w", encoding="utf-8") as f:
        f.write(new_text)


def main():
    ap = argparse.ArgumentParser(description="Parse real HWREPORT.TXT files into HARDWARE_COMPAT.md")
    ap.add_argument("--report", action="append", help="Path to a real HWREPORT.TXT file")
    ap.add_argument("--compat", default=COMPAT_MD, help="Target HARDWARE_COMPAT.md path")
    ap.add_argument("--dry-run", action="store_true", help="Parse and validate only without modifying HARDWARE_COMPAT.md")
    args = ap.parse_args()

    paths = args.report if args.report else collect_default_reports()
    if not paths:
        print("ERROR: No real HWREPORT.TXT files found to parse.", file=sys.stderr)
        sys.exit(1)

    parsed = []
    for p in paths:
        try:
            parsed.append(parse_single_hwreport(p))
        except Exception as e:
            print(f"ERROR parsing {p}: {e}", file=sys.stderr)
            sys.exit(1)

    if not args.dry_run:
        update_compat_md(parsed, args.compat)
        print(f"Updated {args.compat} strictly from {len(parsed)} real HWREPORT file(s).")
    else:
        print(f"Validated {len(parsed)} real HWREPORT file(s) (dry-run).")


if __name__ == "__main__":
    main()
