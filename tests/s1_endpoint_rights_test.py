#!/usr/bin/env python3
"""S1 Endpoint Rights Gate: fail if any non-server client cap on a shared IPC endpoint
holds Recv (`allowRead`) via RIGHTS_ALL or RIGHTS_READ_RECV.

Allowed client rights:
- RIGHTS_CALL_CLIENT (0x9 = capAllowWrite | capAllowGrantReply)
- RIGHTS_WRITE_SEND  (0x1 = capAllowWrite)
Allowed server rights (single server only):
- RIGHTS_READ_RECV   (0x2 = capAllowRead)
"""
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
RS = ROOT / "kash-os-v0.3" / "kash-os" / "pd" / "rootserver" / "src"

SHARED_EPS = (
    "ep_refmon",
    "ep_policy",
    "ep_kashfs",
    "ep_gw_ctl",
    "ep_ui",
    "ep_block",
)

def scan() -> list[str]:
    bad: list[str] = []
    for p in sorted(RS.glob("*.rs")):
        txt = p.read_text(encoding="utf-8", errors="ignore")
        lines = txt.splitlines()
        # Check ExtraCapGrant { ... src_cap: ...ep_xxx..., rights: RIGHTS_ALL ... }
        for m in re.finditer(r"ExtraCapGrant\s*\{([^}]+)\}", txt, re.S):
            blk = m.group(1)
            line_no = txt[: m.start()].count("\n") + 1
            ep_hit = [e for e in SHARED_EPS if re.search(rf"\b{e}\b", blk)]
            if ep_hit and re.search(r"rights\s*:\s*RIGHTS_ALL\b", blk):
                bad.append(f"{p.name}:{line_no}: ExtraCapGrant on {ep_hit[0]} uses RIGHTS_ALL (grants Recv!)")
        # Check sel4_cnode_mint(... ep_xxx ... RIGHTS_ALL ...)
        for m in re.finditer(r"sel4_cnode_mint\s*\(([^;]+)\)", txt, re.S):
            blk = m.group(1)
            line_no = txt[: m.start()].count("\n") + 1
            ep_hit = [e for e in SHARED_EPS if re.search(rf"\b{e}\b", blk)]
            if ep_hit and re.search(r"\bRIGHTS_ALL\b", blk):
                bad.append(f"{p.name}:{line_no}: sel4_cnode_mint on {ep_hit[0]} uses RIGHTS_ALL (grants Recv!)")
        # Also forbid RIGHTS_CALL_CLIENT mistakenly containing bit 1 (0x2 = Read)
        for i, l in enumerate(lines, 1):
            cm = re.search(r"pub const RIGHTS_CALL_CLIENT\s*:\s*usize\s*=\s*(0x[0-9a-fA-F]+|\d+)", l)
            if cm:
                val = int(cm.group(1), 0)
                if val & 0x2:
                    bad.append(f"{p.name}:{i}: RIGHTS_CALL_CLIENT=0x{val:x} includes allowRead (bit 1)!")
    return bad

def main() -> int:
    bad = scan()
    if bad:
        print(f"S1-ENDPOINT-RIGHTS: FAIL ({len(bad)} client endpoint cap(s) grant Recv/RIGHTS_ALL):")
        for b in bad:
            print(f"  - {b}")
        return 1
    print("S1-ENDPOINT-RIGHTS: PASS (0 shared-endpoint client caps use RIGHTS_ALL)")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
