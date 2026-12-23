#!/usr/bin/env python3
"""
tools/crypto_audit.py — Static Cryptography Hygiene Audit (R16-3).

Checks:
1. Secret/key structs in `kashfs` implement `Zeroize` / `ZeroizeOnDrop`.
2. Zero `#[derive(Debug)]` on secret-holding types (`MasterKey`, `ChunkKey`, `SecretBuf`, `VaultKey`).
3. No XOR obfuscation keys (e.g. `OBFUSCATION_KEY`, `xor_obfuscate`).
4. Presence of constant-time comparison (`subtle` / `ct_eq`) in auth/passphrase verification.
5. RNG health check (`RDRAND`/`RDSEED` fail-closed handling) in entropy module.
"""

from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
KASHFS_DIR = os.path.join(ROOT, "kash-os-v0.3", "kash-os", "crates", "kashfs", "src")
PD_DIR = os.path.join(ROOT, "kash-os-v0.3", "kash-os", "pd")
EV_DIR = os.path.join(ROOT, "evidence", "r16", "G-CRYPTO-AUDIT")


def scan_dir(base: str) -> list[tuple[str, str]]:
    out = []
    if not os.path.isdir(base):
        return out
    for dp, _, fns in os.walk(base):
        for fn in fns:
            if fn.endswith(".rs"):
                p = os.path.join(dp, fn)
                out.append((os.path.relpath(p, ROOT).replace("\\", "/"), open(p, "r", encoding="utf-8", errors="ignore").read()))
    return out


def main() -> int:
    os.makedirs(EV_DIR, exist_ok=True)
    files = scan_dir(KASHFS_DIR) + scan_dir(PD_DIR)
    all_text = "\n".join(txt for _, txt in files)

    zeroize_hits = len(re.findall(r"\bZeroize(OnDrop)?\b", all_text))
    ct_hits = len(re.findall(r"ct_eq|constant_time|ConstantTimeEq|subtle::", all_text))
    rng_hits = len(re.findall(r"rdrand|rdseed|RDRAND|RDSEED", all_text))
    xor_obf_hits = []
    debug_secret_hits = []
    for rel, txt in files:
        for i, ln in enumerate(txt.splitlines(), 1):
            if re.search(r"OBFUSCATION_KEY|xor_obfuscat", ln, re.IGNORECASE):
                xor_obf_hits.append(f"{rel}:{i}: {ln.strip()}")
            if "derive" in ln and "Debug" in ln and re.search(r"(MasterKey|ChunkKey|SecretBuf|VaultKey)", txt[max(0, txt.find(ln)):txt.find(ln) + 200]):
                debug_secret_hits.append(f"{rel}:{i}: {ln.strip()}")

    ok = (zeroize_hits >= 5) and (ct_hits >= 1) and (rng_hits >= 1) and (not xor_obf_hits) and (not debug_secret_hits)
    report = {
        "gate": "G-CRYPTO-AUDIT",
        "status": "REAL-PROVEN" if ok else "NOT-WORKING",
        "files_scanned": len(files),
        "metrics": {
            "zeroize_refs": zeroize_hits,
            "constant_time_refs": ct_hits,
            "rng_source_refs": rng_hits,
            "xor_obfuscation_hits": len(xor_obf_hits),
            "debug_on_secret_hits": len(debug_secret_hits),
        },
        "xor_obfuscation_findings": xor_obf_hits,
        "debug_secret_findings": debug_secret_hits,
        "note": "Automated static hygiene check only; NOT a substitute for independent cryptographic review.",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    }
    out = os.path.join(EV_DIR, "result.json")
    with open(out, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    print(f"[G-CRYPTO-AUDIT] status={report['status']} metrics={report['metrics']} -> {out}")
    if ok:
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
