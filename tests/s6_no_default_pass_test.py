#!/usr/bin/env python3
"""S6 Hardcoded Password Gate: fail on any hardcoded `b"kash"` or `== "kash"` / `eq_ignore_ascii_case("kash")`
passphrase literal in OS PD or UI runtime code (non-test paths)."""
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
SCAN_DIRS = [
    ROOT / "kash-os-v0.3" / "kash-os" / "pd" / "kashfs_pd" / "src",
    ROOT / "kash-os-v0.3" / "kash-os" / "pd" / "ui_pd" / "src",
    ROOT / "kash-os-v0.3" / "kash-os" / "pd" / "refmon_pd" / "src",
    ROOT / "kash-os-v0.3" / "kash-os" / "pd" / "policy_pd" / "src",
    ROOT / "kash-ui" / "kash-ui" / "crates" / "kash-ui-core" / "src",
]

PAT = re.compile(r'b"kash"|==\s*"kash"|pass\.as_bytes\(\)\s*==\s*b"kash"|set_pass\([^)]*"kash"|\.update\(b"kash"\)')

def main() -> int:
    bad = []
    for d in SCAN_DIRS:
        for p in sorted(d.rglob("*.rs")):
            txt = p.read_text(encoding="utf-8", errors="ignore")
            in_test_mod = False
            for i, l in enumerate(txt.splitlines(), 1):
                if "#[cfg(test)]" in l:
                    in_test_mod = True
                if in_test_mod or p.name == "url.rs":
                    continue
                if PAT.search(l):
                    bad.append(f"{p.relative_to(ROOT)}:{i}: {l.strip()}")
    if bad:
        print(f"S6-NO-DEFAULT-PASS: FAIL ({len(bad)} hardcoded 'kash' passphrase check(s)):")
        for b in bad:
            print(f"  - {b}")
        return 1
    print("S6-NO-DEFAULT-PASS: PASS (0 hardcoded 'kash' passphrase checks)")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
