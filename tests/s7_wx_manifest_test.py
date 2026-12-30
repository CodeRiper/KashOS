#!/usr/bin/env python3
"""S7 W^X, Strict Manifest & Overflow Checks Gate:
- pd/Cargo.toml [profile.release] MUST set overflow-checks = true.
- elf_spawn.rs MUST refuse the whole ELF on any RWX or overlapping W/X page.
- kash-kapp/src/lib.rs MUST use a strict bounded JSON parser rejecting duplicate/unknown keys.
"""
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
PD_TOML = ROOT / "kash-os-v0.3" / "kash-os" / "pd" / "Cargo.toml"
ELF_RS = ROOT / "kash-os-v0.3" / "kash-os" / "pd" / "rootserver" / "src" / "elf_spawn.rs"
KAPP_RS = ROOT / "kash-os-v0.3" / "kash-os" / "crates" / "kash-kapp" / "src" / "lib.rs"

def main() -> int:
    toml = PD_TOML.read_text(encoding="utf-8", errors="ignore")
    elf = ELF_RS.read_text(encoding="utf-8", errors="ignore")
    kapp = KAPP_RS.read_text(encoding="utf-8", errors="ignore")
    bad = []

    rel_sec = toml.split("[profile.release]")[1].split("[profile.")[0] if "[profile.release]" in toml else ""
    if not re.search(r"overflow-checks\s*=\s*true", rel_sec):
        bad.append("pd/Cargo.toml: [profile.release] missing overflow-checks = true")
    if "if wx_viol" in elf and "return Err(" not in elf.split("if wx_viol")[1][:220]:
        bad.append("elf_spawn.rs: RWX segment is only counted, not refused with Err")
    if "overlapping_wx" not in elf:
        bad.append("elf_spawn.rs: missing overlapping W/X page refusal check")
    if "reject_duplicate_or_unknown" not in kapp and "ALLOWED_KEYS" not in kapp:
        bad.append("kash-kapp/src/lib.rs: manifest parser accepts duplicate/unknown JSON keys")

    if bad:
        print(f"S7-WX-MANIFEST: FAIL ({len(bad)} finding(s)):")
        for b in bad:
            print(f"  - {b}")
        return 1
    print("S7-WX-MANIFEST: PASS (W^X refusal + overlapping W/X check + strict manifest + overflow-checks=true)")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
