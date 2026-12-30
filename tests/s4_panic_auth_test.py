#!/usr/bin/env python3
"""S4 Panic Authorisation Gate:
- refmon-pd MUST refuse OP_PANIC_LOCK from any actor != ACTOR_TRUSTED_UI.
- kashfs-pd MUST verify caller == CELL_ID_UI / BADGE_UI_TO_KASHFS on OP_PANIC_LOCK.
- apps_pd/src/bin/terminal.rs MUST NOT invoke OP_PANIC_LOCK directly (must request UI screen lock).
"""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REFMON = ROOT / "kash-os-v0.3" / "kash-os" / "pd" / "refmon_pd" / "src" / "main.rs"
KFS = ROOT / "kash-os-v0.3" / "kash-os" / "pd" / "kashfs_pd" / "src" / "main.rs"
TERM = ROOT / "kash-os-v0.3" / "kash-os" / "pd" / "apps_pd" / "src" / "bin" / "terminal.rs"

def main() -> int:
    rf = REFMON.read_text(encoding="utf-8", errors="ignore")
    kfs = KFS.read_text(encoding="utf-8", errors="ignore")
    tm = TERM.read_text(encoding="utf-8", errors="ignore")
    bad = []

    if "OP_PANIC_LOCK =>" not in rf or "actor != ACTOR_TRUSTED_UI" not in rf.split("OP_PANIC_LOCK =>")[1][:400]:
        bad.append("refmon_pd/src/main.rs: OP_PANIC_LOCK is not restricted to ACTOR_TRUSTED_UI")
    if "OP_PANIC_LOCK =>" in kfs:
        arm = kfs.split("OP_PANIC_LOCK =>")[1][:400]
        if "CELL_ID_UI" not in arm and "BADGE_UI_TO_KASHFS" not in arm:
            bad.append("kashfs_pd/src/main.rs: OP_PANIC_LOCK arm does not re-check caller == CELL_ID_UI")
    if "OP_PANIC_LOCK" in tm:
        bad.append("apps_pd/src/bin/terminal.rs: invokes OP_PANIC_LOCK directly instead of UI screen lock")

    if bad:
        print(f"S4-PANIC-AUTH: FAIL ({len(bad)} finding(s)):")
        for b in bad:
            print(f"  - {b}")
        return 1
    print("S4-PANIC-AUTH: PASS (refmon + kashfs double-check ACTOR_TRUSTED_UI; Terminal requests screen lock only)")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
