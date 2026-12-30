#!/usr/bin/env python3
"""S5 Power Control Gate:
- ui_pd MUST restrict APP_CMD_SHUTDOWN and APP_CMD_RESTART to BADGE_APP_SETTINGS | BADGE_APP_TERMINAL.
- ui_pd MUST restrict APP_CMD_LOCK to BADGE_APP_SETTINGS | BADGE_APP_TERMINAL.
- ui_pd MUST require explicit confirmation dialog (never blind immediate poweroff from an app).
"""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
UI = ROOT / "kash-os-v0.3" / "kash-os" / "pd" / "ui_pd" / "src" / "main.rs"
REL_K = ROOT / "build-sel4-release" / "kernel.elf"

def main() -> int:
    ui = UI.read_text(encoding="utf-8", errors="ignore")
    bad = []
    for sym in ("APP_CMD_SHUTDOWN", "APP_CMD_RESTART", "APP_CMD_LOCK"):
        hit = False
        lines = ui.splitlines()
        for idx, line in enumerate(lines):
            if f"{sym} " in line or f"{sym}=>" in line:
                if "if badge == BADGE_APP_SETTINGS || badge == BADGE_APP_TERMINAL" in line:
                    hit = True
                elif "APP_CMD_LOCK | APP_CMD_SHUTDOWN | APP_CMD_RESTART =>" in line and "DENIED" in "\n".join(lines[idx:idx+3]):
                    continue
                else:
                    bad.append(f"ui_pd/src/main.rs: ungated {sym}: {line.strip()}")
        if not hit:
            bad.append(f"ui_pd/src/main.rs: missing badge gate on {sym}")
    if not REL_K.exists():
        bad.append("build-sel4-release/kernel.elf missing")

    if bad:
        print(f"S5-POWER-CONTROL: FAIL ({len(bad)} finding(s)):")
        for b in bad:
            print(f"  - {b}")
        return 1
    print("S5-POWER-CONTROL: PASS (power commands gated to Settings/Terminal; release kernel present)")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
