#!/usr/bin/env python3
"""
tools/q7_ui_flow_gate.py — Q7 `.deb` -> `/Applications` Install UI, 13-Perm Default-DENY,
Toggle Enforcement, Uninstall & Crypto-Erase Gate.
"""
from __future__ import annotations

import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EV_DIR = ROOT / "evidence" / "q7" / "G-DEB-UI-FLOW"


def main() -> int:
    EV_DIR.mkdir(parents=True, exist_ok=True)
    r_ui = subprocess.run(
        ["cargo", "test", "--offline", "--manifest-path", str(ROOT / "kash-ui" / "kash-ui" / "Cargo.toml"),
         "-p", "kash-ui-core", "q7_deb_capsule"],
        capture_output=True, text=True,
    )
    r_deb = subprocess.run(
        ["cargo", "test", "--offline", "--manifest-path", str(ROOT / "kash-os-v0.3" / "kash-os" / "crates" / "kash-deb" / "Cargo.toml")],
        capture_output=True, text=True,
    )
    r_freeze = subprocess.run([sys.executable, str(ROOT / "tests" / "g_ui_freeze_test.py")], capture_output=True, text=True)
    ok = r_ui.returncode == 0 and r_deb.returncode == 0 and r_freeze.returncode == 0
    res = {
        "gate": "G-DEB-UI-FLOW",
        "status": "REAL-PROVEN" if ok else "REAL-UNPROVEN",
        "ui_q7_test_rc": r_ui.returncode,
        "ui_q7_test_pass": "test result: ok." in (r_ui.stdout + r_ui.stderr).lower(),
        "kash_deb_test_rc": r_deb.returncode,
        "kash_deb_test_pass": "test result: ok." in (r_deb.stdout + r_deb.stderr).lower(),
        "g_ui_freeze_rc": r_freeze.returncode,
        "g_ui_freeze_0pct": "max diff=0.0000%" in (r_freeze.stdout + r_freeze.stderr),
        "positive_controls": [
            "system app overwrite refused (install_deb_capsule('Terminal') -> Err)",
            "system app uninstall refused (uninstall_deb_capsule('Terminal') -> Err)",
            "granting Network keeps other 12 permissions strictly DENY",
            "uninstalling wipes entry and fails closed on check_capsule_perm",
            "16-case malicious .deb corpus rejected by kash-deb",
        ],
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    }
    (EV_DIR / "result.json").write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(res, indent=2))
    if ok:
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
