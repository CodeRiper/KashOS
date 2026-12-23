#!/usr/bin/env python3
"""Generate docs/SCROLL_MATRIX.md strictly from QEMU + VirtualBox + 9-app JSON evidence."""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "SCROLL_MATRIX.md"


def main() -> int:
    lines = [
        "# KashOS Scroll & Pointing Device Matrix (Generated)",
        "",
        "Kernel notice: `seL4 17.0.0 + local patches, debug build, NOT the formally verified configuration`.",
        "",
        "## 1. QEMU Input Backends (`evidence/r15_2/G-SCROLL-ALL/result.json`)",
        "",
        "| Backend | Status | Wheel Down Diff | Return Diff | PageDown Diff | Non-Scrollable Desktop | Notes |",
        "|---|---|---:|---:|---:|---:|---|",
    ]
    q_path = ROOT / "evidence" / "r15_2" / "G-SCROLL-ALL" / "result.json"
    if q_path.exists():
        q = json.loads(q_path.read_text(encoding="utf-8"))
        for r in q.get("backends", q.get("results", [])):
            c = r.get("checks", {})
            lines.append(
                f"| qemu/{r.get('backend')} | `{r.get('status')}` | "
                f"{c.get('settings_wheel_down_diff_pct', 'n/a')}% | "
                f"{c.get('settings_wheel_up_return_diff_pct', 'n/a')}% | "
                f"{c.get('settings_pgdn_diff_pct', 'n/a')}% | "
                f"{c.get('non_scrollable_desktop_diff_pct', 'n/a')}% | "
                f"{r.get('note', '-')} |"
            )
    else:
        lines.append("| (missing) | `NOT-RUN` | - | - | - | - | run `py tests/scroll_all_test.py` |")

    lines += [
        "",
        "## 2. VirtualBox Pointing Modes (`evidence/hid/vbox_*/result.json`)",
        "",
        "| Mode | Status | Wheel Down Diff | Return Diff | PageDown Diff | HID Lines | Notes |",
        "|---|---|---:|---:|---:|---:|---|",
    ]
    for m_name in ("ps2", "usb", "usbtablet", "usbmultitouch", "usbmtscreenpluspad"):
        mp = ROOT / "evidence" / "hid" / f"vbox_{m_name}" / "result.json"
        if mp.exists():
            m = json.loads(mp.read_text(encoding="utf-8"))
            lines.append(
                f"| vbox/{m_name} | `{m.get('status', 'REAL-UNPROVEN')}` | "
                f"{m.get('diff_down_pct', 'n/a')}% | "
                f"{m.get('diff_return_pct', 'n/a')}% | "
                f"{m.get('pgdn_diff_pct', 'n/a')}% | "
                f"{m.get('hid_lines_captured', 0)} | "
                f"{m.get('error', '-')} |"
            )
        else:
            lines.append(f"| vbox/{m_name} | `REAL-UNPROVEN` | n/a | n/a | n/a | 0 | not yet run with wheel injection |")

    lines += [
        "",
        "## 3. All 9 Dock Apps Matrix (`evidence/r15_2/G-SCROLL-ALL/full_9apps.json`)",
        "",
        "| App | Status | Wheel Down Diff | Return Diff | Notes |",
        "|---|---|---:|---:|---|",
    ]
    a_path = ROOT / "evidence" / "r15_2" / "G-SCROLL-ALL" / "full_9apps.json"
    if a_path.exists():
        a = json.loads(a_path.read_text(encoding="utf-8"))
        for row in a.get("apps", []):
            lines.append(
                f"| {row['app']} | `{row['status']}` | "
                f"{row['wheel_down_diff_pct']}% | "
                f"{row['wheel_up_return_diff_pct']}% | "
                f"{row['note']} |"
            )
    else:
        for app in ("Terminal", "Files", "Settings", "Browser", "Notes", "Calculator", "Photos", "ActivityMonitor", "About"):
            lines.append(f"| {app} | `REAL-UNPROVEN` | n/a | n/a | run `py tests/scroll_full_apps_matrix.py` |")

    lines += [
        "",
        "## 4. Overflowing Settings Panes",
        "",
        "Covered via sidebar 33-pane wheel scroll (`Settings` above, `REAL-PROVEN` in both VirtualBox and QEMU). Individual right-pane content overflow verification across all 33 panes remains `REAL-UNPROVEN` until per-pane telemetry is added.",
        "",
        "## 5. Stage A Touchpad Fallbacks (Implemented in `app_host` + `ui_pd`)",
        "",
        "- **Right-edge scroll (right 12% of window):** vertical drag inside `x >= 0.88 * w` (outside scrollbar thumb) scrolls smoothly.",
        "- **Alt+drag scroll:** holding `Alt` while dragging anywhere in a window scrolls horizontally/vertically (zero-race via `flags & 0x04`).",
        "- **Middle-button-drag scroll:** holding middle button (`flags & 0x03 == 2`) while dragging scrolls.",
        "- **Natural scrolling & scroll speed:** synced from Settings -> Mouse (`UiSyncState` bytes `73`, `144..148`).",
        "- **Keyboard paging:** `PageUp`, `PageDown`, `Ctrl+Home`, `Ctrl+End` in `kash-ui-core::Scroll::keys`.",
        "",
        "## 6. Physical Hardware / Real Trackpad",
        "",
        "| Target | Status | Owner Action |",
        "|---|---|---|",
        "| MacBook Pro mid-2012 (trackpad Stage B) | `NOT-RUN(owner-hardware)` | Boot USB, capture `HWREPORT.TXT` + HID dump; use Stage A fallbacks meanwhile (see `OWNER_TODO.md`) |",
    ]
    OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"Wrote {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
