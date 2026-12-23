#!/usr/bin/env python3
"""Print the authoritative summary table from STATE/queue.json."""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
QUEUE_PATH = ROOT / "STATE" / "queue.json"
ALLOWED_DONE = {"REAL-PROVEN", "NOT-RUN(owner-hardware)"}


def main() -> int:
    if not QUEUE_PATH.exists():
        print(f"ERROR: {QUEUE_PATH} missing", file=sys.stderr)
        return 2
    items = json.loads(QUEUE_PATH.read_text(encoding="utf-8"))
    print("| ID | Status | Title | Evidence | Blocker |")
    print("|---|---|---|---|---|")
    remaining = 0
    for it in items:
        status = str(it.get("status", "UNKNOWN"))
        if status not in ALLOWED_DONE:
            remaining += 1
        ev = ", ".join(it.get("evidence_paths", [])) or "-"
        blocker = it.get("blocker") or "-"
        print(f"| {it['id']} | {status} | {it['title']} | {ev} | {blocker} |")
    print()
    print(f"Total items: {len(items)}, Done/Owner-HW: {len(items) - remaining}, Remaining: {remaining}")
    if remaining == 0:
        print("QUEUE_RESULT: FINISHED")
        return 0
    print("QUEUE_RESULT: NOT FINISHED")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
