#!/usr/bin/env python3
"""S3 Lock/Wipe/Unlock Delivery Gate:
- No `nb_send_svc(EP_KASHFS, ... OP_PANIC_LOCK ...)` in ui_pd (seL4_NBSend drops messages!).
- No blocking `tsc_sleep_secs(...)` inside kashfs_pd's IPC loop (must use deadline check).
- Bound notification (`sel4_tcb_bind_notification` + `sel4_signal`) wired for non-dropping lock/wipe.
- ui_pd waits for `UI_CMD_PANIC_LOCKED` confirmation before claiming keys wiped.
"""
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
UI = ROOT / "kash-os-v0.3" / "kash-os" / "pd" / "ui_pd" / "src" / "main.rs"
KFS = ROOT / "kash-os-v0.3" / "kash-os" / "pd" / "kashfs_pd" / "src" / "main.rs"
M4 = ROOT / "kash-os-v0.3" / "kash-os" / "pd" / "rootserver" / "src" / "m4_ipc.rs"

def main() -> int:
    ui = UI.read_text(encoding="utf-8", errors="ignore")
    kfs = KFS.read_text(encoding="utf-8", errors="ignore")
    m4 = M4.read_text(encoding="utf-8", errors="ignore")
    bad = []

    for i, l in enumerate(ui.splitlines(), 1):
        if "nb_send_svc(EP_KASHFS" in l and "OP_PANIC_LOCK" in l:
            bad.append(f"ui_pd/src/main.rs:{i}: drops OP_PANIC_LOCK via sel4_NBSend")
    for i, l in enumerate(kfs.splitlines(), 1):
        if "tsc_sleep_secs(" in l and not l.strip().startswith("fn "):
            bad.append(f"kashfs_pd/src/main.rs:{i}: blocking tsc_sleep_secs() in kashfs-pd")
    if "sel4_tcb_bind_notification" not in m4:
        bad.append("m4_ipc.rs: missing bound notification setup (sel4_tcb_bind_notification) for kashfs-pd")
    if "sel4_signal(" not in ui:
        bad.append("ui_pd/src/main.rs: missing sel4_signal() for non-dropping lock/wipe")
    if "NTFN_LOCK_BIT" not in kfs or "NTFN_WIPE_BIT" not in kfs:
        bad.append("kashfs_pd/src/main.rs: missing bound notification lock/wipe bit handling")
    if "UI_CMD_PANIC_LOCKED" not in ui:
        bad.append("ui_pd/src/main.rs: missing UI_CMD_PANIC_LOCKED confirmation handler")

    if bad:
        print(f"S3-LOCK-DELIVERY: FAIL ({len(bad)} finding(s)):")
        for b in bad:
            print(f"  - {b}")
        return 1
    print("S3-LOCK-DELIVERY: PASS (bound notification lock/wipe + deadline backoff + UI confirmation)")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
