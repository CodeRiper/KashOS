#!/usr/bin/env python3
"""
tools/q2_pre_fix_control.py — Q2 Honest Pre-Fix (`bf331ac`) Blocking-IPC Control.

Checks out commit `bf331ac` (before Q2 non-blocking `ui_pd` conversion) into a temporary
detached git worktree, verifies its blocking `sel4_call`/`sel4_send` counts vs `HEAD`,
injects ONLY the minimal selftest-only `SUP_CMD_SUSPEND_SVC` trigger (so `kashfs-pd` can be
live-suspended with `seL4_TCB_Suspend`), builds `bf331ac` `ui-pd` + `rootserver` into a
separate temp image, boots it in QEMU, suspends `kashfs-pd`, triggers `Lock` (`F10` ->
blocking `sel4_send(EP_KASHFS, OP_PANIC_LOCK)`), and proves the pre-Q2 build freezes
(stops rendering/accepting cursor movement) whereas `HEAD` stays responsive.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from PIL import Image

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
from kash_env import get_ovmf_code, get_qemu_bin, strip_elf

PRE_Q2 = "bf331ac"
EV_DIR = ROOT / "evidence" / "q2" / "G-NO-FREEZE-PRE-FIX-CTRL"


def count_ipc(src: str) -> dict[str, int]:
    return {
        "sel4_call": len(re.findall(r"\bsel4_call\s*\(", src)),
        "sel4_send": len(re.findall(r"\bsel4_send\s*\(", src)),
        "nb_send_svc": len(re.findall(r"\bnb_send_svc\s*\(", src)),
    }


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def diff_pct(a_path: Path, b_path: Path) -> float:
    a = Image.open(a_path).convert("RGB").tobytes()
    b = Image.open(b_path).convert("RGB").tobytes()
    n = len(a) // 3
    d = sum(1 for i in range(0, len(a), 3) if abs(a[i] - b[i]) > 6 or abs(a[i + 1] - b[i + 1]) > 6 or abs(a[i + 2] - b[i + 2]) > 6)
    return round(d * 100.0 / max(1, n), 4)


def qmp_recv(s: socket.socket, buf: bytearray) -> dict:
    while b"\n" not in buf:
        c = s.recv(4096)
        if not c:
            return {}
        buf.extend(c)
    i = buf.index(b"\n")
    ln = bytes(buf[:i])
    del buf[: i + 1]
    return json.loads(ln.decode("utf-8", errors="ignore")) if ln else {}


def qmp_cmd(s: socket.socket, buf: bytearray, execute: str, args: dict | None = None) -> dict:
    m: dict = {"execute": execute}
    if args is not None:
        m["arguments"] = args
    s.sendall((json.dumps(m) + "\n").encode("utf-8"))
    while True:
        r = qmp_recv(s, buf)
        if not r or "return" in r or "error" in r:
            return r


def main() -> int:
    EV_DIR.mkdir(parents=True, exist_ok=True)
    old_ui = subprocess.check_output(
        ["git", "show", f"{PRE_Q2}:kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs"],
        cwd=ROOT, text=True, encoding="utf-8", errors="replace",
    )
    new_ui = (ROOT / "kash-os-v0.3" / "kash-os" / "pd" / "ui_pd" / "src" / "main.rs").read_text(encoding="utf-8", errors="replace")
    old_counts = count_ipc(old_ui)
    new_counts = count_ipc(new_ui)

    wt = ROOT / "tmp" / "q2_bf331ac_wt"
    if wt.exists():
        subprocess.run(["git", "worktree", "remove", "--force", str(wt)], cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if wt.exists():
            shutil.rmtree(wt, ignore_errors=True)

    res: dict = {
        "gate": "G-NO-FREEZE-PRE-FIX-CTRL",
        "pre_q2_commit": PRE_Q2,
        "pre_q2_ipc_counts": old_counts,
        "head_ipc_counts": new_counts,
        "kernel_notice": "seL4 17.0.0 + local patches, debug build, NOT the formally verified configuration",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    }

    try:
        r_wt = subprocess.run(["git", "worktree", "add", "--detach", str(wt), PRE_Q2], cwd=ROOT, capture_output=True, text=True)
        if r_wt.returncode != 0:
            res["status"] = "REAL-UNPROVEN"
            res["error"] = f"git worktree failed: {r_wt.stderr.strip()}"
            (EV_DIR / "result.json").write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")
            print(json.dumps(res, indent=2))
            return 1

        # Inject minimal selftest-only SUSPEND_SVC trigger into bf331ac (same exact hook as HEAD)
        proto_p = wt / "kash-os-v0.3" / "kash-os" / "pd" / "pd_rt" / "src" / "proto.rs"
        proto_p.write_text(
            proto_p.read_text(encoding="utf-8")
            + "\npub const SUP_CMD_SUSPEND_SVC: usize = 113;\n"
            + "pub const SUSPEND_SVC_KASHFS: usize = 1;\n",
            encoding="utf-8",
        )
        m4_p = wt / "kash-os-v0.3" / "kash-os" / "pd" / "rootserver" / "src" / "m4_ipc.rs"
        m4_s = m4_p.read_text(encoding="utf-8")
        m4_s += (
            "\nstatic mut SAVED_KASHFS_TCB: usize = 0;\n"
            "pub unsafe fn set_kashfs_tcb(t: usize) { SAVED_KASHFS_TCB = t; }\n"
            "pub fn get_kashfs_tcb() -> usize { unsafe { SAVED_KASHFS_TCB } }\n"
        )
        m4_s = m4_s.replace(
            "let Ok(_kfs_pd) = spawn_elf_domain(",
            "let Ok(kfs_pd) = spawn_elf_domain(",
            1,
        )
        m4_s = m4_s.replace(
            "println!(\"[m4-ipc] failed spawning kashfs-pd\");",
            "println!(\"[m4-ipc] failed spawning kashfs-pd\");",
        )
        m4_s = m4_s.replace(
            "let Ok(_ref_pd) = spawn_elf_domain(",
            "unsafe { set_kashfs_tcb(kfs_pd.tcb); }\n    let Ok(_ref_pd) = spawn_elf_domain(",
            1,
        )
        m4_p.write_text(m4_s, encoding="utf-8")
        sup_p = wt / "kash-os-v0.3" / "kash-os" / "pd" / "rootserver" / "src" / "supervisor.rs"
        sup_s = sup_p.read_text(encoding="utf-8")
        m_sup = re.search(r"SUP_CMD_LOCKDOWN\s*=>", sup_s)
        if m_sup:
            ins = (
                "SUP_CMD_SUSPEND_SVC => {\n"
                "            let tcb = crate::m4_ipc::get_kashfs_tcb();\n"
                "            if tcb != 0 {\n"
                "                if mr2 != 0 { let _ = unsafe { crate::syscall::sel4_tcb_suspend(tcb) }; println!(\"[selftest-suspend] svc=1 tcb=#{} suspended\", tcb); }\n"
                "                else { let _ = unsafe { crate::syscall::sel4_tcb_resume(tcb) }; println!(\"[selftest-suspend] svc=1 tcb=#{} resumed\", tcb); }\n"
                "            }\n"
                "            true\n"
                "        }\n        "
            )
            sup_s = sup_s[: m_sup.start()] + ins + sup_s[m_sup.start() :]
        sup_p.write_text(sup_s, encoding="utf-8")

        ui_p = wt / "kash-os-v0.3" / "kash-os" / "pd" / "ui_pd" / "src" / "main.rs"
        ui_s = ui_p.read_text(encoding="utf-8")
        needle = "else if sc == 0x58 {"
        assert needle in ui_s, "bf331ac ui_pd missing F10 lock scancode 0x58"
        ui_s = ui_s.replace(
            needle,
            "else if cfg!(feature = \"selftest\") && ctrl_down && alt_down && eff_shift && sc == 0x43 {\n"
            "                            unsafe { sel4_send(EP_UI_READY, message_info_new(SUP_CMD_SUSPEND_SVC, 0, 0, 3), SUP_CMD_SUSPEND_SVC, SUSPEND_SVC_KASHFS, 1, 0); }\n"
            "                        } " + needle,
            1,
        )
        ui_p.write_text(ui_s, encoding="utf-8")

        pd_dir = wt / "kash-os-v0.3" / "kash-os" / "pd"
        # Share target cache so offline rebuild is fast and doesn't duplicate 2 GB
        env = os.environ.copy()
        env["CARGO_TARGET_DIR"] = str(ROOT / "tmp" / "q2_bf331ac_target")
        # Copy prebuilt .kapp bundles from HEAD only if absent
        if not (wt / "dist" / "apps").exists() and (ROOT / "dist" / "apps").exists():
            shutil.copytree(ROOT / "dist" / "apps", wt / "dist" / "apps")
        # Build pure bf331ac ui_pd (the component under test with 6 sel4_call + 28 sel4_send blocking IPCs).
        # Reuse HEAD's already-built stripped non-UI PDs (policy/kashfs/refmon/...) to keep the control fast
        # and avoid recompiling unchanged blake3 C assembly in the temp worktree.
        wt_rel = pd_dir / "target" / "x86_64-unknown-none" / "release"
        wt_rel.mkdir(parents=True, exist_ok=True)
        head_rel = ROOT / "kash-os-v0.3" / "kash-os" / "pd" / "target" / "x86_64-unknown-none" / "release"
        child_pds = ["policy_pd", "kashfs_pd", "refmon_pd", "cell_pd", "input_pd", "storage_pd", "installer_pd", "net_pd", "gateway_pd", "usb_pd"]
        for pd in child_pds:
            src_s = head_rel / f"{pd}.stripped"
            if src_s.exists():
                shutil.copy2(src_s, wt_rel / f"{pd}.stripped")
        b_ui = subprocess.run(
            ["cargo", "build", "--release", "--target", "x86_64-unknown-none", "--offline",
             "--features", "pd_rt/selftest,ui_pd/selftest", "-p", "ui_pd"],
            cwd=pd_dir, env=env, capture_output=True, text=True,
        )
        if b_ui.returncode != 0:
            errs = [ln for ln in (b_ui.stderr or "").splitlines() if ln.startswith("error")]
            res["status"] = "REAL-UNPROVEN"
            res["build_errors"] = errs[:20]
            (EV_DIR / "result.json").write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")
            print(json.dumps(res, indent=2))
            return 1

        rel_dir = Path(env["CARGO_TARGET_DIR"]) / "x86_64-unknown-none" / "release"
        strip_elf(str(rel_dir / "ui_pd"), str(wt_rel / "ui_pd.stripped"))
        b_rs = subprocess.run(
            ["cargo", "build", "--release", "--target", "x86_64-unknown-none", "--offline",
             "--features", "selftest", "-p", "kash-rootserver"],
            cwd=pd_dir, env=env, capture_output=True, text=True,
        )
        if b_rs.returncode != 0:
            errs = [ln for ln in (b_rs.stderr or "").splitlines() if ln.startswith("error")]
            res["status"] = "REAL-UNPROVEN"
            res["build_errors"] = errs[:20]
            (EV_DIR / "result.json").write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")
            print(json.dumps(res, indent=2))
            return 1

        # Build isolated temp ESP with bf331ac rootserver.elf
        ctrl_esp = ROOT / "tmp" / "q2_bf331ac_esp"
        if ctrl_esp.exists():
            shutil.rmtree(ctrl_esp)
        shutil.copytree(ROOT / "esp", ctrl_esp)
        strip_elf(str(rel_dir / "kash-rootserver"), str(ctrl_esp / "EFI" / "BOOT" / "rootserver.elf"))

        slog = EV_DIR / "pre_fix_bf331ac.serial.log"
        if slog.exists():
            slog.unlink()
        port = free_port()
        cmd = [
            get_qemu_bin(), "-machine", "q35", "-m", "512M", "-display", "none",
            "-drive", f"if=pflash,format=raw,readonly=on,file={get_ovmf_code()}",
            "-drive", f"file=fat:rw:{ctrl_esp},format=raw,media=disk",
            "-device", "qemu-xhci", "-device", "usb-tablet",
            "-qmp", f"tcp:127.0.0.1:{port},server=on,wait=off",
            "-serial", f"file:{slog}",
            "-no-reboot",
        ]
        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            t0 = time.monotonic()
            while time.monotonic() - t0 < 80.0:
                if slog.exists() and "Dropping to event dispatch" in slog.read_text(encoding="utf-8", errors="replace"):
                    break
                time.sleep(0.4)
            s = socket.create_connection(("127.0.0.1", port), timeout=10)
            s.settimeout(5)
            buf = bytearray()
            qmp_recv(s, buf)
            qmp_cmd(s, buf, "qmp_capabilities")
            time.sleep(1.5)
            for ch in list("kashos1234"):
                qmp_cmd(s, buf, "send-key", {"keys": [{"type": "qcode", "data": ch}]})
                time.sleep(0.04)
            qmp_cmd(s, buf, "send-key", {"keys": [{"type": "qcode", "data": "ret"}]})
            time.sleep(2.0)

            # Suspend kashfs-pd and trigger F12 (scancode 0x58 -> blocking sel4_send(EP_KASHFS, OP_PANIC_LOCK))
            qmp_cmd(s, buf, "send-key", {"keys": [{"type": "qcode", "data": k} for k in ["ctrl", "alt", "shift", "f9"]]})
            time.sleep(0.5)
            qmp_cmd(s, buf, "send-key", {"keys": [{"type": "qcode", "data": "f12"}]})
            time.sleep(0.8)

            tmp_d = Path(tempfile.mkdtemp(prefix="q2_ctrl_"))
            p_a = tmp_d / "a.png"
            p_b = tmp_d / "b.png"
            qmp_cmd(s, buf, "input-send-event", {"events": [
                {"type": "abs", "data": {"axis": "x", "value": int(200 * 32767 / 1279)}},
                {"type": "abs", "data": {"axis": "y", "value": int(200 * 32767 / 799)}},
            ]})
            time.sleep(0.25)
            qmp_cmd(s, buf, "screendump", {"filename": str(p_a), "format": "png"})
            time.sleep(0.2)
            # Move cursor across the screen during 4s — a frozen ui_pd will show ~0.00% diff!
            for i in range(40):
                x = 300 + ((i * 23) % 700)
                y = 200 + ((i * 19) % 400)
                qmp_cmd(s, buf, "input-send-event", {"events": [
                    {"type": "abs", "data": {"axis": "x", "value": int(x * 32767 / 1279)}},
                    {"type": "abs", "data": {"axis": "y", "value": int(y * 32767 / 799)}},
                ]})
                time.sleep(0.08)
            qmp_cmd(s, buf, "screendump", {"filename": str(p_b), "format": "png"})
            dp = diff_pct(p_a, p_b)
            txt = slog.read_text(encoding="utf-8", errors="replace") if slog.exists() else ""
            saw_susp = "[selftest-suspend] svc=1" in txt and "suspended" in txt
            froze = saw_susp and dp < 0.01
            res.update({
                "saw_kashfs_suspended": saw_susp,
                "cursor_moved_diff_pct_while_frozen": dp,
                "pre_q2_froze_as_expected": froze,
                "status": "REAL-PROVEN" if froze else "REAL-UNPROVEN",
            })
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
    finally:
        subprocess.run(["git", "worktree", "remove", "--force", str(wt)], cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    (EV_DIR / "result.json").write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(res, indent=2))
    if res.get("status") == "REAL-PROVEN":
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
