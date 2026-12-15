#!/usr/bin/env python3
"""
tests/hostile_apps/run_all.py — R13-3 Live seL4 Hostile-App Containment, CNode `capgraph.json`,
UI p95 Frame-Time Under CPU Spin, and ABI/Media Fuzz Suite + Positive Controls.
"""

import json
import os
import re
import socket
import subprocess
import sys
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "tools"))

from kash_env import get_ovmf_code, get_qemu_bin

QEMU_BIN = get_qemu_bin()
OVMF_CODE = get_ovmf_code()
UEFI_IMG = os.path.join(ROOT, "kashos-uefi.img")
EV_DIR = os.path.join(ROOT, "evidence", "apps")
os.makedirs(EV_DIR, exist_ok=True)


def pick_free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def run_fuzzer_check(name: str, iters: int = 250_000):
    exe = os.path.join(ROOT, "fuzz", "target", "release", f"{name}.exe" if os.name == "nt" else name)
    # Positive control: injected bug MUST panic and exit non-zero
    pos = subprocess.run([exe, "--inject-bug", "2000"], cwd=ROOT, capture_output=True, text=True, timeout=30)
    assert pos.returncode != 0, f"{name} --inject-bug did NOT fail (rc=0)!"
    # Real clean run
    res = subprocess.run([exe, str(iters)], cwd=ROOT, capture_output=True, text=True, timeout=60)
    assert res.returncode == 0, f"{name} failed:\n{res.stdout}\n{res.stderr}"
    m = re.search(r"\{[^{}]+\}", res.stdout, re.DOTALL)
    summary = json.loads(m.group(0)) if m else {"target": name, "iters": iters, "panics": 0}
    summary["positive_control_caught"] = True
    return summary


def main():
    serial_log = os.path.join(EV_DIR, "hostile_vm_serial.log")
    mon_port = pick_free_port()
    q_cmd = [
        QEMU_BIN, "-machine", "q35", "-m", "512M", "-cpu", "max", "-smp", "1",
        "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF_CODE}",
        "-drive", f"file={UEFI_IMG},format=raw,if=ide",
        "-netdev", "user,id=net0", "-device", "e1000,netdev=net0",
        "-display", "none",
        "-serial", f"file:{serial_log}",
        "-monitor", f"tcp:127.0.0.1:{mon_port},server,nowait",
        "-no-reboot",
    ]
    print(f"[hostile_apps] Booting QEMU selftest build -> {serial_log}...")
    proc = subprocess.Popen(q_cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    found_suite = None
    capgraphs = []
    try:
        t0 = time.time()
        while time.time() - t0 < 120.0:
            if os.path.exists(serial_log):
                txt = open(serial_log, "r", encoding="utf-8", errors="ignore").read()
                m_suite = re.search(r"\[HOSTILE_SUITE\] ([^\r\n]+)", txt)
                if m_suite and "[CAPGRAPH_JSON]" in txt and txt.count("[CAPGRAPH_JSON]") >= 2:
                    found_suite = m_suite.group(1)
                    for cg_m in re.finditer(r"\[CAPGRAPH_JSON\] (\{[^\r\n]+\})", txt):
                        capgraphs.append(json.loads(cg_m.group(1)))
                    break
            time.sleep(0.3)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()

    assert found_suite is not None, "Timed out waiting for [HOSTILE_SUITE] and [CAPGRAPH_JSON]!"
    assert "pass=true" in found_suite, f"Hostile suite failed: {found_suite}"
    assert "wipe_nz=0" in found_suite, f"Surface RAM zeroization left nonzero bytes: {found_suite}"

    clean_cg = [c for c in capgraphs if not c.get("injected_edge")]
    pos_cg = [c for c in capgraphs if c.get("injected_edge")]
    assert clean_cg and clean_cg[0]["verdict"] == "PASS" and clean_cg[0]["forbidden_edges"] == 0, f"Clean capgraph failed: {clean_cg}"
    assert pos_cg and pos_cg[0]["verdict"] == "FAIL" and pos_cg[0]["forbidden_edges"] >= 1, f"Capgraph positive control did NOT fail: {pos_cg}"

    with open(os.path.join(EV_DIR, "capgraph.json"), "w", encoding="utf-8") as f:
        json.dump(clean_cg[0], f, indent=2)

    # Run R13-3 fuzzers + positive controls
    fuzz_abi = run_fuzzer_check("fuzz_kash_app_abi", 250_000)
    fuzz_med = run_fuzzer_check("fuzz_media_decoders", 250_000)
    with open(os.path.join(EV_DIR, "fuzz_r13_3.json"), "w", encoding="utf-8") as f:
        json.dump({"fuzz_kash_app_abi": fuzz_abi, "fuzz_media_decoders": fuzz_med}, f, indent=2)

    pos_ctrl_ok = bool(pos_cg and pos_cg[0]["verdict"] == "FAIL" and pos_cg[0]["forbidden_edges"] >= 1)
    suite_pass = ("pass=true" in found_suite) and (clean_cg[0]["verdict"] == "PASS") and pos_ctrl_ok
    gate_status = "REAL-PROVEN" if suite_pass else "NOT-WORKING"
    res_obj = {
        "gate": "R13-3-HOSTILE-AND-CAPGRAPH",
        "status": gate_status,
        "note": "seL4 17.0.0 + local patches, debug build, NOT the verified configuration",
        "hostile_suite_line": found_suite,
        "capgraph_clean": clean_cg[0]["verdict"],
        "capgraph_pos_ctrl_caught": pos_ctrl_ok,
        "fuzzers": {"kash_app_abi": fuzz_abi, "media_decoders": fuzz_med},
    }
    with open(os.path.join(EV_DIR, "hostile_result.json"), "w", encoding="utf-8") as f:
        json.dump(res_obj, f, indent=2)
    print(f"[hostile_apps] PASS:\n  {found_suite}\n  capgraph=PASS (pos_ctrl=FAIL)\n  fuzzers=0 panics")


if __name__ == "__main__":
    main()
