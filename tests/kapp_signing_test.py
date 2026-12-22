#!/usr/bin/env python3
"""
tests/kapp_signing_test.py — R13-3 Part 3 Signed `.kapp` v2 Verification & Positive Controls.

Verifies:
1. `cargo test -p kash-kapp -p kash-app-abi --offline` unit tests pass.
2. Signed `.kapp` bundles in `dist/apps/*.kapp` verify cleanly under release policy (`kapp-tool verify`).
3. Unsigned `.kapp` is REFUSED in strict mode, PERMITTED in `--dev-mode`.
4. Tampered-payload `.kapp` is ALWAYS REFUSED (even with `--dev-mode`) — positive control.
"""

import json
import os
import subprocess
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
KAPP_TOOL = os.path.join(ROOT, "tools", "kapp_tool", "target", "release", "kapp-tool.exe" if os.name == "nt" else "kapp-tool")
SEED = os.path.join(ROOT, "tools", "kapp_dev.seed")
EV_DIR = os.path.join(ROOT, "evidence", "apps")
os.makedirs(EV_DIR, exist_ok=True)


def main():
    # 0. Ensure kapp-tool host signer/verifier binary is built cleanly
    res_kt = subprocess.run(
        ["cargo", "build", "--release", "--offline"],
        cwd=os.path.join(ROOT, "tools", "kapp_tool"),
        capture_output=True,
        text=True,
    )
    assert res_kt.returncode == 0, f"kapp-tool build failed:\n{res_kt.stdout}\n{res_kt.stderr}"

    # 1. Host unit tests for kash-kapp & kash-app-abi
    res_u = subprocess.run(
        ["cargo", "test", "--manifest-path", os.path.join(ROOT, "kash-os-v0.3", "kash-os", "Cargo.toml"), "-p", "kash-kapp", "-p", "kash-app-abi", "--offline", "--quiet"],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    assert res_u.returncode == 0, f"cargo test failed:\n{res_u.stdout}\n{res_u.stderr}"

    # 2. Verify all 9 release `.kapp` bundles
    apps = [
        "terminal_app", "files_app", "settings_app", "browser_app",
        "notes_app", "calculator_app", "photos_app", "monitor_app", "about_app",
    ]
    for app in apps:
        p = os.path.join(ROOT, "dist", "apps", f"{app}.kapp")
        r = subprocess.run([KAPP_TOOL, "verify", p], capture_output=True, text=True)
        assert r.returncode == 0, f"{app}.kapp failed verification: {r.stdout} {r.stderr}"

    # 3. Positive control A: unsigned `.kapp` MUST fail strict, pass --dev-mode
    elf_calc = os.path.join(ROOT, "kash-os-v0.3", "kash-os", "pd", "target", "x86_64-unknown-none", "release", "calculator_app.stripped")
    unsigned_kapp = os.path.join(EV_DIR, "test_unsigned.kapp")
    tampered_kapp = os.path.join(EV_DIR, "test_tampered.kapp")

    subprocess.run(
        [KAPP_TOOL, "pack", SEED, "com.kashos.calculator", "0.3.0", "0x1000000", "4096", "100", "", "", elf_calc, unsigned_kapp, "--unsigned"],
        check=True, capture_output=True,
    )
    r_un_strict = subprocess.run([KAPP_TOOL, "verify", unsigned_kapp], capture_output=True, text=True)
    r_un_dev = subprocess.run([KAPP_TOOL, "verify", unsigned_kapp, "--dev-mode"], capture_output=True, text=True)
    assert r_un_strict.returncode != 0 and "UnsignedRefused" in (r_un_strict.stdout + r_un_strict.stderr), \
        f"Expected UnsignedRefused, got rc={r_un_strict.returncode}"
    assert r_un_dev.returncode == 0, f"Expected dev-mode accept unsigned, got rc={r_un_dev.returncode}"

    # 4. Positive control B: 1-byte tampered ELF inside signed `.kapp` MUST ALWAYS fail even in dev-mode!
    data = bytearray(open(os.path.join(ROOT, "dist", "apps", "calculator_app.kapp"), "rb").read())
    data[-1] ^= 0xFF
    with open(tampered_kapp, "wb") as f:
        f.write(data)
    r_tamp = subprocess.run([KAPP_TOOL, "verify", tampered_kapp, "--dev-mode"], capture_output=True, text=True)
    assert r_tamp.returncode != 0 and "HashMismatch" in (r_tamp.stdout + r_tamp.stderr), \
        f"Expected HashMismatch, got rc={r_tamp.returncode}"

    for tmp in (unsigned_kapp, tampered_kapp):
        if os.path.exists(tmp):
            os.remove(tmp)

    all_ok = (res_u.returncode == 0) and (r_un_strict.returncode != 0) and (r_un_dev.returncode == 0) and (r_tamp.returncode != 0)
    gate_status = "REAL-PROVEN" if all_ok else "NOT-WORKING"
    out = {
        "gate": "KAPP-SIGNING",
        "status": gate_status,
        "unit_tests_passed": res_u.returncode == 0,
        "signed_bundles_verified": len(apps),
        "unsigned_refused_strict": r_un_strict.returncode != 0,
        "unsigned_permitted_dev_mode": r_un_dev.returncode == 0,
        "tampered_refused_always": r_tamp.returncode != 0,
    }
    with open(os.path.join(EV_DIR, "signing_result.json"), "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2)
    print(f"[kapp_signing_test] PASS: {len(apps)}/9 bundles + 2 positive controls verified.")


if __name__ == "__main__":
    main()
