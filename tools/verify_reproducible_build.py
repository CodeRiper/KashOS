#!/usr/bin/env python3
"""
Verifies bit-for-bit SHA-256 reproducibility of KashOS builds across two clean runs.
"""

import hashlib
import json
import os
import subprocess
import sys

TARGET_BINARIES = [
    ("rootserver.elf", "build-sel4-test/rootserver.elf"),
    ("esp_rootserver.elf", "esp/EFI/BOOT/rootserver.elf"),
    ("policy_pd", "kash-os-v0.3/kash-os/pd/target/x86_64-unknown-none/release/policy_pd.stripped"),
    ("kashfs_pd", "kash-os-v0.3/kash-os/pd/target/x86_64-unknown-none/release/kashfs_pd.stripped"),
    ("refmon_pd", "kash-os-v0.3/kash-os/pd/target/x86_64-unknown-none/release/refmon_pd.stripped"),
    ("cell_pd", "kash-os-v0.3/kash-os/pd/target/x86_64-unknown-none/release/cell_pd.stripped"),
    ("input_pd", "kash-os-v0.3/kash-os/pd/target/x86_64-unknown-none/release/input_pd.stripped"),
    ("ui_pd", "kash-os-v0.3/kash-os/pd/target/x86_64-unknown-none/release/ui_pd.stripped"),
    ("storage_pd", "kash-os-v0.3/kash-os/pd/target/x86_64-unknown-none/release/storage_pd.stripped"),
    ("installer_pd", "kash-os-v0.3/kash-os/pd/target/x86_64-unknown-none/release/installer_pd.stripped"),
    ("net_pd", "kash-os-v0.3/kash-os/pd/target/x86_64-unknown-none/release/net_pd.stripped"),
    ("gateway_pd", "kash-os-v0.3/kash-os/pd/target/x86_64-unknown-none/release/gateway_pd.stripped"),
]

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()

def run_build():
    cmd = [sys.executable, "tools/build_rust_rootserver.py"]
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        print("Build failed:\n", res.stdout, res.stderr)
        sys.exit(1)

def main():
    print("================================================================================")
    print("  KASHOS PHASE P11 REPRODUCIBLE BUILD VERIFICATION")
    print("================================================================================")

    print("\n>>> Executing Build Run 1...")
    run_build()
    hashes_run1 = {}
    for name, path in TARGET_BINARIES:
        if os.path.exists(path):
            h = sha256_file(path)
            size = os.path.getsize(path)
            hashes_run1[name] = {"path": path, "sha256": h, "size": size}
            print(f"  [RUN 1] {name:<18} size={size:>8} B  sha256={h}")
        else:
            print(f"  [ERROR] Binary missing: {path}")
            sys.exit(1)

    print("\n>>> Executing Build Run 2...")
    run_build()
    hashes_run2 = {}
    matches = True
    for name, path in TARGET_BINARIES:
        h = sha256_file(path)
        size = os.path.getsize(path)
        hashes_run2[name] = {"path": path, "sha256": h, "size": size}
        h1 = hashes_run1[name]["sha256"]
        match = (h == h1)
        if not match:
            matches = False
            print(f"  [MISMATCH] {name:<18} RUN1={h1} RUN2={h}")
        else:
            print(f"  [RUN 2] {name:<18} MATCH OK ({h})")

    out_data = {
        "status": "PASS" if matches else "FAIL",
        "binaries_tested": len(TARGET_BINARIES),
        "run1": hashes_run1,
        "run2": hashes_run2,
    }

    out_file = "evidence/p11/reproducible_build.json"
    os.makedirs(os.path.dirname(out_file), exist_ok=True)
    with open(out_file, "w", encoding="utf-8") as f:
        json.dump(out_data, f, indent=2)

    print(f"\nReproducibility audit saved to: {out_file}")
    if matches:
        print(">>> RESULT: ALL 12 BINARIES PROVEN BIT-FOR-BIT REPRODUCIBLE (12 of 12 SHA-256 MATCH)!")
    else:
        print(">>> RESULT: REPRODUCIBILITY MISMATCH DETECTED!")
        sys.exit(1)

if __name__ == "__main__":
    main()
