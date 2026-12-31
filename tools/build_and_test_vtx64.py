#!/usr/bin/env python3
"""Build kash-rootserver + child PDs with `vtx64` feature, pack kashos-vtx64.img, boot on WSL2 KVM."""
import os
import shutil
import subprocess
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
PD_DIR = os.path.join(ROOT, "kash-os-v0.3", "kash-os", "pd")
REL_DIR = os.path.join(PD_DIR, "target", "x86_64-unknown-none", "release")
OUT_RS = os.path.join(ROOT, "build-sel4-test", "rootserver-vtx64.elf")
OUT_IMG = os.path.join(ROOT, "build-sel4-test", "kashos-vtx64.img")
VTX64_KERNEL = os.path.join(ROOT, "tmp", "vtx64_kernel.elf")

sys.path.insert(0, os.path.join(ROOT, "tools"))
from kash_env import strip_elf

CHILD_PDS = [
    "policy_pd", "kashfs_pd", "refmon_pd", "cell_pd", "input_pd",
    "ui_pd", "storage_pd", "installer_pd", "net_pd", "gateway_pd", "usb_pd",
]


def main():
    if not os.path.exists(VTX64_KERNEL):
        print(f"ERROR: missing {VTX64_KERNEL}")
        return 1

    print("[1/4] Building child PDs with pd_rt/vtx64...")
    pd_args = [
        "cargo", "build", "--release", "--target", "x86_64-unknown-none", "--offline",
        "--features", "pd_rt/selftest,pd_rt/vtx64,kashfs_pd/selftest,installer_pd/selftest,gateway_pd/selftest,ui_pd/selftest,ui_pd/vtx64",
    ]
    for pd in CHILD_PDS:
        pd_args.extend(["-p", pd])
    r = subprocess.run(pd_args, cwd=PD_DIR)
    if r.returncode != 0:
        return r.returncode
    for pd in CHILD_PDS:
        rs = strip_elf(os.path.join(REL_DIR, pd), os.path.join(REL_DIR, f"{pd}.stripped"))
        if rs.returncode != 0:
            print(rs.stderr)
            return 1

    print("[2/4] Building kash-rootserver with --features selftest,lazy-kapp,vtx64...")
    r = subprocess.run(
        ["cargo", "build", "--release", "--target", "x86_64-unknown-none",
         "-p", "kash-rootserver", "--offline", "--features", "selftest,lazy-kapp,vtx64"],
        cwd=PD_DIR,
    )
    if r.returncode != 0:
        return r.returncode
    shutil.copy2(os.path.join(REL_DIR, "kash-rootserver"), OUT_RS)

    print("[3/4] Packing build-sel4-test/kashos-vtx64.img (with VMMPAK1 Linux kernel + initramfs)...")
    env = os.environ.copy()
    env["KASH_EMBED_VMM"] = "1"
    r = subprocess.run(
        [sys.executable, os.path.join(ROOT, "tools", "create_efi_disk.py"),
         OUT_IMG, VTX64_KERNEL, OUT_RS],
        cwd=ROOT,
        env=env,
    )
    if r.returncode != 0:
        return r.returncode

    print("[4/4] Booting kashos-vtx64.img under WSL2 KVM...")
    sh = r"""
set -euo pipefail
ROOT="/mnt/c/Users/Akash.J/Documents/Os Kash Try"
rm -f /tmp/kashos_vtx64_run.img /tmp/kashos_vtx64_serial.log
cp "$ROOT/build-sel4-test/kashos-vtx64.img" /tmp/kashos_vtx64_run.img
timeout 110 qemu-system-x86_64 \
    -enable-kvm -cpu host \
    -machine q35 -m 1536M -smp 1 \
    -fw_cfg name=opt/kashos.gop,string=1440x900 \
    -drive if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd \
    -drive file=/tmp/kashos_vtx64_run.img,format=raw,if=ide,index=0 \
    -drive file="$ROOT/build-sel4-test/kashos-linux-rootfs.img",format=raw,if=ide,index=1,snapshot=on \
    -vga std \
    -device qemu-xhci,id=xhci \
    -device usb-tablet,bus=xhci.0 \
    -netdev user,id=net0 \
    -device e1000,netdev=net0 \
    -serial file:/tmp/kashos_vtx64_serial.log \
    -display none -no-reboot -no-shutdown || true
cp /tmp/kashos_vtx64_serial.log "$ROOT/evidence/q10/vtx64_guest_kvm_serial.log"
grep -E 'vtx-vmm|linux-vm|\[guest\]|hwprobe|HOSTILE_SUITE|Dropping to event|PANIC|FATAL' /tmp/kashos_vtx64_serial.log | tail -n 100 || true
"""
    r = subprocess.run(["wsl", "-e", "bash", "-c", sh])
    return r.returncode


if __name__ == "__main__":
    raise SystemExit(main())
