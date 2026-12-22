#!/usr/bin/env python3
"""
tools/vbox_lab.py — KashOS VirtualBox Test Lab Automation Harness
Automates VirtualBox VM creation, configuration, execution, screendumps, input injection,
and lifecycle operations via VBoxManage.

Per Rule R1-R7:
- Every report must record platform=VirtualBox <version> dynamically obtained from VBoxManage --version.
- Zero fake, zero simulation. All outputs come from real VirtualBox execution.
"""

import os
import re
import subprocess
import sys
import time
from datetime import datetime, timezone

VBOX_MANAGE = r"C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
EVIDENCE_VBOX = os.path.join(ROOT_DIR, "evidence", "vbox")
os.makedirs(EVIDENCE_VBOX, exist_ok=True)

ISO_PATH = os.path.join(ROOT_DIR, "dist", "kashos.iso")
IMG_PATH = os.path.join(ROOT_DIR, "dist", "kashos.img")
VDI_PATH = os.path.join(ROOT_DIR, "kashos-uefi.vdi")


def get_vbox_version():
    """Query VBoxManage --version dynamically."""
    if not os.path.exists(VBOX_MANAGE):
        raise FileNotFoundError(f"VBoxManage not found at {VBOX_MANAGE}")
    res = subprocess.run([VBOX_MANAGE, "--version"], capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"VBoxManage --version failed: {res.stderr}")
    return res.stdout.strip()


def run_vbox_cmd(args, check=True):
    cmd = [VBOX_MANAGE] + args
    res = subprocess.run(cmd, capture_output=True, text=True)
    if check and res.returncode != 0:
        raise RuntimeError(f"VBoxManage command failed: {' '.join(cmd)}\nStdout: {res.stdout}\nStderr: {res.stderr}")
    return res


class VBoxVM:
    def __init__(self, name="KashOS-Lab-VM"):
        self.name = name
        self.vbox_version = get_vbox_version()

    def exists(self):
        res = run_vbox_cmd(["list", "vms"], check=False)
        return f'"{self.name}"' in res.stdout

    def create(self, ostype="Other_64"):
        if self.exists():
            self.destroy()
        run_vbox_cmd(["createvm", "--name", self.name, "--ostype", ostype, "--register"])

    def destroy(self):
        if self.exists():
            self.poweroff()
            run_vbox_cmd(["unregistervm", self.name, "--delete"], check=False)

    def poweroff(self):
        run_vbox_cmd(["controlvm", self.name, "poweroff"], check=False)
        time.sleep(1.0)

    def configure(
        self,
        memory_mb=1024,
        cpus=2,
        firmware="efi",
        chipset="piix3",
        nic_type="82540EM",
        usb_xhci=True,
        nested_virt=False,
        serial_log=None,
    ):
        modify_args = [
            "modifyvm", self.name,
            f"--memory={memory_mb}",
            f"--cpus={cpus}",
            f"--firmware={firmware}",
            f"--chipset={chipset}",
            "--graphicscontroller=vmsvga",
            "--vram=128",
            "--nic1=nat",
            f"--nic-type1={nic_type}",
            "--mouse=ps2",
            "--keyboard=ps2",
        ]

        if usb_xhci:
            modify_args.extend(["--usb-xhci=on"])
        else:
            modify_args.extend(["--usb-ohci=on", "--usb-ehci=off", "--usb-xhci=off"])

        if nested_virt:
            modify_args.extend(["--nested-hw-virt=on"])

        if serial_log:
            abs_log = os.path.abspath(serial_log)
            modify_args.extend(["--uart1=0x3f8", "4", f"--uart-mode1=file", abs_log])

        run_vbox_cmd(modify_args)

    def attach_storage(self, controller_type="sata", medium_type="vdi", medium_path=None):
        """Attaches SATA (AHCI), IDE, or NVMe controller and medium."""
        if controller_type == "sata":
            run_vbox_cmd(["storagectl", self.name, "--name=SATA", "--add=sata", "--controller=IntelAhci", "--portcount=4"])
            if medium_path and os.path.exists(medium_path):
                if medium_type == "iso":
                    run_vbox_cmd(["storageattach", self.name, "--storagectl=SATA", "--port=1", "--device=0", "--type=dvddrive", f"--medium={medium_path}"])
                else:
                    run_vbox_cmd(["storageattach", self.name, "--storagectl=SATA", "--port=0", "--device=0", "--type=hdd", f"--medium={medium_path}"])

        elif controller_type == "ide":
            run_vbox_cmd(["storagectl", self.name, "--name=IDE", "--add=ide", "--controller=PIIX4"])
            if medium_path and os.path.exists(medium_path):
                if medium_type == "iso":
                    run_vbox_cmd(["storageattach", self.name, "--storagectl=IDE", "--port=1", "--device=0", "--type=dvddrive", f"--medium={medium_path}"])
                else:
                    run_vbox_cmd(["storageattach", self.name, "--storagectl=IDE", "--port=0", "--device=0", "--type=hdd", f"--medium={medium_path}"])

        elif controller_type == "nvme":
            run_vbox_cmd(["storagectl", self.name, "--name=NVMe", "--add=pcie", "--controller=NVMe", "--portcount=2"])
            if medium_path and os.path.exists(medium_path):
                run_vbox_cmd(["storageattach", self.name, "--storagectl=NVMe", "--port=0", "--device=0", "--type=hdd", f"--medium={medium_path}"])

    def start_headless(self):
        res = run_vbox_cmd(["startvm", self.name, "--type=headless"], check=False)
        if res.returncode != 0:
            res = run_vbox_cmd(["startvm", self.name, "--type=separate"], check=False)
        return res

    def screenshot(self, output_png):
        abs_png = os.path.abspath(output_png)
        run_vbox_cmd(["controlvm", self.name, "screenshotpng", abs_png])

    def send_keys(self, key_string):
        run_vbox_cmd(["controlvm", self.name, "keyboardputstring", key_string], check=False)

    def send_scancode(self, scancode_hex):
        run_vbox_cmd(["controlvm", self.name, "keyboardputscancode", scancode_hex], check=False)


def ensure_vdi_updated():
    """Ensure kashos-uefi.vdi is freshly converted from kashos-uefi.img."""
    vdi_abs = os.path.abspath(VDI_PATH)
    img_abs = os.path.abspath(os.path.join(ROOT_DIR, "kashos-uefi.img"))
    if not os.path.exists(img_abs):
        img_abs = os.path.abspath(IMG_PATH)

    # Power off VM if still running from a previous interrupted test so VDI is unlocked
    run_vbox_cmd(["controlvm", "KashOS-v0.3", "poweroff"], check=False)
    for _ in range(30):
        st = run_vbox_cmd(["showvminfo", "KashOS-v0.3", "--machinereadable"], check=False)
        if 'VMState="poweroff"' in st.stdout or st.returncode != 0:
            break
        time.sleep(0.5)
    time.sleep(0.5)

    # Detach from all controllers on KashOS-v0.3 before closing medium
    for ctl in ("SATA", "IDE", "NVMe"):
        run_vbox_cmd(["storageattach", "KashOS-v0.3", f"--storagectl={ctl}", "--port=0", "--device=0", "--type=hdd", "--medium=none"], check=False)
    run_vbox_cmd(["closemedium", "disk", vdi_abs], check=False)
    for _ in range(10):
        if not os.path.exists(vdi_abs):
            break
        try:
            os.remove(vdi_abs)
            break
        except OSError:
            run_vbox_cmd(["closemedium", "disk", vdi_abs], check=False)
            time.sleep(0.5)
    if os.path.exists(vdi_abs):
        run_vbox_cmd(["closemedium", "disk", vdi_abs, "--delete"], check=False)
        if os.path.exists(vdi_abs):
            os.remove(vdi_abs)

    run_vbox_cmd(["convertfromraw", img_abs, vdi_abs, "--format", "VDI"])
    run_vbox_cmd(["storagectl", "KashOS-v0.3", "--name=SATA", "--add=sata", "--controller=IntelAhci", "--portcount=4"], check=False)
    run_vbox_cmd(["storageattach", "KashOS-v0.3", "--storagectl=SATA", "--port=0", "--device=0", "--type=hdd", f"--medium={vdi_abs}"], check=False)
    return vdi_abs


if __name__ == "__main__":
    v = get_vbox_version()
    print(f"[+] VBoxManage initialized: platform=VirtualBox {v}")
    vdi = ensure_vdi_updated()
    print(f"[+] Verified fresh VDI image at: {vdi}")
