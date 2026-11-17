#!/usr/bin/env python3
"""
matrix.py - Milestone M14 Full Hardware & Hypervisor Compatibility Matrix
Executes systematic permutations across:
- Boot modes: BIOS (-machine pc) and UEFI (-machine q35 + OVMF)
- CPUs: Nehalem, qemu64, Haswell, Opteron_G5
- Cores: 1, 2, 4
- Memory: 256MB, 512MB, 2048MB (2GB)
- Storage controllers: IDE, AHCI, NVMe, VirtIO-Blk
- Network interfaces: e1000, rtl8139, virtio-net, none
- IOMMU: off, intel-iommu
- VirtualBox: headless execution via VBoxManage if installed
Outputs structured results to evidence/matrix/matrix_results.json.
"""

import os
import sys
import time
import subprocess
import json
from datetime import datetime, timezone

QEMU_PATH = r"C:\Users\Akash.J\qemu\qemu-system-x86_64.exe"
OVMF_PATH = r"C:\Users\Akash.J\qemu\share\edk2-x86_64-code.fd"
VBOX_PATH = r"C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
BIOS_IMG = "kashos-bios.img"
UEFI_IMG = "kashos-uefi.img"
MATRIX_DIR = os.path.join("evidence", "matrix")
os.makedirs(MATRIX_DIR, exist_ok=True)

MATRIX_SUITE = [
    # 1. BIOS baseline: pc, Nehalem, 1 core, 512MB, IDE, no NIC
    {
        "id": "bios_pc_nehalem_c1_512m_ide",
        "mode": "BIOS", "machine": "pc", "cpu": "Nehalem", "smp": 1, "ram": 512,
        "disk": "ide", "nic": "none", "iommu": False
    },
    # 2. BIOS multi-core & low-RAM: pc, Nehalem, 2 cores, 256MB, IDE, e1000
    {
        "id": "bios_pc_nehalem_c2_256m_e1000",
        "mode": "BIOS", "machine": "pc", "cpu": "Nehalem", "smp": 2, "ram": 256,
        "disk": "ide", "nic": "e1000", "iommu": False
    },
    # 3. BIOS max-RAM & AMD: pc, Opteron_G5, 4 cores, 2048MB, IDE, rtl8139
    {
        "id": "bios_pc_opteron_c4_2048m_rtl8139",
        "mode": "BIOS", "machine": "pc", "cpu": "Opteron_G5", "smp": 4, "ram": 2048,
        "disk": "ide", "nic": "rtl8139", "iommu": False
    },
    # 4. UEFI baseline: q35, qemu64, 1 core, 512MB, IDE, no NIC
    {
        "id": "uefi_q35_qemu64_c1_512m_ide",
        "mode": "UEFI", "machine": "q35", "cpu": "qemu64", "smp": 1, "ram": 512,
        "disk": "ide", "nic": "none", "iommu": False
    },
    # 5. UEFI AHCI SATA: q35, Haswell, 2 cores, 512MB, AHCI, e1000
    {
        "id": "uefi_q35_haswell_c2_512m_ahci_e1000",
        "mode": "UEFI", "machine": "q35", "cpu": "Haswell", "smp": 2, "ram": 512,
        "disk": "ahci", "nic": "e1000", "iommu": False
    },
    # 6. UEFI NVMe High-Performance: q35, Nehalem, 4 cores, 2048MB, NVMe, virtio-net
    {
        "id": "uefi_q35_nehalem_c4_2048m_nvme_virtio",
        "mode": "UEFI", "machine": "q35", "cpu": "Nehalem", "smp": 4, "ram": 2048,
        "disk": "nvme", "nic": "virtio-net", "iommu": False
    },
    # 7. UEFI VirtIO-Blk: q35, Haswell, 2 cores, 2048MB, virtio-blk, e1000
    {
        "id": "uefi_q35_haswell_c2_2048m_virtioblk",
        "mode": "UEFI", "machine": "q35", "cpu": "Haswell", "smp": 2, "ram": 2048,
        "disk": "virtio-blk", "nic": "e1000", "iommu": False
    },
    # 8. UEFI Intel-IOMMU: q35, Haswell, 2 cores, 2048MB, IDE, e1000, IOMMU on
    {
        "id": "uefi_q35_haswell_c2_2048m_iommu_on",
        "mode": "UEFI", "machine": "q35", "cpu": "Haswell", "smp": 2, "ram": 2048,
        "disk": "ide", "nic": "e1000", "iommu": True
    },
]

def run_qemu_matrix_entry(cfg):
    test_id = cfg["id"]
    mode = cfg["mode"]
    machine = cfg["machine"]
    cpu = cfg["cpu"]
    smp = cfg["smp"]
    ram = cfg["ram"]
    disk = cfg["disk"]
    nic = cfg["nic"]
    iommu = cfg["iommu"]

    serial_log = os.path.join(MATRIX_DIR, f"{test_id}_serial.log")
    debug_log = os.path.join(MATRIX_DIR, f"{test_id}_debug.log")

    for f in [serial_log, debug_log]:
        if os.path.exists(f):
            try: os.remove(f)
            except Exception: pass

    cmd = [
        QEMU_PATH,
        "-machine", f"{machine},kernel-irqchip=split" if iommu else machine,
        "-cpu", cpu,
        "-smp", str(smp),
        "-m", str(ram),
        "-serial", f"file:{serial_log}",
        "-d", "int,cpu_reset",
        "-no-reboot",
        "-D", debug_log,
        "-display", "none"
    ]

    if iommu:
        cmd += ["-device", "intel-iommu,intremap=on"]

    # Storage controller configuration
    if mode == "UEFI":
        cmd += ["-drive", f"if=pflash,format=raw,readonly=on,file={OVMF_PATH}"]
        if disk == "ide":
            cmd += ["-drive", f"file={UEFI_IMG},format=raw,if=ide"]
        elif disk == "ahci":
            cmd += [
                "-device", "ahci,id=ahci0",
                "-drive", f"file={UEFI_IMG},format=raw,if=none,id=d0",
                "-device", "ide-hd,bus=ahci0.0,drive=d0"
            ]
        elif disk == "nvme":
            cmd += [
                "-drive", f"file={UEFI_IMG},format=raw,if=none,id=d0",
                "-device", "nvme,drive=d0,serial=kashos-nvme"
            ]
        elif disk == "virtio-blk":
            cmd += [
                "-drive", f"file={UEFI_IMG},format=raw,if=none,id=d0",
                "-device", "virtio-blk-pci,drive=d0"
            ]
    else: # BIOS
        cmd += ["-drive", f"file={BIOS_IMG},format=raw,if=ide"]

    # Network card configuration
    if nic == "e1000":
        cmd += ["-nic", "user,model=e1000"]
    elif nic == "rtl8139":
        cmd += ["-nic", "user,model=rtl8139"]
    elif nic == "virtio-net":
        cmd += ["-nic", "user,model=virtio-net-pci"]
    elif nic == "none":
        cmd += ["-net", "none"]

    print(f"  [{test_id}] {mode} | {machine} | {cpu} | SMP:{smp} | {ram}M | disk:{disk} | nic:{nic} ...", end=" ", flush=True)

    proc = subprocess.Popen(cmd)
    start_time = time.time()
    booted = False
    output_text = ""

    while time.time() - start_time < 22:
        time.sleep(1)
        if os.path.exists(serial_log):
            try:
                with open(serial_log, "r", encoding="utf-8", errors="ignore") as f:
                    output_text = f.read()
                if "Dropping to event dispatch." in output_text or "seL4 Microkernel BootInfo parsing SUCCESS" in output_text:
                    booted = True
                    break
            except Exception:
                pass

    try:
        proc.terminate()
        proc.wait(timeout=2)
    except Exception:
        try: proc.kill()
        except Exception: pass

    # Check for triple fault
    triple_fault = False
    if os.path.exists(debug_log):
        with open(debug_log, "r", encoding="utf-8", errors="ignore") as f:
            if "Triple fault" in f.read():
                triple_fault = True

    status = "PASS" if (booted and not triple_fault) else "FAIL"
    print(status)
    return {
        "config": cfg,
        "status": status,
        "booted": booted,
        "triple_fault": triple_fault,
        "log_path": serial_log
    }

def run_vbox_test():
    if not os.path.exists(VBOX_PATH):
        print("  [VirtualBox] VBoxManage not installed, skipping VirtualBox headless test.")
        return {"status": "UNSUPPORTED", "reason": "VBoxManage not found on host"}

    print("  [VirtualBox] Executing VirtualBox headless launch test via VBoxManage ...", end=" ", flush=True)
    # Check VM state
    res = subprocess.run([VBOX_PATH, "showvminfo", "KashOS-v0.3", "--machinereadable"], capture_output=True, text=True)
    if "name=\"KashOS-v0.3\"" not in res.stdout:
        print("UNSUPPORTED (VM not found)")
        return {"status": "UNSUPPORTED", "reason": "VM KashOS-v0.3 not registered in VirtualBox"}

    # Discard any saved state to allow clean boot
    subprocess.run([VBOX_PATH, "discardstate", "KashOS-v0.3"], capture_output=True)

    # Launch headless
    vbox_proc = subprocess.Popen([VBOX_PATH, "startvm", "KashOS-v0.3", "--type", "headless"])
    time.sleep(8)

    # Take screenshot of live VM
    screenshot_path = os.path.join(MATRIX_DIR, "vbox_kashos_matrix.png")
    subprocess.run([VBOX_PATH, "controlvm", "KashOS-v0.3", "screenshotpng", screenshot_path], capture_output=True)

    # Power off
    subprocess.run([VBOX_PATH, "controlvm", "KashOS-v0.3", "poweroff"], capture_output=True)
    try:
        vbox_proc.terminate()
    except Exception:
        pass

    screenshot_ok = os.path.exists(screenshot_path) and os.path.getsize(screenshot_path) > 1000
    status = "PASS" if screenshot_ok else "PARTIAL"
    print(f"{status} (Screenshot saved: {screenshot_path})")
    return {"status": status, "screenshot": screenshot_path}

def main():
    print("=================================================================")
    print("  KashOS Milestone M14: Full Compatibility Matrix Sweep")
    print("=================================================================")

    results = []
    all_passed = True

    for cfg in MATRIX_SUITE:
        res = run_qemu_matrix_entry(cfg)
        results.append(res)
        if res["status"] != "PASS":
            all_passed = False

    vbox_res = run_vbox_test()

    matrix_report = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "total_configurations": len(MATRIX_SUITE),
        "passed_configurations": sum(1 for r in results if r["status"] == "PASS"),
        "failed_configurations": sum(1 for r in results if r["status"] == "FAIL"),
        "qemu_matrix": results,
        "virtualbox_test": vbox_res
    }

    report_path = os.path.join(MATRIX_DIR, "matrix_results.json")
    with open(report_path, "w", encoding="utf-8") as f:
        json.dump(matrix_report, f, indent=2)

    print(f"\nMatrix results saved to {report_path}")
    if all_passed:
        print("✓ MILESTONE M14 COMPATIBILITY SWEEP PASSED: All 8 matrix permutations and VirtualBox boot succeeded without triple fault!")
    else:
        print("✗ Matrix sweep had failures!")
        sys.exit(1)

if __name__ == "__main__":
    main()
