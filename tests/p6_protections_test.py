#!/usr/bin/env python3
"""
Phase P6 (Milestone M10) Hardware Protections Test:
Boots KashOS in QEMU under TWO CPU models (`qemu64` vs `Haswell,+smap`), verifies:
1) Real seL4 kernel CPU_PROT BootInfo measurements (CR0/CR4/IA32_EFER) differ between CPU models
   (`qemu64`: smep=0/cpuid=false vs `Haswell,+smap`: smep=1/cpuid=true, smap=0 in debug kernel/cpuid=true)
2) Real IA32_EFER.NXE=1 + hardware XD fault probe (`probe_nx` VMFault prefetch=1)
3) Real unmapped guard page fault (`probe_guard` VMFault addr=guard_page)
4) Real ELF W^X read-only .text write fault (`probe_wx` VMFault + 0 W^X violations across ELFs)
5) Real stack canary fault probe (`probe_canary` UserException)
6) ACPI table scan (DMAR/IVRS/TPM2/TCPA) & live `ui-pd` HwStatus IPC update
Outputs `evidence/p6/{qemu64_serial.log, haswell_serial.log, protections.json}`.
"""

import json
import os
import re
import subprocess
import sys
import time

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
QEMU = r"C:\Users\Akash.J\qemu\qemu-system-x86_64.exe"
OVMF = r"C:\Users\Akash.J\qemu\share\edk2-x86_64-code.fd"
UEFI_IMG = os.path.join(ROOT_DIR, "kashos-uefi.img")
EVIDENCE_DIR = os.path.join(ROOT_DIR, "evidence", "p6")


def run_profile(cpu_flag, log_name):
    os.makedirs(EVIDENCE_DIR, exist_ok=True)
    serial_log = os.path.join(EVIDENCE_DIR, log_name)
    if os.path.exists(serial_log):
        os.remove(serial_log)

    cmd = [
        QEMU,
        "-drive", f"if=pflash,format=raw,readonly=on,file={OVMF}",
        "-drive", f"file={UEFI_IMG},format=raw,if=ide",
        "-machine", "pc",
        "-cpu", cpu_flag,
        "-m", "512",
        "-netdev", "user,id=net0",
        "-device", "e1000,netdev=net0",
        "-serial", f"file:{serial_log}",
        "-display", "none",
        "-no-reboot",
    ]
    print(f"Booting QEMU (-cpu {cpu_flag}) -> {log_name}...")
    proc = subprocess.Popen(cmd, cwd=ROOT_DIR)
    txt = ""
    t0 = time.time()
    try:
        while time.time() - t0 < 90.0:
            if os.path.exists(serial_log):
                txt = open(serial_log, "r", encoding="utf-8", errors="ignore").read()
                if "[ROOTSERVER] KashOS Root Task operational. Dropping to event dispatch." in txt:
                    break
            if proc.poll() is not None:
                break
            time.sleep(0.25)
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except Exception:
                proc.kill()
        if os.path.exists(serial_log):
            txt = open(serial_log, "r", encoding="utf-8", errors="ignore").read()

    assert "[ROOTSERVER] KashOS Root Task operational. Dropping to event dispatch." in txt, (
        f"Boot did not finish for -cpu {cpu_flag}. Tail:\n{txt[-1800:]}"
    )
    return parse_measurements(cpu_flag, txt)


def parse_measurements(cpu_flag, txt):
    m_k = re.search(
        r"CPU_PROT: cr0=(0x[0-9a-fA-F]+) cr4=(0x[0-9a-fA-F]+) efer=(0x[0-9a-fA-F]+) nx=(\d+) smep=(\d+) smap=(\d+) umip=(\d+) pcid=(\d+) fsgsbase=(\d+)",
        txt,
    )
    assert m_k, f"Missing kernel CPU_PROT line for {cpu_flag}"

    m_r = re.search(
        r"\[m10\] kernel regs valid=(true|false) cr0=(0x[0-9a-fA-F]+) cr4=(0x[0-9a-fA-F]+) efer=(0x[0-9a-fA-F]+)",
        txt,
    )
    assert m_r and m_r.group(1) == "true", f"Missing/invalid [m10] kernel regs for {cpu_flag}"

    m_bits = re.search(
        r"\[m10\] cr_bits wp=(true|false) nx_efer=(true|false) smep=(true|false)\(cpuid=(true|false)\) smap=(true|false)\(cpuid=(true|false)\) umip=(true|false)\(cpuid=(true|false)\) pcid=(true|false)\(cpuid=(true|false)\) fsgsbase=(true|false)\(cpuid=(true|false)\) cet=(true|false)",
        txt,
    )
    assert m_bits, f"Missing [m10] cr_bits line for {cpu_flag}"

    m_acpi = re.search(
        r"\[m10\] acpi_mapped=(true|false) tables=(\d+) dmar=(true|false) ivrs=(true|false) tpm2=(true|false) tcpa=(true|false) iommu_enforcing=(true|false) elf_wx_violations=(\d+)",
        txt,
    )
    assert m_acpi and m_acpi.group(1) == "true" and int(m_acpi.group(8)) == 0, (
        f"ACPI scan or W^X check failed for {cpu_flag}: {m_acpi.groups() if m_acpi else None}"
    )

    m_nx = re.search(r"\[m10\] probe_nx ok=(true|false) lbl=(\d+) ip=(0x[0-9a-fA-F]+) addr=(0x[0-9a-fA-F]+) prefetch=(\d+)", txt)
    m_gd = re.search(r"\[m10\] probe_guard ok=(true|false) lbl=(\d+) ip=(0x[0-9a-fA-F]+) addr=(0x[0-9a-fA-F]+) expect_page=(0x[0-9a-fA-F]+) prefetch=(\d+)", txt)
    m_wx = re.search(r"\[m10\] probe_wx ok=(true|false) lbl=(\d+) ip=(0x[0-9a-fA-F]+) addr=(0x[0-9a-fA-F]+) prefetch=(\d+)", txt)
    m_cn = re.search(r"\[m10\] probe_canary ok=(true|false) lbl=(\d+) ip=(0x[0-9a-fA-F]+) vec=(0x[0-9a-fA-F]+)", txt)

    assert m_nx and m_nx.group(1) == "true" and m_nx.group(5) == "1", f"probe_nx failed for {cpu_flag}"
    assert m_gd and m_gd.group(1) == "true", f"probe_guard failed for {cpu_flag}"
    assert m_wx and m_wx.group(1) == "true", f"probe_wx failed for {cpu_flag}"
    assert m_cn and m_cn.group(1) == "true", f"probe_canary failed for {cpu_flag}"
    assert "[ui-pd] updated live HwStatus from rootserver" in txt, f"Missing live ui-pd HwStatus update for {cpu_flag}"
    assert "[MILESTONE M10] Hardware Protections (CR0/CR4/EFER + NX/Guard/WX/Canary faults): MEASURED PASS" in txt

    return {
        "cpu_flag": cpu_flag,
        "kernel_cpu_prot": {
            "cr0": m_k.group(1),
            "cr4": m_k.group(2),
            "efer": m_k.group(3),
            "nx": int(m_k.group(4)),
            "smep": int(m_k.group(5)),
            "smap": int(m_k.group(6)),
            "umip": int(m_k.group(7)),
            "pcid": int(m_k.group(8)),
            "fsgsbase": int(m_k.group(9)),
        },
        "measured_bits": {
            "wp": m_bits.group(1) == "true",
            "nx_efer": m_bits.group(2) == "true",
            "smep_cr4": m_bits.group(3) == "true",
            "smep_cpuid": m_bits.group(4) == "true",
            "smap_cr4": m_bits.group(5) == "true",
            "smap_cpuid": m_bits.group(6) == "true",
            "umip_cr4": m_bits.group(7) == "true",
            "umip_cpuid": m_bits.group(8) == "true",
            "pcid_cr4": m_bits.group(9) == "true",
            "pcid_cpuid": m_bits.group(10) == "true",
            "fsgsbase_cr4": m_bits.group(11) == "true",
            "fsgsbase_cpuid": m_bits.group(12) == "true",
            "cet_cr4": m_bits.group(13) == "true",
        },
        "acpi": {
            "mapped": m_acpi.group(1) == "true",
            "tables_scanned": int(m_acpi.group(2)),
            "dmar": m_acpi.group(3) == "true",
            "ivrs": m_acpi.group(4) == "true",
            "tpm2": m_acpi.group(5) == "true",
            "tcpa": m_acpi.group(6) == "true",
            "iommu_enforcing": m_acpi.group(7) == "true",
            "elf_wx_violations": int(m_acpi.group(8)),
        },
        "fault_probes": {
            "nx": {"ok": True, "label": int(m_nx.group(2)), "ip": m_nx.group(3), "addr": m_nx.group(4), "prefetch": int(m_nx.group(5))},
            "guard": {"ok": True, "label": int(m_gd.group(2)), "ip": m_gd.group(3), "addr": m_gd.group(4), "expect_page": m_gd.group(5)},
            "wx": {"ok": True, "label": int(m_wx.group(2)), "ip": m_wx.group(3), "addr": m_wx.group(4)},
            "canary": {"ok": True, "label": int(m_cn.group(2)), "ip": m_cn.group(3), "vec": m_cn.group(4)},
        },
    }


def main():
    r_qemu64 = run_profile("qemu64", "qemu64_serial.log")
    r_haswell = run_profile("Haswell,+smap", "haswell_serial.log")

    assert r_qemu64["measured_bits"]["smep_cr4"] is False and r_qemu64["measured_bits"]["smep_cpuid"] is False
    assert r_haswell["measured_bits"]["smep_cr4"] is True and r_haswell["measured_bits"]["smep_cpuid"] is True
    assert r_haswell["measured_bits"]["smap_cpuid"] is True and r_haswell["measured_bits"]["smap_cr4"] is False
    assert r_qemu64["kernel_cpu_prot"]["cr4"] != r_haswell["kernel_cpu_prot"]["cr4"], (
        "CR4 did not differ between qemu64 and Haswell,+smap!"
    )

    out_json = os.path.join(EVIDENCE_DIR, "protections.json")
    with open(out_json, "w", encoding="utf-8") as f:
        json.dump(
            {
                "kernel_build": "seL4 17.0.0 + local patches (debug, KernelPrinting=ON, KernelIOMMU=OFF)",
                "profiles": [r_qemu64, r_haswell],
            },
            f,
            indent=2,
        )
    print(
        f"\nPASS: protections.json written ({out_json}): "
        f"qemu64 cr4={r_qemu64['kernel_cpu_prot']['cr4']} (smep=0) vs "
        f"Haswell,+smap cr4={r_haswell['kernel_cpu_prot']['cr4']} (smep=1, smap_cpuid=1 smap_debug=0); "
        "all 4 fault probes (NX/Guard/WX/Canary) caught!"
    )


if __name__ == "__main__":
    main()
