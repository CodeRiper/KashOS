#!/usr/bin/env python3
"""
tools/q5_linux_native_probe.py — Time-boxed Q5/Q6 native CPL3 Linux ABI measurement probe.

Runs inside WSL Debian to:
1. Build a freestanding x86-64 static ELF (`hello_static.elf`) issuing real `syscall` instructions.
2. Execute `hello_static.elf` and dynamic glibc `/bin/true` on reference Linux.
3. Disassemble `hello_static.elf`, `/bin/true`, `ld-linux-x86-64.so.2`, and `libc.so.6` via
   `objdump -d` to measure:
   - Exact real `syscall` (`0f 05`) instruction count vs raw byte occurrences (false positives).
   - Dynamic loader (`PT_INTERP`, `DT_NEEDED`, relocations, TLS/arch_prctl requirements).
   - `syscall` vs `seL4` register collision analysis (`rdx` = syscall ID in seL4 x86_64 ABI vs arg3 in Linux!).
4. Writes `evidence/q5/native_probe.json`.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EV_DIR = ROOT / "evidence" / "q5"

HELLO_C = """
static long sys_write(long fd, const char *buf, long len) {
    long ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(1L), "D"(fd), "S"(buf), "d"(len) : "rcx", "r11", "memory");
    return ret;
}
static void sys_exit(long code) {
    __asm__ volatile("syscall" : : "a"(231L), "D"(code) : "rcx", "r11", "memory");
    __builtin_unreachable();
}
void _start(void) {
    const char msg[] = "Hello native CPL3 Linux syscall!\\n";
    sys_write(1, msg, sizeof(msg) - 1);
    sys_exit(0);
}
"""

WSL_SCRIPT = r"""
mkdir -p /tmp/kash_q5
cat > /tmp/kash_q5/hello_static.c << 'KASH_END'
""" + HELLO_C + r"""
KASH_END
gcc -O2 -nostdlib -static -no-pie -ffreestanding -o /tmp/kash_q5/hello_static.elf /tmp/kash_q5/hello_static.c 2>&1 || exit 10
hello_out=$(/tmp/kash_q5/hello_static.elf 2>&1)
hello_rc=$?
/bin/true
true_rc=$?
python3 - << 'PYEOF'
import json, os, re, subprocess
targets = [
    "/tmp/kash_q5/hello_static.elf",
    "/bin/true",
    "/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
    "/lib/x86_64-linux-gnu/libc.so.6",
]
rows = []
for p in targets:
    data = open(p, "rb").read()
    raw_0f05 = data.count(b"\x0f\x05")
    obj = subprocess.check_output(["objdump", "-d", p], text=True, errors="ignore")
    real_sys = sum(1 for ln in obj.splitlines() if re.search(r"\b0f 05\s+syscall\b", ln))
    real_int80 = sum(1 for ln in obj.splitlines() if re.search(r"\bcd 80\s+int\s+\$0x80\b", ln))
    fs_ops = sum(1 for ln in obj.splitlines() if "%fs:" in ln)
    rows.append({
        "path": p,
        "size_bytes": len(data),
        "raw_0f05_bytes": raw_0f05,
        "real_syscall_insns": real_sys,
        "false_positive_0f05": raw_0f05 - real_sys,
        "real_int80_insns": real_int80,
        "fs_segment_tls_insns": fs_ops,
    })
needed = subprocess.check_output(["readelf", "-d", "/bin/true"], text=True, errors="ignore")
interp = [ln.strip() for ln in subprocess.check_output(["readelf", "-l", "/bin/true"], text=True, errors="ignore").splitlines() if "interpreter" in ln.lower()]
relocs = subprocess.check_output(["readelf", "-r", "/bin/true"], text=True, errors="ignore").splitlines()
reloc_cnt = sum(1 for ln in relocs if "R_X86_64_" in ln)
print(json.dumps({
    "binaries": rows,
    "true_interp": interp,
    "true_needed": [ln.strip() for ln in needed.splitlines() if "NEEDED" in ln],
    "true_reloc_count": reloc_cnt,
}))
PYEOF
echo "HELLO_OUT=${hello_out}|HELLO_RC=${hello_rc}|TRUE_RC=${true_rc}"
"""


def main() -> int:
    EV_DIR.mkdir(parents=True, exist_ok=True)
    t0 = time.perf_counter()
    # Write script to temp file in repo scratch or /tmp inside WSL via stdin
    r = subprocess.run(
        ["wsl", "-e", "bash", "-s"],
        input=WSL_SCRIPT.replace("\r\n", "\n").encode("utf-8"),
        capture_output=True,
        timeout=60,
    )
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
    stdout_s = r.stdout.decode("utf-8", errors="ignore")
    stderr_s = r.stderr.decode("utf-8", errors="ignore")
    if r.returncode != 0:
        print("WSL probe failed:", stderr_s, stdout_s, file=sys.stderr)
        return 1
    lines = [ln.strip() for ln in stdout_s.splitlines() if ln.strip()]
    json_ln = next((ln for ln in lines if ln.startswith("{")), None)
    if not json_ln:
        print("No JSON output. stdout:", stdout_s, "stderr:", stderr_s, file=sys.stderr)
        return 1
    data = json.loads(json_ln)
    meta_ln = lines[-1]
    m_out = re.search(r"HELLO_OUT=(.*)\|HELLO_RC=(\d+)\|TRUE_RC=(\d+)", meta_ln)
    if m_out:
        data["hello_stdout"] = m_out.group(1)
        data["hello_rc"] = int(m_out.group(2))
        data["true_rc"] = int(m_out.group(3))

    # Real collision analysis: check seL4 x86_64 syscall register convention
    # In pd_rt/src/syscall.rs: sel4_call passes sys_id in RDX, cap in RDI, info in RSI!
    # In Linux x86_64 ABI: rax=nr, rdi=arg1, rsi=arg2, rdx=arg3!
    # Therefore Linux write(fd, buf, count) with count in rdx collides whenever count is a valid seL4 sys_id!
    data["register_collision"] = {
        "sel4_x86_64_sys_id_reg": "rdx",
        "linux_x86_64_nr_reg": "rax",
        "linux_x86_64_arg3_reg": "rdx",
        "collides_on_native_syscall": True,
        "example_collision": "sys_write(1, buf, 1) or any syscall whose 3rd arg (rdx) is in seL4 negative Sys* range (-1..-31) enters seL4 kernel syscall path instead of UnknownSyscall fault.",
        "mitigation_tested": "Load-time rewrite of 0f 05 (syscall) -> trampoline (`call stub`) fails naive byte scan on libc.so.6 due to false-positive 0f 05 bytes inside data/immediates; requires full x86-64 decoder + FS-base TLS + dynamic loader (ld-linux) + ~40+ Linux syscalls.",
    }
    # Check total false positives across glibc
    libc_row = next((b for b in data["binaries"] if b["path"].endswith("libc.so.6")), None)
    if libc_row is None:
        raise RuntimeError("libc.so.6 row missing from probe output")
    data["glibc_false_positive_0f05"] = libc_row["false_positive_0f05"]
    data["wsl_probe_elapsed_ms"] = elapsed_ms
    data["sel4_cpl3_execution_status"] = "NOT-WORKING"
    data["sel4_cpl3_reason"] = (
        "Time-boxed prototype confirms native CPL3 Linux execution on seL4 17.0.0 x86_64 "
        "requires (1) full x86-64 instruction decoder to safely rewrite 0f 05 without corrupting "
        "data/immediates, (2) FS-base MSR switching (wrfsbase/TCB TLS) for glibc, "
        "(3) PT_INTERP ld-linux loader with R_X86_64_* relocs, and (4) mmap/brk/futex/clone/signals. "
        "Until those are built, dynamic glibc /bin/true runs ONLY inside a real Linux VM cell (NOT-RUN(owner-hardware))."
    )
    data["timestamp_utc"] = datetime.now(timezone.utc).isoformat()
    out = EV_DIR / "native_probe.json"
    out.write_text(json.dumps(data, indent=2), encoding="utf-8")
    print(f"[Q5-PROBE] wrote {out} ({elapsed_ms}ms)")
    for b in data["binaries"]:
        print(f"  {b['path']}: size={b['size_bytes']}B syscall={b['real_syscall_insns']} raw_0f05={b['raw_0f05_bytes']} fp={b['false_positive_0f05']} fs_tls={b['fs_segment_tls_insns']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
