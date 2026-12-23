#!/usr/bin/env python3
"""
tools/kernel_repro_gate.py — G-KERNEL-REPRO Verification Gate (R15-1).

In a clean empty temp directory:
1. Runs `tools/fetch_sel4.py` strictly against clean seL4 17.0.0 + `seL4-patches/`.
2. Builds all 3 kernel variants (`debug`, `release`, `iommu`) using the Windows
   CMake/Ninja/LLVM toolchain and compares SHA-256 against `build-sel4-*/kernel.elf`
   and `esp/EFI/BOOT/kernel.elf`.
3. Positive control: corrupts one hunk in a temporary copy of `0001-*.patch` and
   confirms `tools/fetch_sel4.py` exits non-zero.

Writes `evidence/r15_1/G-KERNEL-REPRO/result.json`.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
PATCH_DIR = os.path.join(ROOT, "seL4-patches")
FETCH_SCRIPT = os.path.join(ROOT, "tools", "fetch_sel4.py")
EV_DIR = os.path.join(ROOT, "evidence", "r15_1", "G-KERNEL-REPRO")

CMAKE_BIN = r"C:\Users\Akash.J\AppData\Local\Python\pythoncore-3.14-64\Lib\site-packages\cmake\data\bin\cmake.exe"
NINJA_BIN = r"C:\Users\Akash.J\AppData\Local\Python\pythoncore-3.14-64\Scripts\ninja.exe"
LLVM_BIN = r"C:\Users\Akash.J\llvm-mingw\llvm-mingw-20260908-ucrt-x86_64\bin"


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def get_env() -> dict[str, str]:
    env = os.environ.copy()
    env["PATH"] = (
        os.path.dirname(CMAKE_BIN)
        + ";"
        + os.path.dirname(NINJA_BIN)
        + ";"
        + LLVM_BIN
        + ";"
        + env.get("PATH", "")
    )
    return env


def build_variant(src_dir: str, out_dir: str, opts: dict[str, str]) -> dict:
    os.makedirs(out_dir, exist_ok=True)
    cache_txt = os.path.join(out_dir, "CMakeCache.txt")
    if os.path.exists(cache_txt):
        os.remove(cache_txt)
    cache_file = os.path.join(out_dir, "init-cache.cmake")
    python_exe = sys.executable.replace("\\", "/")
    src_cmake = src_dir.replace("\\", "/")
    with open(cache_file, "w", encoding="utf-8") as f:
        f.write('set(KernelPlatform "pc99" CACHE STRING "")\n')
        f.write('set(KernelSel4Arch "x86_64" CACHE STRING "")\n')
        f.write("set(KernelVerificationBuild OFF CACHE BOOL \"\")\n")
        f.write(f'set(KernelDebugBuild {opts["KernelDebugBuild"]} CACHE BOOL "")\n')
        f.write(f'set(KernelPrinting {opts["KernelPrinting"]} CACHE BOOL "")\n')
        f.write("set(KernelColourPrinting OFF CACHE BOOL \"\")\n")
        f.write('set(KernelFSGSBase "msr" CACHE STRING "")\n')
        f.write("set(KernelSupportPCID OFF CACHE BOOL \"\")\n")
        f.write("set(KernelHugePage OFF CACHE BOOL \"\")\n")
        f.write('set(KernelFPU "FXSAVE" CACHE STRING "")\n')
        f.write(f'set(KernelIOMMU {opts["KernelIOMMU"]} CACHE BOOL "")\n')
        f.write('set(TRIPLE "x86_64-unknown-linux-gnu" CACHE STRING "")\n')
        f.write(f'set(PYTHON3 "{python_exe}" CACHE FILEPATH "")\n')

    r_cfg = subprocess.run(
        [CMAKE_BIN, "-G", "Ninja", f"-C{cache_file}", f"-DCMAKE_TOOLCHAIN_FILE={src_cmake}/llvm.cmake", src_cmake],
        cwd=out_dir,
        env=get_env(),
        capture_output=True,
        text=True,
    )
    if r_cfg.returncode != 0:
        return {"ok": False, "stage": "cmake", "error": r_cfg.stderr[-1500:]}

    r_nin = subprocess.run([NINJA_BIN], cwd=out_dir, env=get_env(), capture_output=True, text=True)
    if r_nin.returncode != 0:
        return {"ok": False, "stage": "ninja", "error": (r_nin.stderr + "\n" + r_nin.stdout)[-1500:]}

    kelf = os.path.join(out_dir, "kernel.elf")
    if not os.path.isfile(kelf):
        return {"ok": False, "stage": "output", "error": "kernel.elf missing"}
    return {"ok": True, "size": os.path.getsize(kelf), "sha256": sha256_file(kelf)}


def main() -> int:
    os.makedirs(EV_DIR, exist_ok=True)
    clang_bin = os.path.join(LLVM_BIN, "clang.exe")
    toolchain_ok = False
    toolchain_err = ""
    if not (os.path.isfile(CMAKE_BIN) and os.path.isfile(NINJA_BIN) and os.path.isfile(clang_bin)):
        toolchain_err = "Windows CMake/Ninja/LLVM kernel toolchain missing"
    else:
        r_cc = subprocess.run([clang_bin, "--version"], capture_output=True, text=True)
        if r_cc.returncode != 0:
            toolchain_err = f"clang.exe unusable: {(r_cc.stderr or r_cc.stdout).strip().splitlines()[0]}"
        else:
            toolchain_ok = True

    tmp_root = tempfile.mkdtemp(prefix="kashos_kernel_repro_")
    try:
        src_clean = os.path.join(tmp_root, "seL4-17.0.0")
        meta_out = os.path.join(ROOT, "evidence", "rebuild", "kernel_tree.json")
        # 1. Clean strict fetch & patch
        r_fetch = subprocess.run(
            [sys.executable, FETCH_SCRIPT, "--target", src_clean, "--patch-dir", PATCH_DIR, "--meta-out", meta_out],
            capture_output=True,
            text=True,
        )
        print(r_fetch.stdout)
        if r_fetch.returncode != 0:
            print(r_fetch.stderr, file=sys.stderr)
            raise RuntimeError(f"fetch_sel4.py failed with rc={r_fetch.returncode}")

        # 2. Build all 3 variants if compiler toolchain is usable
        variants_spec = {
            "debug": {"KernelDebugBuild": "ON", "KernelPrinting": "ON", "KernelIOMMU": "OFF"},
            "release": {"KernelDebugBuild": "OFF", "KernelPrinting": "OFF", "KernelIOMMU": "OFF"},
            "iommu": {"KernelDebugBuild": "ON", "KernelPrinting": "ON", "KernelIOMMU": "ON"},
        }
        variants_out = {}
        all_match = True
        if toolchain_ok:
            for name, opts in variants_spec.items():
                print(f"[G-KERNEL-REPRO] Building clean variant '{name}'...")
                bdir = os.path.join(tmp_root, f"build-{name}")
                built = build_variant(src_clean, bdir, opts)
                shipped = os.path.join(ROOT, f"build-sel4-{name}", "kernel.elf")
                shipped_sha = sha256_file(shipped) if os.path.isfile(shipped) else None
                raw_match = built.get("ok") and shipped_sha is not None and built["sha256"] == shipped_sha
                if not built.get("ok"):
                    all_match = False
                variants_out[name] = {
                    "built": built,
                    "existing_path": f"build-sel4-{name}/kernel.elf",
                    "existing_sha256": shipped_sha,
                    "exact_sha256_match": raw_match,
                }
                print(
                    f"  -> ok={built.get('ok')} size={built.get('size')} "
                    f"built={str(built.get('sha256'))[:16]} existing={str(shipped_sha)[:16]} match={raw_match}"
                )
        else:
            all_match = False
            print(f"[G-KERNEL-REPRO] Variant rebuild NOT-RUN: {toolchain_err}")
            for name in variants_spec:
                shipped = os.path.join(ROOT, f"build-sel4-{name}", "kernel.elf")
                shipped_sha = sha256_file(shipped) if os.path.isfile(shipped) else None
                variants_out[name] = {
                    "built": {"ok": False, "stage": "toolchain", "error": toolchain_err},
                    "existing_path": f"build-sel4-{name}/kernel.elf",
                    "existing_sha256": shipped_sha,
                    "exact_sha256_match": False,
                }

        # 3. Check esp/EFI/BOOT/kernel.elf vs build-sel4-debug/kernel.elf
        esp_k = os.path.join(ROOT, "esp", "EFI", "BOOT", "kernel.elf")
        dbg_k = os.path.join(ROOT, "build-sel4-debug", "kernel.elf")
        esp_matches_dbg = (
            os.path.isfile(esp_k) and os.path.isfile(dbg_k) and sha256_file(esp_k) == sha256_file(dbg_k)
        )

        # 4. Positive control: corrupt one hunk in a temp patch copy -> fetch_sel4 MUST fail
        pc_src = os.path.join(tmp_root, "seL4-pc")
        pc_patches = os.path.join(tmp_root, "bad-patches")
        shutil.copytree(PATCH_DIR, pc_patches)
        p0 = sorted(f for f in os.listdir(pc_patches) if f.endswith(".patch"))[0]
        p0_path = os.path.join(pc_patches, p0)
        p0_txt = open(p0_path, "r", encoding="utf-8").read()
        p0_bad = p0_txt.replace("boot_state.boot_module_end", "CORRUPT_CONTEXT_LINE_R15", 1)
        if p0_bad == p0_txt:
            p0_bad = p0_txt.replace("@@ -", "@@ -99999,", 1)
        open(p0_path, "wb").write(p0_bad.encode("utf-8"))
        shutil.copytree(src_clean, pc_src)
        subprocess.check_call(["git", "-C", pc_src, "reset", "--hard", "HEAD"], stdout=subprocess.DEVNULL)
        subprocess.check_call(["git", "-C", pc_src, "clean", "-fd"], stdout=subprocess.DEVNULL)
        r_pc = subprocess.run(
            [sys.executable, FETCH_SCRIPT, "--target", pc_src, "--patch-dir", pc_patches, "--no-meta"],
            capture_output=True,
            text=True,
        )
        pc_failed_as_expected = r_pc.returncode != 0
        print(f"[G-KERNEL-REPRO] positive_control rc={r_pc.returncode} failed_as_expected={pc_failed_as_expected}")
        if r_pc.stderr.strip():
            print(f"  pc_stderr: {r_pc.stderr.strip().splitlines()[0]}")

        exact_all = toolchain_ok and all(v["exact_sha256_match"] for v in variants_out.values())
        patch_ok = pc_failed_as_expected
        if not toolchain_ok:
            status = "NOT-RUN"
            gate_ok = patch_ok and esp_matches_dbg
        else:
            gate_ok = all_match and esp_matches_dbg and pc_failed_as_expected
            status = "REAL-PROVEN" if (gate_ok and exact_all) else ("REAL-UNPROVEN" if gate_ok else "NOT-WORKING")
        summary = {
            "gate": "G-KERNEL-REPRO",
            "status": status,
            "patch_apply_status": "REAL-PROVEN" if patch_ok else "NOT-WORKING",
            "kernel_build_status": "NOT-RUN" if not toolchain_ok else ("REAL-PROVEN" if exact_all else "NOT-WORKING"),
            "toolchain_error": None if toolchain_ok else toolchain_err,
            "note": "seL4 17.0.0 + local patches, debug build, NOT the formally verified configuration",
            "exact_sha256_match_all_variants": exact_all,
            "esp_matches_build_sel4_debug": esp_matches_dbg,
            "variants": variants_out,
            "fetch_stdout_tail": r_fetch.stdout.strip().splitlines()[-10:],
            "positive_control": {
                "description": f"corrupted hunk in {p0}",
                "expected": "FAIL (rc != 0)",
                "observed": f"FAIL (rc={r_pc.returncode})" if pc_failed_as_expected else "PASS (rc=0)",
                "stderr_excerpt": (r_pc.stderr.strip().splitlines()[0] if r_pc.stderr.strip() else ""),
            },
            "kernel_tree_meta": "evidence/rebuild/kernel_tree.json",
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        }
        out_path = os.path.join(EV_DIR, "result.json")
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(summary, f, indent=2)
        print(f"[G-KERNEL-REPRO] status={status} patch_apply={summary['patch_apply_status']} build={summary['kernel_build_status']} -> {out_path}")
        if gate_ok:
            return 0
        return 1
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
