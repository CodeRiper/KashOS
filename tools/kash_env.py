#!/usr/bin/env python3
"""
tools/kash_env.py - Environment & Toolchain Discovery for KashOS
Provides portable resolution of QEMU, OVMF, LLVM, CMake, and Python tools,
checking environment variables, tools/config.toml, PATH, and standard directories.
"""

import os
import shutil
import sys

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
CONFIG_TOML = os.path.join(ROOT_DIR, "tools", "config.toml")


def _read_config_toml():
    cfg = {}
    if not os.path.exists(CONFIG_TOML):
        return cfg
    try:
        try:
            import tomllib
            with open(CONFIG_TOML, "rb") as f:
                return tomllib.load(f)
        except ImportError:
            with open(CONFIG_TOML, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#") or line.startswith("["):
                        continue
                    if "=" in line:
                        k, v = line.split("=", 1)
                        k = k.strip()
                        v = v.strip().strip('"').strip("'")
                        cfg[k] = v
    except Exception:
        pass
    return cfg


_CFG = _read_config_toml()


def get_qemu_bin():
    if "QEMU_BIN" in os.environ and os.path.exists(os.environ["QEMU_BIN"]):
        return os.path.abspath(os.environ["QEMU_BIN"])
    q_cfg = _CFG.get("qemu", {}).get("qemu_bin") if isinstance(_CFG.get("qemu"), dict) else _CFG.get("qemu_bin")
    if q_cfg and os.path.exists(q_cfg):
        return os.path.abspath(q_cfg)
    which_q = shutil.which("qemu-system-x86_64")
    if which_q:
        return os.path.abspath(which_q)
    candidates = [
        os.path.expanduser(r"~\qemu\qemu-system-x86_64.exe"),
        r"C:\Program Files\qemu\qemu-system-x86_64.exe",
        r"C:\Program Files (x86)\qemu\qemu-system-x86_64.exe",
        "/usr/bin/qemu-system-x86_64",
        "/usr/local/bin/qemu-system-x86_64",
    ]
    for c in candidates:
        if os.path.exists(c):
            return os.path.abspath(c)
    return "qemu-system-x86_64"


def get_ovmf_code():
    if "OVMF_CODE" in os.environ and os.path.exists(os.environ["OVMF_CODE"]):
        return os.path.abspath(os.environ["OVMF_CODE"])
    o_cfg = _CFG.get("qemu", {}).get("ovmf_code") if isinstance(_CFG.get("qemu"), dict) else _CFG.get("ovmf_code")
    if o_cfg and os.path.exists(o_cfg):
        return os.path.abspath(o_cfg)
    candidates = [
        os.path.expanduser(r"~\qemu\share\edk2-x86_64-code.fd"),
        r"C:\Program Files\qemu\share\edk2-x86_64-code.fd",
        "/usr/share/OVMF/OVMF_CODE.fd",
        "/usr/share/edk2/x64/OVMF_CODE.fd",
        "/usr/share/qemu/edk2-x86_64-code.fd",
    ]
    for c in candidates:
        if os.path.exists(c):
            return os.path.abspath(c)
    return candidates[0]


def get_llvm_tool(tool_name="llvm-strip"):
    env_key = tool_name.upper().replace("-", "_") + "_BIN"
    if env_key in os.environ and os.path.exists(os.environ[env_key]):
        return os.path.abspath(os.environ[env_key])
    which_tool = shutil.which(tool_name) or shutil.which(f"{tool_name}.exe")
    if which_tool:
        return os.path.abspath(which_tool)
    l_dir = _CFG.get("llvm", {}).get("llvm_bin") if isinstance(_CFG.get("llvm"), dict) else _CFG.get("llvm_bin")
    if l_dir:
        cand = os.path.join(l_dir, f"{tool_name}.exe")
        if os.path.exists(cand):
            return os.path.abspath(cand)
        cand2 = os.path.join(l_dir, tool_name)
        if os.path.exists(cand2):
            return os.path.abspath(cand2)
    return tool_name


def _win_to_wsl(path):
    p = os.path.abspath(path)
    if len(p) >= 2 and p[1] == ":":
        drive = p[0].lower()
        rest = p[2:].replace("\\", "/")
        return f"/mnt/{drive}{rest}"
    return p


def strip_elf(src, dst):
    """Strip debug symbols from an ELF binary using llvm-strip, llvm-objcopy, or WSL llvm-strip."""
    import subprocess
    strip_bin = get_llvm_tool("llvm-strip")
    if os.path.isabs(strip_bin) or shutil.which(strip_bin):
        return subprocess.run([strip_bin, "--strip-all", "-o", dst, src], capture_output=True, text=True)
    objcopy_bin = get_llvm_tool("llvm-objcopy")
    if os.path.isabs(objcopy_bin) or shutil.which(objcopy_bin):
        return subprocess.run([objcopy_bin, "--strip-all", src, dst], capture_output=True, text=True)
    if os.name == "nt" and shutil.which("wsl"):
        return subprocess.run(
            ["wsl", "llvm-strip", "--strip-all", "-o", _win_to_wsl(dst), _win_to_wsl(src)],
            capture_output=True,
            text=True,
        )
    return subprocess.run([objcopy_bin, "--strip-all", src, dst], capture_output=True, text=True)
