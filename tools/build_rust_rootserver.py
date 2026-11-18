#!/usr/bin/env python3
"""
Compiles all isolated seL4 Protection Domain ELFs (`policy_pd`, `kashfs_pd`, `refmon_pd`,
`cell_pd`, `input_pd`, `ui_pd`) and the Rust seL4 Root Task (`kash-rootserver`),
validates ELF64 / 0x1000000 entrypoint, and deploys `rootserver.elf` to `esp/EFI/BOOT/`.
"""

import os
import shutil
import subprocess
import sys
from elftools.elf.elffile import ELFFile

CHILD_PDS = [
    "policy_pd",
    "kashfs_pd",
    "refmon_pd",
    "cell_pd",
    "input_pd",
    "ui_pd",
    "storage_pd",
    "installer_pd",
    "net_pd",
    "gateway_pd",
    "usb_pd",
]


def main():
    root_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    linter = os.path.join(root_dir, "tools", "no_fake_check.py")
    lint_res = subprocess.run([sys.executable, linter], cwd=root_dir)
    if lint_res.returncode != 0:
        print("BUILD ABORTED: tools/no_fake_check.py failed.")
        return False

    pd_dir = os.path.join(root_dir, "kash-os-v0.3", "kash-os", "pd")
    rel_dir = os.path.join(pd_dir, "target", "x86_64-unknown-none", "release")
    out_elf = os.path.join(root_dir, "build-sel4-test", "rootserver.elf")
    sys.path.insert(0, os.path.join(root_dir, "tools"))
    from kash_env import get_llvm_tool
    strip_bin = get_llvm_tool("llvm-strip")

    os.makedirs(os.path.dirname(out_elf), exist_ok=True)

    # 1. Build all child protection domain ELFs first so include_bytes! picks up fresh binaries
    print("Compiling child Protection Domain ELFs (x86_64-unknown-none)...")
    pd_args = ["cargo", "build", "--release", "--target", "x86_64-unknown-none", "--offline"]
    for pd in CHILD_PDS:
        pd_args.extend(["-p", pd])

    res_pds = subprocess.run(pd_args, cwd=pd_dir, capture_output=True, text=True)
    if res_pds.returncode != 0:
        print("ERROR: Child PD compilation failed:\n", res_pds.stdout, res_pds.stderr)
        return False

    for pd in CHILD_PDS:
        src = os.path.join(rel_dir, pd)
        dst = os.path.join(rel_dir, f"{pd}.stripped")
        res_s = subprocess.run([strip_bin, "--strip-all", "-o", dst, src], capture_output=True, text=True)
        if res_s.returncode != 0:
            print(f"ERROR: llvm-strip failed for {pd}:\n", res_s.stderr)
            return False

    # 2. Build rootserver embedding the fresh stripped child PDs + kashfs + kash-wg
    print("Compiling Rust seL4 Root Task (`kash-rootserver`)...")
    res_root = subprocess.run(
        ["cargo", "build", "--release", "--target", "x86_64-unknown-none", "-p", "kash-rootserver", "--offline"],
        cwd=pd_dir,
        capture_output=True,
        text=True,
    )
    if res_root.returncode != 0:
        print("ERROR: kash-rootserver compilation failed:\n", res_root.stdout, res_root.stderr)
        return False

    root_bin = os.path.join(rel_dir, "kash-rootserver")
    res_strip = subprocess.run([strip_bin, "--strip-all", "-o", out_elf, root_bin], capture_output=True, text=True)
    if res_strip.returncode != 0:
        print("ERROR: llvm-strip failed for rootserver:\n", res_strip.stderr)
        return False

    elf_size = os.path.getsize(out_elf)
    print(f"SUCCESS: Compiled {out_elf} ({elf_size} bytes)")
    assert elf_size < (0x03000000 - 0x02000000), f"rootserver.elf ({elf_size} B) exceeds 16 MiB BIOS module slot!"

    with open(out_elf, "rb") as f:
        elf = ELFFile(f)
        assert elf.elfclass == 64, f"Expected 64-bit ELF, got {elf.elfclass}"
        assert elf.header["e_machine"] == "EM_X86_64", f"Expected EM_X86_64, got {elf.header['e_machine']}"
        entry = elf.header["e_entry"]
        print(f"Validated rootserver.elf: Entry=0x{entry:x}, Type={elf.header['e_type']}")
        assert entry == 0x1000000, f"Expected entrypoint 0x1000000, got 0x{entry:x}"

    dest2 = os.path.join(root_dir, "esp", "EFI", "BOOT", "rootserver.elf")
    shutil.copy2(out_elf, dest2)
    print(f"Copied to {dest2}")

    try:
        from create_efi_disk import create_fat32_esp_image
        uefi_img = os.path.join(root_dir, "kashos-uefi.img")
        bootx64 = os.path.join(root_dir, "esp", "EFI", "BOOT", "BOOTX64.EFI")
        create_fat32_esp_image(bootx64, uefi_img, total_size_mb=160, rootsrv_path=dest2)
        print(f"Regenerated {uefi_img}")
    except Exception as e:
        print(f"Warning: Could not regenerate kashos-uefi.img: {e}")

    return True


if __name__ == "__main__":
    if not main():
        sys.exit(1)
