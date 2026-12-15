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

    # 0. Build and sign all isolated `.kapp` application bundles BEFORE rootserver embeds them
    build_kapps_script = os.path.join(root_dir, "tools", "build_kapps.py")
    res_kapps = subprocess.run([sys.executable, build_kapps_script, "--selftest"], cwd=root_dir)
    if res_kapps.returncode != 0:
        print("BUILD ABORTED: tools/build_kapps.py failed.")
        return False

    # 1a. Build selftest child PDs + selftest rootserver
    print("Compiling child Protection Domain ELFs (selftest mode)...")
    pd_st_args = [
        "cargo", "build", "--release", "--target", "x86_64-unknown-none", "--offline",
        "--features", "pd_rt/selftest,kashfs_pd/selftest,installer_pd/selftest,gateway_pd/selftest,ui_pd/selftest",
    ]
    for pd in CHILD_PDS:
        pd_st_args.extend(["-p", pd])

    res_pds_st = subprocess.run(pd_st_args, cwd=pd_dir, capture_output=True, text=True)
    if res_pds_st.returncode != 0:
        print("ERROR: Child PD (selftest) compilation failed:\n", res_pds_st.stdout, res_pds_st.stderr)
        return False

    for pd in CHILD_PDS:
        src = os.path.join(rel_dir, pd)
        dst = os.path.join(rel_dir, f"{pd}.stripped")
        res_s = subprocess.run([strip_bin, "--strip-all", "-o", dst, src], capture_output=True, text=True)
        if res_s.returncode != 0:
            print(f"ERROR: llvm-strip failed for {pd}:\n", res_s.stderr)
            return False

    print("Compiling Rust seL4 Root Task (`kash-rootserver` - selftest feature)...")
    res_root = subprocess.run(
        ["cargo", "build", "--release", "--target", "x86_64-unknown-none", "-p", "kash-rootserver", "--offline", "--features", "selftest"],
        cwd=pd_dir,
        capture_output=True,
        text=True,
    )
    if res_root.returncode != 0:
        print("ERROR: kash-rootserver (selftest) compilation failed:\n", res_root.stdout, res_root.stderr)
        return False

    root_bin = os.path.join(rel_dir, "kash-rootserver")
    out_selftest = os.path.join(root_dir, "build-sel4-test", "rootserver-selftest.elf")
    res_strip = subprocess.run([strip_bin, "--strip-all", "-o", out_selftest, root_bin], capture_output=True, text=True)
    if res_strip.returncode != 0:
        print("ERROR: llvm-strip failed for selftest rootserver:\n", res_strip.stderr)
        return False
    print(f"SUCCESS: Compiled selftest rootserver: {out_selftest} ({os.path.getsize(out_selftest)} bytes)")

    # 1b. Build clean release .kapp bundles + release child PDs (NO selftest feature, RT_DEBUG_PRINT_ENABLED=false) + release rootserver
    res_kapps_rel = subprocess.run([sys.executable, build_kapps_script], cwd=root_dir)
    if res_kapps_rel.returncode != 0:
        print("BUILD ABORTED: tools/build_kapps.py (release) failed.")
        return False
    print("Compiling child Protection Domain ELFs (clean release mode)...")
    pd_args = ["cargo", "build", "--release", "--target", "x86_64-unknown-none", "--offline", "--no-default-features"]
    for pd in CHILD_PDS:
        pd_args.extend(["-p", pd])

    res_pds = subprocess.run(pd_args, cwd=pd_dir, capture_output=True, text=True)
    if res_pds.returncode != 0:
        print("ERROR: Child PD (release) compilation failed:\n", res_pds.stdout, res_pds.stderr)
        return False

    for pd in CHILD_PDS:
        src = os.path.join(rel_dir, pd)
        dst = os.path.join(rel_dir, f"{pd}.stripped")
        res_s = subprocess.run([strip_bin, "--strip-all", "-o", dst, src], capture_output=True, text=True)
        if res_s.returncode != 0:
            print(f"ERROR: llvm-strip failed for {pd} (release):\n", res_s.stderr)
            return False

    print("Compiling Rust seL4 Root Task (`kash-rootserver` - clean release, no selftest)...")
    res_release = subprocess.run(
        ["cargo", "build", "--release", "--target", "x86_64-unknown-none", "-p", "kash-rootserver", "--offline", "--no-default-features"],
        cwd=pd_dir,
        capture_output=True,
        text=True,
    )
    if res_release.returncode != 0:
        print("ERROR: kash-rootserver (release) compilation failed:\n", res_release.stdout, res_release.stderr)
        return False

    out_release = os.path.join(root_dir, "build-sel4-test", "rootserver-release.elf")
    res_strip_rel = subprocess.run([strip_bin, "--strip-all", "-o", out_release, root_bin], capture_output=True, text=True)
    if res_strip_rel.returncode != 0:
        print("ERROR: llvm-strip failed for release rootserver:\n", res_strip_rel.stderr)
        return False
    print(f"SUCCESS: Compiled release rootserver: {out_release} ({os.path.getsize(out_release)} bytes)")

    # 1c. Build UEFI bootloader (selftest + silent release BOOTX64.EFI)
    uefi_dir = os.path.join(root_dir, "kash-os-uefi")
    uefi_efi_src = os.path.join(uefi_dir, "target", "x86_64-unknown-uefi", "release", "kash-os-uefi.efi")
    bootx64_selftest_dst = os.path.join(root_dir, "esp", "EFI", "BOOT", "BOOTX64.EFI")
    bootx64_release_dst = os.path.join(root_dir, "build-sel4-test", "BOOTX64-release.efi")
    print("Compiling UEFI bootloader (`kash-os-uefi` - selftest feature)...")
    res_uefi_st = subprocess.run(
        ["cargo", "build", "--release", "--target", "x86_64-unknown-uefi", "--offline", "--features", "selftest"],
        cwd=uefi_dir,
        capture_output=True,
        text=True,
    )
    if res_uefi_st.returncode != 0:
        print("ERROR: kash-os-uefi (selftest) compilation failed:\n", res_uefi_st.stdout, res_uefi_st.stderr)
        return False
    shutil.copy2(uefi_efi_src, bootx64_selftest_dst)
    print(f"SUCCESS: Compiled selftest BOOTX64.EFI: {bootx64_selftest_dst} ({os.path.getsize(bootx64_selftest_dst)} bytes)")

    print("Compiling UEFI bootloader (`kash-os-uefi` - silent release)...")
    res_uefi_rel = subprocess.run(
        ["cargo", "build", "--release", "--target", "x86_64-unknown-uefi", "--offline", "--no-default-features"],
        cwd=uefi_dir,
        capture_output=True,
        text=True,
    )
    if res_uefi_rel.returncode != 0:
        print("ERROR: kash-os-uefi (release) compilation failed:\n", res_uefi_rel.stdout, res_uefi_rel.stderr)
        return False
    shutil.copy2(uefi_efi_src, bootx64_release_dst)
    print(f"SUCCESS: Compiled release BOOTX64-release.efi: {bootx64_release_dst} ({os.path.getsize(bootx64_release_dst)} bytes)")

    # Default out_elf for backwards compatibility
    shutil.copy2(out_selftest, out_elf)
    shutil.copy2(out_selftest, os.path.join(root_dir, "esp", "EFI", "BOOT", "rootserver.elf"))
    elf_size = os.path.getsize(out_elf)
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
