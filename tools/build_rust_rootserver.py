#!/usr/bin/env python3
"""
Compiles the pure Rust seL4 Root Task (pd/rootserver) into rootserver.elf,
validates its ELF64 headers and entrypoint (0x1000000), and deploys it to esp/EFI/BOOT.
"""

import os
import subprocess
import shutil
import sys
from elftools.elf.elffile import ELFFile

def main():
    root_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
    linter = os.path.join(root_dir, 'tools', 'no_fake_check.py')
    lint_res = subprocess.run([sys.executable, linter], cwd=root_dir)
    if lint_res.returncode != 0:
        print("BUILD ABORTED: tools/no_fake_check.py failed.")
        return False

    crate_dir = os.path.join(root_dir, 'kash-os-v0.3', 'kash-os', 'pd', 'rootserver')
    main_rs = os.path.join(crate_dir, 'src', 'main.rs')
    ld_script = os.path.join(crate_dir, 'rootserver.ld')
    out_elf = os.path.join(root_dir, 'build-sel4-test', 'rootserver.elf')
    strip_bin = r'C:\Users\Akash.J\llvm-mingw\llvm-mingw-20260908-ucrt-x86_64\bin\llvm-strip.exe'

    os.makedirs(os.path.dirname(out_elf), exist_ok=True)

    print(f"Compiling Rust seL4 Root Task: {main_rs}...")
    cmd = [
        'rustc',
        '--edition=2021',
        '--target', 'x86_64-unknown-none',
        '-C', 'opt-level=3',
        '-C', 'lto=fat',
        '-C', 'codegen-units=1',
        '-C', 'panic=abort',
        '-C', 'relocation-model=static',
        '-C', 'link-arg=-static',
        f'-C', f'link-arg=-T{ld_script}',
        main_rs,
        '-o', out_elf
    ]

    res = subprocess.run(cmd, capture_output=True, text=True, cwd=crate_dir)
    if res.returncode != 0:
        print("ERROR: rustc compilation failed:\n", res.stderr)
        return False

    # Strip symbols
    res_strip = subprocess.run([strip_bin, '--strip-all', out_elf], capture_output=True, text=True)
    if res_strip.returncode != 0:
        print("WARNING: llvm-strip failed:\n", res_strip.stderr)

    elf_size = os.path.getsize(out_elf)
    print(f"SUCCESS: Compiled {out_elf} ({elf_size} bytes)")

    # Validate ELF
    with open(out_elf, 'rb') as f:
        elf = ELFFile(f)
        assert elf.elfclass == 64, f"Expected 64-bit ELF, got {elf.elfclass}"
        assert elf.header['e_machine'] == 'EM_X86_64', f"Expected EM_X86_64, got {elf.header['e_machine']}"
        entry = elf.header['e_entry']
        print(f"Validated rootserver.elf: Entry=0x{entry:x}, Type={elf.header['e_type']}")
        assert entry == 0x1000000, f"Expected entrypoint 0x1000000, got 0x{entry:x}"

    # Deploy
    dest2 = os.path.join(root_dir, 'esp', 'EFI', 'BOOT', 'rootserver.elf')
    shutil.copy2(out_elf, dest2)
    print(f"Copied to {dest2}")
    return True

if __name__ == '__main__':
    if not main():
        sys.exit(1)
