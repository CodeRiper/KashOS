import os
import subprocess
import shutil
import sys
import hashlib

CMAKE_BIN = r'C:\Users\Akash.J\AppData\Local\Python\pythoncore-3.14-64\Lib\site-packages\cmake\data\bin\cmake.exe'
NINJA_BIN = r'C:\Users\Akash.J\AppData\Local\Python\pythoncore-3.14-64\Scripts\ninja.exe'
OBJCOPY_BIN = r'C:\Users\Akash.J\llvm-mingw\llvm-mingw-20260908-ucrt-x86_64\bin\llvm-objcopy.exe'
STRINGS_BIN = r'C:\Users\Akash.J\llvm-mingw\llvm-mingw-20260908-ucrt-x86_64\bin\llvm-strings.exe'
SRC_DIR = os.path.abspath('seL4-17.0.0')

def get_env():
    env = os.environ.copy()
    env['PATH'] = (
        r'C:\Users\Akash.J\AppData\Local\Python\pythoncore-3.14-64\Lib\site-packages\cmake\data\bin;'
        r'C:\Users\Akash.J\AppData\Local\Python\pythoncore-3.14-64\Scripts;'
        r'C:\Users\Akash.J\llvm-mingw\llvm-mingw-20260908-ucrt-x86_64\bin;'
        + env.get('PATH', '')
    )
    return env

def build_variant(variant_name, config_opts):
    build_dir = os.path.abspath(f'build-sel4-{variant_name}')
    os.makedirs(build_dir, exist_ok=True)

    cache_txt = os.path.join(build_dir, 'CMakeCache.txt')
    if os.path.exists(cache_txt):
        os.remove(cache_txt)

    cache_file = os.path.join(build_dir, 'init-cache.cmake')
    python_exe = sys.executable.replace('\\', '/')
    with open(cache_file, 'w', encoding='utf-8') as f:
        f.write('set(KernelPlatform "pc99" CACHE STRING "")\n')
        f.write('set(KernelSel4Arch "x86_64" CACHE STRING "")\n')
        f.write('set(KernelVerificationBuild OFF CACHE BOOL "")\n')
        f.write(f'set(KernelDebugBuild {config_opts.get("KernelDebugBuild", "ON")} CACHE BOOL "")\n')
        f.write(f'set(KernelPrinting {config_opts.get("KernelPrinting", "ON")} CACHE BOOL "")\n')
        f.write('set(KernelColourPrinting OFF CACHE BOOL "")\n')
        f.write('set(KernelFSGSBase "msr" CACHE STRING "")\n')
        f.write('set(KernelSupportPCID OFF CACHE BOOL "")\n')
        f.write('set(KernelHugePage OFF CACHE BOOL "")\n')
        f.write('set(KernelFPU "FXSAVE" CACHE STRING "")\n')
        f.write(f'set(KernelIOMMU {config_opts.get("KernelIOMMU", "OFF")} CACHE BOOL "")\n')
        f.write('set(TRIPLE "x86_64-unknown-linux-gnu" CACHE STRING "")\n')
        f.write(f'set(PYTHON3 "{python_exe}" CACHE FILEPATH "")\n')

    cmd = [
        CMAKE_BIN,
        '-G', 'Ninja',
        f'-C{cache_file}',
        f'-DCMAKE_TOOLCHAIN_FILE={SRC_DIR}/llvm.cmake',
        SRC_DIR
    ]

    print(f"=== Configuring variant: {variant_name} ===")
    res = subprocess.run(cmd, cwd=build_dir, env=get_env(), capture_output=True, text=True)
    if res.returncode != 0:
        print(f"[{variant_name}] CMake FAILED:\n", res.stderr[-2000:])
        return False, None, res.stderr

    print(f"=== Building variant: {variant_name} with Ninja ===")
    res_ninja = subprocess.run([NINJA_BIN], cwd=build_dir, env=get_env(), capture_output=True, text=True)
    if res_ninja.returncode != 0:
        print(f"[{variant_name}] Ninja FAILED:\n", res_ninja.stderr[-2000:], res_ninja.stdout[-2000:])
        return False, None, res_ninja.stderr + "\n" + res_ninja.stdout

    kernel_elf = os.path.join(build_dir, 'kernel.elf')
    if not os.path.exists(kernel_elf):
        return False, None, "kernel.elf not found after build"

    # Also build kernel32.elf
    kernel32_elf = os.path.join(build_dir, 'kernel32.elf')
    subprocess.run([OBJCOPY_BIN, '-O', 'elf32-i386', kernel_elf, kernel32_elf], capture_output=True, text=True)

    with open(kernel_elf, 'rb') as f:
        sha = hashlib.sha256(f.read()).hexdigest()

    size = os.path.getsize(kernel_elf)
    print(f"[{variant_name}] SUCCESS: kernel.elf size={size} bytes sha256={sha}")
    return True, {'path': kernel_elf, 'size': size, 'sha256': sha}, None

def main():
    variants = {
        'debug': {'KernelDebugBuild': 'ON', 'KernelPrinting': 'ON', 'KernelIOMMU': 'OFF'},
        'release': {'KernelDebugBuild': 'OFF', 'KernelPrinting': 'OFF', 'KernelIOMMU': 'OFF'},
        'iommu': {'KernelDebugBuild': 'ON', 'KernelPrinting': 'ON', 'KernelIOMMU': 'ON'},
    }
    results = {}
    for name, opts in variants.items():
        ok, meta, err = build_variant(name, opts)
        results[name] = {'success': ok, 'meta': meta, 'error': err}

    print("\nSummary:")
    for name, r in results.items():
        if r['success']:
            print(f"  {name}: PASS (size={r['meta']['size']}, sha256={r['meta']['sha256']})")
        else:
            print(f"  {name}: FAILED / BLOCKED")

if __name__ == '__main__':
    main()
