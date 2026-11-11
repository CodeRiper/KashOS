import os
import subprocess
import shutil
import sys

def main():
    build_dir = os.path.abspath('build-sel4-test')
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
        f.write('set(KernelDebugBuild ON CACHE BOOL "")\n')
        f.write('set(KernelPrinting ON CACHE BOOL "")\n')
        f.write('set(KernelColourPrinting OFF CACHE BOOL "")\n')
        f.write('set(KernelFSGSBase "msr" CACHE STRING "")\n')
        f.write('set(KernelSupportPCID OFF CACHE BOOL "")\n')
        f.write('set(KernelHugePage OFF CACHE BOOL "")\n')
        f.write('set(KernelFPU "FXSAVE" CACHE STRING "")\n')
        f.write('set(KernelIOMMU OFF CACHE BOOL "")\n')
        f.write('set(TRIPLE "x86_64-unknown-linux-gnu" CACHE STRING "")\n')
        f.write(f'set(PYTHON3 "{python_exe}" CACHE FILEPATH "")\n')

    cmake_bin = r'C:\Users\Akash.J\AppData\Local\Python\pythoncore-3.14-64\Lib\site-packages\cmake\data\bin\cmake.exe'
    ninja_bin = r'C:\Users\Akash.J\AppData\Local\Python\pythoncore-3.14-64\Scripts\ninja.exe'
    objcopy_bin = r'C:\Users\Akash.J\llvm-mingw\llvm-mingw-20260908-ucrt-x86_64\bin\llvm-objcopy.exe'
    src_dir = os.path.abspath('seL4-17.0.0')

    env = os.environ.copy()
    env['PATH'] = (
        r'C:\Users\Akash.J\AppData\Local\Python\pythoncore-3.14-64\Lib\site-packages\cmake\data\bin;'
        r'C:\Users\Akash.J\AppData\Local\Python\pythoncore-3.14-64\Scripts;'
        r'C:\Users\Akash.J\llvm-mingw\llvm-mingw-20260908-ucrt-x86_64\bin;'
        + env.get('PATH', '')
    )

    cmd = [
        cmake_bin,
        '-G', 'Ninja',
        f'-C{cache_file}',
        f'-DCMAKE_TOOLCHAIN_FILE={src_dir}/llvm.cmake',
        src_dir
    ]

    print("Running CMake on seL4-17.0.0 with llvm.cmake (TRIPLE=x86_64-unknown-linux-gnu)...")
    res = subprocess.run(cmd, cwd=build_dir, env=env, capture_output=True, text=True)
    print("CMake Return code:", res.returncode)
    if res.returncode != 0:
        print("CMake STDERR:\n", res.stderr[-2000:])
        sys.exit(1)

    print("Running Ninja to build seL4 kernel...")
    res_ninja = subprocess.run([ninja_bin], cwd=build_dir, env=env, capture_output=True, text=True)
    print("Ninja Return code:", res_ninja.returncode)
    if res_ninja.returncode != 0:
        print("Ninja STDOUT:\n", res_ninja.stdout[-2000:])
        print("Ninja STDERR:\n", res_ninja.stderr[-2000:])
        sys.exit(1)

    kernel_elf = os.path.join(build_dir, 'kernel.elf')
    if os.path.exists(kernel_elf):
        print(f"SUCCESS: Compiled kernel.elf ({os.path.getsize(kernel_elf)} bytes)")
        dest_esp = os.path.abspath(r'esp\EFI\BOOT\kernel.elf')
        os.makedirs(os.path.dirname(dest_esp), exist_ok=True)
        shutil.copy2(kernel_elf, dest_esp)
        print(f"Copied to {dest_esp}")

        # Milestone A: generate 32-bit Multiboot ELF (elf32-i386)
        kernel32_elf = os.path.join(build_dir, 'kernel32.elf')
        objcopy_cmd = [objcopy_bin, '-O', 'elf32-i386', kernel_elf, kernel32_elf]
        res_oc = subprocess.run(objcopy_cmd, capture_output=True, text=True)
        if res_oc.returncode == 0 and os.path.exists(kernel32_elf):
            print(f"SUCCESS: Generated 32-bit Multiboot image: {kernel32_elf} ({os.path.getsize(kernel32_elf)} bytes)")
        else:
            print("llvm-objcopy error:", res_oc.stderr)

if __name__ == '__main__':
    main()
