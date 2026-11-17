import os
import subprocess
import sys

CMAKE_BIN = r'C:\Users\Akash.J\AppData\Local\Python\pythoncore-3.14-64\Lib\site-packages\cmake\data\bin\cmake.exe'
NINJA_BIN = r'C:\Users\Akash.J\AppData\Local\Python\pythoncore-3.14-64\Scripts\ninja.exe'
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

def eval_opt(name, extra_opts):
    bdir = os.path.abspath(f'build-sel4-eval-{name}')
    os.makedirs(bdir, exist_ok=True)
    cache = os.path.join(bdir, 'init-cache.cmake')
    py = sys.executable.replace('\\', '/')
    with open(cache, 'w', encoding='utf-8') as f:
        f.write('set(KernelPlatform "pc99" CACHE STRING "")\n')
        f.write('set(KernelSel4Arch "x86_64" CACHE STRING "")\n')
        f.write('set(KernelVerificationBuild OFF CACHE BOOL "")\n')
        f.write('set(KernelDebugBuild ON CACHE BOOL "")\n')
        f.write('set(KernelPrinting ON CACHE BOOL "")\n')
        f.write('set(KernelFSGSBase "msr" CACHE STRING "")\n')
        f.write('set(KernelSupportPCID OFF CACHE BOOL "")\n')
        f.write('set(KernelHugePage OFF CACHE BOOL "")\n')
        f.write('set(KernelFPU "FXSAVE" CACHE STRING "")\n')
        f.write('set(TRIPLE "x86_64-unknown-linux-gnu" CACHE STRING "")\n')
        f.write(f'set(PYTHON3 "{py}" CACHE FILEPATH "")\n')
        for k, v in extra_opts.items():
            if isinstance(v, bool):
                f.write(f'set({k} {"ON" if v else "OFF"} CACHE BOOL "")\n')
            else:
                f.write(f'set({k} "{v}" CACHE STRING "")\n')

    cmd = [CMAKE_BIN, '-G', 'Ninja', f'-C{cache}', f'-DCMAKE_TOOLCHAIN_FILE={SRC_DIR}/llvm.cmake', SRC_DIR]
    res = subprocess.run(cmd, cwd=bdir, env=get_env(), capture_output=True, text=True)
    print(f'=== EVAL {name} CMake rc={res.returncode} ===')
    if res.returncode != 0:
        print('CMake stderr:\n', res.stderr[-2000:])
        return res.returncode, res.stderr, ""
    
    res_b = subprocess.run([NINJA_BIN], cwd=bdir, env=get_env(), capture_output=True, text=True)
    print(f'=== EVAL {name} Ninja rc={res_b.returncode} ===')
    if res_b.returncode != 0:
        output = (res_b.stderr + "\n" + res_b.stdout)[-3000:]
        print('Ninja error output:\n', output)
        return res_b.returncode, res.stdout, output
    else:
        k = os.path.join(bdir, 'kernel.elf')
        size = 0
        if os.path.exists(k):
            size = os.path.getsize(k)
        print(f'SUCCESS: {k} exists={os.path.exists(k)} size={size}')
        return 0, res.stdout, f"SUCCESS size={size}"

if __name__ == '__main__':
    results = {}
    print("Testing SMP (KernelMaxNumNodes=2)...")
    results['smp'] = eval_opt('smp', {'KernelMaxNumNodes': '2'})
    print("\nTesting MCS (KernelIsMCS=ON)...")
    results['mcs'] = eval_opt('mcs', {'KernelIsMCS': True})
    print("\nTesting VT-x (KernelVTX=ON)...")
    results['vtx'] = eval_opt('vtx', {'KernelVTX': True})
