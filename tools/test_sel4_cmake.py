import os
import subprocess
import shutil

build_dir = os.path.abspath('build-sel4-test')
if os.path.exists(build_dir):
    shutil.rmtree(build_dir)
os.makedirs(build_dir, exist_ok=True)

cache_file = os.path.join(build_dir, 'init-cache.cmake')
with open(cache_file, 'w', encoding='utf-8') as f:
    f.write('set(KernelPlatform "pc99" CACHE STRING "")\n')
    f.write('set(KernelSel4Arch "x86_64" CACHE STRING "")\n')
    f.write('set(VerificationBuild OFF CACHE BOOL "")\n')
    f.write('set(PYTHON3 "C:/Users/Akash.J/AppData/Local/Python/pythoncore-3.14-64/python.exe" CACHE FILEPATH "")\n')

env = os.environ.copy()
env['PATH'] = r'C:\Users\Akash.J\AppData\Local\Python\pythoncore-3.14-64\Scripts;C:\Users\Akash.J\llvm-mingw\llvm-mingw-20260908-ucrt-x86_64\bin;' + env['PATH']
env['PYTHONPATH'] = r'C:\Users\Akash.J\AppData\Local\Python\pythoncore-3.14-64\Lib\site-packages'

cmake_bin = r'C:\Users\Akash.J\AppData\Local\Python\pythoncore-3.14-64\Scripts\cmake.exe'
src_dir = os.path.abspath('seL4-17.0.0')

cmd = [
    cmake_bin,
    '-G', 'Ninja',
    f'-C{cache_file}',
    f'-DCMAKE_TOOLCHAIN_FILE={src_dir}/llvm.cmake',
    '-DTRIPLE=x86_64-unknown-none-elf',
    src_dir
]

print("Running CMake...")
res = subprocess.run(cmd, cwd=build_dir, env=env, capture_output=True, text=True)
print("Return code:", res.returncode)
print("STDOUT:\n", res.stdout[:3000])
if res.stderr:
    print("STDERR:\n", res.stderr[:3000])
