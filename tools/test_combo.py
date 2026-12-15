import os, subprocess, socket, time, sys
from build_iso import build_hybrid_iso, KERNEL_RELEASE_ELF, ROOTSERVER_RELEASE_ELF
from kash_env import get_qemu_bin, get_ovmf_code

test_iso = os.path.abspath('dist/test_release_full.iso')
build_hybrid_iso(test_iso, kernel_p=KERNEL_RELEASE_ELF, rootsrv_p=ROOTSERVER_RELEASE_ELF, is_release=True)

qemu = get_qemu_bin()
ovmf = get_ovmf_code()
ppm = os.path.abspath('test_combo.ppm')
log = os.path.abspath('test_combo.log')
for p in (ppm, log):
    if os.path.exists(p): os.remove(p)

cmd = [
    qemu, '-machine', 'q35', '-cpu', 'Haswell', '-smp', '2', '-accel', 'tcg',
    '-drive', f'if=pflash,format=raw,readonly=on,file={ovmf}',
    '-cdrom', test_iso, '-m', '512', '-vga', 'std', '-display', 'none',
    '-monitor', 'tcp:127.0.0.1:55996,server,nowait',
    '-serial', f'file:{log}', '-no-reboot'
]
p = subprocess.Popen(cmd)
time.sleep(35)
s = socket.create_connection(('127.0.0.1', 55996), timeout=5)
ppm_clean = ppm.replace('\\', '/')
s.sendall(f'screendump "{ppm_clean}"\n'.encode())
time.sleep(2)
s.sendall(b'quit\n')
try: p.wait(timeout=5)
except Exception: p.kill()

if os.path.exists(ppm):
    with open(ppm, 'rb') as f:
        f.seek(15)
        d = f.read()
    print('PPM size:', os.path.getsize(ppm), 'unique bytes:', len(set(d)), 'has prompt color:', b'\x11\x18\x27' in d)
if os.path.exists(log):
    print('Serial log tail:')
    lines = open(log, errors='ignore').readlines()
    for l in lines[-15:]: print(' ', l.strip())
