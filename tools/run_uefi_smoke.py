import os
import subprocess
import time
import sys

def main():
    os.makedirs('tests', exist_ok=True)
    serial_log = os.path.abspath('tests/qemu_serial.log')
    debug_log = os.path.abspath('tests/qemu_debug.log')

    if os.path.exists(serial_log):
        os.remove(serial_log)
    if os.path.exists(debug_log):
        os.remove(debug_log)

    qemu_cmd = [
        r'C:\Users\Akash.J\qemu\qemu-system-x86_64.exe',
        '-drive', r'if=pflash,format=raw,readonly=on,file=C:\Users\Akash.J\qemu\share\edk2-x86_64-code.fd',
        '-drive', r'file=kashos-uefi.img,format=raw,if=ide',
        '-m', '512',
        '-serial', f'file:{serial_log}',
        '-d', 'int,cpu_reset',
        '-no-reboot',
        '-D', debug_log,
        '-display', 'none'
    ]

    print("Launching QEMU UEFI Staged Boot...")
    p = subprocess.Popen(qemu_cmd)
    time.sleep(8)
    p.kill()
    p.wait()

    print("\n--- RAW QEMU SERIAL OUTPUT ---")
    if os.path.exists(serial_log):
        with open(serial_log, 'r', errors='replace') as f:
            content = f.read()
            print(content)
    else:
        print("NO SERIAL LOG GENERATED!")

    print("\n--- DEBUG LOG TAIL (checking for triple fault / reset) ---")
    if os.path.exists(debug_log):
        with open(debug_log, 'r', errors='replace') as f:
            lines = f.readlines()
            for line in lines[-20:]:
                print(line.strip())
            full = "".join(lines)
            if "Triple fault" in full:
                print("FAILED: TRIPLE FAULT DETECTED!")
            else:
                print("NO TRIPLE FAULT DETECTED.")
    else:
        print("NO DEBUG LOG GENERATED.")

if __name__ == '__main__':
    main()
