@echo off
echo ===================================================
echo     Launching KashOS v0.3 in QEMU (UEFI GOP)
echo ===================================================
"C:\Users\Akash.J\qemu\qemu-system-x86_64.exe" -drive if=pflash,format=raw,readonly=on,file="C:\Users\Akash.J\qemu\share\edk2-x86_64-code.fd" -drive file=kashos-uefi.img,format=raw -m 2048 -vga std
pause
