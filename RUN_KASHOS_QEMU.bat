@echo off
title KashOS v0.3 - Live Native Session
cd /d "%~dp0"
echo =================================================================
echo   KashOS v0.3 Live Native QEMU Session
echo =================================================================
echo   - Firmware: EDK2 / OVMF UEFI x86_64
echo   - Microkernel: seL4 17.0.0
echo   - Disk Image: dist\kashos.img
echo   - Display: SDL Window (Interactive)
echo   - Background Serial: evidence\live_user_serial.log
echo.
echo   Passphrase: kashos
echo =================================================================
echo.
qemu-system-x86_64 -drive if=pflash,format=raw,readonly=on,file="C:\Users\Akash.J\qemu\share\edk2-x86_64-code.fd" -drive file="dist\kashos.img",format=raw,if=ide -m 1024 -smp 2 -vga std -display sdl -serial file:"evidence\live_user_serial.log"
pause
