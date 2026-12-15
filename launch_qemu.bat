@echo off
echo ===================================================
echo     Launching KashOS v0.3 in Windows QEMU (GUI)
echo ===================================================
set "QEMU=C:\Users\Akash.J\qemu\qemu-system-x86_64.exe"
set "OVMF=C:\Users\Akash.J\qemu\share\edk2-x86_64-code.fd"
"%QEMU%" -machine q35 -cpu qemu64,+rdrand,+rdseed,+aes,+nx,+smep,+smap -m 1024 -smp 2 ^
    -drive if=pflash,format=raw,readonly=on,file="%OVMF%" ^
    -drive file="%~dp0kashos-uefi.img",format=raw,if=ide ^
    -device qemu-xhci,id=xhci -device usb-tablet,bus=xhci.0 ^
    -netdev user,id=net0 -device e1000,netdev=net0 ^
    -serial stdio
pause
