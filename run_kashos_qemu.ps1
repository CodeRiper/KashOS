# Launch KashOS in QEMU with visible SDL window
$OVMF = "C:\Users\Akash.J\qemu\share\edk2-x86_64-code.fd"
$DISK = "dist\kashos.img"
$LOG = "evidence\live_user_serial.log"

Write-Host "=================================================================" -ForegroundColor Cyan
Write-Host "  Starting KashOS v0.3 Live Native QEMU Session..." -ForegroundColor Green
Write-Host "  Passphrase: kashos" -ForegroundColor Yellow
Write-Host "=================================================================" -ForegroundColor Cyan

qemu-system-x86_64 -drive "if=pflash,format=raw,readonly=on,file=$OVMF" -drive "file=$DISK,format=raw,if=ide" -m 1024 -smp 2 -vga std -display sdl -serial "file:$LOG"
