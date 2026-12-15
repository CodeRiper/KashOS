@echo off
echo ===================================================
echo     Building ^& Deploying KashOS v0.3
echo ===================================================

python tools\no_fake_check.py
if %errorlevel% neq 0 (
    echo Zero-simulation gate failed! Aborting build.
    exit /b %errorlevel%
)

echo [1/4] Compiling Bare-Metal UEFI Release Binary...
cargo build --manifest-path kash-os-uefi/Cargo.toml --target x86_64-unknown-uefi --release
if %errorlevel% neq 0 (
    echo Compilation failed!
    pause
    exit /b %errorlevel%
)

echo [2/4] Updating EFI System Partition payload...
copy /Y "kash-os-uefi\target\x86_64-unknown-uefi\release\kash-os-uefi.efi" "esp\EFI\BOOT\BOOTX64.EFI"

echo [3/4] Generating 128MB FAT32 ESP Disk Image...
python tools\create_efi_disk.py
if %errorlevel% neq 0 (
    echo Disk image generation failed!
    pause
    exit /b %errorlevel%
)

echo [4/4] Updating VirtualBox VDI Disk...
"C:\Program Files\Oracle\VirtualBox\VBoxManage.exe" storageattach "KashOS-v0.3" --storagectl "SATA" --port 0 --device 0 --type hdd --medium none >nul 2>&1
"C:\Program Files\Oracle\VirtualBox\VBoxManage.exe" closemedium disk "%~dp0kashos-uefi.vdi" --delete >nul 2>&1
"C:\Program Files\Oracle\VirtualBox\VBoxManage.exe" convertfromraw "kashos-uefi.img" "kashos-uefi.vdi" --format VDI
"C:\Program Files\Oracle\VirtualBox\VBoxManage.exe" storageattach "KashOS-v0.3" --storagectl "SATA" --port 0 --device 0 --type hdd --medium "%~dp0kashos-uefi.vdi"
"C:\Program Files\Oracle\VirtualBox\VBoxManage.exe" modifyvm "KashOS-v0.3" --mouse ps2 --keyboard ps2 >nul 2>&1

echo ===================================================
echo Deployment complete! Run launch_virtualbox.bat to start.
echo ===================================================
pause
