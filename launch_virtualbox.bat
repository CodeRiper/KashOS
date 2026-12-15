@echo off
echo ===================================================
echo     Launching KashOS v0.3 in VirtualBox (GUI)
echo ===================================================
set "VBOX=C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
"%VBOX%" showvminfo "KashOS-v0.3" >nul 2>&1
if errorlevel 1 (
    echo [+] Registering KashOS-v0.3 VirtualBox VM...
    "%VBOX%" createvm --name "KashOS-v0.3" --ostype Other_64 --register
    "%VBOX%" storagectl "KashOS-v0.3" --name "SATA" --add sata --controller IntelAhci --portcount 4
    "%VBOX%" storageattach "KashOS-v0.3" --storagectl "SATA" --port 0 --device 0 --type hdd --medium "%~dp0kashos-uefi.vdi"
)
"%VBOX%" modifyvm "KashOS-v0.3" --memory 1024 --cpus 2 --firmware efi --graphicscontroller vmsvga --vram 128 --nic1 nat --nic-type1 82540EM --mouse ps2 --keyboard ps2 --usb-xhci on >nul 2>&1
"%VBOX%" startvm "KashOS-v0.3" --type gui
pause
