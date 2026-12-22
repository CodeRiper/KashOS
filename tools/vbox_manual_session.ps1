# tools/vbox_manual_session.ps1 — KashOS Round 14 Part E.1 Manual VirtualBox Checklist Runner
# Creates/resets `KashOS-Manual` (1024 MiB 2 vCPU EFI + optional 96 MiB variant), logs serial
# port 1 to file, walks through the 18-step owner checklist, captures PNG per step, and packages
# manual_session_<timestamp>.zip with SHA-256. Never fabricates owner results.

param(
    [string]$ImagePath = "dist\kashos-uefi.img",
    [switch]$LowRam96
)

$ErrorActionPreference = "Stop"
$VBox = "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
if (-not (Test-Path $VBox)) { throw "VBoxManage not found at $VBox" }

$Stamp = (Get-Date).ToUniversalTime().ToString("yyyyMMdd_HHmmss")
$VmName = if ($LowRam96) { "KashOS-Manual-96M" } else { "KashOS-Manual" }
$RamMb = if ($LowRam96) { 96 } else { 1024 }
$Cpus = if ($LowRam96) { 1 } else { 2 }
$OutDir = Join-Path (Get-Location) "logs\manual_$Stamp"
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$SerialLog = Join-Path $OutDir "serial_$Stamp.log"

$ImgFull = (Resolve-Path $ImagePath).Path
$VdiPath = Join-Path $OutDir "disk.vdi"
& $VBox convertfromraw $ImgFull $VdiPath --format VDI | Out-Null

# Remove prior VM of same name if present
& $VBox showvminfo $VmName *> $null
if ($LASTEXITCODE -eq 0) {
    & $VBox controlvm $VmName poweroff *> $null
    Start-Sleep -Seconds 2
    & $VBox unregistervm $VmName --delete *> $null
}

& $VBox createvm --name $VmName --ostype Other_64 --register | Out-Null
& $VBox modifyvm $VmName --memory $RamMb --cpus $Cpus --firmware efi --vram 32 --graphicscontroller vmsvga --nic1 nat --nictype1 82540EM --uart1 0x3F8 4 --uartmode1 file $SerialLog --mouse usbtablet | Out-Null
& $VBox storagectl $VmName --name "SATA" --add sata --controller IntelAhci | Out-Null
& $VBox storageattach $VmName --storagectl "SATA" --port 0 --device 0 --type hdd --medium $VdiPath | Out-Null

Write-Host "Starting $VmName ($RamMb MiB, $Cpus vCPU, EFI, serial -> $SerialLog)..."
& $VBox startvm $VmName --type gui | Out-Null

$Steps = @(
    "Boot to lock screen (no text except lock UI; clock, name, passphrase field)",
    "Press Enter on empty passphrase (expected: rejected)",
    "First run only: create admin with chosen login name (expected: no pre-filled name)",
    "Unlock (expected: desktop with OLD look, wallpaper, widgets, 9 Dock icons)",
    "Open Settings (expected: 33 panes in sidebar, search works; open 8 panes)",
    "Settings > Hardware & Ports: turn Network off then on (real state, Browser denied while off)",
    "Settings > Privacy & Security: set timed log to 5 h",
    "Open Notes, write text, quit, reopen (expected: text kept)",
    "Reboot via menu, unlock, open Notes (expected: text still there)",
    "Files: create folder, rename, delete, open Private Vault with its own passphrase",
    "Terminal: run ps, mem, selftest, useradd test1, echo `$?",
    "Browser: open local HTTP test server address (expected: real page or honest error)",
    "Photos: import a PNG through the picker (expected: image shown)",
    "Activity Monitor: kill one app (expected: only that window closes)",
    "Lock screen and unlock",
    "F12 panic (expected: locked, keys gone, unlock requires passphrase)",
    "Shut down (expected: VM powers off)",
    "Repeat steps 1-4 in the 96 MiB variant (`-LowRam96`)"
)

$Results = @()
for ($i = 0; $i -lt $Steps.Count; $i++) {
    $n = $i + 1
    Write-Host "`n[$n/$($Steps.Count)] $($Steps[$i])" -ForegroundColor Cyan
    Read-Host "Press Enter after performing step $n to capture screenshot" | Out-Null
    $Png = Join-Path $OutDir ("step_{0:D2}.png" -f $n)
    & $VBox controlvm $VmName screenshotpng $Png 2>$null
    $Ans = Read-Host "Result (Y/N/S=skip)"
    $Note = Read-Host "Optional note"
    $Results += [ordered]@{
        step = $n
        prompt = $Steps[$i]
        result = $Ans.ToUpper()
        note = $Note
        screenshot = (Split-Path $Png -Leaf)
        timestamp_utc = (Get-Date).ToUniversalTime().ToString("o")
    }
}

$ResultsJson = Join-Path $OutDir "manual_results.json"
$Results | ConvertTo-Json -Depth 4 | Set-Content -Path $ResultsJson -Encoding UTF8
& $VBox showvminfo $VmName --machinereadable | Set-Content -Path (Join-Path $OutDir "vminfo.txt") -Encoding UTF8
$VBoxLogSrc = Join-Path (Join-Path $env:USERPROFILE "VirtualBox VMs\$VmName\Logs") "VBox.log"
if (Test-Path $VBoxLogSrc) { Copy-Item $VBoxLogSrc (Join-Path $OutDir "VBox.log") -Force }

$ZipPath = Join-Path (Get-Location) "logs\manual_session_$Stamp.zip"
Compress-Archive -Path (Join-Path $OutDir "*") -DestinationPath $ZipPath -Force
$Hash = (Get-FileHash -Path $ZipPath -Algorithm SHA256).Hash
Write-Host "`nPackaged: $ZipPath" -ForegroundColor Green
Write-Host "SHA-256 : $Hash" -ForegroundColor Green
Write-Host "Next    : py tools\analyze_session.py `"$ZipPath`""
