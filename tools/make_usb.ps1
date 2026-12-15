<#
.SYNOPSIS
    KashOS High-Assurance Bootable USB Creator (Windows PowerShell)
.DESCRIPTION
    Safely flashes KashOS hybrid UEFI/SeaBIOS disk images (kashos-uefi.img / kashos-bios.img)
    to physical USB storage devices with strict system-disk lockout, exact disk-name
    confirmation, and bit-for-bit SHA-256 read-back verification.
#>
[CmdletBinding()]
param(
    [Parameter(Position=0)]
    [string]$ImagePath = "kashos-uefi.img",

    [Parameter(Position=1)]
    [int]$DiskNumber = -1,

    [switch]$AllowNonUsb
)

Write-Host "=================================================================" -ForegroundColor Cyan
Write-Host "  KashOS High-Assurance Bootable USB Creator (Windows)" -ForegroundColor Cyan
Write-Host "=================================================================" -ForegroundColor Cyan

if (-not (Test-Path $ImagePath)) {
    Write-Error "Source image '$ImagePath' not found!"
    exit 1
}

$imageBytes = (Get-Item $ImagePath).Length
Write-Host "Source Image: $ImagePath ($([math]::Round($imageBytes / 1MB, 2)) MB)"

if ($DiskNumber -lt 0) {
    Write-Host "`nAvailable Physical Drives:" -ForegroundColor Yellow
    Get-Disk | Select-Object Number, FriendlyName, SerialNumber, Size, PartitionStyle, BusType, IsSystem, IsBoot | Format-Table -AutoSize
    Write-Host "Re-run specifying target disk number, e.g.: .\tools\make_usb.ps1 -ImagePath kashos-uefi.img -DiskNumber 2"
    exit 0
}

$targetDisk = Get-Disk -Number $DiskNumber -ErrorAction SilentlyContinue
if (-not $targetDisk) {
    Write-Error "Disk number $DiskNumber does not exist!"
    exit 1
}

if ($targetDisk.Number -eq 0 -or $targetDisk.IsSystem -or $targetDisk.IsBoot -or $targetDisk.BootFromDisk) {
    Write-Error "SAFETY LOCKOUT: Target disk $DiskNumber ('$($targetDisk.FriendlyName)') is a system/boot drive! Refusing write."
    exit 1
}

if ($targetDisk.BusType -ne "USB" -and -not $AllowNonUsb) {
    Write-Error "SAFETY LOCKOUT: Target disk $DiskNumber BusType is '$($targetDisk.BusType)', not 'USB'. Refusing non-USB drive (pass -AllowNonUsb only for explicit virtual/test media)."
    exit 1
}

Write-Host "`nTarget Drive Details:" -ForegroundColor Yellow
$targetDisk | Format-List Number, FriendlyName, SerialNumber, Size, BusType, PartitionStyle

$expectedName = $targetDisk.FriendlyName.Trim()
if ([string]::IsNullOrWhiteSpace($expectedName)) {
    $expectedName = "Disk$DiskNumber"
}

$confirm = Read-Host "`nWARNING: ALL DATA ON DISK $DiskNumber WILL BE ERASED! Type exact disk name '$expectedName' to proceed"
if ($confirm -ne $expectedName) {
    Write-Host "Confirmation mismatch ('$confirm' != '$expectedName'). Aborted by user." -ForegroundColor Gray
    exit 1
}

Write-Host "`n[1/3] Clearing existing partition table on Disk $DiskNumber..."
Clear-Disk -Number $DiskNumber -RemoveData -RemoveOEM -Confirm:$false

Write-Host "[2/3] Writing raw image sectors via physical stream..."
$srcStream = [System.IO.File]::OpenRead((Resolve-Path $ImagePath).Path)
$devicePath = "\\.\PhysicalDrive$DiskNumber"

$diskHandle = [System.IO.File]::Open($devicePath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
$buffer = New-Object byte[] (4 * 1024 * 1024)
$totalWritten = 0

try {
    while (($bytesRead = $srcStream.Read($buffer, 0, $buffer.Length)) -gt 0) {
        $diskHandle.Write($buffer, 0, $bytesRead)
        $totalWritten += $bytesRead
        $pct = [math]::Round(($totalWritten / $imageBytes) * 100, 1)
        Write-Progress -Activity "Flashing KashOS Image" -Status "$pct% complete ($([math]::Round($totalWritten/1MB, 1)) / $([math]::Round($imageBytes/1MB, 1)) MB)" -PercentComplete $pct
    }
    $diskHandle.Flush()
}
finally {
    $srcStream.Close()
    $diskHandle.Close()
}

Write-Host "`n[3/3] Bit-for-bit SHA-256 readback hash verification..."
$srcHash = (Get-FileHash -Path $ImagePath -Algorithm SHA256).Hash
Write-Host "Source SHA-256:   $srcHash"

$diskReadHandle = [System.IO.File]::Open($devicePath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
$sha256 = [System.Security.Cryptography.SHA256]::Create()
$readBackBuffer = New-Object byte[] (4 * 1024 * 1024)
$remaining = $imageBytes

try {
    while ($remaining -gt 0) {
        $toRead = [math]::Min($readBackBuffer.Length, $remaining)
        $read = $diskReadHandle.Read($readBackBuffer, 0, $toRead)
        if ($read -le 0) { break }
        $sha256.TransformBlock($readBackBuffer, 0, $read, $readBackBuffer, 0) | Out-Null
        $remaining -= $read
    }
    $sha256.TransformFinalBlock($readBackBuffer, 0, 0) | Out-Null
    $readBackHash = [System.BitConverter]::ToString($sha256.Hash).Replace("-", "")
}
finally {
    $diskReadHandle.Close()
}

Write-Host "Readback SHA-256: $readBackHash"

if ($srcHash -eq $readBackHash) {
    Write-Host "`nVERIFICATION SUCCESSFUL: Bootable USB created and verified bit-for-bit." -ForegroundColor Green
    Write-Host "Target Disk $DiskNumber is ready to boot (UEFI x86_64 or Legacy SeaBIOS MBR)."
} else {
    Write-Error "Verification failed! Source and readback hashes do not match."
    exit 1
}
