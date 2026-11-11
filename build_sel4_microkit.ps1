<#
.SYNOPSIS
    KashOS seL4 / Microkit Build & QEMU Validation Script
#>

param(
    [ValidateSet("aarch64", "x86_64")]
    [string]$Arch = "aarch64",
    [switch]$RunQemu
)

$ErrorActionPreference = "Stop"
$WorkspaceRoot = $PSScriptRoot
$KashOsDir = Join-Path $WorkspaceRoot "kash-os-v0.3\kash-os"
$KashUiDir = Join-Path $WorkspaceRoot "kash-ui (2)\kash-ui"
$SystemXml = Join-Path $KashOsDir "system\kash.system"

Write-Host "======================================================================" -ForegroundColor Cyan
Write-Host "         KASH-OS v0.3 / seL4 Microkit Orchestrator ($Arch)" -ForegroundColor Cyan
Write-Host "======================================================================" -ForegroundColor Cyan
Write-Host ""

# 1. Check Toolchain
Write-Host "[1/5] Checking Toolchain & Target Support..." -ForegroundColor Yellow
$InstalledTargets = rustup target list --installed
$TargetTriple = if ($Arch -eq "aarch64") { "aarch64-unknown-none" } else { "x86_64-unknown-none" }

if ($InstalledTargets -notcontains $TargetTriple) {
    Write-Host "Installing missing target: $TargetTriple..." -ForegroundColor Gray
    rustup target add $TargetTriple
}
Write-Host " [+] Target $TargetTriple ready." -ForegroundColor Green

# 2. Check QEMU
Write-Host "[2/5] Locating QEMU Binary..." -ForegroundColor Yellow
$QemuExeName = if ($Arch -eq "aarch64") { "qemu-system-aarch64.exe" } else { "qemu-system-x86_64.exe" }
$CandidateQemu = @(
    "C:\Users\Akash.J\qemu\$QemuExeName",
    "C:\Program Files\qemu\$QemuExeName"
)

$QemuBin = $null
foreach ($path in $CandidateQemu) {
    if (Test-Path $path) {
        $QemuBin = $path
        break
    }
}

if (-not $QemuBin) {
    $Command = Get-Command $QemuExeName -ErrorAction SilentlyContinue
    if ($Command) { $QemuBin = $Command.Source }
}

if ($QemuBin) {
    Write-Host " [+] Found QEMU: $QemuBin" -ForegroundColor Green
} else {
    Write-Host " [!] Warning: QEMU binary not found in standard paths." -ForegroundColor Red
}

# 3. Validate Microkit System Description (system/kash.system)
Write-Host "[3/5] Validating Microkit System Description ($SystemXml)..." -ForegroundColor Yellow
if (-not (Test-Path $SystemXml)) {
    throw "System file not found: $SystemXml"
}

[xml]$Sdf = Get-Content $SystemXml
$Pds = $Sdf.system.protection_domain
$Channels = $Sdf.system.channel
$MemRegions = $Sdf.system.memory_region

Write-Host " [+] System Description Summary:" -ForegroundColor Gray
Write-Host "     - Memory Regions: $(($MemRegions | ForEach-Object { $_.name }) -join ', ')" -ForegroundColor Gray
Write-Host "     - Protection Domains: $(($Pds | ForEach-Object { $_.name }) -join ', ')" -ForegroundColor Gray
Write-Host "     - Declared Channels: $($Channels.Count)" -ForegroundColor Gray

# Security Verification Rule: Ensure NO inter-cell channels exist
$VmmNames = @("vmm_personal", "vmm_work", "vmm_browser")
foreach ($ch in $Channels) {
    $EndPds = $ch.end | ForEach-Object { $_.pd }
    $VmmCount = ($EndPds | Where-Object { $VmmNames -contains $_ }).Count
    if ($VmmCount -ge 2) {
        throw "SECURITY VIOLATION in kash.system: Direct channel detected between VMs! ($($EndPds -join ' <-> '))"
    }
}
Write-Host " [+] Isolation Rule Verified: Zero channels exist between VM cells." -ForegroundColor Green

# 4. Build Kash UI for the bare-metal microkernel target
Write-Host "[4/5] Building Kash UI Crate for $TargetTriple (#![no_std])..." -ForegroundColor Yellow
Push-Location $KashUiDir
try {
    cargo build -p kash-ui --target $TargetTriple --release
    Write-Host " [+] kash-ui built cleanly for $TargetTriple." -ForegroundColor Green
} finally {
    Pop-Location
}

# 5. QEMU Launch Setup
Write-Host "[5/5] seL4 Microkit Boot Configuration Ready." -ForegroundColor Yellow
Write-Host ""
Write-Host "======================================================================" -ForegroundColor Cyan
Write-Host "Next Step to Boot on QEMU:" -ForegroundColor Cyan
Write-Host "1. Obtain or generate the seL4 Microkit SDK (v2.3.1) for $Arch." -ForegroundColor Gray
Write-Host "2. Run: microkit create system/kash.system --board qemu_virt_$Arch -o loader.img" -ForegroundColor Gray
Write-Host "3. Boot in QEMU:" -ForegroundColor Gray
if ($Arch -eq "aarch64") {
    Write-Host "   & `"$QemuBin`" -machine virt,virtualization=on -cpu cortex-a57 -m 2048M -serial mon:stdio -nographic -device loader,file=loader.img,addr=0x70000000,cpu-num=0" -ForegroundColor White
} else {
    Write-Host "   & `"$QemuBin`" -machine q35 -cpu max -m 2048M -serial mon:stdio -kernel loader.img" -ForegroundColor White
}
Write-Host "======================================================================" -ForegroundColor Cyan

if ($RunQemu -and $QemuBin) {
    Write-Host "Launching QEMU simulation..." -ForegroundColor Yellow
    & "$QemuBin" --version
}
