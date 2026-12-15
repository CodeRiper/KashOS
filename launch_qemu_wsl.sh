#!/usr/bin/env bash
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IMG="${1:-$DIR/kashos-uefi.img}"
OVMF="/usr/share/OVMF/OVMF_CODE_4M.fd"

if [ ! -f "$OVMF" ]; then
    OVMF="/usr/share/OVMF/OVMF_CODE.fd"
fi

if ! command -v qemu-system-x86_64 >/dev/null 2>&1; then
    echo "Error: qemu-system-x86_64 not found in WSL. Install with: sudo apt update && sudo apt install -y qemu-system-x86 ovmf"
    exit 1
fi

echo "==================================================="
echo "  Launching KashOS v0.3 via WSL QEMU (seL4 17.0.0)"
echo "==================================================="
echo "Disk: $IMG"
echo "OVMF: $OVMF"

exec qemu-system-x86_64 \
    -machine q35 \
    -cpu qemu64,+rdrand,+rdseed,+aes,+nx,+smep,+smap \
    -m 1024 \
    -smp 2 \
    -drive if=pflash,format=raw,readonly=on,file="$OVMF" \
    -drive file="$IMG",format=raw,if=ide \
    -device qemu-xhci,id=xhci \
    -device usb-tablet,bus=xhci.0 \
    -netdev user,id=net0 \
    -device e1000,netdev=net0 \
    -serial stdio
