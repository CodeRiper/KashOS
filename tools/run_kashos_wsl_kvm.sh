#!/usr/bin/env bash
set -euo pipefail

ROOT="/mnt/c/Users/Akash.J/Documents/Os Kash Try"
EXTRA_DRIVES=()
MEM="1024M"

if [[ "${KASH_VTX64:-1}" == "1" && -f "$ROOT/build-sel4-test/kashos-vtx64.img" ]]; then
    SRC_IMG="$ROOT/build-sel4-test/kashos-vtx64.img"
    VM_NAME="KashOS v0.3 - WSL2 KVM (VTX64 + Linux 6.6 + VirtIO)"
    MEM="1536M"
    if [[ -f "$ROOT/build-sel4-test/kashos-linux-rootfs.img" ]]; then
        EXTRA_DRIVES+=(-drive "file=$ROOT/build-sel4-test/kashos-linux-rootfs.img,format=raw,if=ide,index=1,snapshot=on")
    fi
elif [[ "${KASH_VTX:-1}" == "1" && -f "$ROOT/build-sel4-test/kashos-vtx.img" ]]; then
    SRC_IMG="$ROOT/build-sel4-test/kashos-vtx.img"
    VM_NAME="KashOS v0.3 - WSL2 KVM (CONFIG_VTX=1)"
else
    SRC_IMG="$ROOT/kashos-uefi.img"
    VM_NAME="KashOS v0.3 - WSL2 KVM"
fi

RUN_IMG="/tmp/kashos_wsl_kvm.img"
SERIAL_LOG="/tmp/kashos_wsl_kvm_serial.log"
OVMF="/usr/share/OVMF/OVMF_CODE_4M.fd"

if [[ ! -f "$SRC_IMG" ]]; then
    echo "ERROR: Missing $SRC_IMG" >&2
    exit 1
fi
if [[ ! -e /dev/kvm ]]; then
    echo "ERROR: /dev/kvm not found in WSL2" >&2
    exit 1
fi

# Always start from a fresh copy unless --keep-disk is passed
if [[ "${1:-}" != "--keep-disk" || ! -f "$RUN_IMG" ]]; then
    cp -f "$SRC_IMG" "$RUN_IMG"
fi

rm -f "$SERIAL_LOG"

# Use WSLg X11 display
export DISPLAY="${DISPLAY:-:0}"

# Default to crisp 1440x900 GOP resolution (override with KASH_RES=1920x1080, 1280x800, etc.)
KASH_RES="${KASH_RES:-1440x900}"

echo "Launching: $VM_NAME"
echo "Image: $SRC_IMG ($MEM RAM, ${KASH_RES})"

exec qemu-system-x86_64 \
    -name "$VM_NAME" \
    -enable-kvm \
    -cpu host \
    -machine q35 \
    -m "$MEM" \
    -smp 1 \
    -fw_cfg "name=opt/kashos.gop,string=${KASH_RES}" \
    -drive "if=pflash,format=raw,readonly=on,file=${OVMF}" \
    -drive "file=${RUN_IMG},format=raw,if=ide,index=0" \
    "${EXTRA_DRIVES[@]}" \
    -vga std \
    -device qemu-xhci,id=xhci \
    -device usb-tablet,bus=xhci.0 \
    -netdev user,id=net0 \
    -device e1000,netdev=net0 \
    -serial "file:${SERIAL_LOG}" \
    -display gtk,window-close=on,zoom-to-fit=on \
    -no-reboot
