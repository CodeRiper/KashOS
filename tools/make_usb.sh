#!/usr/bin/env bash
# ==============================================================================
# KashOS High-Assurance Bare-Metal USB Installer Creator (Linux / macOS)
# Rule R1/R3 Compliant: No fake steps, fail-closed, hash-verified writes.
# ==============================================================================
set -euo pipefail

IMAGE_PATH="${1:-kashos-uefi.img}"
TARGET_DEVICE="${2:-}"

echo "================================================================="
echo "  KashOS High-Assurance Bootable USB Creator"
echo "================================================================="

if [ -z "${TARGET_DEVICE}" ]; then
    echo "Usage: sudo $0 <image_file> <target_device>"
    echo "Example: sudo $0 kashos-uefi.img /dev/sdb"
    echo ""
    echo "Available storage devices:"
    lsblk -d -o NAME,SIZE,MODEL,TRAN || diskutil list
    exit 1
fi

if [ ! -f "${IMAGE_PATH}" ]; then
    echo "ERROR: Source image '${IMAGE_PATH}' does not exist!"
    exit 1
fi

if [ ! -b "${TARGET_DEVICE}" ]; then
    echo "ERROR: Target '${TARGET_DEVICE}' is not a valid block device!"
    exit 1
fi

IMAGE_SIZE=$(stat -c%s "${IMAGE_PATH}" 2>/dev/null || stat -f%z "${IMAGE_PATH}")
echo "Source Image:  ${IMAGE_PATH} (${IMAGE_SIZE} bytes)"
echo "Target Device: ${TARGET_DEVICE}"
echo ""
echo "WARNING: All existing data on ${TARGET_DEVICE} will be PERMANENTLY ERASED!"
read -p "Type 'YES' to proceed with physical raw flash write: " CONFIRM
if [ "${CONFIRM}" != "YES" ]; then
    echo "Operation aborted by user. No disk modifications made."
    exit 1
fi

echo ""
echo "[1/3] Flushing OS buffers and writing image to physical media..."
dd if="${IMAGE_PATH}" of="${TARGET_DEVICE}" bs=4M status=progress conv=fsync oflag=direct

echo "[2/3] Synchronizing storage hardware write cache..."
sync

echo "[3/3] Read-back hash verification..."
SRC_HASH=$(sha256sum "${IMAGE_PATH}" | awk '{print $1}')
READBACK_HASH=$(dd if="${TARGET_DEVICE}" bs=4M count=$(( (IMAGE_SIZE + 4194303) / 4194304 )) status=none | head -c "${IMAGE_SIZE}" | sha256sum | awk '{print $1}')

echo "Source SHA-256:   ${SRC_HASH}"
echo "Readback SHA-256: ${READBACK_HASH}"

if [ "${SRC_HASH}" = "${READBACK_HASH}" ]; then
    echo ""
    echo "✓ VERIFICATION SUCCESSFUL: Bootable USB created and verified bit-for-bit."
    echo "You may now safely unplug the USB and boot your target machine."
else
    echo ""
    echo "ERROR: Hash mismatch! Physical media write verification failed."
    exit 1
fi
