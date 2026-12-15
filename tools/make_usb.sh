#!/usr/bin/env bash
# ==============================================================================
# KashOS High-Assurance Bare-Metal USB Installer Creator (Linux / WSL)
# Refuses system/OS disks, requires exact disk-name/model confirmation,
# and verifies bit-for-bit SHA-256 read-back after flushing.
# ==============================================================================
set -euo pipefail

IMAGE_PATH="${1:-kashos-uefi.img}"
TARGET_DEVICE="${2:-}"
ALLOW_NON_USB="${ALLOW_NON_USB:-0}"

echo "================================================================="
echo "  KashOS High-Assurance Bootable USB Creator (Linux / WSL)"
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

REAL_DEV="$(readlink -f "${TARGET_DEVICE}" 2>/dev/null || echo "${TARGET_DEVICE}")"
DEV_BASE="$(basename "${REAL_DEV}")"

# Refuse system / OS / primary root-mounted disks
for mp in "/" "/boot" "/boot/efi" "/mnt/c"; do
    if command -v findmnt >/dev/null 2>&1; then
        SRC_DEV="$(findmnt -n -o SOURCE "${mp}" 2>/dev/null || true)"
        if [ -n "${SRC_DEV}" ]; then
            SRC_REAL="$(readlink -f "${SRC_DEV}" 2>/dev/null || echo "${SRC_DEV}")"
            if [[ "${SRC_REAL}" == "${REAL_DEV}"* ]]; then
                echo "SAFETY LOCKOUT: '${TARGET_DEVICE}' hosts system mount '${mp}' (${SRC_REAL})! Refusing write."
                exit 1
            fi
        fi
    fi
done

if command -v lsblk >/dev/null 2>&1; then
    BUS_TRAN="$(lsblk -dn -o TRAN "${REAL_DEV}" 2>/dev/null | xargs || true)"
    DEV_MODEL="$(lsblk -dn -o MODEL "${REAL_DEV}" 2>/dev/null | xargs || true)"
    if [ "${ALLOW_NON_USB}" != "1" ] && [ -n "${BUS_TRAN}" ] && [ "${BUS_TRAN}" != "usb" ]; then
        echo "SAFETY LOCKOUT: Target '${TARGET_DEVICE}' transport is '${BUS_TRAN}', not 'usb'. Refusing write."
        exit 1
    fi
else
    DEV_MODEL=""
fi

CONFIRM_TOKEN="${DEV_MODEL:-${DEV_BASE}}"
if [ -z "${CONFIRM_TOKEN}" ]; then
    CONFIRM_TOKEN="${DEV_BASE}"
fi

IMAGE_SIZE=$(stat -c%s "${IMAGE_PATH}" 2>/dev/null || stat -f%z "${IMAGE_PATH}")
echo "Source Image:  ${IMAGE_PATH} (${IMAGE_SIZE} bytes)"
echo "Target Device: ${TARGET_DEVICE} (resolved=${REAL_DEV}, model='${CONFIRM_TOKEN}')"
echo ""
echo "WARNING: All existing data on ${TARGET_DEVICE} will be PERMANENTLY ERASED!"
read -r -p "Type exact disk name '${CONFIRM_TOKEN}' to proceed with physical raw flash write: " CONFIRM
if [ "${CONFIRM}" != "${CONFIRM_TOKEN}" ]; then
    echo "Confirmation mismatch ('${CONFIRM}' != '${CONFIRM_TOKEN}'). Operation aborted cleanly."
    exit 1
fi

echo ""
echo "[1/3] Flushing OS buffers and writing image to physical media..."
dd if="${IMAGE_PATH}" of="${REAL_DEV}" bs=4M status=progress conv=fsync oflag=direct

echo "[2/3] Synchronizing storage hardware write cache..."
sync

echo "[3/3] Read-back hash verification..."
SRC_HASH=$(sha256sum "${IMAGE_PATH}" | awk '{print $1}')
READBACK_HASH=$(dd if="${REAL_DEV}" bs=4M count=$(( (IMAGE_SIZE + 4194303) / 4194304 )) status=none | head -c "${IMAGE_SIZE}" | sha256sum | awk '{print $1}')

echo "Source SHA-256:   ${SRC_HASH}"
echo "Readback SHA-256: ${READBACK_HASH}"

if [ "${SRC_HASH}" = "${READBACK_HASH}" ]; then
    echo ""
    echo "VERIFICATION SUCCESSFUL: Bootable USB created and verified bit-for-bit."
    echo "You may now safely unplug the USB and boot your target machine."
else
    echo ""
    echo "ERROR: Hash mismatch! Physical media write verification failed."
    exit 1
fi
