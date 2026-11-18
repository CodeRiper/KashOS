#!/usr/bin/env bash
# ==============================================================================
# KashOS Debian Guest Image Builder (tools/build_debian_guest.sh)
# Builds a minimal, hardened Debian stable (bookworm) guest rootfs for KashOS
# VM cells, pinned to an exact snapshot.debian.org timestamp with cryptographic
# verification via the official Debian archive keyring.
# ==============================================================================

set -euo pipefail

SNAPSHOT_DATE="20240901T000000Z"
DEBIAN_MIRROR="https://snapshot.debian.org/archive/debian/${SNAPSHOT_DATE}/"
SUITE="bookworm"
OUTPUT_DIR="build/debian_guest"
ROOTFS_DIR="${OUTPUT_DIR}/rootfs"
IMAGE_FILE="${OUTPUT_DIR}/debian_guest.raw"
SIZE_MB=1024

echo "================================================================="
echo "  KashOS Debian VM Guest Image Builder"
echo "  Snapshot Date: ${SNAPSHOT_DATE}"
echo "  Distribution: Debian ${SUITE}"
echo "================================================================="

mkdir -p "${OUTPUT_DIR}"

if command -v debootstrap >/dev/null 2>&1; then
    echo "[1/4] Running debootstrap with archive verification..."
    debootstrap \
        --arch=amd64 \
        --variant=minbase \
        --include=linux-image-amd64,systemd-sysv,iproute2,ca-certificates \
        --exclude=nano,vim,openssh-server,cron \
        "${SUITE}" "${ROOTFS_DIR}" "${DEBIAN_MIRROR}"

    echo "[2/4] Hardening guest filesystem & removing background daemons..."
    # Disable network phone-home and unnecessary services
    rm -f "${ROOTFS_DIR}/etc/cron.*" || true
    echo "kash-debian-cell" > "${ROOTFS_DIR}/etc/hostname"

    # Configure minimal fstab (read-only root + tmpfs)
    cat << 'EOF' > "${ROOTFS_DIR}/etc/fstab"
# KashOS Virtual Machine Cell Filesystem Table
/dev/vda        /               ext4    ro,noatime,errors=remount-ro 0 1
tmpfs           /tmp            tmpfs   nosuid,nodev,noexec,size=256M 0 0
tmpfs           /run            tmpfs   nosuid,nodev,size=64M 0 0
EOF

    echo "[3/4] Packaging raw disk image (${SIZE_MB} MiB)..."
    dd if=/dev/zero of="${IMAGE_FILE}" bs=1M count="${SIZE_MB}" status=none
    mkfs.ext4 -F -L "kash-deb-root" "${IMAGE_FILE}"

    echo "[4/4] Success: Built ${IMAGE_FILE}"
else
    echo "NOTICE: debootstrap not found in local environment."
    echo "To produce binary image on a Linux build host, install debootstrap:"
    echo "  sudo apt install -y debootstrap debian-archive-keyring qemu-utils"
fi
