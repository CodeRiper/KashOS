#!/usr/bin/env bash
set -euo pipefail

ROOT="/mnt/c/Users/Akash.J/Documents/Os Kash Try"
OUT_DIR="/tmp/vmm_assets"
INIT_DIR="/tmp/vmm_initramfs"
WIN_OUT="$ROOT/tmp/vmm_assets"

mkdir -p "$OUT_DIR" "$WIN_OUT"
rm -rf "$INIT_DIR"
mkdir -p "$INIT_DIR"/{bin,sbin,etc,proc,sys,dev,tmp,run,usr/bin,usr/sbin}

if [ ! -f "$OUT_DIR/vmlinuz-virt" ]; then
    echo "ERROR: $OUT_DIR/vmlinuz-virt missing" >&2
    exit 1
fi

BB_DEB="$ROOT/evidence/deb_browser/busybox-static_1.38.0-3+b2_amd64.deb"
TMP_DEB="/tmp/vmm_bb_extract"
rm -rf "$TMP_DEB"
mkdir -p "$TMP_DEB"
dpkg-deb -x "$BB_DEB" "$TMP_DEB"
cp "$TMP_DEB/usr/bin/busybox" "$INIT_DIR/bin/busybox"
chmod 755 "$INIT_DIR/bin/busybox"

# Create symlinks for common applets
for app in sh ash mount umount mkdir cat echo uname ls ps free df dmesg id whoami sleep poweroff reboot; do
    ln -sf /bin/busybox "$INIT_DIR/bin/$app"
done

cat > "$INIT_DIR/init" <<'EOF'
#!/bin/sh
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
echo ""
echo "============================================"
echo "  KashOS VT-x/EPT Linux Guest Cell ONLINE!"
echo "============================================"
echo "LINUX_GUEST_OK"
uname -a
echo "MemTotal: $(grep MemTotal /proc/meminfo)"
echo "Guest PID1 busybox-static 1.38.0 running in Intel VT-x/EPT non-root mode"
echo "LINUX_GUEST_DONE"
exec /bin/sh
EOF
chmod 755 "$INIT_DIR/init"

(cd "$INIT_DIR" && find . -print0 | cpio --null -ov --format=newc 2>/dev/null | gzip -9 > "$OUT_DIR/initramfs.cpio.gz")

cp "$OUT_DIR/vmlinuz-virt" "$WIN_OUT/vmlinuz-virt"
cp "$OUT_DIR/initramfs.cpio.gz" "$WIN_OUT/initramfs.cpio.gz"
ls -lh "$WIN_OUT"
echo "OK: VMM assets built"
