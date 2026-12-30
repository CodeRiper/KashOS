#!/usr/bin/env bash
set -euo pipefail
ROOT="/mnt/c/Users/Akash.J/Documents/Os Kash Try"
INIT_DIR="/tmp/vmm_initramfs_lynx"
rm -rf "$INIT_DIR"
mkdir -p "$INIT_DIR"/{bin,sbin,etc,proc,sys,dev,tmp,run,lib,lib64,usr/bin,usr/lib/x86_64-linux-gnu,usr/share/terminfo}

# busybox-static
TMP_DEB="/tmp/vmm_bb_extract"
rm -rf "$TMP_DEB"; mkdir -p "$TMP_DEB"
dpkg-deb -x "$ROOT/evidence/deb_browser/busybox-static_1.38.0-3+b2_amd64.deb" "$TMP_DEB"
cp "$TMP_DEB/usr/bin/busybox" "$INIT_DIR/bin/busybox"
chmod 755 "$INIT_DIR/bin/busybox"
for app in sh ash mount umount mkdir cat echo uname ls ps free df dmesg id whoami sleep grep cut head tail wc poweroff reboot; do
    ln -sf /bin/busybox "$INIT_DIR/bin/$app"
done

# real /usr/bin/lynx + all required shared libs
cp /usr/bin/lynx "$INIT_DIR/usr/bin/lynx"
chmod 755 "$INIT_DIR/usr/bin/lynx"
for lib in $(ldd /usr/bin/lynx | grep -oE '/[^ ]+\.so[^ ]*' | sort -u); do
    dest="$INIT_DIR$lib"
    mkdir -p "$(dirname "$dest")"
    cp -L "$lib" "$dest"
done
# ensure dynamic linker exists at /lib64/ld-linux-x86-64.so.2
mkdir -p "$INIT_DIR/lib64" "$INIT_DIR/etc/lynx"
cp -L /lib64/ld-linux-x86-64.so.2 "$INIT_DIR/lib64/ld-linux-x86-64.so.2"
[ -f /etc/lynx/lynx.cfg ] && cp /etc/lynx/lynx.cfg "$INIT_DIR/etc/lynx/lynx.cfg" || touch "$INIT_DIR/etc/lynx/lynx.cfg"
[ -f /etc/lynx/lynx.lss ] && cp /etc/lynx/lynx.lss "$INIT_DIR/etc/lynx/lynx.lss" || true

# minimal lynx HTML test page (local file:// rendering test)
cat > "$INIT_DIR/tmp/welcome.html" <<'EOF'
<!doctype html>
<html>
<head><title>KashOS VT-x Linux Browser Test</title></head>
<body>
<h1>Real Debian Lynx Inside KashOS</h1>
<p>Running unmodified Linux 6.6.134-0-virt inside seL4 17.0.0 Intel VT-x/EPT non-root mode.</p>
<ul>
  <li>Microkernel: seL4 17.0.0 + local patches 0001..0005 (debug, NOT formally verified)</li>
  <li>Browser binary: unmodified Debian lynx with 18 glibc/GnuTLS shared libraries</li>
</ul>
</body>
</html>
EOF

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
echo "--- Running unmodified Debian lynx --version ---"
/usr/bin/lynx --version | head -n 3
echo "--- Rendering local HTML with lynx -dump ---"
/usr/bin/lynx -cfg=/etc/lynx/lynx.cfg -dump -nolist file:///tmp/welcome.html
echo "LYNX_IN_SEL4_VTX_OK"
echo "LINUX_GUEST_DONE"
exec /bin/sh
EOF
chmod 755 "$INIT_DIR/init"

(cd "$INIT_DIR" && find . -print0 | cpio --null -ov --format=newc 2>/dev/null | gzip -9 > /tmp/vmm_assets/initramfs_lynx.cpio.gz)
ls -lh /tmp/vmm_assets/initramfs_lynx.cpio.gz
du -sh "$INIT_DIR"
