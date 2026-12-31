#!/usr/bin/env bash
# Build a real ext4 Linux rootfs disk containing busybox-static, lynx, netsurf-fb (if staged),
# Xvfb, and Firefox ESR (260 MB) for the KashOS seL4 VT-x/EPT Linux VM cell (VMM-5).
set -euo pipefail

ROOT="/mnt/c/Users/Akash.J/Documents/Os Kash Try"
STAGE="/tmp/kashos_linux_rootfs"
OUT_IMG="$ROOT/build-sel4-test/kashos-linux-rootfs.img"
IMG_MB=1024

echo "[VMM-5] Staging Linux rootfs at $STAGE..."
rm -rf "$STAGE"
mkdir -p "$STAGE"/{bin,sbin,etc,proc,sys,dev,tmp,run,root,home/kash,var/tmp,lib,lib64,usr/bin,usr/sbin,usr/lib,usr/share}
chmod 1777 "$STAGE/tmp" "$STAGE/var/tmp"

# 1. Debian busybox-static as PID1 / core POSIX shell
TMP_BB="/tmp/vmm5_bb"
rm -rf "$TMP_BB"; mkdir -p "$TMP_BB"
dpkg-deb -x "$ROOT/evidence/deb_browser/busybox-static_1.38.0-3+b2_amd64.deb" "$TMP_BB"
cp "$TMP_BB/usr/bin/busybox" "$STAGE/bin/busybox"
chmod 755 "$STAGE/bin/busybox"
for app in sh ash mount umount mkdir rm cp mv ln cat echo uname ls ps free df dmesg id whoami sleep grep cut head tail wc sed awk tar gzip gunzip poweroff reboot ip ifconfig route ping wget chmod chown env true false test printf touch; do
    ln -sf /bin/busybox "$STAGE/bin/$app"
done

copy_libs() {
    local bin="$1"
    [ -e "$bin" ] || return 0
    for lib in $(ldd "$bin" 2>/dev/null | grep -oE '/[^ ]+\.so[^ ]*' | sort -u); do
        local dst="$STAGE$lib"
        if [ ! -e "$dst" ]; then
            mkdir -p "$(dirname "$dst")"
            cp -L "$lib" "$dst" 2>/dev/null || true
        fi
    done
}

# 2. Real unmodified Debian lynx + config
if [ -x /usr/bin/lynx ]; then
    cp /usr/bin/lynx "$STAGE/usr/bin/lynx"
    chmod 755 "$STAGE/usr/bin/lynx"
    copy_libs /usr/bin/lynx
    mkdir -p "$STAGE/etc/lynx"
    [ -f /etc/lynx/lynx.cfg ] && cp /etc/lynx/lynx.cfg "$STAGE/etc/lynx/lynx.cfg"
    [ -f /etc/lynx/lynx.lss ] && cp /etc/lynx/lynx.lss "$STAGE/etc/lynx/lynx.lss"
fi

# 3. Real staged netsurf-fb .deb
NS_DEB="$ROOT/evidence/deb_browser/netsurf-fb_3.11-4_amd64.deb"
if [ -f "$NS_DEB" ]; then
    dpkg-deb -x "$NS_DEB" "$STAGE" || true
    if [ -x "$STAGE/usr/bin/netsurf-fb" ]; then
        copy_libs "$STAGE/usr/bin/netsurf-fb"
    fi
fi

# 4. Real Xvfb + xkbcomp + Firefox ESR (260 MB) + GTK3/X11/fontconfig deps
if [ -x /usr/bin/Xvfb ]; then
    cp /usr/bin/Xvfb "$STAGE/usr/bin/Xvfb"
    chmod 755 "$STAGE/usr/bin/Xvfb"
    copy_libs /usr/bin/Xvfb
    if [ -x /usr/bin/xkbcomp ]; then
        cp /usr/bin/xkbcomp "$STAGE/usr/bin/xkbcomp"
        chmod 755 "$STAGE/usr/bin/xkbcomp"
        copy_libs /usr/bin/xkbcomp
    fi
    [ -d /usr/share/xkeyboard-config-2 ] && mkdir -p "$STAGE/usr/share" && cp -a /usr/share/xkeyboard-config-2 "$STAGE/usr/share/"
    [ -e /usr/share/X11/xkb ] && mkdir -p "$STAGE/usr/share/X11" && cp -a /usr/share/X11/xkb "$STAGE/usr/share/X11/"
    if [ ! -e "$STAGE/usr/share/X11/xkb/rules/evdev" ] && [ -d /usr/share/X11/xkb ]; then
        rm -rf "$STAGE/usr/share/X11/xkb"
        cp -rL /usr/share/X11/xkb "$STAGE/usr/share/X11/xkb"
    fi
    mkdir -p "$STAGE/var/lib/xkb"
    chmod 1777 "$STAGE/var/lib/xkb"
    [ -d /usr/share/X11/locale ] && mkdir -p "$STAGE/usr/share/X11" && cp -a /usr/share/X11/locale "$STAGE/usr/share/X11/"
    [ -d /usr/share/glib-2.0 ] && mkdir -p "$STAGE/usr/share" && cp -a /usr/share/glib-2.0 "$STAGE/usr/share/"
    [ -d /usr/lib/x86_64-linux-gnu/gdk-pixbuf-2.0 ] && mkdir -p "$STAGE/usr/lib/x86_64-linux-gnu" && cp -a /usr/lib/x86_64-linux-gnu/gdk-pixbuf-2.0 "$STAGE/usr/lib/x86_64-linux-gnu/"
    [ -d /usr/lib/x86_64-linux-gnu/gtk-3.0 ] && mkdir -p "$STAGE/usr/lib/x86_64-linux-gnu" && cp -a /usr/lib/x86_64-linux-gnu/gtk-3.0 "$STAGE/usr/lib/x86_64-linux-gnu/"
    [ -d /usr/lib/x86_64-linux-gnu/gio ] && mkdir -p "$STAGE/usr/lib/x86_64-linux-gnu" && cp -a /usr/lib/x86_64-linux-gnu/gio "$STAGE/usr/lib/x86_64-linux-gnu/"
    [ -d /usr/share/mime ] && mkdir -p "$STAGE/usr/share" && cp -a /usr/share/mime "$STAGE/usr/share/"
    # Copy lightweight GTK/icon themes if present
    for d in /usr/share/icons/hicolor /usr/share/themes/Default /usr/share/themes/Adwaita; do
        if [ -d "$d" ]; then
            mkdir -p "$STAGE$(dirname "$d")"
            cp -a "$d" "$STAGE$(dirname "$d")/"
        fi
    done
    # Ensure libx11 / libXcursor / libxcb / libGL/swrast deps for GTK3 + Firefox
    for so in /usr/lib/x86_64-linux-gnu/libGL.so.1 /usr/lib/x86_64-linux-gnu/libEGL.so.1 /usr/lib/x86_64-linux-gnu/libXfixes.so.3 /usr/lib/x86_64-linux-gnu/libXcursor.so.1 /usr/lib/x86_64-linux-gnu/libXrandr.so.2 /usr/lib/x86_64-linux-gnu/libXi.so.6 /usr/lib/x86_64-linux-gnu/libXcomposite.so.1 /usr/lib/x86_64-linux-gnu/libXdamage.so.1 /usr/lib/x86_64-linux-gnu/libdbus-glib-1.so.2; do
        [ -e "$so" ] && cp -L "$so" "$STAGE$so" 2>/dev/null || true
    done
fi

if [ -d /usr/lib/firefox-esr ]; then
    mkdir -p "$STAGE/usr/lib/firefox-esr"
    cp -a /usr/lib/firefox-esr/. "$STAGE/usr/lib/firefox-esr/"
    ln -sf ../lib/firefox-esr/firefox-esr "$STAGE/usr/bin/firefox-esr"
    copy_libs /usr/lib/firefox-esr/firefox-esr
    copy_libs /usr/lib/firefox-esr/libxul.so
    # Copy minimal fonts + fontconfig + SSL CA certs
    [ -d /etc/fonts ] && cp -a /etc/fonts "$STAGE/etc/"
    [ -d /usr/share/fonts ] && mkdir -p "$STAGE/usr/share" && cp -a /usr/share/fonts "$STAGE/usr/share/"
    [ -d /etc/ssl/certs ] && mkdir -p "$STAGE/etc/ssl" && cp -a /etc/ssl/certs "$STAGE/etc/ssl/"
fi

# Dynamic linker & minimal NSS/passwd
mkdir -p "$STAGE/lib64"
cp -L /lib64/ld-linux-x86-64.so.2 "$STAGE/lib64/ld-linux-x86-64.so.2"
cat > "$STAGE/etc/passwd" <<'EOF'
root:x:0:0:root:/root:/bin/sh
kash:x:1000:1000:kash:/home/kash:/bin/sh
EOF
cat > "$STAGE/etc/group" <<'EOF'
root:x:0:
kash:x:1000:
EOF
cat > "$STAGE/etc/nsswitch.conf" <<'EOF'
passwd: files
group: files
hosts: files dns
EOF
echo "127.0.0.1 localhost" > "$STAGE/etc/hosts"
echo "kashos-linux" > "$STAGE/etc/hostname"

cat > "$STAGE/sbin/init" <<'EOF'
#!/bin/sh
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
export PATH=/bin:/sbin:/usr/bin:/usr/sbin
export HOME=/home/kash
echo "KASHOS_ROOTFS_ONLINE"
uname -a
[ -x /usr/bin/lynx ] && echo "HAS_LYNX=1"
[ -x /usr/bin/netsurf-fb ] && echo "HAS_NETSURF_FB=1"
[ -x /usr/bin/firefox-esr ] && echo "HAS_FIREFOX_ESR=1"
[ -x /usr/bin/Xvfb ] && echo "HAS_XVFB=1"
exec /bin/sh
EOF
chmod 755 "$STAGE/sbin/init"

# Build real ext4 disk image
echo "[VMM-5] Creating ${IMG_MB} MiB ext4 image: $OUT_IMG"
TMP_IMG="/tmp/kashos-linux-rootfs.img"
rm -f "$TMP_IMG"
truncate -s "${IMG_MB}M" "$TMP_IMG"
/usr/sbin/mkfs.ext4 -q -F -L KASH_LINUX -d "$STAGE" "$TMP_IMG"
cp "$TMP_IMG" "$OUT_IMG"
ls -lh "$OUT_IMG"
du -sh "$STAGE"
echo "[VMM-5] OK: built $OUT_IMG"
