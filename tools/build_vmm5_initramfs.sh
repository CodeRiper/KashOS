#!/usr/bin/env bash
set -euo pipefail
ROOT="/mnt/c/Users/Akash.J/Documents/Os Kash Try"
KROOT="/tmp/alpine_mods/ext/lib/modules/6.6.142-0-virt"
INIT_DIR="/tmp/vmm5_initramfs"
rm -rf "$INIT_DIR"
mkdir -p "$INIT_DIR"/{bin,sbin,etc,proc,sys,dev,tmp,run,mnt/root,lib/modules}

# Matching Alpine 6.6.142-0-virt kernel
cp /tmp/alpine_mods/ext/boot/vmlinuz-virt "$ROOT/tmp/vmm_assets/vmlinuz-virt"

# Build static fbcopy (/dev/fb0 banner, tail & Xvfb->fb0 bridge) + kash_xinput (XTEST input bridge)
gcc -O2 -static -Wall "$ROOT/tools/fbcopy.c" -o "$INIT_DIR/bin/fbcopy"
chmod 755 "$INIT_DIR/bin/fbcopy"
gcc -O2 -static -Wall "$ROOT/tools/kash_xinput.c" -o "$INIT_DIR/bin/kash_xinput"
chmod 755 "$INIT_DIR/bin/kash_xinput"

# busybox-static
TMP_BB="/tmp/vmm5_bb"
rm -rf "$TMP_BB"; mkdir -p "$TMP_BB"
dpkg-deb -x "$ROOT/evidence/deb_browser/busybox-static_1.38.0-3+b2_amd64.deb" "$TMP_BB"
cp "$TMP_BB/usr/bin/busybox" "$INIT_DIR/bin/busybox"
chmod 755 "$INIT_DIR/bin/busybox"
for app in sh ash mount umount mkdir cat echo uname ls ps free df dmesg id whoami sleep insmod lsmod chroot grep head tail wc dd printf mknod switch_root poweroff reboot sed tr cut; do
    ln -sf /bin/busybox "$INIT_DIR/bin/$app"
done

# Extract exact matching .ko modules in strict insmod load order (gunzipped for busybox insmod)
MOD_LIST=(
    kernel/crypto/crc32c_generic.ko.gz
    kernel/lib/libcrc32c.ko.gz
    kernel/lib/crc16.ko.gz
    kernel/fs/mbcache.ko.gz
    kernel/fs/jbd2/jbd2.ko.gz
    kernel/fs/ext4/ext4.ko.gz
    kernel/drivers/block/virtio_blk.ko.gz
    kernel/net/core/failover.ko.gz
    kernel/drivers/net/net_failover.ko.gz
    kernel/drivers/net/virtio_net.ko.gz
    kernel/arch/x86/video/fbdev.ko.gz
    kernel/drivers/video/fbdev/core/fb_io_fops.ko.gz
    kernel/drivers/video/fbdev/core/fb.ko.gz
    kernel/drivers/video/fbdev/core/fb_sys_fops.ko.gz
    kernel/drivers/video/fbdev/core/syscopyarea.ko.gz
    kernel/drivers/video/fbdev/core/sysfillrect.ko.gz
    kernel/drivers/video/fbdev/core/sysimgblt.ko.gz
    kernel/drivers/gpu/drm/drm_panel_orientation_quirks.ko.gz
    kernel/drivers/i2c/i2c-core.ko.gz
    kernel/drivers/gpu/drm/drm.ko.gz
    kernel/drivers/gpu/drm/drm_kms_helper.ko.gz
    kernel/drivers/gpu/drm/drm_shmem_helper.ko.gz
    kernel/drivers/gpu/drm/tiny/simpledrm.ko.gz
)

LOAD_ORDER=""
for mod in "${MOD_LIST[@]}"; do
    base="$(basename "$mod" .gz)"
    if [[ -f "$KROOT/$mod" ]]; then
        gunzip -c "$KROOT/$mod" > "$INIT_DIR/lib/modules/$base"
        LOAD_ORDER="$LOAD_ORDER $base"
    else
        echo "WARN: missing $KROOT/$mod"
    fi
done

cat > "$INIT_DIR/init" <<EOF
#!/bin/sh
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
echo ""
echo "============================================="
echo "  KashOS VMM-5: Real Linux 6.6.142 + VirtIO  "
echo "============================================="
echo "LINUX_GUEST_OK"
uname -a
echo "MemTotal: \$(grep MemTotal /proc/meminfo)"

for m in$LOAD_ORDER; do
    insmod "/lib/modules/\$m" && echo "MOD_OK:\$m" || echo "MOD_FAIL:\$m"
done

[ -e /dev/fb0 ] && echo "FB0_ONLINE=1" || echo "FB0_ONLINE=0"
ls /dev/fb* /dev/dri/* 2>/dev/null || true
dmesg | grep -iE 'efifb|simple|drm|fb0|sysfb' | head -n 10 || true
if [ -e /dev/fb0 ]; then
    echo "FB_INFO: \$(cat /sys/class/graphics/fb0/virtual_size 2>/dev/null) bpp=\$(cat /sys/class/graphics/fb0/bits_per_pixel 2>/dev/null)"
fi

if grep -q "kash_mode=interactive" /proc/cmdline 2>/dev/null; then
    KAPP="firefox"
    grep -q "kash_app=lynx" /proc/cmdline 2>/dev/null && KAPP="lynx"
    [ -e /dev/fb0 ] && /bin/fbcopy --banner "Booting \$KAPP inside isolated Linux 6.6.142 VM..." "Waiting for virtio-blk ext4 rootfs (/dev/vda)..."
    if [ -b /dev/vda ] && mount -t ext4 -o ro /dev/vda /mnt/root; then
        mount -t proc proc /mnt/root/proc
        mount -t sysfs sysfs /mnt/root/sys
        mount -t devtmpfs devtmpfs /mnt/root/dev 2>/dev/null || true
        mkdir -p /mnt/root/dev/shm /mnt/root/tmp /mnt/root/run /mnt/root/var/lib/xkb /mnt/root/var/tmp 2>/dev/null || true
        mount -t tmpfs tmpfs /mnt/root/dev/shm 2>/dev/null || true
        mount -t tmpfs tmpfs /mnt/root/tmp 2>/dev/null || true
        mount -t tmpfs tmpfs /mnt/root/run 2>/dev/null || true
        mount -t tmpfs tmpfs /mnt/root/var/lib/xkb 2>/dev/null || true
        mount -t tmpfs tmpfs /mnt/root/var/tmp 2>/dev/null || true
        [ -c /mnt/root/dev/null ] || mknod -m 666 /mnt/root/dev/null c 1 3 2>/dev/null || true
        [ -c /mnt/root/dev/zero ] || mknod -m 666 /mnt/root/dev/zero c 1 5 2>/dev/null || true
        [ -c /mnt/root/dev/urandom ] || mknod -m 666 /mnt/root/dev/urandom c 1 9 2>/dev/null || true
        [ -c /mnt/root/dev/random ] || mknod -m 666 /mnt/root/dev/random c 1 8 2>/dev/null || true
        mkdir -p /mnt/root/tmp/ffprof /mnt/root/tmp/ffhome /mnt/root/tmp/ffrun 2>/dev/null || true
        chmod 700 /mnt/root/tmp/ffrun 2>/dev/null || true
        chmod 1777 /mnt/root/tmp /mnt/root/var/lib/xkb /mnt/root/var/tmp 2>/dev/null || true
        export HOME=/tmp/ffhome TMPDIR=/tmp/ffrun XDG_RUNTIME_DIR=/tmp/ffrun GDK_BACKEND=x11 MOZ_ENABLE_WAYLAND=0 GTK_IM_MODULE=gtk-im-context-simple MOZ_DISABLE_CONTENT_SANDBOX=1 MOZ_DISABLE_SOCKET_PROCESS_SANDBOX=1 MOZ_DISABLE_RDD_SANDBOX=1 MOZ_DISABLE_UTILITY_SANDBOX=1 MOZ_DISABLE_GMP_SANDBOX=1 MOZ_DISABLE_GPU_SANDBOX=1 LIBGL_ALWAYS_SOFTWARE=1
        [ -e /mnt/root/etc/machine-id ] || printf '0123456789abcdef0123456789abcdef\n' > /mnt/root/tmp/machine-id 2>/dev/null || true
        if [ "\$KAPP" = "lynx" ]; then
            echo "=== Lynx 2.9.3 (Alpine Linux 6.6.142 on seL4 VT-x/EPT) ===" > /tmp/kash_tty.log
            chroot /mnt/root /usr/bin/lynx --version >> /tmp/kash_tty.log 2>&1 || true
            echo "" >> /tmp/kash_tty.log
            echo "Network NIC: not attached (offline isolated VM)." >> /tmp/kash_tty.log
            echo "Type commands in KashOS or press Close to stop VM." >> /tmp/kash_tty.log
            /bin/fbcopy --tail /tmp/kash_tty.log "Lynx 2.9.3 — Linux 6.6.142 (seL4 VT-x/EPT)" &
        else
            [ -e /dev/fb0 ] && /bin/fbcopy --banner "Starting Xvfb (960x720x24) + Firefox ESR 140.15.0esr..." "Please wait while Firefox loads from ext4..."
            chroot /mnt/root /usr/bin/Xvfb :0 -screen 0 960x720x24 -fbdir /tmp -xkbdir /usr/share/X11/xkb -nolisten tcp -ac > /tmp/xvfb.log 2>&1 &
            for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
                [ -f /mnt/root/tmp/Xvfb_screen0 ] && break
                sleep 1
            done
            if [ -f /mnt/root/tmp/Xvfb_screen0 ] && [ -e /dev/fb0 ]; then
                echo "XVFB_FB_BRIDGE_OK"
                /bin/fbcopy --xwd /mnt/root/tmp/Xvfb_screen0 &
                /bin/kash_xinput /mnt/root/tmp/.X11-unix/X0 2>&1 &
                printf 'user_pref("dom.ipc.processCount", 1);\nuser_pref("layers.acceleration.disabled", true);\nuser_pref("browser.shell.checkDefaultBrowser", false);\n' > /mnt/root/tmp/ffprof/user.js
                DISPLAY=:0 chroot /mnt/root /usr/lib/firefox-esr/firefox-esr --no-remote --profile /tmp/ffprof --width 960 --height 720 > /tmp/firefox.log 2>&1 &
                FFPID=\$!
                echo "FIREFOX_LAUNCHED PID=\$FFPID"
                (sleep 15; echo "--- FF_LOG_15S ---"; cat /tmp/firefox.log | head -n 20) &
                echo "LINUX_GUEST_READY"
                while true; do sleep 60; done
            else
                echo "XVFB_FB_BRIDGE_MISSING"
                cat /tmp/xvfb.log
                cat /tmp/xvfb.log > /tmp/kash_tty.log 2>/dev/null || true
                /bin/fbcopy --tail /tmp/kash_tty.log "Firefox ESR 140.15.0esr (Xvfb log)" &
            fi
        fi
    else
        [ -e /dev/fb0 ] && /bin/fbcopy --banner "ERROR: /dev/vda ext4 rootfs not mounted" "Attach kashos-linux-rootfs.img as drive=1"
    fi
    echo "LINUX_GUEST_READY"
    exec /bin/sh
fi

if [ -b /dev/vda ]; then
    echo "VDA_ONLINE=1"
    if mount -t ext4 -o ro /dev/vda /mnt/root; then
        echo "VMM5_EXT4_MOUNTED=1"
        [ -x /mnt/root/usr/bin/lynx ] && echo "HAS_LYNX=1"
        [ -x /mnt/root/usr/bin/netsurf-fb ] && echo "HAS_NETSURF_FB=1"
        [ -x /mnt/root/usr/bin/Xvfb ] && echo "HAS_XVFB=1"
        [ -x /mnt/root/usr/bin/firefox-esr ] && echo "HAS_FIREFOX_ESR=1"
        mount -t proc proc /mnt/root/proc
        mount -t sysfs sysfs /mnt/root/sys
        mount -t devtmpfs devtmpfs /mnt/root/dev 2>/dev/null || true
        mkdir -p /mnt/root/dev/shm /mnt/root/tmp /mnt/root/run 2>/dev/null || true
        mount -t tmpfs tmpfs /mnt/root/dev/shm 2>/dev/null || true
        mount -t tmpfs tmpfs /mnt/root/tmp 2>/dev/null || true
        mount -t tmpfs tmpfs /mnt/root/run 2>/dev/null || true
        echo "--- Running Lynx --version from ext4 virtio-blk ---"
        chroot /mnt/root /usr/bin/lynx --version | head -n 2
        echo "--- Running Xvfb -version / check from ext4 virtio-blk ---"
        chroot /mnt/root /usr/bin/Xvfb -help 2>&1 | head -n 3 || true
        echo "--- Running Firefox ESR --version from ext4 virtio-blk ---"
        export HOME=/tmp TMPDIR=/tmp MOZ_DISABLE_CONTENT_SANDBOX=1 MOZ_DISABLE_SOCKET_PROCESS_SANDBOX=1 MOZ_DISABLE_RDD_SANDBOX=1 MOZ_DISABLE_UTILITY_SANDBOX=1 MOZ_DISABLE_GMP_SANDBOX=1 MOZ_DISABLE_GPU_SANDBOX=1
        echo "mem_before: \$(grep MemAvailable /proc/meminfo 2>/dev/null || grep MemFree /proc/meminfo)"
        chroot /mnt/root /usr/lib/firefox-esr/firefox-esr --version && echo "FIREFOX_ESR_IN_SEL4_VTX_OK" || { echo "FIREFOX_ESR_VER_FAIL=\$?"; dmesg | grep -iE 'segfault|trap|firefox|oom|killed|error' | tail -n 10; }
        echo "mem_after: \$(grep MemAvailable /proc/meminfo 2>/dev/null || grep MemFree /proc/meminfo)"
    else
        echo "VMM5_EXT4_MOUNTED=0"
    fi
else
    echo "VDA_ONLINE=0"
fi
echo "LINUX_GUEST_DONE"
exec /bin/sh
EOF
chmod 755 "$INIT_DIR/init"

(cd "$INIT_DIR" && find . -print0 | cpio --null -ov --format=newc 2>/dev/null | gzip -9 > "$ROOT/tmp/vmm_assets/initramfs.cpio.gz")
ls -lh "$ROOT/tmp/vmm_assets/"
echo "OK: VMM-5 assets built"
