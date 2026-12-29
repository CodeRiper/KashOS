#!/usr/bin/env bash
set -euo pipefail
ROOT="/mnt/c/Users/Akash.J/Documents/Os Kash Try"
OUT="$ROOT/evidence/q10"
mkdir -p "$OUT"
rm -f /tmp/kashos_vtx_verify.img /tmp/kashos_vtx_verify.log
cp "$ROOT/build-sel4-test/kashos-vtx.img" /tmp/kashos_vtx_verify.img
timeout 22 qemu-system-x86_64 \
    -enable-kvm -cpu host \
    -machine q35 -m 1024M -smp 1 \
    -fw_cfg name=opt/kashos.gop,string=1440x900 \
    -drive if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd \
    -drive file=/tmp/kashos_vtx_verify.img,format=raw,if=ide \
    -vga std \
    -device qemu-xhci,id=xhci \
    -device usb-tablet,bus=xhci.0 \
    -netdev user,id=net0 \
    -device e1000,netdev=net0 \
    -serial file:/tmp/kashos_vtx_verify.log \
    -display none -no-reboot -no-shutdown || true
cp /tmp/kashos_vtx_verify.log "$OUT/vtx_full_1440x900_kvm_serial.log"
grep -E 'native selected mode|Booting all|hwprobe|ui-pd.*online|usb-pd.*online|HOSTILE_SUITE|Dropping to event|PANIC|FATAL|OOM' /tmp/kashos_vtx_verify.log | tail -n 30
