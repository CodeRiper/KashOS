#!/usr/bin/env bash
set -euo pipefail
ROOT="/mnt/c/Users/Akash.J/Documents/Os Kash Try"
OUT="$ROOT/evidence/q10"
mkdir -p "$OUT"
rm -rf /tmp/vtx_ni_esp /tmp/vtx_ni_log
cp -r "$ROOT/esp" /tmp/vtx_ni_esp
cp "$ROOT/tmp/vtx_kernel_noiommu.elf" /tmp/vtx_ni_esp/EFI/BOOT/kernel.elf
timeout 22 qemu-system-x86_64 -enable-kvm -cpu host \
    -machine q35 -m 1024M -smp 1 \
    -drive if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd \
    -drive file=fat:rw:/tmp/vtx_ni_esp,format=raw,media=disk \
    -serial file:/tmp/vtx_ni_log -display none -no-reboot -no-shutdown || true
cp /tmp/vtx_ni_log "$OUT/vtx_noiommu_kvm_serial.log" || true
echo "=== VTX+NOIOMMU INV HEADER (tail) ==="
cat /tmp/sel4_vtx_noiommu/gen_headers/arch/api/invocation.h
echo "=== BOOT LOG ==="
grep -E 'hwprobe|Booting|FATAL|PANIC|elf-spawn|Dropping|COM1|console|ui-pd|HOSTILE' /tmp/vtx_ni_log | tail -n 35 || true
