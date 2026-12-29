#!/usr/bin/env bash
set -euo pipefail
ROOT="/mnt/c/Users/Akash.J/Documents/Os Kash Try"
OUT="$ROOT/evidence/q10"
mkdir -p "$OUT"

run_one() {
    local mode="$1"
    shift
    local esp="/tmp/vtx_esp_${mode}"
    local log="/tmp/vtx_${mode}_serial.log"
    rm -rf "$esp" "$log"
    cp -r "$ROOT/esp" "$esp"
    cp "$ROOT/tmp/vtx_kernel.elf" "$esp/EFI/BOOT/kernel.elf"
    timeout 25 qemu-system-x86_64 "$@" \
        -machine q35 -m 1024M -smp 1 \
        -drive if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd \
        -drive "file=fat:rw:${esp},format=raw,media=disk" \
        -serial "file:${log}" -display none -no-reboot -no-shutdown || true
    cp "$log" "$OUT/vtx_${mode}_serial.log" || true
    echo "=== ${mode} ==="
    grep -E 'Booting|VT-x|VTX|VMX|EPT|hwprobe|q5b|KashOS Root Task|PANIC|Failed|Error|Assertion|HALT' "$log" | head -n 30 || true
}

run_one kvm -enable-kvm -cpu host
run_one novmx -cpu qemu64,+sse4.1,+sse4.2
