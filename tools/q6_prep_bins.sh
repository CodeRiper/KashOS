#!/usr/bin/env bash
set -euo pipefail
OUT="/mnt/c/Users/Akash.J/Documents/Os Kash Try/tmp/q6_test"
mkdir -p "$OUT"
gcc -O2 -static -nostdlib -fno-pie -no-pie -o "$OUT/hello_static.elf" "$OUT/hello_static.c"
cp -f /bin/true "$OUT/true_dyn.elf"
cp -f /lib/x86_64-linux-gnu/ld-linux-x86-64.so.2 "$OUT/ld-linux-x86-64.so.2"
cp -f /lib/x86_64-linux-gnu/libc.so.6 "$OUT/libc.so.6"
echo "=== hello_static.elf ==="
"$OUT/hello_static.elf"
readelf -h -l "$OUT/hello_static.elf"
echo "=== sizes ==="
ls -lh "$OUT/hello_static.elf" "$OUT/true_dyn.elf" "$OUT/ld-linux-x86-64.so.2" "$OUT/libc.so.6"
echo "=== sha256 ==="
sha256sum "$OUT/hello_static.elf" "$OUT/true_dyn.elf" "$OUT/ld-linux-x86-64.so.2" "$OUT/libc.so.6"
echo "=== ld-linux segments ==="
readelf -h -l "$OUT/ld-linux-x86-64.so.2"
echo "=== libc segments ==="
readelf -l "$OUT/libc.so.6" | head -n 30
if command -v strace >/dev/null 2>&1; then
  echo "=== strace /bin/true ==="
  strace /bin/true 2>&1 || true
else
  echo "no strace"
fi
