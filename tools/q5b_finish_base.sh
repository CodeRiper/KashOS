#!/usr/bin/env bash
set -euo pipefail
cd /tmp/sel4_q5b
git ls-files -s | awk '$1==120000{print $4}' | while read -r f; do
  if [ ! -L "$f" ]; then
    t=$(cat "$f")
    ln -sf "$t" "$f"
    echo "SYMLINK $f -> $t"
  fi
done
ninja -C /tmp/sel4_build_base
ls -lh /tmp/sel4_build_base/kernel.elf
sha256sum /tmp/sel4_build_base/kernel.elf
echo "WSL_BASE_BUILD_OK"
