#!/usr/bin/env bash
set -euo pipefail
REPO="/mnt/c/Users/Akash.J/Documents/Os Kash Try"
DST="/tmp/sel4_q5b"
rm -rf "$DST"
cp -a "$REPO/tmp/sel4_q5b_src" "$DST"
cd "$DST"
git config core.autocrlf false
git config core.eol lf
rm -rf src include libsel4 cmake tools
git checkout -- .
for p in "$REPO"/seL4-patches/*.patch; do
  echo "APPLY: $(basename "$p")"
  git apply --check "$p"
  git apply "$p"
done
echo "=== BUILDING BASELINE (0001..0004) IN WSL ==="
OUT="/tmp/sel4_build_base"
rm -rf "$OUT"
mkdir -p "$OUT"
cat > "$OUT/init-cache.cmake" << 'CMAKE'
set(KernelPlatform "pc99" CACHE STRING "")
set(KernelSel4Arch "x86_64" CACHE STRING "")
set(KernelVerificationBuild OFF CACHE BOOL "")
set(KernelDebugBuild ON CACHE BOOL "")
set(KernelPrinting ON CACHE BOOL "")
set(KernelColourPrinting OFF CACHE BOOL "")
set(KernelFSGSBase "msr" CACHE STRING "")
set(KernelSupportPCID OFF CACHE BOOL "")
set(KernelHugePage OFF CACHE BOOL "")
set(KernelFPU "FXSAVE" CACHE STRING "")
set(KernelIOMMU OFF CACHE BOOL "")
set(TRIPLE "x86_64-linux-gnu" CACHE STRING "")
CMAKE
cmake -S "$DST" -B "$OUT" -G Ninja -C "$OUT/init-cache.cmake"
ninja -C "$OUT"
ls -lh "$OUT/kernel.elf"
sha256sum "$OUT/kernel.elf"
echo "WSL_BASE_BUILD_OK"
