#!/usr/bin/env bash
set -euo pipefail
ROOT="/mnt/c/Users/Akash.J/Documents/Os Kash Try"
SRC="/tmp/sel4_q5b"
BDIR="/tmp/sel4_vtx64"
OUT="$ROOT/evidence/q10"
mkdir -p "$OUT"
rm -rf "$BDIR"
mkdir -p "$BDIR"

cat > "$BDIR/init-cache.cmake" <<EOF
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
set(KernelVTX ON CACHE BOOL "")
set(KernelX86_64VTX64BitGuests ON CACHE BOOL "")
set(KernelIOMMU OFF CACHE BOOL "")
set(TRIPLE "x86_64-unknown-linux-gnu" CACHE STRING "")
set(PYTHON3 "$(which python3)" CACHE FILEPATH "")
EOF

cmake -G Ninja -C "$BDIR/init-cache.cmake" -DCMAKE_TOOLCHAIN_FILE="$SRC/llvm.cmake" -S "$SRC" -B "$BDIR" > "$OUT/vtx64.cmake.log" 2>&1
ninja -C "$BDIR" kernel.elf > "$OUT/vtx64.ninja.log" 2>&1
grep -E 'CONFIG_VTX|CONFIG_IOMMU|CONFIG_X86_64_VTX_64BIT_GUESTS|CONFIG_MAX_NUM_NODES' "$BDIR/gen_config/kernel/gen_config.h"
cp "$BDIR/kernel.elf" "$ROOT/tmp/vtx64_kernel.elf"
ls -lh "$BDIR/kernel.elf"
sha256sum "$BDIR/kernel.elf"
echo "=== sel4_invocation.h ==="
cat "$BDIR/gen_headers/arch/api/sel4_invocation.h"
echo "=== invocation.h ==="
cat "$BDIR/gen_headers/arch/api/invocation.h"
