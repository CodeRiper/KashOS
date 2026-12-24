#!/usr/bin/env bash
set -euo pipefail
ROOT="/mnt/c/Users/Akash.J/Documents/Os Kash Try"
SRC="/tmp/sel4_q5b"
OUT="$ROOT/evidence/q10"
mkdir -p "$OUT"

build_one() {
    local name="$1"
    local dbg="$2"
    local prt="$3"
    local iommu="$4"
    local bdir="/tmp/sel4_q10_${name}"
    rm -rf "$bdir"
    mkdir -p "$bdir"
    cat > "$bdir/init-cache.cmake" <<EOF
set(KernelPlatform "pc99" CACHE STRING "")
set(KernelSel4Arch "x86_64" CACHE STRING "")
set(KernelVerificationBuild OFF CACHE BOOL "")
set(KernelDebugBuild ${dbg} CACHE BOOL "")
set(KernelPrinting ${prt} CACHE BOOL "")
set(KernelColourPrinting OFF CACHE BOOL "")
set(KernelFSGSBase "msr" CACHE STRING "")
set(KernelSupportPCID OFF CACHE BOOL "")
set(KernelHugePage OFF CACHE BOOL "")
set(KernelFPU "FXSAVE" CACHE STRING "")
set(KernelIOMMU ${iommu} CACHE BOOL "")
set(TRIPLE "x86_64-unknown-linux-gnu" CACHE STRING "")
set(PYTHON3 "$(which python3)" CACHE FILEPATH "")
EOF
    cmake -G Ninja -C "$bdir/init-cache.cmake" -DCMAKE_TOOLCHAIN_FILE="$SRC/llvm.cmake" -S "$SRC" -B "$bdir" > "$OUT/${name}.cmake.log" 2>&1
    ninja -C "$bdir" kernel.elf > "$OUT/${name}.ninja.log" 2>&1
    local sz sha
    sz=$(stat -c%s "$bdir/kernel.elf")
    sha=$(sha256sum "$bdir/kernel.elf" | awk '{print $1}')
    echo "${name}: ok=true size=${sz} sha256=${sha}"
}

build_one "debug" "ON" "ON" "OFF"
build_one "release" "OFF" "OFF" "OFF"
build_one "iommu" "ON" "ON" "ON"
