#!/usr/bin/env bash
# Build script for Linux static ELF test fixtures targeting KashOS Linux ABI personality.
# Compiles freestanding static x86_64 ELFs utilizing native syscall instructions.

set -euo pipefail
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

CC="${CC:-musl-gcc}"
if ! command -v "$CC" &> /dev/null; then
    if command -v x86_64-linux-musl-gcc &> /dev/null; then
        CC="x86_64-linux-musl-gcc"
    elif command -v gcc &> /dev/null; then
        CC="gcc"
    elif command -v clang &> /dev/null; then
        CC="clang"
    fi
fi

echo "Building Linux ELF fixtures using: $CC"

# Compile static freestanding ELF binaries with zero dynamic dependencies
$CC -O2 -static -nostdlib -fno-stack-protector -fno-pie -no-pie -o "$DIR/hello.elf" "$DIR/hello.c"
$CC -O2 -static -nostdlib -fno-stack-protector -fno-pie -no-pie -o "$DIR/coreutils.elf" "$DIR/coreutils.c"
$CC -O2 -static -nostdlib -fno-stack-protector -fno-pie -no-pie -o "$DIR/curl_app.elf" "$DIR/curl_app.c"
$CC -O2 -static -nostdlib -fno-stack-protector -fno-pie -no-pie -o "$DIR/gui_tty_app.elf" "$DIR/gui_tty_app.c"
$CC -Os -ffreestanding -fno-builtin -static -nostdlib -fno-stack-protector -fno-pie -no-pie -mno-sse -mno-mmx -o "$DIR/busybox.elf" "$DIR/busybox.c"

echo "Built ELF binaries:"
sha256sum "$DIR"/*.elf
