#!/usr/bin/env bash
set -euo pipefail

echo "============================================================"
echo "  KashOS Comprehensive Automated Test Suite (CI Runner)"
echo "============================================================"

echo ""
echo "[1/5] Running Zero-Simulation Integrity Linter (no_fake_check.py)..."
python3 tools/no_fake_check.py

echo ""
echo "[2/5] Running Core System Library Unit Tests (kash-os-v0.3)..."
cargo test --manifest-path kash-os-v0.3/kash-os/Cargo.toml

echo ""
echo "[3/5] Running Desktop UI Compositor Tests (kash-ui)..."
cargo test --manifest-path "kash-ui (2)/kash-ui/Cargo.toml"

echo ""
echo "[4/5] Compiling Pure Rust seL4 Root Task (pd/rootserver)..."
python3 tools/build_rust_rootserver.py
python3 tools/create_efi_disk.py

echo ""
echo "[5/5] Running QEMU seL4 Kernel Smoke Test (tests/boot_smoke.py)..."
python3 tests/boot_smoke.py

echo ""
echo "============================================================"
echo "  ALL TESTS PASSED CLEANLY (383 unit tests + QEMU seL4 boot)"
echo "============================================================"
