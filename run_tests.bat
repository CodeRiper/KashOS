@echo off
setlocal
cd /d "%~dp0"
echo ============================================================
echo   KashOS Comprehensive Automated Test Suite (CI Runner)
echo ============================================================

echo.
echo [1/5] Running Zero-Simulation Integrity Linter (no_fake_check.py)...
python tools\no_fake_check.py
if %ERRORLEVEL% neq 0 (
    echo FAIL: no_fake_check.py detected simulation or honesty violations!
    exit /b 1
)

echo.
echo [2/5] Running Core System Library Unit Tests (kash-os-v0.3)...
cargo test --manifest-path kash-os-v0.3\kash-os\Cargo.toml
if %ERRORLEVEL% neq 0 (
    echo FAIL: Core system unit tests failed!
    exit /b 1
)

echo.
echo [3/5] Running Desktop UI Compositor Tests (kash-ui)...
cargo test --manifest-path "kash-ui (2)\kash-ui\Cargo.toml"
if %ERRORLEVEL% neq 0 (
    echo FAIL: kash-ui tests failed!
    exit /b 1
)

echo.
echo [4/5] Compiling Pure Rust seL4 Root Task (pd/rootserver)...
python tools\build_rust_rootserver.py
if %ERRORLEVEL% neq 0 (
    echo FAIL: Rust root task compilation failed!
    exit /b 1
)
python tools\create_efi_disk.py
if %ERRORLEVEL% neq 0 (
    echo FAIL: EFI disk image recreation failed!
    exit /b 1
)

echo.
echo [5/5] Running QEMU seL4 Kernel Smoke Test (tests/boot_smoke.py)...
python tests\boot_smoke.py
if %ERRORLEVEL% neq 0 (
    echo FAIL: QEMU seL4 kernel boot smoke test failed!
    exit /b 1
)

echo.
echo ============================================================
echo   ALL TESTS PASSED CLEANLY (383 unit tests + QEMU seL4 boot)
echo ============================================================
