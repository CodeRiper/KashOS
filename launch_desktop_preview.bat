@echo off
title KashOS - Liquid Glass Desktop Preview
echo Starting KashOS Desktop Preview...
echo Default user: akash
echo Default passphrase: kash
echo Press ESC to exit the preview window.
cd /d "%~dp0\kash-ui (2)\kash-ui"
cargo run -p preview --features window --release -- window 1280 800
pause
