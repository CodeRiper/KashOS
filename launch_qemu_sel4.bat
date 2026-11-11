@echo off
title KashOS - seL4 Microkit QEMU Boot & Orchestration
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0build_sel4_microkit.ps1" -Arch aarch64
pause
