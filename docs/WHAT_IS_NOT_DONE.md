# What Is NOT Done in KashOS (Honest Engineering Accounting)

Date: 2026-11-17
Platform: seL4 17.0.0 (DebugBuild, unverified) + Rust #![no_std] userspace

---

## 1. Executive Summary

In adherence to strict honesty and transparency rules (Rules R4 and G5), this document records the architectural limitations, missing device drivers, unverified boundaries, and non-supported features of KashOS.

KashOS is a working capability-based microkernel operating system with real userspace protection domains, compartmentalized cells, plausible-deniability filesystem encryption, and an isolated GUI compositor. However, it is not a general-purpose replacement for commodity operating systems (such as Debian Linux or macOS). The following sections detail what remains unbuilt, unported, or unverified.

---

## 2. Hardware & Device Driver Limitations

### 2.1 Bare-Metal Hardware Field Testing
- **Current State:** System verification, regression tests, and latency benchmarks have been executed under QEMU 9.x PC-Q35 emulation with Haswell, Nehalem, and QEMU64 CPU models.
- **What Is NOT Done:** KashOS has not undergone field testing across a representative fleet of 100+ bare-metal vendor laptops and workstations (e.g., Lenovo ThinkPad, Dell Latitude, HP EliteBook, Apple Intel Mac). Real ACPI tables frequently contain vendor-specific quirks (AML bugs, non-standard DMAR implementations, broken MCFG structures) that require extensive per-OEM quirk tables.

### 2.2 Wireless Networking (Wi-Fi) & Firmware Blobs
- **Current State:** KashOS implements native Ethernet support (`e1000`) and software WireGuard tunneling in `gateway-pd`.
- **What Is NOT Done:** There is zero Wi-Fi support. Virtually all modern PCI/PCIe Wi-Fi chipsets (Intel AX200/AX210, Realtek RTL8821, Qualcomm Atheros) require loading multi-megabyte closed-source proprietary microcode firmware blobs into the device MAC processor at runtime. KashOS refuses to bundle closed-source binary firmware blobs in its TCB, and an isolated firmware-loading protection domain with strict DMA confinement has not been authored.

### 2.3 Audio Subsystem
- **Current State:** No audio input or output.
- **What Is NOT Done:** KashOS has neither an Intel High Definition Audio (HDA) controller driver, nor a USB Audio Class (UAC1/UAC2) driver, nor an audio mixer service. Sound synthesis and PCM stream playback are absent.

### 2.4 Hardware GPU Acceleration & Display Controllers
- **Current State:** Graphics are driven entirely through UEFI GOP (Graphics Output Protocol) / VESA VBE linear framebuffers. `kash-ui-core` uses software rasterization (CPU blitting with dirty-rectangle span tracking).
- **What Is NOT Done:** There is zero GPU hardware acceleration (no Intel Iris/Xe, AMD Radeon, or NVIDIA DRM/KMS drivers; no Mesa 3D OpenGL or Vulkan translation layers). All rendering is bounded by CPU memory bandwidth.

### 2.5 Power Management & Sleep States
- **Current State:** ACPI power management is intentionally restricted to clean shutdown (ACPI S5 / poweroff) and reboot.
- **What Is NOT Done:** ACPI S3 (Suspend-to-RAM) and S0ix (Modern Standby) are intentionally disabled to defend against cold-boot attacks (preventing cryptographic keys from lingering in DRAM during unattended transit). However, advanced dynamic frequency scaling (CPU P-states / C-states via ACPI _PSS/_CST) and battery charge threshold controllers are not implemented.

---

## 3. Userspace & Runtime Environment Limitations

### 3.1 C Standard Library & POSIX Compatibility
- **Current State:** `kash-linux-abi` implements a 45-system-call ABI personality server inside an seL4 cell, enabling execution of static x86_64 musl C binaries (such as `hello`, `coreutils`, `curl_app`, and `gui_tty_app`).
- **What Is NOT Done:** KashOS does not support dynamically linked binaries (`glibc`, `ld-linux-x86-64.so.2`), shared libraries (`.so`), POSIX `pthreads` multi-threading across address spaces, or complex IPC mechanisms (SysV IPC, POSIX message queues). Applications requiring glibc or complex runtime environments cannot execute in native cells.

### 3.2 Full Web Browser Engine
- **Current State:** KashOS provides an isolated structured HTML/CSS text and document viewer.
- **What Is NOT Done:** KashOS does not bundle or port a modern web engine (Blink / Chromium, Gecko / Firefox, WebKit). Modern browser engines require multi-gigabyte virtual address spaces, JIT compilers (which violate cell W^X memory security policies), dynamic library loaders, and complex GPU rendering backends. Running full web browsers requires hardware-isolated VM cells (Stage 2) once bare-metal VT-x hardware is present.

### 3.3 Infeasible Application Runtimes (.NET GUI & Android ART)
- **Current State:** Native Rust (`no_std`), static C (`musl`), and x86_64 assembly are supported natively in native cells. General purpose dynamic languages (Python, Node, Go, Java, Rust) are supported inside isolated Debian VM cells.
- **What Is NOT Done:** KashOS explicitly does not support:
  1. **Microsoft .NET GUI (WPF / Windows Forms / .NET MAUI):** Requires Windows GDI/DirectX subsystems, COM interop, and unconfined JIT compilers fundamentally incompatible with microkernel isolation.
  2. **Android Runtime (ART) & Android Framework:** Requires Linux Binder IPC driver, SurfaceFlinger graphics compositor, ashmem shared memory, and multi-gigabyte Android system framework overhead unsuitable for a high-assurance microkernel.

---

## 4. Formal Verification Scope

### 4.1 seL4 Kernel Verification Status
- **Current State:** KashOS runs on **seL4 17.0.0 + local patches**, compiled as an unverified **DebugBuild**.
- **What Is NOT Done:** The formal mathematical proofs of seL4 (produced by the Trustworthy Systems group at UNSW) apply exclusively to specific verified configurations (e.g., single-core 32-bit ARM, or specific verified 64-bit x86 configurations without multicore SMP or debug features enabled). KashOS runs on x86_64 with multicore SMP evaluations, ACPI parsing patches, and debug printing enabled. Therefore, **KashOS is NOT formally verified**.
