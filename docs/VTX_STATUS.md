# KashOS VT-x / EPT Kernel & Linux VM Cell Status

> **Kernel notice:** `seL4 17.0.0 + local patches 0001..0005, debug build, NOT the formally verified configuration`.

## Verified Live Results (2026-12-29)

| Check | Status | Evidence | Notes |
|---|---|---|---|
| **WSL2 KVM nested VT-x host** (`-enable-kvm -cpu host`, `kvm_intel nested=Y`) | `REAL-PROVEN` | `vtx=1 smep=1 smap=1 rdrand=1 fb=gop 1440x900x32` | Primary Option A environment on Dell Latitude 5530 (`i5-1245U`), zero Windows changes |
| **VirtualBox 7.2 nested VT-x** (`--nested-hw-virt on`) | `NOT-WORKING` | `VBox.log`: `CPUM: Warning! Can't turn on nested VT-x/AMD-V when NEM is used!` | Hyper-V active (`VirtualizationBasedSecurityStatus=2`); NEM forces guest `VMX=0` |
| **`seL4 17.0.0` (`patches 0001..0005`, `KernelVTX=ON`, `KernelIOMMU=OFF`) build** | `REAL-PROVEN` | `tools/build_sel4_vtx_noiommu.sh`, `evidence/q10/vtx_noiommu.cmake.log`, `evidence/q10/vtx_noiommu.ninja.log` | `#define CONFIG_VTX 1`, `#define CONFIG_IOMMU` disabled; `tmp/vtx_kernel_noiommu.elf` (2.9 MiB, SHA-256 `0e94959de7f26775c9a913f2cf2ebe55902a0ba8682fc362c6b38db203449e6d`) |
| **`CONFIG_VTX=1` full desktop boot on `vtx=1` (WSL2 KVM, `1440x900`)** | `REAL-PROVEN` | `evidence/q10/vtx_full_1440x900_kvm_serial.log` | Runtime `VTX_ACTIVE` auto-detection in `rootserver` & `pd_rt`; `ui-pd 1440x900`, `usb-pd` xHCI online, `HOSTILE_SUITE pass=true sign=true capgraph=true c1..c9=true ui_p50=0.2ms ui_p95=0.6ms wipe_nz=0`, reached `Dropping to event dispatch` |
| **`CONFIG_VTX=1` boot on `vtx=0` (non-VT-x CPU)** | `UNSUPPORTED` | `evidence/q10/vtx_novmx_serial.log` | `boot_sys.c:728` fails without hardware VMX — `esp/EFI/BOOT/kernel.elf` stays `KernelVTX=OFF` for VirtualBox/non-VT-x PCs; `build-sel4-test/kashos-vtx.img` holds the `CONFIG_VTX=1` build |
| **Linux VMM 64-bit guest probe (`VMM_REAL_VTX64_OK`)** | `REAL-PROVEN` | `evidence/q10/vtx64_guest_kvm_serial.log`, `rootserver/src/vtx_vmm.rs` | `seL4 17.0.0` (`CONFIG_VTX=1, CONFIG_X86_64_VTX_64BIT_GUESTS=1, CONFIG_IOMMU=0`, `tmp/vtx64_kernel.elf`), dedicated pure-integer VMM TCB, `exits=18`, `output="VMM_REAL_VTX64_OK"`, zero faults, clean revoke to desktop |
| **Unmodified Linux 6.6 + `busybox-static` guest cell (`LINUX_GUEST_OK`)** | `REAL-PROVEN` | `evidence/q10/vtx64_guest_kvm_serial.log`, `rootserver/src/vtx_linux.rs`, `tools/build_vmm_assets.sh` | Boots real Alpine `6.6.134-0-virt #1-Alpine` bzImage + Debian `busybox-static 1.38.0-3+b2` `initramfs.cpio.gz` (from `VMMPAK1@LBA220000`, 128 MiB guest RAM via 64×2 MiB EPT pages) to PID 1 userspace in **`exits=9719`**, `con=3652B`, `MemTotal: 95036 kB` (`8250 COM1 IRQ4 + 8259A PIC + 8254 PIT + CPUID/MSR/CR4_VMXE`) |
| **Unmodified Debian `lynx 2.9.3` inside VT-x Linux 6.6 guest (`LYNX_IN_SEL4_VTX_OK`)** | `REAL-PROVEN` | `evidence/q10/vtx64_guest_kvm_serial.log`, `tools/build_vmm_assets_lynx.sh`, `rootserver/src/vtx_linux.rs` | Dynamically linked `/usr/bin/lynx` (`GNUTLS 3.8.13, ncurses 6.6(wide)` + 18 glibc/shared libs + `/etc/lynx/lynx.cfg`) loaded inside the 128 MiB Linux 6.6 VT-x/EPT cell, executed `--version` and rendered local HTML (`lynx -cfg=/etc/lynx/lynx.cfg -dump -nolist file:///tmp/welcome.html`) cleanly in **`exits=12059`**, `con=4171B` |
| **Graphical `netsurf-fb` / `firefox-esr` (260 MB) inside VT-x Linux guest** | `NOT-RUN` | — | Next milestone (`VMM-5`): attach dedicated ext4 rootfs disk (`kashos-linux-rootfs.img`) via emulated VirtIO-blk/ATA, add shared guest framebuffer -> `ui-pd` window, keyboard/mouse injection, and VirtIO-net -> `gateway-pd` gated by `Settings → Privacy & Security` |

## Next Engineering Step for Graphical Browsers (`netsurf-fb`, `firefox-esr`)
1. Attach a dedicated `kashos-linux-rootfs.img` ext4 containing `lynx`, `netsurf-fb`, `firefox-esr` (260 MB), and `Xvfb` via emulated VirtIO-blk (backed by `storage-pd`).
2. Add a shared guest framebuffer (`simplefb`/linear FB) blitted directly into a KashOS `ui-pd` window with keyboard/mouse event forwarding.
3. Add VirtIO-net bridged through `gateway-pd` -> `net-pd` -> `e1000`, strictly gated by `refmon-pd` / `Settings → Privacy & Security`.
