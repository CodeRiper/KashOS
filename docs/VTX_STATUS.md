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
| **Linux VMM guest cell (`X86VCPU` / `X86EPT*` + `bzImage` + Debian rootfs)** | `NOT-RUN` | — | Invocation & object-type constants recorded (`OBJ_X86_VCPU=11`, `OBJ_X86_EPT_PML4=12..15`, `INV_TCB_SET_EPT_ROOT=54..65`); VMM PD itself not yet built, required before unmodified `.deb` GUI/raw-socket browsers (`lynx`, `netsurf-fb`, `firefox-esr`) can run |

## Next Engineering Step for `.deb` GUI Browsers (`lynx`, `netsurf-fb`, `firefox-esr`)
Build a minimal `x86_64` VT-x/EPT VMM inside a dedicated PD (`OBJ_X86_VCPU`, `OBJ_X86_EPT_*`, VirtIO console/net/fb) booting a real Linux `bzImage` + Debian rootfs, gated by `refmon-pd` / `Settings → Privacy & Security`.
