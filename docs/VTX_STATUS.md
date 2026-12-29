# KashOS VT-x / EPT Kernel & Linux VM Cell Status

> **Kernel notice:** `seL4 17.0.0 + local patches 0001..0005, debug build, NOT the formally verified configuration`.

## Verified Live Results (2026-12-29)

| Check | Status | Evidence | Notes |
|---|---|---|---|
| **WSL2 KVM nested VT-x host** (`-enable-kvm -cpu host`, `kvm_intel nested=Y`) | `REAL-PROVEN` | `vtx=1 smep=1 smap=1 rdrand=1 fb=gop 1280x800x32` | Works on Dell Latitude 5530 (`i5-1245U`) with zero Windows changes |
| **VirtualBox 7.2 nested VT-x** (`--nested-hw-virt on`) | `NOT-WORKING` | `VBox.log`: `CPUM: Warning! Can't turn on nested VT-x/AMD-V when NEM is used!` | HVCI off (`SecurityServicesRunning=0`), Hyper-V WHP reports `NestedVirtSupport: 1`, but VirtualBox NEM forces guest `VMX=0` (`vtx=0`) |
| **`seL4 17.0.0` (`patches 0001..0005` + `KernelVTX=ON`) build** | `REAL-PROVEN` | `tools/build_sel4_vtx.sh`, `evidence/q10/vtx.cmake.log`, `evidence/q10/vtx.ninja.log` | `#define CONFIG_VTX 1`; `tmp/vtx_kernel.elf` (2.9 MiB, SHA-256 `8b17ce30b66c4b900546f425e3c7440a80373e211117c9c3e29506455d06e199`) |
| **`CONFIG_VTX=1` boot on `vtx=1` (WSL KVM)** | `REAL-PROVEN` (kernel -> rootserver) | `evidence/q10/vtx_kvm_serial.log` | Reaches `Booting all finished, dropped to user space` and `hwprobe vtx=1`; stops at `map_root_heap_2m` (`error code: 3`) due to `CONFIG_VTX` invocation label shift (`X86PageMapEPT` shifts `X86ASID*`, `X86IOPort*`, `X86IRQIssue*` by `+1`) |
| **`CONFIG_VTX=1` boot on `vtx=0` (non-VT-x CPU)** | `UNSUPPORTED` | `evidence/q10/vtx_novmx_serial.log` | `boot_sys.c:728` fails without hardware VMX — keep standard `KernelVTX=OFF` kernel in `esp/EFI/BOOT/kernel.elf` for VirtualBox/non-VT-x PCs |
| **Linux VMM guest cell (`camkes-vm-linux` / `libvmm`)** | `NOT-RUN` | — | Not yet built; required before unmodified `.deb` GUI/raw-socket browsers (`lynx`, `netsurf-fb`, `Firefox ESR`) can execute |

## Required Next Engineering Steps for `.deb` GUI Browsers
1. Add a `vtx` Cargo feature in `pd_rt` / `rootserver` so `X86ASID*`, `X86IOPort*`, `X86IRQIssue*`, and `X86VCPU*`/`X86EPT*` match `/tmp/sel4_vtx/gen_headers/arch/api/invocation.h` cleanly.
2. Verify full desktop boot of `vtx`-profile KashOS under WSL2 QEMU KVM (`-enable-kvm -cpu host`).
3. Build a minimal `x86_64` VT-x/EPT VMM inside a dedicated PD (`vcpu` + `ept` + VirtIO console/net/fb) booting a real Linux `bzImage` + Debian rootfs (`lynx`, `netsurf-fb`, `firefox-esr`) gated by `refmon-pd` / `Settings → Privacy & Security`.
