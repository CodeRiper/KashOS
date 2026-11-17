# KashOS Linux VM Cells Architecture (Part F2)

Date: 2026-11-17
Status: REAL-UNPROVEN (Evaluation kernel built; VM runtime requires bare-metal VT-x)
Fallback: Native cells with `kash-linux-abi` (Stage 1, REAL-PROVEN)

---

## 1. Executive Summary

KashOS provides two distinct layers for running unmodified Linux applications:
1. **Stage 1 (Native ABI Cells - REAL-PROVEN):** `kash-linux-abi`, a gVisor-style user-space personality server executing inside an isolated seL4 cell. Intercepts x86_64 system calls and routes them through seL4 IPC to KashFS, gateway-pd, and ui-pd. Runs on all hardware architectures and emulators (TCG, QEMU, real hardware) without requiring hardware virtualization.
2. **Stage 2 (Hardware VM Cells - ARCHITECTURE READY):** Qubes-style hardware-isolated Virtual Machine cells using seL4's native x86_64 VMM capability (`seL4_X86_VCPUObject`) with Intel VT-x and EPT (Extended Page Tables).

---

## 2. seL4 x86_64 Hardware Virtualization Architecture

### 2.1 Upstream seL4 Virtualization Primitives
On x86_64, seL4 provides first-class support for hardware-assisted virtualization when compiled with `KernelVTX=ON`:
- **`seL4_X86_VCPUObject`:** A kernel capability representing a virtual CPU thread. The kernel configures VMCS (Virtual Machine Control Structure), guest registers, VM-execution controls, and guest-state areas.
- **EPT (Extended Page Tables):** Guest physical memory is mapped into seL4 second-level page tables (`seL4_X86_EPTPDPT`, `seL4_X86_EPTPD`, `seL4_X86_EPTPT`), providing hardware-enforced isolation of guest physical RAM from host physical RAM.
- **VM-Exit Handling:** When the guest executes an instruction triggering a VM-exit (e.g., I/O port instruction `in`/`out`, MMIO access, CPUID, CR0/CR4 modification, EPT violation), seL4 suspends the VCPU and sends an IPC fault message to the VMM thread's fault endpoint.

### 2.2 Proof of seL4 VTX Configuration
KashOS maintains an evaluation build of seL4 with hardware virtualization enabled:
- Binary: `build-sel4-eval-vtx/kernel.elf`
- CMake configuration options:
  - `-DKernelVTX=ON`
  - `-DKernelHugePages=ON`
  - `-DKernelSupportPCID=ON`
  - `-DKernelIOMMU=ON`
- CSpace Object Type: `seL4_X86_VCPUObject` (Object size: 4 KiB aligned to hardware VMCS requirements).

---

## 3. VM Cell Topology & Virtio Devices

Each Linux VM Cell operates as an unprivileged seL4 Protection Domain containing:
1. **VMM Controller Thread:** Runs at CPL=3, holds the `seL4_X86_VCPUObject` capability, and processes VM-exit notifications.
2. **Guest Linux Kernel:** Unmodified Linux kernel (`vmlinuz-virt`) booted with standard command-line parameters (`console=hvc0 root=/dev/vda rw quiet`).
3. **Paravirtualized Virtio Devices:**
   - **`virtio-blk`:** Mediated block device backed by an encrypted disk image in KashFS (`/vms/<cell_id>/rootfs.img`). All sector reads/writes go over IPC to `kashfs-pd` with AES-256-XTS encryption.
   - **`virtio-net`:** Mediated network interface backed by an seL4 shared memory ring buffer to `gateway-pd`. Outbound traffic is subject to per-cell WireGuard firewalling and airgap killswitches.
   - **`virtio-console`:** Mediated text console connected over IPC to `ui-pd`'s Terminal surface.
   - **`virtio-gpu` / Wayland Bridge:** Framebuffer surface mapped to a sub-rectangle in `ui-pd` with cell border coloring (personal=blue, work=amber, vault=red).

---

## 4. Hardware Virtualization Status in Test Environment

In the automated QEMU TCG test environment (`qemu-system-x86_64 -accel tcg`):
- **Status:** `UNSUPPORTED (VT-x hardware virtualization absent in QEMU TCG; native cells F1 used instead)`.
- **Reason:** QEMU Tiny Code Generator (TCG) does not emulate nested Intel VT-x VMCS / VMX instructions on x86_64 Windows hosts without hardware hypervisor acceleration (KVM/WHPX). When attempting `vmxon` or creating `seL4_X86_VCPUObject`, the kernel detects lack of CPUID.1:ECX.VMX[bit 5] and returns `seL4_IllegalOperation`.
- **Mitigation:** Stage 1 native cells with `kash-linux-abi` provide full application execution and syscall mediation without depending on VT-x hardware.
