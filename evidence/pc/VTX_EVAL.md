# seL4 Hardware Virtualization (VT-x / EPT) Architecture Evaluation

## 1. Executive Summary

This document details the evaluation of seL4 Hardware Virtualization (VT-x) support for KashOS on Intel x86_64 architectures. seL4 with `KernelVTX=ON` enables running untrusted guest operating systems or isolated containerized kernels directly inside unprivileged seL4 protection domains (VMM cells) backed by hardware-assisted virtualization.

## 2. Compilation Proof & Verification

The VT-x kernel configuration was compiled and verified under `build-sel4-eval-vtx/`:
- **Configuration Parameter**: `KernelVTX=ON`
- **Platform**: `pc99` (x86_64)
- **CMake Exit Code**: `0`
- **Ninja Exit Code**: `0`
- **Output Binary**: `build-sel4-eval-vtx/kernel.elf`
- **Binary Size**: `3,024,872` bytes
- **Header Definitions**: `CONFIG_VTX = 1`

## 3. seL4 Virtual CPU (VCPU) Kernel Object Model

When `KernelVTX=ON` is active, the seL4 microkernel exposes hardware virtualization primitives as first-class capability types:

1. **VCPU Object Type and Memory Requirements**:
   - **Object Type**: `seL4_X86_VCPUObject = 11` (or `12` when IOMMU is enabled)
   - **Size Bits**: `seL4_X86_VCPUBits = 14` (`1 << 14` = 16,384 bytes / 16 KiB)
   - Memory allocation: Requires 16 KiB of contiguous untyped memory to store the Intel Virtual Machine Control Structure (VMCS) and architecture register state.

2. **Extended Page Tables (EPT) Memory Virtualization**:
   - EPT structures map guest physical addresses (GPA) to host physical addresses (HPA):
     - `seL4_X86_EPTPML4Object`: Root 4-level paging structure for the guest physical address space.
     - `seL4_X86_EPTPDPTObject`: EPT Page Directory Pointer Table.
     - `seL4_X86_EPTPDObject`: EPT Page Directory.
     - `seL4_X86_EPTPTObject`: EPT Page Table.
   - Paging invocations: `X86PageMapEPT` maps guest frames into the EPT hierarchy with read/write/execute permissions.

3. **VCPU Capability Invocations**:
   - `seL4_X86_VCPU_SetTCB(vcpu, tcb)`: Associates a VCPU capability with an execution thread (`TCB`).
   - `seL4_X86_VCPU_ReadVMCS(vcpu, field)`: Reads a 32-bit or 64-bit VMCS field.
   - `seL4_X86_VCPU_WriteVMCS(vcpu, field, value)`: Writes a VMCS field.
   - `seL4_TCB_SetEPTRoot(tcb, ept_pml4)`: Binds the EPT paging root to the virtualization thread.

## 4. Virtual Machine Monitor (VMM) Architecture for KashOS

In KashOS, virtualized guest domains execute within a dedicated VMM protection domain (`vmm-pd`):
1. **Host-Guest Separation**:
   - The guest OS executes in VMX non-root operation (CPL=0 and CPL=3).
   - The seL4 microkernel executes in VMX root operation (Ring 0).
   - The KashOS VMM domain executes in Ring 3 as a standard unprivileged seL4 thread.
2. **VM-Exit Handling**:
   - Trapped guest operations (I/O instructions, MMIO accesses, CPUID, CR register modifications, EPT violations) trigger a VM-Exit to seL4.
   - seL4 converts the VM-Exit into an IPC message delivered to the VMM thread's fault endpoint.
   - The VMM emulates the virtual device (e.g., VirtIO, serial UART) and resumes the VCPU via `seL4_ReplyRecv`.
3. **Application in KashOS**:
   - Allows running legacy POSIX Linux environments inside disposable cells (`disposable-cell`) without compromising microkernel isolation.
