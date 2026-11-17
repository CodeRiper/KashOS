# seL4 Kernel Build Configuration & Attack-Surface Security Audit

## 1. Executive Summary

This document provides a security rationale and attack-surface audit of the CMake configuration flags used to compile the seL4 microkernel (version 17.0.0 with local x86_64 UEFI/GOP patches) in KashOS. Every flag is evaluated for its impact on microkernel code size, memory footprint, capability exposure, and side-channel vulnerability.

## 2. Kernel Compilation Matrix & Flag Audit

| CMake Setting | Configured Value | Security & Functional Rationale | Attack Surface Impact |
| :--- | :--- | :--- | :--- |
| `KernelPlatform` | `"pc99"` | Standard x86_64 PC architecture target supporting ACPI, IOAPIC, LAPIC, and PCI configurations. | Baseline platform hardware abstraction. |
| `KernelSel4Arch` | `"x86_64"` | 64-bit long mode execution with 4-level paging (PML4) and 64-bit capability address space. | Eliminates 32-bit segment wrap vulnerabilities; provides canonical address enforcement. |
| `KernelVerificationBuild` | `OFF` | Allows debug serial logging and userspace instrumentation during development and auditing. | **Production Target**: `ON` disables all debug syscalls and ensures conformance to machine-checked theorems. |
| `KernelDebugBuild` | `ON` | Enables debug assertions, kernel serial diagnostic messages, and unprivileged fault tracing. | Exposes `seL4_DebugPutChar` and `seL4_DebugDumpScheduler`. Disabled in production hardened release. |
| `KernelPrinting` | `ON` | Direct serial output from the microkernel during boot, capability retyping, and fault handling. | Disables silent failures; all capability lookup errors emit explicit console telemetry. |
| `KernelFSGSBase` | `"msr"` | Emulates `%fs`/`%gs` base register changes via MSR rather than exposing hardware `WRFSBASE` directly. | Prevents unprivileged guest user code from corrupting thread-local storage or kernel pointer structures. |
| `KernelSupportPCID` | `OFF` | Process Context Identifiers (PCID / ASID tag in TLB) disabled. | Flushes TLB completely on address space switch, mitigating Meltdown (CVE-2017-5754) and TLB desynchronization bugs. |
| `KernelHugePage` | `OFF` | Disables 1 GiB huge page mappings in kernel page tables. | Ensures fine-grained 4 KiB and 2 MiB page table boundaries; prevents accidental 1 GiB over-mappings. |
| `KernelFPU` | `"FXSAVE"` | Hardware floating point save/restore using standard 512-byte `FXSAVE`/`FXRSTOR`. | Restricts FPU register state size to verified 512 bytes; avoids complex AVX-512 state leakages. |
| `KernelMaxNumNodes` | `1` (default) | Single-core uniprocessor execution. | Conforms to formal verification assumptions; prevents concurrent cross-core cache side channels. |
| `KernelIsMCS` | `OFF` (default) | Standard priority-preemptive scheduling with capability IPC. | Tested and evaluated for mixed-criticality upgrade (see `SMP_EVAL.md` and `MCS_EVAL.md`). |
| `KernelVTX` | `OFF` (default) | Hardware virtualization disabled by default. | Disables VMX root operations, reducing Ring 0 microkernel binary size and attack surface. |

## 3. Microkernel Code Size & Binary Footprint Analysis

- **Debug + Printing Build (`build-sel4-test/kernel.elf`)**:
  - Binary Size: `2,857,568` bytes (includes ELF debugging symbols and formatted print strings).
  - RAM Footprint at Runtime: `~1,100 KiB` mapped physical text and rodata.
- **SMP 2-Core Build (`build-sel4-eval-smp/kernel.elf`)**:
  - Binary Size: `2,955,184` bytes.
  - Adds core synchronization primitives, per-CPU runqueues, and IPI handling.
- **MCS Real-Time Build (`build-sel4-eval-mcs/kernel.elf`)**:
  - Binary Size: `3,028,912` bytes.
  - Adds scheduling context (`seL4_SchedContext`) structures, replenishment timers, and explicit reply capabilities.
- **VT-x Hardware Virtualization Build (`build-sel4-eval-vtx/kernel.elf`)**:
  - Binary Size: `3,024,872` bytes.
  - Adds VMCS handling, EPT page hierarchy management, and guest VM-Exit intercept handlers.

## 4. Formal Verification Notice

As mandated by KashOS Global Rule G5:
> The microkernel binary utilized in KashOS is **seL4 17.0.0 with local patches for UEFI/GOP staging, and is not the formally verified configuration**. Formal verification theorems (functional correctness, binary correspondence, integrity, and confidentiality) established by Data61/Trustworthy Systems apply strictly to specific uniprocessor configurations compiled under verified toolchain configurations with debugging features disabled.
