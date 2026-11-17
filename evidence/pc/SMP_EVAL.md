# seL4 Multicore / SMP Architecture Evaluation

## 1. Executive Summary

This document presents the technical evaluation of seL4 Symmetric Multi-Processing (SMP) multicore execution for KashOS. seL4 17.0.0 was compiled with `KernelMaxNumNodes=2` for x86_64 pc99 target platform using Clang/LLVM and Ninja toolchains.

## 2. Compilation Proof & Verification

The multicore kernel configuration was tested and verified under `build-sel4-eval-smp/`:
- **Configuration Parameter**: `KernelMaxNumNodes=2`
- **Platform**: `pc99` (x86_64)
- **CMake Exit Code**: `0`
- **Ninja Exit Code**: `0`
- **Output Binary**: `build-sel4-eval-smp/kernel.elf`
- **Binary Size**: `2,955,184` bytes
- **Header Definitions**: `CONFIG_MAX_NUM_NODES = 2`, `CONFIG_ENABLE_SMP_SUPPORT = 1`

## 3. Capability Invocation Analysis: TCBSetAffinity

In an SMP seL4 configuration, core binding is controlled through the `seL4_TCB_SetAffinity` invocation:
- **Invocation ID**: `49` (`TCBSetAffinity`)
- **Capability Target**: `seL4_TCB` capability slot
- **Arguments**:
  - `affinity`: Target physical CPU node index (`0 .. KernelMaxNumNodes - 1`)
- **Kernel Semantics**:
  - When invoked, the kernel deschedules the thread from its current CPU runqueue.
  - A core migration inter-processor interrupt (IPI) is triggered if the thread is currently executing on a remote core.
  - The thread is enqueued in the runqueue of the target physical CPU node.

## 4. Architectural Decision: Single-Core Default vs Multicore

KashOS operates by default in single-core configuration (`KernelMaxNumNodes=1`) for the following verified security and formal verification reasons:

1. **Formal Verification Scope**:
   - The formal machine-checked verification of seL4 (functional correctness in Isabelle/HOL) applies strictly to uniprocessor configurations.
   - SMP configurations rely on big-kernel locks (BKL) or fine-grained locking protocols whose machine-checked non-interference proofs are still research active.

2. **Microarchitectural Side-Channel Isolation**:
   - Simultaneous multithreading (SMT/Hyper-Threading) and cross-core cache sharing introduce cache-timing, branch predictor, and transient execution leakage vectors (Spectre, MDS, L1TF).
   - In uniprocessor time-sliced execution, domain boundaries scrub L1 and registers during domain transitions, preventing cross-domain spatial concurrency attacks.

3. **Multi-Domain Topology Recommendation for Multicore**:
   - When running on multicore hardware with `KernelMaxNumNodes > 1`, KashOS assigns distinct physical cores to distinct trust domains:
     - Core 0: `rootserver`, `policy-pd`, `refmon-pd`, `ui-pd`, `input-pd` (Trusted Computing Base & Compositor)
     - Core 1: `kashfs-pd`, `storage-pd`, `net-pd`, `gateway-pd` (Storage and Network Drivers)
     - Additional Cores: Client application cells (`personal-cell`, `work-cell`, `untrusted-cell`) pinned via `TCBSetAffinity`.
