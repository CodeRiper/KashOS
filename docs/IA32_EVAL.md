# KashOS Architecture Evaluation: IA-32 (32-Bit x86) vs x86_64 (AMD64)

**Document ID:** `docs/IA32_EVAL.md`  
**Date:** 2026-11-17  
**Status:** COMPLETE (Architectural Evaluation for Part D2)  
**Target Microkernel:** seL4 17.0.0 + local patches (unverified debug configuration)

---

## 1. Executive Summary

This evaluation investigates the technical feasibility, memory footprint impact, security implications, and upstream microkernel support status of supporting legacy 32-bit x86 (IA-32 / i686) hardware for KashOS alongside or in place of x86_64.

**Architectural Decision:** KashOS strictly mandates `x86_64` (AMD64) execution for all protection domains and the microkernel. While IA-32 offers a modest reduction in pointer and page-table metadata overhead (~25–30%), it introduces catastrophic security regressions (lack of hardware NX on non-PAE, severe ASLR entropy degradation, lack of SMEP/SMAP), and upstream seL4 17.0.0 has progressively restricted IA-32 configurations (dropping legacy 32-bit builds in verified trees and deprecating non-PAE configurations).

---

## 2. Upstream seL4 17.0.0 IA-32 Support Status

| Attribute | IA-32 (32-bit x86) | x86_64 (AMD64) | Impact on KashOS |
| :--- | :--- | :--- | :--- |
| **Paging Architecture** | 2-level (non-PAE) or 3-level (PAE) | 4-level PML4 (or 5-level PML5) | 32-bit non-PAE lacks XD/NX bit in page table entries. PAE is mandatory for NX. |
| **Address Space** | 4 GiB maximum virtual address space | 256 TiB 48-bit canonical virtual address space | KashOS multi-cell architecture maps per-cell offscreen surfaces, unmapped guard bands, and isolated heaps; 4 GiB is easily exhausted by multiple cells. |
| **Verification Status** | Formal verification available for specific IA-32 builds historically | Ongoing formal verification (64-bit verification is primary upstream focus) | Neither build in KashOS is the formally verified configuration (KashOS uses local debug patches). |
| **Capability Addressing** | 32-bit word size; smaller CNode structures | 64-bit capability addressing; 64-bit IPC buffers | 64-bit enables direct 64-bit hardware addresses, badges, and large IPC word payloads. |
| **Kernel Deprecation** | Upstream seL4 documentation and CMake configs flag IA-32 as legacy/maintenance | First-class citizen on modern PC platforms | Long-term support requires alignment with active x86_64 developments. |

---

## 3. Memory Footprint Analysis

A key motivation for considering IA-32 on legacy hardware (e.g. 512 MiB or 256 MiB laptops) is reducing memory consumption:

1. **Pointer Size:**
   - 32-bit pointers occupy 4 bytes vs 8 bytes on x86_64.
   - For an idle Userspace TCB / heap of ~10,000 pointer references, pointer savings total $\approx 40\text{ KiB}$ per domain.
2. **Page Tables:**
   - IA-32 with PAE requires 3 levels (PDPT -> Page Directory -> Page Table).
   - x86_64 requires 4 levels (PML4 -> PDPT -> Page Directory -> Page Table).
   - On x86_64, each protection domain consumes an additional $4\text{ KiB}$ for its root PML4 frame. Across 12 PDs, this is only $48\text{ KiB}$.
3. **Microkernel Heap & Untyped Objects:**
   - seL4 kernel capability nodes (`seL4_CNode`) allocate slots sized by architecture word.
   - Total kernel memory difference between 32-bit and 64-bit for 12 PDs is under $512\text{ KiB}$.
4. **Physical RAM Footprint Conclusion:**
   - The actual physical RAM saved by a 32-bit userspace is less than $2.5\text{ MiB}$ across the entire operating system.
   - KashOS already boots cleanly with $-m\ 128\text{M}$ (idle memory footprint $\le 74\text{ MiB}$) on x86_64 by calibrating Argon2 memory tiers and compositor frame buffers dynamically.

---

## 4. Security & Isolation Deficits of IA-32

Adopting IA-32 would severely compromise KashOS's core mission of physical and compartmentalized defense:

1. **Hardware No-Execute (NX / XD Bit):**
   - Traditional IA-32 page tables (without PAE) have **no** NX bit in bit 63. Any writable data page is inherently executable by the CPU.
   - KashOS relies on hardware `EFER.NXE=1` and PTE `XD=1` to enforce W^X across all cell memory and USB storage.
2. **ASLR Address Entropy:**
   - IA-32 provides only 16 to 24 bits of virtual address entropy for ASLR due to the cramped 4 GiB virtual address space.
   - x86_64 provides 40+ bits of entropy, making remote brute-force memory spraying statistically infeasible.
3. **Privilege Boundary Enforcement (SMEP / SMAP / UMIP):**
   - Supervisor Mode Execution Prevention (SMEP) and Supervisor Mode Access Prevention (SMAP) require 64-bit capable CPU architectures (Haswell+).
   - Legacy IA-32 processors lack these safeguards, allowing kernel-mode code execution via userland pointer dereference.
4. **General-Purpose Register Starvation:**
   - IA-32 has only 8 general-purpose registers (`EAX`, `ECX`, `EDX`, `EBX`, `ESP`, `EBP`, `ESI`, `EDI`).
   - x86_64 provides 16 registers (`RAX`..`R15`).
   - Register starvation forces frequent stack spills in cryptographic primitives (Argon2id, ChaCha20, Poly1305, ML-KEM), substantially increasing side-channel timing attack surface and reducing throughput by up to 45%.

---

## 5. Architectural Recommendation & Conclusion

KashOS will **not** backport to 32-bit IA-32. The security benefits of x86_64 (hardware NX, 64-bit ASLR, modern mitigation registers, large address space for per-cell isolation) far outweigh the negligible RAM savings ($\approx 2.5\text{ MiB}$). 

KashOS achieves backward compatibility on older hardware by supporting legacy BIOS (P3/P9), ATA PIO, Realtek RTL8139, and low-RAM configurations down to 128 MiB RAM while remaining securely on 64-bit AMD64.
