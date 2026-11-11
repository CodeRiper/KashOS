# Architectural Decision Record: seL4 Microkernel Configuration & Verification Trade-offs

- **ADR ID:** ADR-001
- **Status:** Accepted
- **Date:** 2026-11-11
- **Author:** KashOS Systems Engineering

---

## 1. Context

seL4 is a third-generation microkernel renowned for its machine-checked formal verification (functional correctness and security proofs in Isabelle/HOL). However, per the official seL4 documentation ([docs.sel4.systems: Verified Configurations](https://docs.sel4.systems/Hardware/)), formal verification is available only for a strictly constrained subset of architectures and configurations:

1. **Formal Proof Constraints:**
   - Formal verification requires `KernelVerificationBuild=ON`.
   - When `KernelVerificationBuild` is enabled, the build system enforces `KernelPrinting=OFF` and `KernelDebugBuild=OFF`.
   - On `x86_64`, functional correctness proofs cover a specific 64-bit kernel configuration without IOMMU, without MCS (Mixed-Criticality Scheduling), and without hardware virtualization extensions.
2. **KashOS Operating System Requirements:**
   - KashOS requires serial console output (`0x3F8` COM1) for automated test harnesses (`tests/boot_smoke.py`) and development diagnostics.
   - KashOS aims for Qubes-style hardware virtualization compartments (requiring Intel VT-x) and IOMMU driver isolation (requiring Intel VT-d / AMD-Vi).
   - UEFI boot handoff requires passing the ACPI 2.0 RSDP table directly from the UEFI system table via Multiboot (`config_table`), as legacy BIOS EBDA memory (`0xE0000..0x100000`) is write-protected or empty under UEFI.

---

## 2. Decision

KashOS will build seL4 from the native source tree (`seL4-17.0.0`) with the following explicit configuration:

| CMake Parameter | Setting | Rationale |
| :--- | :---: | :--- |
| `KernelArch` | `x86` | Target PC99 hardware platform. |
| `KernelX86Mode` | `64` | 64-bit Long Mode microkernel for modern x86_64 architecture. |
| `KernelVerificationBuild` | `OFF` | Allows serial printing and runtime diagnostic features. |
| `KernelDebugBuild` | `ON` | Enables kernel assertion checks and `seL4_DebugPutChar` syscall. |
| `KernelPrinting` | `ON` | Emits boot banners, ACPI discovery logs, and panic messages to COM1 `0x3F8`. |
| `KernelFSGSBase` | `msr` | Thread-local storage pointer management via MSR instructions. |
| `KernelSupportPCID` | `OFF` | Maximizes compatibility across emulators and older x86_64 CPUs. |
| `KernelHugePage` | `OFF` | Uses standard 4KB and 2MB page frames for granular permission control. |
| `KernelFPU` | `FXSAVE` | Universal x86_64 floating point state preservation. |
| `KernelIOMMU` | `OFF` | Disabled during initial boot staging; enabled in Phase 5 with ACPI DMAR parsing. |
| Patches Applied | `seL4-patches/0001` | Adds UEFI ACPI RSDP pass-through via Multiboot 1 `config_table`. |

---

## 3. Strict Honesty and Non-Claims Policy (Rule R5)

Because this build sets `KernelVerificationBuild=OFF` and incorporates a local patch for UEFI ACPI pass-through:
1. **Never Claim "Formally Verified":** The running kernel binary (`kernel.elf`) is **NOT** a formally verified binary. All documentation, telemetry, and terminal banners must refer to it as **"seL4 17.0.0 (patched, debug build)"**.
2. **Never Claim "Upstream Untouched":** The codebase includes local patch `0001-boot_sys-acpi-config-table.patch`.
3. **No Mathematical Proof Claims:** Cryptographic libraries and microkernel execution are verified through comprehensive automated testing (375 passing unit tests + QEMU serial smoke test), not formal mathematical proofs.

---

## 4. Consequences and Verification Trade-offs

### Advantages:
- Real serial telemetry allows automated smoke testing (`tests/boot_smoke.py`) to verify that the kernel reaches user space without silent failure.
- UEFI handoff functions on standard hardware without legacy BIOS EBDA dependencies.
- Retains seL4's capability-based security model, CSpace/VSpace separation, and IPC mechanisms.

### Liabilities:
- Loss of mathematical machine-checked formal verification on the compiled binary.
- Debug build increases binary size and includes assertion overhead.
