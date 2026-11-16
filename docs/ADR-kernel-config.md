# Architectural Decision Record: seL4 Microkernel Configuration & Verification Trade-offs

- **ADR ID:** ADR-001
- **Status:** Accepted (Updated for Phase P10 Multi-Variant Architecture)
- **Date:** 2026-11-16
- **Author:** KashOS Systems Engineering

---

## 1. Context

seL4 is a third-generation microkernel renowned for its machine-checked formal verification (functional correctness and security proofs in Isabelle/HOL). However, per official seL4 documentation ([docs.sel4.systems: Verified Configurations](https://docs.sel4.systems/Hardware/)), formal verification is available only for a strictly constrained subset of architectures and configurations:

1. **Formal Proof Constraints:**
   - Formal verification requires `KernelVerificationBuild=ON`.
   - When `KernelVerificationBuild` is enabled, the build system enforces `KernelPrinting=OFF` and `KernelDebugBuild=OFF`.
   - On `x86_64`, functional correctness proofs cover a specific single-core, non-IOMMU, non-virtualization microkernel configuration. Translation validation (binary verification from C to machine code via Isabelle/HOL) is not available for x86_64 with arbitrary local compiler toolchains (such as Clang/LLVM 19 target triples).
2. **KashOS Operating System Requirements:**
   - **Diagnostic Development:** Requires in-kernel serial console output (`0x3F8` COM1) for automated test harnesses (`tests/boot_smoke.py`) and early debugging.
   - **Production Hardening:** Requires zero in-kernel diagnostic strings, zero assertion leaks, and suppression of debug syscalls, with user-visible output routed strictly through unprivileged userspace drivers holding explicit IOPort capabilities.
   - **DMA Isolation:** Requires hardware IOMMU (Intel VT-d / AMD-Vi) supporting per-device `IOSpace` and `IOPageTable` capabilities to prevent malicious peripheral bus-master attacks.
   - **Modern Firmware Integration:** UEFI boot handoff requires passing the ACPI 2.0 RSDP table directly from the UEFI system table via Multiboot (`config_table`), as legacy BIOS EBDA memory (`0xE0000..0x100000`) is write-protected or empty under modern UEFI implementations.

---

## 2. Multi-Variant Decision Matrix (Phase P10)

KashOS compiles three distinct kernel variants from the identical patched source tree (`seL4-17.0.0` + local patches `0001`, `0002`, `0003`):

| Variant | Build Path | `KernelDebugBuild` | `KernelPrinting` | `KernelIOMMU` | Primary Use Case |
| :--- | :--- | :---: | :---: | :---: | :--- |
| **Debug** | `build-sel4-debug/kernel.elf` | `ON` | `ON` | `OFF` | Automated test harness, CI regression, local debugging. |
| **Release** | `build-sel4-release/kernel.elf` | `OFF` | `OFF` | `OFF` | Production deployment. Zero debug strings; userspace COM1 UART driver. |
| **IOMMU** | `build-sel4-iommu/kernel.elf` | `ON` | `ON` | `ON` | Hardware DMA protection via Intel VT-d / AMD-Vi. |

### Architectural Options & Security Trade-offs

| Parameter | Setting | Security Trade-off & Rationale |
| :--- | :---: | :--- |
| `KernelArch` | `x86` | PC99 hardware platform. |
| `KernelX86Mode` | `64` | 64-bit Long Mode microkernel for modern x86_64 architecture. |
| `KernelVerificationBuild` | `OFF` | Disabled across all variants because local patches (`0001` ACPI pass-through, `0002` CPU protection attestation, `0003` NXE support) invalidate upstream Isabelle/HOL formal proofs. |
| `KernelFSGSBase` | `msr` | Thread-local storage pointer management via privileged `wrmsr` instructions. Avoids architectural CVE-2020-0551 speculative side-channels associated with unconstrained `wrfsbase` in Ring 3. |
| `KernelSupportPCID` | `OFF` | Disabled to maximize compatibility across emulators (QEMU default CPU models) and legacy hardware. Trade-off: TLB flushing cost on CR3 reload is higher than with PCID enabled. |
| `KernelHugePage` | `OFF` | Standard 4 KiB and 2 MiB page frames ensure fine-grained W^X permission control across cell boundaries. |
| `KernelFPU` | `FXSAVE` | Universal x86_64 floating point state preservation without XSAVE extended supervisor state complexities. |
| `KernelIOMMU` | `ON` (IOMMU variant) | Enables Intel VT-d DMAR parsing, allocating 3-level `IOPageTable` structures and per-device `IOSpace` caps. Mitigates untrusted peripheral DMA attacks. |
| `KernelPrinting` | `OFF` (Release variant) | Eliminates all in-kernel string literals (`assertion`, `DEBUG`, `CPU_PROT:`). All console I/O is restricted to the Ring 3 rootserver COM1 UART driver (`0x3F8..=0x3FF`). |

---

## 3. Strict Honesty and Non-Claims Policy (Rule R5)

Because all compiled variants incorporate local patches and disable `KernelVerificationBuild`:
1. **Never Claim "Formally Verified":** The running kernel binary (`kernel.elf`) is **NOT** a formally verified binary. All documentation, telemetry, and terminal banners must refer to it as **"seL4 17.0.0 + local patches, not upstream formally verified"**.
2. **Local Patch Registry:**
   - `0001-boot_sys-acpi-config-table.patch`: Passes UEFI ACPI RSDP pointer through Multiboot 1 `config_table`.
   - `0002-print-cpu-protections.patch`: Enables `IA32_EFER.NXE` when CPUID supports NX/XD; exports measured `CR0`, `CR4`, `IA32_EFER`, and build flags to Ring 3 via `SEL4_BOOTINFO_HEADER_X86_CPU_PROT = 7`.
   - `0003-x86-nxe-and-pte-xd.patch`: Configures execute-disable bit on page table entries for strict W^X enforcement.
3. **Explicit Unapplied Proofs:**
   - **Functional Correctness Proof:** The Isabelle/HOL functional correctness proof for seL4 17.0.0 covers single-core x86_64 without IOMMU under specific GCC compiler flags. It has NOT been re-run against Clang/LLVM 19 or these local patches.
   - **Translation Validation:** No binary-to-Isabelle translation validation has been executed for the x86_64 release or IOMMU ELF binaries.
   - **Integrity & Confidentiality Proofs:** The top-level non-interference and information-flow proofs rely on abstract capability models and do not account for microarchitectural side channels (Spectre, Meltdown, MDS) without hardware mitigation features active.

---

## 4. Verification Evidence & Artifacts

- Kernel variant digests and metadata: `evidence/p10/kernel_variants.json`
- Binary string audit proofs: `evidence/p10/release_strings_audit.json`
- Release boot log (COM1 UART): `evidence/p10/release_serial.log`
- IOMMU boot log (VT-d DMA isolation): `evidence/p10/iommu_serial.log`
- Engineering and Verification Report: `evidence/p10/REPORT.md`
