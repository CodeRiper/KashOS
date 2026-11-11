# KashOS Threat Model & Security Boundaries

- **Document Version:** 1.0 (Phase 0 Baseline)
- **Classification:** Public Engineering Specification
- **Enforcement:** Rule R8 (No pretense; explicit boundaries)

---

## 1. Executive Summary & Philosophy

KashOS is designed as a high-assurance, compartment-isolated operating system combining seL4 microkernel privilege separation with Qubes-style policy enforcement and GrapheneOS-grade memory hardening.

Security cannot be created by marketing claims. This threat model defines precisely what attacks KashOS is architected to defend against (**In Scope**), and what physical and silicon-level attacks are fundamentally outside the defensive perimeter of any operating system software (**Out of Scope**).

---

## 2. In-Scope Threats (Defended by KashOS)

| Threat Category | Attack Vector | KashOS Defensive Mechanism | Implementation Status |
| :--- | :--- | :--- | :--- |
| **Microkernel Breach** | Exploits targeting Ring 0 microkernel | seL4 minimal code surface (~10K LOC), formal specification, strict capability-based authorization. | **REAL (Booting seL4 17.0.0)** |
| **Driver Compromise** | Malicious PCI/USB/VirtIO device firmware or buffer overflow | Ring 3 driver isolation in separate Protection Domains; IOMMU (VT-d) DMA confinement. | **PARTIAL (Storage PD separated)** |
| **Cross-Cell Leakage** | Compromised untrusted app attempting to access private vault data | Bell-LaPadula mandatory access control (`kash-policy`), unidirectional channels, hardware memory isolation. | **REAL (235 unit tests passing)** |
| **At-Rest Disk Theft** | Forensic extraction of raw physical drive contents | KashFS double-encrypted authenticated storage with Argon2id and ChaCha20-Poly1305. | **REAL (Verified by 57 kashfs tests)** |
| **Coerced Password Entry** | Duress passphrase forced by adversary | Duress keyslot triggers instantaneous crypto-erase of volume header while mimicking invalid password failure. | **REAL (Verified by store::tests)** |
| **Post-Shutdown RAM Theft** | Cold-boot DRAM retention attacks | Synchronous zero-wiping (`core::ptr::write_bytes` + `mfence`) of cell memory pages on halt/destruction. | **REAL (Implemented in cellmgr)** |
| **Network Fingerprinting** | Browser tracking, MAC persistence, DHCP leaks | Ephemeral randomized MAC, stripping tracking params, uniform virtual hardware profile. | **DESIGNED (Phase 7 gate)** |

---

## 3. Out-of-Scope Threats (Fundamental Hardware Limitations)

KashOS does NOT pretend to defeat threats operating below the software and hypervisor execution boundary:

1. **Host CPU Management Engines (Intel ME / AMD PSP):**
   - The Intel Management Engine and AMD Platform Security Processor execute independently at Ring -3 with autonomous network interfaces and out-of-band DMA access to system memory. No microkernel or hypervisor software can inspect or restrict ME/PSP execution.
2. **Malicious CPU Silicon & Microcode:**
   - Hardware-level silicon backdoors, undocumented test modes, or compromised CPU microcode updates lie entirely below the microkernel trusted computing base.
3. **Firmware Compromise Prior to Handoff:**
   - If the platform UEFI BIOS, SMM (System Management Mode, Ring -2), or Option ROMs are pre-compromised by rootkits before `BOOTX64.EFI` receives execution control, integrity cannot be recovered without hardware Root of Trust (TPM measured boot).
4. **Physical Invasive Hardware Interposers:**
   - Hardware logic analyzers physically attached to DRAM traces, SPI flash chips, or soldered bus lanes can intercept plaintext memory transactions unless hardware Memory Encryption (Intel TME / AMD SME) is supported and activated.
5. **Acoustic, Thermal, and EM Side Channels:**
   - High-frequency physical emissions from computer power regulators or CPU capacitors require physical RF shielding (TEMPEST) and cannot be mitigated by software alone.

---

## 4. Trust Assumptions

- The host platform correctly executes the x86_64 instruction set architecture.
- The platform firmware provides an accurate ACPI 2.0 system table and compliant UEFI Boot Services before `ExitBootServices`.
- The CPU provides hardware entropy via `rdrand` and `rdseed` instructions conforming to NIST SP 800-90A/B.
