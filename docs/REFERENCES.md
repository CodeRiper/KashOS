# KashOS Technical & Academic References

This document records the foundational research papers, industry standards, specifications, and reference implementations used across KashOS development, as mandated by Rule R6.

Format: `[Title](URL) — what you used from it — date accessed`

---

## 1. Physical Security, Memory Remanence & DMA Attacks

- [Lest We Remember: Cold Boot Attacks on Encryption Keys](https://www.usenix.org/legacy/event/sec08/tech/full_papers/halderman/halderman.pdf) (J. A. Halderman et al., USENIX Security 2008) — Architectural proof of DRAM remanence and decay rates across temperatures; justification for multi-pass memory scrubbing on shutdown/panic, zeroization of keys on screen lock, and prohibition of RAM suspend (S3) states — accessed 2026-11-17.
- [Thunderclap: Exploring Vulnerabilities in Operating System IOMMU Protection via DMA from Untrustworthy Peripherals](https://www.cl.cam.ac.uk/research/security/ctsrd/thunderclap/thunderclap-ndss2019.pdf) (A. T. Markettos et al., NDSS 2019) — Demonstrates that IOMMU page remapping alone is insufficient without strict device bounce-buffering and unprivileged driver compartmentalization; informs KashOS least-privilege driver design and default-deny PCI/Thunderbolt DMA policies — accessed 2026-11-17.
- [TRESOR Runs Encryption Securely Outside RAM](https://www.usenix.org/legacy/event/sec11/tech/full_papers/Muller.pdf) (T. Müller, F. C. Freiling, A. Dewald, USENIX Security 2011) — Analysis of holding cryptographic keys in processor debug registers (DR0–DR3) to defend against cold-boot attacks; evaluated for seL4 userspace viability and identified architectural limit (seL4 restricts Ring 3 debug register access without kernel capability extensions) — accessed 2026-11-17.
- [Evil Maid Attacks on Encrypted Hard Drives](https://theinvisiblethings.blogspot.com/2009/10/evil-maid-goes-after-truecrypt.html) (J. Rutkowska, Invisible Things Lab, 2009) — Analysis of untrusted pre-boot execution environments; informs KashOS boot integrity verification, software root of trust with pronounceable word fingerprints, and measured boot — accessed 2026-11-17.
- [BadUSB - On Accessories that Turn Evil](https://srlabs.de/bites/badusb/) (K. Nohl, S. Lell, Black Hat USA 2014) — Demonstrates reprogrammable USB microcontroller attacks spoofing HID keyboards and network adapters; informs KashOS `usb-pd` strict descriptor allowlisting, interface splitting, and rubber-ducky typing rate heuristics — accessed 2026-11-17.

---

## 2. Cryptographic Specifications & Standards

- [RFC 9106: Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work Applications](https://www.rfc-editor.org/rfc/rfc9106.html) (A. Biryukov, D. Dinu, D. Khovratovich, S. Josefsson, IETF, 2021) — Reference specification for Argon2id parameters, memory matrix indexing, and recommended parameter limits; used in KashFS tier-calibrated key derivation ($m=65536\text{ KiB}, t=3, p=1$) — accessed 2026-11-17.
- [RFC 8439: ChaCha20 and Poly1305 for IETF Protocols](https://www.rfc-editor.org/rfc/rfc8439.html) (Y. Nir, A. Langley, IETF, 2018) — Specification and test vectors for ChaCha20 stream cipher and Poly1305 authenticator; informs KashFS chunk encryption and boot-time Known-Answer Tests (KAT) — accessed 2026-11-17.
- [NIST FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final) (NIST, August 2024) — Post-quantum cryptographic standard for ML-KEM-768; informs hybrid key encapsulation architecture in KashOS without overclaiming "unbreakable" security — accessed 2026-11-17.
- [NIST FIPS 197: Advanced Encryption Standard (AES)](https://csrc.nist.gov/pubs/fips/197/final) (NIST, 2001) — Specification for AES-256 in CTR/XTS modes for cascade encryption and boot-time KAT validation — accessed 2026-11-17.
- [VeraCrypt Plausible Deniability & Hidden Volume Specification](https://veracrypt.fr/en/Plausible%20Deniability.html) (IDRIX, 2023) — Header randomization, absence of magic signatures, and outer/inner hidden volume geometry; informs KashFS plausible deniability and raw disk entropy properties — accessed 2026-11-17.

---

## 3. Operating System Architecture, Microkernels & Virtualization

- [seL4 Reference Manual (Release 17.0.0)](https://sel4.systems/Info/Docs/seL4-manual-latest.pdf) (seL4 Foundation, 2024) — Specification of seL4 capability model, CNode operations, IPC buffer layout, untyped memory retyping, notification bindings, and x86_64 address translation structures — accessed 2026-11-17.
- [Qubes OS Architecture: A Reasonably Secure Operating System](https://www.qubes-os.org/doc/architecture/) (J. Rutkowska, R. Wojtczuk, 2010) — Multi-domain cell architecture, disposable VMs, isolated GUI daemon with trusted borders, and inter-cell clipboard protocols; informs `cellmgr`, `ui-pd`, and `refmon-pd` design — accessed 2026-11-17.
- [gVisor Architecture: Container Runtime Sandbox](https://gvisor.dev/docs/architecture_guide/) (Google, 2020) — Sentry syscall interception and Gofer filesystem mediation design; informs `kash-linux-abi` userland syscall personality implementation — accessed 2026-11-17.
- [Universal Serial Bus (USB) Specification Revision 2.0 & 3.2](https://www.usb.org/documents) (USB Implementers Forum) — Device, configuration, interface, and endpoint descriptor layouts, class codes, and transfer protocols for HID and Mass Storage (BOT/UAS) — accessed 2026-11-17.
- [smoltcp: A Standalone, Event-Driven TCP/IP Stack](https://github.com/smoltcp-rs/smoltcp) — Design of `#![no_std]` wire format parsers, socket sets, and packet dispatch; informs `gateway-pd` and network cell integration — accessed 2026-11-17.

- [Genode OS Framework: The lx_kit Runtime Environment](https://genode.org/documentation/developer-resources/lx_hybrid) (Genode Labs, 2022) — Design of user-space Linux kernel and driver execution environments within capability-based microkernel architectures; informs `kash-linux-abi` CPL=3 cell compartmentalization — accessed 2026-11-17.
- [L4Linux: A Port of Linux to the L4 Microkernel](https://os.inf.tu-dresden.de/L4/LinuxOnL4/) (H. Härtig, J. Wolter, TU Dresden) — Seminal work on adapting monolithic Linux kernels as single-server operating systems atop microkernels; informs architectural separation of syscall virtualization and seL4 capabilities — accessed 2026-11-17.
- [rust-vmm: Shared Components for Virtual Machine Monitors](https://github.com/rust-vmm) (rust-vmm project, 2023) — Reusable Rust crates for vcpu register state, virtio devices, and guest memory abstractions; informs KashOS VMM cell interface structures — accessed 2026-11-17.
- [NetSurf Web Browser Architecture](https://www.netsurf-browser.org/about/) (The NetSurf Project) — Lightweight CSS/HTML engine architecture with modular framebuffer frontend (`libnsfb`); evaluated for minimal footprint web browsing in low-memory microkernel environments — accessed 2026-11-17.
