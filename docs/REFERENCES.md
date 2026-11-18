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
- [xHCI: eXtensible Host Controller Interface for Universal Serial Bus (Revision 1.2)](https://www.intel.com/content/dam/www/public/us/en/documents/technical-specifications/extensible-host-controler-interface-usb-xhci.pdf) (Intel Corporation, May 2019) — Hardware register interface specification (Capability, Operational, Runtime, Doorbell spaces), Command/Transfer/Event rings, TRBs, Device Context Base Address Array (DCBAA), Input Context, Address Device sequence, and USBLEGSUP BIOS handover for real host controllers — accessed 2026-11-18.
- [OSDev Wiki: xHCI](https://wiki.osdev.org/XHCI) — Real hardware initialization protocol, port reset sequence, TRB cycle-state bit mechanics, and QEMU qemu-xhci register emulation verification — accessed 2026-11-18.
- [smoltcp: A Standalone, Event-Driven TCP/IP Stack](https://github.com/smoltcp-rs/smoltcp) — Design of `#![no_std]` wire format parsers, socket sets, and packet dispatch; informs `gateway-pd` and network cell integration — accessed 2026-11-17.

- [Genode OS Framework: The lx_kit Runtime Environment](https://genode.org/documentation/developer-resources/lx_hybrid) (Genode Labs, 2022) — Design of user-space Linux kernel and driver execution environments within capability-based microkernel architectures; informs `kash-linux-abi` CPL=3 cell compartmentalization — accessed 2026-11-17.
- [L4Linux: A Port of Linux to the L4 Microkernel](https://os.inf.tu-dresden.de/L4/LinuxOnL4/) (H. Härtig, J. Wolter, TU Dresden) — Seminal work on adapting monolithic Linux kernels as single-server operating systems atop microkernels; informs architectural separation of syscall virtualization and seL4 capabilities — accessed 2026-11-17.
- [rust-vmm: Shared Components for Virtual Machine Monitors](https://github.com/rust-vmm) (rust-vmm project, 2023) — Reusable Rust crates for vcpu register state, virtio devices, and guest memory abstractions; informs KashOS VMM cell interface structures — accessed 2026-11-17.
- [NetSurf Web Browser Architecture](https://www.netsurf-browser.org/about/) (The NetSurf Project) — Lightweight CSS/HTML engine architecture with modular framebuffer frontend (`libnsfb`); evaluated for minimal footprint web browsing in low-memory microkernel environments — accessed 2026-11-17.
- [The PCI ID Repository](https://pci-ids.ucw.cz/) — Comprehensive public database of all known PCI IDs (vendors, devices, subsystems, classes); used for PCI hardware discovery and device classification in KashOS — accessed 2026-11-18.
- [The USB ID Repository](http://www.linux-usb.org/usb.ids) — Public database of all known USB IDs (vendors, devices, interfaces); used to populate allowlist and classify controllers in KashOS — accessed 2026-11-18.
- [Advanced Host Controller Interface (AHCI) Specification Rev 1.3.1](https://www.intel.com/content/dam/www/public/us/en/documents/technical-specifications/serial-ata-ahci-spec-rev1-3-1.pdf) (Intel Corporation, 2014) — Specification of HBA registers, FIS receive area, Command Lists, and PRDTs for SATA storage; informs `storage-pd` AHCI driver — accessed 2026-11-18.
- [NVM Express Base Specification Revision 2.0d](https://nvmexpress.org/specifications/) (NVM Express, Inc., 2024) — NVMe controller registers, Admin Submission/Completion Queues, and Identify controller structures; informs storage architecture and hardware support ledger — accessed 2026-11-18.
- [Realtek RTL8168/8169 Gigabit Ethernet Controller Specification](https://wiki.osdev.org/RTL8169) (Realtek Semiconductor Corp. / OSDev) — Command register, physical memory descriptor rings, and interrupt status architecture; informs network driver implementation — accessed 2026-11-18.
- [Virtual I/O Device (VIRTIO) Version 1.2](https://docs.oasis-open.org/virtio/virtio/v1.2/virtio-v1.2.html) (OASIS Standard, 2023) — Virtqueue split and packed ring formats, feature negotiation, and virtio-blk/virtio-net device models; informs paravirtualized driver support — accessed 2026-11-18.
- [Intel Wireless WiFi (iwlwifi) Architecture and Linux Firmware Model](https://wireless.wiki.kernel.org/en/users/drivers/iwlwifi) (Kernel.org, 2024) — Evaluated driver complexity, firmware blobs, and `mac80211` coupling; establishes documented limitation and UNSUPPORTED status for native microkernel Wi-Fi — accessed 2026-11-18.
- [Advanced Configuration and Power Interface (ACPI) Specification Version 6.5](https://uefi.org/specs/ACPI/6.5/) (UEFI Forum, August 2022) — FADT power management, DSDT/SSDT AML structure, Embedded Controller (EC), battery, lid, and S5 power-off mechanisms — accessed 2026-11-18.
- [libsel4vm: seL4 Hardware Virtual Machine Library](https://docs.sel4.systems/projects/libsel4vm/) (seL4 Foundation, 2024) — Specification of x86 VCPU capability invocations, EPT guest physical memory mappings, VM-exit trap handlers, and virtual LAPIC/IOPort emulation — accessed 2026-11-18.
- [camkes-vm: Virtual Machine Monitor Components for seL4](https://github.com/seL4/camkes-vm) (Trustworthy Systems, 2023) — Architecture of isolated user-space VMM components hosting Linux guests with virtio-blk and virtio-net interfaces — accessed 2026-11-18.
- [Debian Cloud Images & Debootstrap Specification](https://wiki.debian.org/Cloud/CreateImage) (Debian Project) — Reproducible minimal Debian stable image construction via debootstrap with signed-by archive keyrings for isolated VM cells — accessed 2026-11-18.
- [Firefox Enterprise / ESR Packaging & Headless Rendering](https://support.mozilla.org/en-US/kb/firefox-esr-overview) (Mozilla) — Requirements for headless/Wayland Firefox ESR execution, glibc userland dependencies, and isolation profiles — accessed 2026-11-18.
- [NIST SP 800-90B: Recommendation for the Entropy Sources Used for Random Bit Generation](https://csrc.nist.gov/pubs/sp/800/90b/final) (NIST, 2018) — Mathematical requirements for raw noise source health monitoring, including Repetition Count Test (RCT) cutoff ($C = 1 + \lfloor -\log_2(\alpha)/H \rfloor$) and Adaptive Proportion Test (APT) window parameters ($W=512$, binomial threshold) — accessed 2026-11-18.
- [TCG PC Client Platform TPM Profile (PTP) Specification Version 1.05](https://trustedcomputinggroup.org/resource/pc-client-platform-tpm-profile-ptp-specification/) (Trusted Computing Group, 2021) — TIS/CRB MMIO interface definition at 0xFED40000, Locality 0 access control, STS/FIFO registers, and DID_VID device identification registers — accessed 2026-11-18.
- [RFC 1751: A Convention for Human-Readable 128-bit Keys](https://www.rfc-editor.org/rfc/rfc1751.html) (D. McDonald, IETF, 1994) / [PGP Word List](https://en.wikipedia.org/wiki/PGP_word_list) (P. Zimmermann, 1996) — Phonetically distinct word dictionaries for human-verifiable biometric and boot fingerprint displays — accessed 2026-11-18.
- [Tool Interface Standard (TIS) Executable and Linking Format (ELF) Specification Version 1.2](https://refspecs.linuxfoundation.org/elf/elf.pdf) / [System V ABI AMD64 Architecture Processor Supplement](https://gitlab.com/x86-psABIs/x86-64-ABI) — Specification of 64-bit ELF headers, program header bounds, PT_LOAD segment alignment, and checked arithmetic for secure ELF loaders — accessed 2026-11-18.

---

## 4. Display, Graphics & Input Specifications

- [Unified Extensible Firmware Interface (UEFI) Specification Version 2.10](https://uefi.org/specifications) (UEFI Forum, August 2022) — Graphics Output Protocol (GOP) mode query, PixelBlueGreenRedReserved8BitPerColor format, EDID protocol (`EFI_EDID_DISCOVERED_PROTOCOL`), and mode buffer handoff — accessed 2026-11-18.
- [VESA Enhanced Extended Display Identification Data Standard (E-EDID) Release A, Rev 2](https://standards.ieee.org/) (VESA, 2006) — Standard 128-byte EDID data structure, horizontal/vertical screen dimensions in centimeters (bytes 21-22), preferred timing descriptors, and DPI calculation — accessed 2026-11-18.
- [Device Class Definition for Human Interface Devices (HID) Version 1.11](https://www.usb.org/document-library/device-class-definition-hid-111) (USB-IF, 2001) — Boot keyboard and mouse protocol (subclass 1, protocols 1 and 2), standard 8-byte keyboard reports, 3/4-byte mouse reports, LED output reports, and feature descriptors — accessed 2026-11-18.
- [Apple USB Keyboard & Trackpad Hardware Architecture (Mid-2012 MacBook Pro / MacBookPro9,2)](https://github.com/torvalds/linux/blob/master/drivers/hid/hid-apple.c) (Apple Inc. / Linux Kernel hid-apple) — USB VID 0x05ac, PID 0x0253 / 0x0252 composite device architecture, boot protocol fallback, and standard HID report descriptors for internal input — accessed 2026-11-18.
- [X11 / XKB & Linux Keyboard Layouts Specification](https://www.freedesktop.org/wiki/Software/XKeyboardConfig/) (freedesktop.org) — Scancode to UTF-8 mappings, dead keys, AltGr modifiers, and symbol translation tables for US, UK, DE, FR, ES, and IN layouts — accessed 2026-11-18.

---

## 5. Security Models, Sandboxing & Compartmentalization

- [GrapheneOS Security Features](https://grapheneos.org/features) (GrapheneOS Project, 2024) — Exploit mitigations, memory corruption defenses, hardened memory allocator, storage scopes, contact scopes, per-app network toggle, sensor kill switches, PIN scrambling, auto-reboot after idle timeout, and verified boot chain — accessed 2026-11-18.
- [Qubes OS Security Architecture](https://www.qubes-os.org/doc/architecture/) (J. Rutkowska, M. Wilk, 2010–2024) — Compartmentalized domains (Admin, Personal, Work, Untrusted, Disposable), untrusted GUI daemon with colored security borders, inter-cell clipboard policy mediation, dedicated network & USB domains, and split-key vault architecture — accessed 2026-11-18.
- [App Packaging and Capsule Sandboxing](https://flatpak.org/) (Flatpak Project) — Scoped filesystem storage manifests, declared capability permissions, isolated compartment separation, and cryptographically verified application packaging — accessed 2026-11-18.



