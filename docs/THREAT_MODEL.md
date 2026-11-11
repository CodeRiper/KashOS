# KashOS Threat Model & Hardware Security Boundaries

**Status:** REALISTIC & EVIDENCE-BASED  
**Last Updated:** 2026-11-11  

---

## 1. Security Invariants Enforced by KashOS

1. **Microkernel Isolation (seL4):**
   - Ring 3 userland processes (protection domains) operate with least privilege.
   - Capability-based access control: no process can communicate or access memory without an explicitly granted seL4 capability.
   - Formal reference monitor (`kash-policy`): cross-domain data transfers are default-deny and require trusted user confirmation gestures.
2. **Cryptographic Storage Protection (KashFS):**
   - Per-compartment 256-bit AES-GCM zone keys derived from master secret.
   - Authenticated headers, Argon2id key derivation, and plausible-deniability duress wipe slot.
   - Header randomization: zero cleartext volume magic bytes.
3. **Network Privacy Gateway:**
   - Default-deny firewall, cryptographically random MAC per boot, WireGuard encapsulation, fail-closed kill switch, normalized TCP/IP fingerprint.
4. **Anti-Forensics & Cold-Boot Scrubbing:**
   - Multi-pass RAM scrubbing on shutdown/reboot/panic.
   - Persistent failed unlock backoff throttle (power-cycle resistant).

---

## 2. Explicit Hardware Boundaries & Unavoidable Limits (Out of Scope)

KashOS cannot defend against threats operating below or outside the CPU OS boundary:

1. **Firmware & Management Engines (Ring -2 / Ring -3):**
   - **System Management Mode (SMM):** Executes at Ring -2 with unrestricted physical memory access. Compromised BIOS/UEFI SMM handlers can bypass OS-level protections.
   - **Intel ME / AMD PSP:** Separate autonomous security processors with independent DMA access to system RAM. Firmware-level implants cannot be detected or blocked by the operating system.
2. **Physical Cold-Boot Attacks with Cryogenic Cooling:**
   - RAM scrubbing on shutdown closes the software persistence window.
   - However, physical RAM extraction using liquid nitrogen before capacitor discharge is a physical hardware vulnerability inherent to DRAM silicon.
3. **Physical Hardware Taps & Bus Implants:**
   - PCIe bus sniffers, hardware keyloggers between keyboard and controller, and interposer implants on flash chips are outside the OS threat model.
4. **BadUSB & Device Spoofing:**
   - IOMMU isolates DMA attacks from PCI/USB controllers (UsbVM).
   - However, a malicious USB device that presents itself as a legitimate HID keyboard can inject keystrokes unless manual USB device authorization is enforced by the user via UsbVM.
