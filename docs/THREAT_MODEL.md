# KashOS Threat Model & Hardware Security Boundaries

**Status:** REALISTIC & EVIDENCE-BASED  
**Last Updated:** 2026-12-03  

---

## 1. Security Invariants Enforced by KashOS

1. **Microkernel Isolation (seL4 17.0.0 + local patches, debug build — NOT verified configuration):**
   - Ring 3 userland processes (protection domains) operate with least privilege.
   - Capability-based access control: no process can communicate or access memory without an explicitly granted seL4 capability.
   - Reference monitor (`kash-policy`): cross-domain data transfers are default-deny and isolated per cell.
2. **Cryptographic Storage Protection (KashFS):**
   - Headerless XChaCha20-Poly1305 authenticated block store with optional AES-256-CTR + XChaCha20-Poly1305 double encryption on `/personal` and BLAKE3 Merkle ciphertext verification.
   - 1/8-overhead Reed-Solomon GF(2^8) ciphertext parity (`RS(16, 2)`) and RAM-only background scrubber for corruption recovery without exposing keys or plaintext.
   - Adaptive Argon2id KDF calibrated at install time with a strict **hardened floor of 16 MiB (`16384 KiB`) memory and >= 3 iterations** (`Allow-weak-KDF` rejected on open).
   - CSPRNG-uniform chunk allocation + per-commit noise padding (`H-5`), monotonic sealed anti-rollback epoch (`H-4`), and AEAD-sealed panic/throttle state (`H-8`, zero XOR obfuscation).
   - **Hidden Volume Plausible Deniability Bounds (H-6):** Optional VeraCrypt-style hidden volume lives in upper unused partition blocks with zero pointers on disk. **Threat boundary:** plausible deniability does NOT defeat a **multi-snapshot adversary** who images the physical disk at multiple points in time and compares changed high-offset ciphertext regions, nor does it defeat SSD/eMMC flash translation layer (FTL) wear-leveling leaks below the block interface.
3. **Network Privacy Gateway:**
   - Default-deny firewall, cryptographically random MAC per boot, WireGuard encapsulation (only when explicitly user-configured), fail-closed kill switch.
4. **Anti-Forensics, Flash/SSD TRIM & Cold-Boot Scrubbing (H-10, H-11):**
   - `SecretBuf` volatile zeroization with compiler barrier + readback check on lock, idle timeout, and panic wipe (`H-10`).
   - Full crypto-erase overwrites header slots and Key Table blocks, then probes ATA IDENTIFY for controller `TRIM` / `SANITIZE EXT` support (`H-11`). Where controllers lack `SANITIZE` or remap flash blocks behind FTL wear-leveling, KashOS reports that bound honestly rather than claiming hardware-level flash erasure.

---

## 2. Explicit Hardware Boundaries & Unavoidable Limits (Out of Scope)

KashOS cannot defend against threats operating below or outside the CPU OS boundary:

1. **Firmware & Management Engines (Ring -2 / Ring -3):**
   - **System Management Mode (SMM):** Executes at Ring -2 with unrestricted physical memory access. Compromised BIOS/UEFI SMM handlers can bypass OS-level protections.
   - **Intel ME / AMD PSP:** Separate autonomous security processors with independent DMA access to system RAM. Firmware-level implants cannot be detected or blocked by the operating system.
2. **Physical Cold-Boot Attacks with Cryogenic Cooling:**
   - RAM scrubbing on lock/shutdown/panic closes the software persistence window.
   - However, physical RAM extraction using liquid nitrogen before capacitor discharge is a physical hardware vulnerability inherent to DRAM silicon.
3. **SSD / eMMC Flash Translation Layer (FTL) Remapping:**
   - Without hardware `SANITIZE CRYPTO SCRAMBLE / BLOCK ERASE` support in controller silicon, deleted/erased old header copies can remain in over-provisioned flash erase blocks beyond software LBA visibility. Destroying Key Table + volume keys renders ciphertext undecryptable without key material unless old header+KT pairs were retained simultaneously by firmware.
4. **Physical Hardware Taps & BadUSB:**
   - PCIe bus sniffers, hardware keyloggers, and malicious USB keyboards bypassing allowlist policy remain physical risks; USB Mass Storage / unknown USB devices are default-denied.
