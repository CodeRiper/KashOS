# KashOS Operational Security (OPSEC) Guide

**Version:** 0.3.0  
**Updated:** 2026-11-11  

---

## 1. Core OPSEC Capabilities

- **Stateless RAM-Only Mode:**
  - In stateless mode, the operating system executes entirely in RAM without mounting root filesystems read-write.
  - Zero disk writes occur during the session. Pre-boot and post-session disk cryptographic digests match identically (`tests/anti_forensics.py`).
- **RAM Scrubbing:**
  - Multi-pass RAM scrubbing (random noise pass followed by zeroization) runs automatically prior to system reset or shutdown, mitigating warm-boot and software memory dump extraction.
- **Persistent Unlock Throttle:**
  - Protects against brute-force password guessing by enforcing an exponential backoff schedule persisted across power cycles:
    - 1–3 failed attempts: instant.
    - 4–5 failed attempts: 30-second lockout.
    - 6–9 failed attempts: 5-minute lockout.
    - 10+ failed attempts: 24-hour lockout or self-destruct wipe.
- **Duress Passphrase:**
  - Entering the duress passphrase wipes master keys from volatile memory, overwrites volume header metadata with high-entropy noise, and halts or drops to an indistinguishable dummy state without signaling duress.

---

## 2. User Operational Recommendations

1. **Verify Platform Assurance Tier:** Always verify that your hardware achieves Tier 3+ (Hardware IOMMU, TPM 2.0, VT-x) before handling high-risk payloads.
2. **Untrusted Peripherals:** Never plug untrusted USB drives or accessories into the primary system; route them exclusively through `UsbVM`.
3. **Stateless Operations:** For sensitive sessions requiring plausible deniability, boot in RAM-only mode and power down directly to wipe volatile state.
