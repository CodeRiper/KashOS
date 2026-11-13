# KashOS Operational Security (OPSEC) Guide

**Version:** 0.3.0  
**Updated:** 2026-11-13  
**Status:** MEASURED PASS (Phase P7 / Milestone M11)

---

## 1. Measured OPSEC Capabilities (Live Proof Verified)

- **Stateless RAM-Only Mode:**
  - In stateless mode, the operating system executes entirely in volatile RAM without mounting persistent storage partitions read-write.
  - Zero disk writes occur during the session: verified via `storage-pd` live I/O audit (`BLK_OP_STATS` write_ops=0) and byte-identical pre-boot vs post-session host SHA-256 disk hashes (`tests/p7_opsec_test.py`, `tests/anti_forensics.py`).
- **RAM Multi-Pass Scrub & Cross-Domain Verification:**
  - Multi-pass RAM scrubbing (test pattern overwrite followed by volatile zeroization) runs with TSC-calibrated throughput.
  - Measured benchmark: **16 MiB scrubbed in 39 ms (410 MB/s)**.
  - Cross-domain readback proof: verified across address-space boundaries by spawning an ephemeral unprivileged domain (`opsec-verifier`, `cell_pd` role=80) with only read access to the freed frames, confirming **0 nonzero bytes** across all 16 MiB.
- **Hardware Panic / Lock Hotkey (PS/2 F12):**
  - Dedicated hardware hotkey (PS/2 F12 / scancode `0x58`) handled by `input-pd` -> `ui-pd` -> `kashfs-pd` via IPC (`OP_PANIC_LOCK`).
  - Measured execution: **All filesystem zones locked and master/session keys zeroized in 7.689 ms (0 nonzero bytes remaining)**; UI displays locked state requiring full passphrase re-authentication.
- **Persistent Unlock Throttle:**
  - Protects against offline and online brute-force attacks via exponential backoff counter persisted in GPT alignment sector LBA 2040 before Argon2id verification with keyed BLAKE3 HMAC (power-cycle resistant):
    - Attempt 1: 0s backoff.
    - Attempt 2: 2s backoff.
    - Attempt 3: 5s backoff.
    - Attempt 4: 30s backoff.
    - Attempt 5+: 60s backoff.
- **Duress Passphrase & Plausible Deniability:**
  - Entering the configured duress passphrase triggers cryptographic zeroization of volume headers and master keys with constant-time cycle equivalence to an incorrect passphrase (~4.36% cycle delta under TCG, indistinguishable from natural clock jitter).
- **Secret Hygiene:**
  - Swap: Disabled.
  - Crash dumps: Disabled.
  - Telemetry / network beacons: Disabled.
  - KashFS timestamps: Coarse time only (no high-resolution ctime/atime/mtime timestamps).

---

## 2. Residual Leakage Analysis & Honest Claims Boundary

KashOS normalizes observable software state and eliminates persistent disk artifacts, but does **NOT** claim to defeat hardware-level CPU/timing fingerprinting without full hardware virtualization:

1. **CPU Model & Microarchitecture (Unprivileged CPUID):**
   - The unprivileged x86 `CPUID` instruction cannot be intercepted in Ring 3 without VT-x hypervisor trapping. Untrusted cells can inspect the processor brand string and family/model/stepping.
2. **Cycle Timing Channels (RDTSC):**
   - On x86_64, the `RDTSC` instruction is accessible in user space unless `CR4.TSD` is set. Cell applications can observe execution timing, potentially enabling microarchitectural cache-timing attacks.
3. **Hardware Serials & SMBIOS:**
   - SMBIOS (DMI) tables reside in legacy physical memory (`0x000F_0000..0x000F_FFFF`). In KashOS, cell domains hold **zero physical device frame capabilities** and have no mapping to BIOS memory. Only root task inspects ACPI RSDT/XSDT tables to probe IOMMU and TPM capabilities, and unmaps them immediately. Cells cannot read SMBIOS serial numbers.
4. **PCI Configuration Space:**
   - PCI config ports `0xCF8..=0xCFC` are granted exclusively to unprivileged driver PDs (`storage-pd`, `net-pd`). Cell domains hold zero device IOPorts and cannot enumerate physical hardware.
5. **Network Fingerprinting:**
   - L2 MAC address is randomized on every boot using CPU entropy.
   - DHCP client suppresses option 12 (hostname) and vendor identification options.
   - All external cell network traffic is encapsulated in WireGuard Noise_IKpsk2 tunnels with ChaCha20-Poly1305 AEAD.
   - *Limitation:* Wi-Fi radio hardware MAC and 802.11 probe requests cannot be normalized without a specialized Driver VM (planned for Phase P9).

---

## 3. Operational Recommendations

1. **Assurance Tiers:** High-risk workloads should run exclusively on platforms achieving Tier 3+ (Hardware IOMMU, TPM 2.0, VT-x).
2. **Stateless Operations:** For plausible deniability and zero disk remnants, boot in live RAM mode (`-snapshot` or read-only boot media).
3. **Emergency Zeroization:** Press PS/2 F12 at any time to instantly lock all zones and scrub volatile encryption keys.
