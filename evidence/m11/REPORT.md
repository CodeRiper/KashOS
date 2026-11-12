# Milestone M11 Report: Anti-Forensics & OPSEC (Honest STUB Ledger)

**Date:** 2026-11-12  
**Status:** STUB

---

## 1. Current State
- `kash-os-v0.3/kash-os/pd/rootserver/src/opsec.rs` previously printed a hardcoded wipe throughput string (`12 ms (1333 MB/s)`) and hashed the same static byte literal twice for stateless disk comparison.
- Those fake prints and double-hashes were removed and replaced with an honest stub notice.

---

## 2. Raw Serial Output (`tests/qemu_serial.log:225-228`)
```
-----------------------------------------------------------------
  KashOS Milestone M11: Anti-Forensics & OPSEC (STUB)
-----------------------------------------------------------------
[M11] STUB: persistent unlock throttle and stateless disk hash checks not implemented
```

---

## 3. Gaps Required for `REAL`
- Measure real physical RAM wipe throughput using `RDTSC` against calibrated TSC frequency (`M0/M2`) and zero-readback verification.
- Implement persistent NVRAM/disk lockout counter across reboots and hash full physical disk sectors before/after stateless session over ATA PIO/AHCI.
