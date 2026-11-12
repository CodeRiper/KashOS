# Milestone M10 Report: Runtime Hardware Protections (Honest STUB Ledger)

**Date:** 2026-11-12  
**Status:** STUB

---

## 1. Current State
- `kash-os-v0.3/kash-os/pd/rootserver/src/protections.rs` previously synthesized `cr4_val` from CPUID feature flags and printed NX/guard/canary lines without hardware Ring 0/Ring 3 fault probes or real CR4 register readback (`CR4` read fails with `#GP` at CPL=3 without a kernel sysctl/debug hook).
- Those synthesized prints were removed; M10 now emits an honest stub notice.

---

## 2. Raw Serial Output (`tests/qemu_serial.log:220-223`)
```
-----------------------------------------------------------------
  KashOS Milestone M10: Hardware Protections (STUB)
-----------------------------------------------------------------
[M10] STUB: runtime CR4 readback and NX/guard/canary fault probes not implemented
```

---

## 3. Gaps Required for `REAL`
- Expose real kernel-read CR4/EFER state (or test hardware `#PF` instruction-fetch fault on NX page, unmapped stack guard page fault, and live LLVM stack protector trip in a child PD).
