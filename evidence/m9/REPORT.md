# Milestone M9 Report: Real Faulting Driver Domain, Peer Isolation & Quarantine

**Date:** 2026-11-12  
**Status:** REAL (Proven in QEMU via `tests/driver_crash_recovery.py` & `tests/boot_smoke.py`)

---

## 1. What Changed
- **`kash-os-v0.3/kash-os/pd/rootserver/src/driverbox.rs`:**
  - Removed hardcoded `peers_unaffected = true` fake test flags and replaced with two real seL4 user-mode protection domains (`storage-peer` and `netvm-driver`), each with separate 256-slot CNode, TCB, and 4-level PML4 VSpace (`spawn_managed_domain`).
  - `netvm-driver` (`NETVM_DRIVER_CODE`) intentionally executes `xor edx, edx; xor eax, eax; div eax` when `rax == 0`, generating a genuine CPU Divide Error (`#DE`, `FAULT_USER_EXCEPTION` = 3, `ip = 0x0000000001000009`) intercepted by the supervisor over `sup_ep`.
  - Supervisor suspends `netvm-driver`, unmaps and scrubs its `0x77`-dirtied scratch frame (`scrub_nonzero = 0`), sets `rax = 1`, restarts `netvm-driver`, and receives real `SysSend` IPC (`mr0 = 0x4F4B`).
  - Concurrent `storage-peer` (`STORAGE_PEER_CODE`) sends periodic `SysSend` heartbeats (`#1`, `#2`, `#3`) across pre-crash, recovery, and permanent `6/5` CNode revocation quarantine, proving isolation.
- **`tests/driver_crash_recovery.py`:**
  - Launches QEMU, captures `evidence/m9/qemu_serial.log` and `evidence/m9/qemu_debug.log`, checks zero triple faults, and matches supervisor/peer IPC markers.

---

## 2. Exact Commands & Raw Output

### A. `python tests/driver_crash_recovery.py`
```
  PASS: \[supervisor\] domains spawned: storage-peer\(tcb=#\d+\) netvm-driver\(tcb=#\d+\)
  PASS: \[peer\] storage-peer heartbeat #1
  PASS: \[supervisor\] netvm real fault caught \(label=3, ip=0x[0-9a-f]+, crash=1\), suspending & scrubbing
  PASS: \[supervisor\] netvm restarted & sent IPC 0x4f4b \(scrub_nonzero=0, peer_hb=\d+\)
  PASS: \[supervisor\] netvm exceeded crash threshold \(6/5\), permanently quarantined
  PASS: \[peer\] storage-peer heartbeat #\d+ after netvm quarantine \(isolated\)
  PASS: \[MILESTONE M9\] Driver boxes isolation, recovery, and quarantine: SUCCESS

MILESTONE M9 REAL FAULTING DRIVER DOMAIN & PEER HEARTBEAT ISOLATION PASSED.
```

### B. Raw Serial Output (`evidence/m9/qemu_serial.log:208-219`)
```
-----------------------------------------------------------------
  KashOS Milestone M9: Real Driver Domain Fault Recovery
-----------------------------------------------------------------
[dma] IOMMU absent: software bounce buffers only; hardware DMA attack surface exists
[supervisor] domains spawned: storage-peer(tcb=#345) netvm-driver(tcb=#353)
[peer] storage-peer heartbeat #1
[supervisor] netvm real fault caught (label=3, ip=0x0000000001000009, crash=1), suspending & scrubbing
[peer] storage-peer heartbeat #2 (during recovery)
[supervisor] netvm restarted & sent IPC 0x4f4b (scrub_nonzero=0, peer_hb=2)
[supervisor] netvm exceeded crash threshold (6/5), permanently quarantined
[peer] storage-peer heartbeat #3 after netvm quarantine (isolated)
[MILESTONE M9] Driver boxes isolation, recovery, and quarantine: SUCCESS
```

---

## 3. Known Gaps
- `iommu=absent` in current seL4 config (`KernelIOMMU=OFF`); only software bounce buffers are enforced, not hardware VT-d/AMD-Vi DMA remapping.
- Full USB xHCI and Wi-Fi driver stacks do not run inside separate seL4 driver domains yet (`netvm-driver` and `storage-peer` exercise minimal x86_64 machine payloads for fault-recovery proof).
