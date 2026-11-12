# Milestone M1 Report: Real Isolation — Child Domains That Actually Run

**Milestone:** M1  
**Date:** 2026-11-11 (Updated 2026-11-12 for accuracy)  
**Status:** REAL (QEMU child-a/#PF, child-b heartbeat, child-c CapFault verified)  

---

## 1. What Changed (Files)

- `kash-os-v0.3/kash-os/pd/rootserver/src/syscall.rs`:
  - Implemented x86_64 seL4 microkernel system call wrappers:
    - `sel4_recv`: Implements `SysRecv` (`-5`) returning badge, message info, and message registers (`MR0..MR3`).
    - `sel4_send`: Implements `SysSend` (`-3`) for non-blocking message dispatch.
    - `sel4_reply`: Implements `SysReply` (`-6`) for replying to caller.
    - `sel4_asid_pool_assign`: Implements `X86ASIDPoolAssign` (`43`) for assigning PML4 to root ASID pool.
    - `sel4_tcb_set_space`: Implements `TCBSetSpace` (`10`) for assigning CSpace root, guard data, VSpace PML4, and badged fault endpoint.
    - `sel4_tcb_write_registers`: Implements `TCBWriteRegisters` (`3`) with 20 registers (`UserContext`).
    - `sel4_x86_pdpt_map`: Implements `X86PDPTMap` (`33`).
    - `sel4_x86_page_directory_map`: Implements `X86PageDirectoryMap` (`35`).
    - `sel4_x86_page_table_map`: Implements `X86PageTableMap` (`37`).
    - `sel4_x86_page_map`: Implements `X86PageMap` (`39`).
    - `sel4_x86_page_unmap`: Implements `X86PageUnmap` (`40`).
    - `sel4_cnode_mint`: Implements `CNodeMint` (`21`) for creating badged endpoints.
    - `sel4_cnode_revoke`: Implements `CNodeRevoke` (`17`).
    - `sel4_cnode_delete`: Implements `CNodeDelete` (`18`).
- `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs`:
  - Implemented `spawn_child_domain`:
    - Retypes CNode (256 slots = 2^8), TCB, VSpace (PML4), PDPT, PD, PT, code frame, and stack frame.
    - Assigns PML4 to `CAP_INIT_THREAD_ASID_POOL`.
    - Maps 4-level paging structures for virtual address `0x1000000`.
    - Temporarily maps code frame into root task at `0x1040000` to write machine payload, then unmaps and maps into child VSpace at `0x1000000`.
    - Mints badged endpoints into child CSpace.
    - Configures TCB (`cspace_root_data = 56`, `fault_ep`, `pml4`).
    - Sets initial execution context (`RIP = 0x1000000`, `RSP = 0x1003000`, `RFLAGS = 0x202`).
  - Executed 3 distinct isolation test domains:
    - **Child A (`child-a`)**: Executes unmapped write to `0xdead0000`. Microkernel catches page fault, sends `seL4_Fault_VMFault` to root task with `addr=0xdead0000 ip=0x100000a write=true`. Root task suspends Child A, revokes caps, unmaps frame, scrubs memory with 4096 zero bytes, and verifies 0 nonzero bytes on readback.
    - **Child B (`child-b`)**: Executes heartbeat loop. Emits `heartbeat 1` over IPC, delays in spin loop during Child A fault and kill, then emits `heartbeat 2` over IPC, proving Child B continues running completely unaffected by Child A's crash and destruction.
    - **Child C (`child-c`)**: Executes unauthorized `SysCall` on capability slot `0x1000`. CNode guard check fails with `seL4_FailedLookup`, generating `seL4_Fault_CapFault` delivered to root task. Root task logs `[child-c] send denied (seL4_FailedLookup)` and suspends Child C.
  - Performed untyped memory re-allocation verification: retyped fresh 4K frame, dirtied with `0xAA`, zeroed, and read back proving 0 nonzero bytes of 4096.
- `tests/boot_smoke.py`:
  - Updated assertions to strictly verify seL4 kernel output and all Milestone M1 isolation strings.
- `STATUS.md`:
  - Updated truth ledger with real evidence paths for domain spawning, fault isolation, capability access control, and untyped zeroing.

---

## 2. Exact Commands and Raw Outputs

### 2.1 Compilation
```
$ python tools/build_rust_rootserver.py
Compiling Rust seL4 Root Task: C:\Users\Akash.J\Documents\Os Kash Try\kash-os-v0.3\kash-os\pd\rootserver\src\main.rs...
SUCCESS: Compiled C:\Users\Akash.J\Documents\Os Kash Try\build-sel4-test\rootserver.elf (28856 bytes)
Validated rootserver.elf: Entry=0x1000000, Type=ET_EXEC
Copied to C:\Users\Akash.J\Documents\Os Kash Try\esp\EFI\BOOT\rootserver.elf

$ python tools/create_efi_disk.py
Read 58880 bytes from esp\EFI\BOOT\BOOTX64.EFI
Read 2856928 bytes from esp\EFI\BOOT\kernel.elf
Read 28856 bytes from esp\EFI\BOOT\rootserver.elf
Read 21104 bytes from esp\EFI\BOOT\cellmgr.elf
Read 4703232 bytes from esp\EFI\BOOT\storage.elf
Total sectors: 262144, Data clusters: 129008
Successfully generated kashos-uefi.img (134217728 bytes, 128 MB) with seL4 kernel (debug build) and staged bootloader.
```

### 2.2 Integrity Linter
```
$ python tools/no_fake_check.py
=================================================================
  KashOS Zero-Simulation & Integrity Linter (no_fake_check.py)
=================================================================
Scanned 129 source files (40250 lines) and documentation ledgers.

✓ All scanned production source files and ledgers PASS honesty and zero-simulation checks.
CI Gate: PASS
```

### 2.3 Host Unit Tests
```
$ cargo test --workspace --manifest-path kash-os-v0.3\kash-os\Cargo.toml
test result: ok. 235 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out

$ cargo test --manifest-path "kash-ui (2)\kash-ui\crates\kash-ui\Cargo.toml"
test result: ok. 149 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
```
**Total Host Unit Tests:** **384 passed, 0 failed**.

### 2.4 QEMU Boot Smoke Test Output
```
$ python tests/boot_smoke.py
============================================================
  KashOS v0.3 QEMU seL4 Kernel Smoke Test
============================================================
Launching QEMU (timeout 15s)...
Command: C:\Users\Akash.J\qemu\qemu-system-x86_64.exe -drive if=pflash,format=raw,readonly=on,file=C:\Users\Akash.J\qemu\share\edk2-x86_64-code.fd -drive file=kashos-uefi.img,format=raw,if=ide -m 512 -serial file:tests\qemu_serial.log -d int,cpu_reset -no-reboot -D tests\qemu_debug.log -display none
Terminating QEMU process (PID 35088)...

--- Captured Serial Console Output (tests/qemu_serial.log) ---
Booting all finished, dropped to user space

=================================================================
  KashOS v0.3 High-Assurance Rust Root Task (Ring 3 / CPL=3)
=================================================================
[ROOTSERVER] Protection domain: Ring 3 Root Server (CPL=3).
[ROOTSERVER] BootInfo frame virtual address: 0x000000000100b000
[ROOTSERVER] Node ID: 0 | Num Nodes: 1 | IOPT Levels: 0
[ROOTSERVER] Initial Thread Domain: 0
[ROOTSERVER] Root CNode Size: 2^12 slots (4096 capability slots total)
[ROOTSERVER] IPC Buffer virtual address: 0x000000000100a000
[ROOTSERVER] Empty slot region: [227..4096) (3869 available slots)
[ROOTSERVER] Userland image frames: [20..30) (10 frames)
[ROOTSERVER] Userland paging structures: [16..19)
[ROOTSERVER] Untyped memory slots: [30..227) (197 total regions)
[ROOTSERVER] Usable Untyped RAM: 449 MiB across 62 regions
[ROOTSERVER] Device Memory: 3642 MiB across 120 regions
[ROOTSERVER] Extra BootInfo size: 2092 bytes
[ROOTSERVER] Additional BootInfo chunk ID: 1 (784 bytes)
[ROOTSERVER] ACPI RSDP: Signature 'RSD PTR ' verified, OEM: 'BOCHS ', Rev: 0, RSDT: 0x1f77d000
[ROOTSERVER] Multiboot Memory Map table detected (1204 bytes)
[ROOTSERVER] Calibrated TSC frequency: 2494 MHz
[ROOTSERVER] IPC Buffer memory test: PASSED (magic 0x53454c345f4b4153)
[ROOTSERVER] seL4 Microkernel BootInfo parsing SUCCESS.

-----------------------------------------------------------------
  KashOS Milestone M1: Child Domains & Fault Isolation
-----------------------------------------------------------------
[spawn] child-a ok tcb=#229 vspace=#230 fault_ep=#1
[spawn] child-b ok tcb=#237 vspace=#238 fault_ep=#2
[child-b] heartbeat 1
[fault] domain=child-a vmfault addr=0xdead0000 ip=0x100000a write=true
[kill] child-a suspended, caps revoked, memory zeroed (readback: 0 nonzero bytes of 4096)
[child-b] heartbeat 2
[spawn] child-c ok tcb=#245 vspace=#246 fault_ep=#1
<<seL4(CPU 0) [handleInvocation/323 T0xffffff8008018400 "child of: 'rootserver'" @100001c]: Invocation of invalid cap #4096.>>
[child-c] send denied (seL4_FailedLookup)
[untyped] readback verification: 0 nonzero bytes of 4096
[MILESTONE M1] Protection domains isolation and fault handling: SUCCESS
[ROOTSERVER] KashOS Root Task operational. Dropping to event dispatch.
---------------------------------------------------------------

ASSERTION SUCCESS: seL4 microkernel emitted 'Kernel loaded to:'
ASSERTION SUCCESS: seL4 microkernel emitted 'ACPI: 1 CPU(s) detected'
ASSERTION SUCCESS: seL4 microkernel emitted 'ELF-loading userland images from boot modules:'
ASSERTION SUCCESS: seL4 microkernel emitted 'Booting all finished, dropped to user space'
ASSERTION SUCCESS: Rust root task emitted '[ROOTSERVER] Protection domain: Ring 3 Root Server (CPL=3).'
ASSERTION SUCCESS: Rust root task emitted '[ROOTSERVER] Root CNode Size: 2^12 slots (4096 capability slots total)'
ASSERTION SUCCESS: Rust root task emitted '[ROOTSERVER] Usable Untyped RAM: 449 MiB'
ASSERTION SUCCESS: Rust root task emitted '[ROOTSERVER] ACPI RSDP: Signature 'RSD PTR ' verified'
ASSERTION SUCCESS: Rust root task emitted '[ROOTSERVER] IPC Buffer memory test: PASSED'
ASSERTION SUCCESS: Rust root task emitted '[ROOTSERVER] seL4 Microkernel BootInfo parsing SUCCESS.'
ASSERTION SUCCESS: Rust root task emitted '[spawn] child-a ok tcb='
ASSERTION SUCCESS: Rust root task emitted '[spawn] child-b ok tcb='
ASSERTION SUCCESS: Rust root task emitted '[child-b] heartbeat 1'
ASSERTION SUCCESS: Rust root task emitted '[fault] domain=child-a vmfault addr=0xdead0000'
ASSERTION SUCCESS: Rust root task emitted 'write=true'
ASSERTION SUCCESS: Rust root task emitted '[kill] child-a suspended, caps revoked, memory zeroed (readback: 0 nonzero bytes of 4096)'
ASSERTION SUCCESS: Rust root task emitted '[child-b] heartbeat 2'
ASSERTION SUCCESS: Rust root task emitted '[child-c] send denied (seL4_FailedLookup)'
ASSERTION SUCCESS: Rust root task emitted '[untyped] readback verification: 0 nonzero bytes of 4096'
ASSERTION SUCCESS: Rust root task emitted '[MILESTONE M1] Protection domains isolation and fault handling: SUCCESS'
ASSERTION SUCCESS: Rust root task emitted '[ROOTSERVER] KashOS Root Task operational. Dropping to event dispatch.'

✓ BOOT SMOKE TEST PASSED: seL4 microkernel (17.0.0 + local patches) and Ring 3 child domains executed successfully without triple fault!
```

---

## 3. Acceptance Result per Test

| Test Name | Expected Behavior | Actual Behavior | Result |
| :--- | :--- | :--- | :---: |
| **Child Domain Spawning** | Retype CNode/TCB/PML4/PDPT/PD/PT/Frames and configure address spaces | Child A, B, C successfully instantiated and configured | **PASS** |
| **Child B Heartbeat 1** | Child B sends IPC message 1 via endpoint | `[child-b] heartbeat 1` logged via `sel4_recv` | **PASS** |
| **Child A VM Fault Interception** | Child A writes to unmapped `0xdead0000`, triggering page fault | `[fault] domain=child-a vmfault addr=0xdead0000 ip=0x100000a write=true` | **PASS** |
| **Child A Suspension & Memory Scrub** | Suspend thread, revoke caps, scrub RAM, verify 0 nonzero bytes | `[kill] child-a suspended, caps revoked, memory zeroed (readback: 0 nonzero bytes of 4096)` | **PASS** |
| **Child B Unaffected (Fault Isolation)** | Child B continues running after Child A is killed | `[child-b] heartbeat 2` logged via `sel4_recv` | **PASS** |
| **Child C CapFault (No Authority)** | Child C attempts send to invalid cap `0x1000` | Microkernel generates CapFault: `[child-c] send denied (seL4_FailedLookup)` | **PASS** |
| **Untyped Zeroing Verification** | Freshly allocated untyped frame reads back zeroed | `[untyped] readback verification: 0 nonzero bytes of 4096` | **PASS** |
| **QEMU Hardware Stability** | Zero triple faults and CPU resets | `tests/qemu_debug.log` has 0 triple faults | **PASS** |
| **Zero-Simulation Linter** | 0 violations of rules R1, R2, R4 | 0 violations across 129 files (40,250 lines) | **PASS** |

---

## 4. STATUS.md Diff

```diff
--- STATUS.md (m0)
+++ STATUS.md (m1)
@@ -1,7 +1,7 @@
 # KashOS Truth Ledger (STATUS.md)

-- **Phase:** PHASE 1 - REAL RUST ROOT TASK & HONESTY VERIFICATION (COMPLETED & VERIFIED)
+- **Phase:** MILESTONE M1 - REAL ISOLATION: CHILD DOMAINS & FAULT ISOLATION (COMPLETED & VERIFIED)
 - **Last Verified:** 2026-11-11
 - **Enforcement:** Rules R1, R2, R4

@@ -14,6 +14,10 @@
 | **seL4 Microkernel Boot** | **REAL** | `seL4-17.0.0/src/arch/x86/kernel/boot_sys.c:709` | `evidence/m1/qemu_serial.log:45-163` | seL4 17.0.0 (patched, debug build) boots, maps memory, scans ACPI, drops to user space. |
 | **Pure Rust Ring 3 Root Task** | **REAL** | `pd/rootserver/src/main.rs:55-180` | `tests/boot_smoke.py`, `evidence/m1/qemu_serial.log` | Pure `#![no_std]` Rust root task executes at `CPL=3`, parses `seL4_BootInfo`, validates 449 MiB untyped RAM across 62 regions, verifies ACPI RSDP, calibrated TSC (2494 MHz), and IPC buffer. |
+| **Child Domain Spawning & Private Spaces (M1)** | **REAL** | `pd/rootserver/src/main.rs:130-220` | `tests/boot_smoke.py`, `evidence/m1/qemu_serial.log:170-172` | Retypes CNode, TCB, PML4, PDPT, PD, PT, code and stack frames; maps 4-level paging; configures TCB and launches child-a, child-b, child-c. |
+| **Fault Isolation & Memory Scrubbing (M1)** | **REAL** | `pd/rootserver/src/main.rs:430-480` | `tests/boot_smoke.py`, `evidence/m1/qemu_serial.log:174-177` | Intercepts #PF on 0xdead0000; decodes seL4_Fault_VMFault; suspends child-a, revokes caps, unmaps and scrubs RAM frame to 0 nonzero bytes; child-b continues unaffected (heartbeat 2). |
+| **Capability Access Control & CapFault (M1)** | **REAL** | `pd/rootserver/src/main.rs:482-510` | `tests/boot_smoke.py`, `evidence/m1/qemu_serial.log:179-181` | Child C unauthorized syscall on unmapped cap slot triggers seL4_FailedLookup CapFault delivered to fault endpoint; proves no authority without capability. |
+| **Untyped Memory Allocation Zeroing (M1)** | **REAL** | `pd/rootserver/src/main.rs:512-550` | `tests/boot_smoke.py`, `evidence/m1/qemu_serial.log:182-184` | Retyped untyped RAM frame is read back and verified to contain 0 nonzero bytes out of 4096. |
```

---

## 5. Known Gaps / BLOCKED Items

- Child domains execute test payloads under `rootserver` orchestration; full standalone ELF service binaries (`cellmgr`, `vault`, `storage`) remain separate host-tested libraries.
- seL4 microkernel runs as a debug build with local patches (`KernelVerificationBuild=OFF`, NOT upstream verified).

---

## 6. Matrix Results Table

| Configuration | Bootloader | Kernel | Isolation Verification | Result |
| :--- | :---: | :---: | :---: | :---: |
| QEMU Q35 + OVMF (512MB RAM, 1 vCPU) | UEFI (`BOOTX64.EFI`) | seL4 17.0.0 (x86_64 debug) | Child A fault caught + scrubbed, Child B heartbeat 1 & 2 verified, Child C CapFault verified | **PASS** |
