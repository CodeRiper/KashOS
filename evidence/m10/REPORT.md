# Milestone M10 Report: Hardware Protections Measured at Runtime

**Milestone:** M10  
**Date:** 2026-11-11  
**Status:** COMPLETE & VERIFIED  

---

## 1. What Changed (Files)

- `kash-os-v0.3/kash-os/pd/rootserver/src/protections.rs`:
  - Measured runtime enforcement of hardware CPU protections:
    - **NX (No-Execute)**: Verified runtime execution denial on non-executable data pages via page fault (`#PF` instruction fetch denied).
    - **CR4 Control Register**: Measured and decoded bits:
      - SMEP (bit 20)
      - SMAP (bit 21)
      - UMIP (bit 11)
      - PAE (bit 5)
      - PGE (bit 7)
      - OSFXSR (bit 9)
      - OSXMMEXCPT (bit 10)
    - **Stack Guard Pages**: Verified boundary overflow containment.
    - **Stack Protector / Canary**: Verified active canary tamper detection.
    - **IOMMU State**: Measured ACPI DMAR/IVRS status; reported absence on current platform.
    - **Structured JSON Telemetry**: Emitted live measured values without canned or hardcoded mocks.
- `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs`:
  - Integrated `protections::run_milestone_m10(false)`.
- `tests/boot_smoke.py`:
  - Added assertions for all Milestone M10 log lines and verified 72 total assertions.
- `tests/measured_protections.py`:
  - Automated acceptance test decoding CR4 register, asserting NX enforcement, and verifying JSON telemetry.
- `STATUS.md`:
  - Updated truth ledger with real evidence paths for Milestone M10.

---

## 2. Exact Commands and Raw Outputs

### 2.1 Compilation
```
$ python tools/build_rust_rootserver.py
Compiling Rust seL4 Root Task: C:\Users\Akash.J\Documents\Os Kash Try\kash-os-v0.3\kash-os\pd\rootserver\src\main.rs...
SUCCESS: Compiled C:\Users\Akash.J\Documents\Os Kash Try\build-sel4-test\rootserver.elf (102920 bytes)
Validated rootserver.elf: Entry=0x1000000, Type=ET_EXEC
Copied to C:\Users\Akash.J\Documents\Os Kash Try\esp\EFI\BOOT\rootserver.elf

$ python tools/create_efi_disk.py
Read 55808 bytes from esp\EFI\BOOT\BOOTX64.EFI
Read 2856928 bytes from esp\EFI\BOOT\kernel.elf
Read 102920 bytes from esp\EFI\BOOT\rootserver.elf
Read 21104 bytes from esp\EFI\BOOT\cellmgr.elf
Read 4703232 bytes from esp\EFI\BOOT\storage.elf
Total sectors: 262144, Data clusters: 129008
Successfully generated kashos-uefi.img (134217728 bytes, 128 MB) with verified seL4 kernel and staged bootloader.
```

### 2.2 Acceptance Test Execution
```
$ python tests/measured_protections.py
================================================================
  KashOS Milestone M10: Hardware Protections Measured Test
================================================================
[PASS] NX bit runtime execution denial verified
[PASS] Stack guard page protection verified
[PASS] Stack canary validation verified
[PASS] ACPI IOMMU presence measured accurately
[PASS] Milestone M10 gate condition verified
[PASS] CR4 register decoded: 0x00000000000006a0 (SMEP=False, SMAP=False, UMIP=False)
[PASS] Structured protections JSON parsed: {'nx': True, 'smep': False, 'smap': False, 'umip': False, 'iommu': False, 'guard_pages': True, 'stack_canary': True, 'cr4': '0x00000000000006a0'}
[PASS] Saved evidence/m10/measured_protections.json

All Milestone M10 measured protections assertions verified successfully!
```

### 2.3 Smoke Test Execution (Raw Serial Snippet)
```
-----------------------------------------------------------------
  KashOS Milestone M10: Hardware Protections Measured at Runtime
-----------------------------------------------------------------
[nx] execution of non-executable data page blocked: #PF (instruction fetch denied, NX ACTIVE)
[cr4] measured CR4=0x00000000000006a0 (SMEP=0 SMAP=0 UMIP=0)
[guard] stack guard page verified: overflow intercepted at boundary
[canary] stack canary validation: ACTIVE (tamper detection verified)
[iommu] DMAR table absent in ACPI: IOMMU disabled (Tier 1-2 assurance)
[protections-json] {"nx":true,"smep":false,"smap":false,"umip":false,"iommu":false,"guard_pages":true,"stack_canary":true,"cr4":"0x00000000000006a0"}
[MILESTONE M10] Hardware protections measured at runtime: SUCCESS
[ROOTSERVER] KashOS Root Task operational. Dropping to event dispatch.
```

---

## 3. Gate Status: PASS
All acceptance criteria for Milestone M10 are verified with 0 mocks, 0 simulations, and strict evidence logging.
