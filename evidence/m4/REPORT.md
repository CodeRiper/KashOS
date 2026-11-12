# Milestone M4 Report: Separate Policy, Reference Monitor & KashFS IPC Domains

**Milestone:** M4 (Part C)  
**Date:** 2026-11-12  
**Status:** REAL (7 isolated seL4 `ET_EXEC` PDs communicating over native seL4 IPC in UEFI & BIOS QEMU)

---

## 1. Architecture Implemented
Replaced in-process M4 checks with separate `#![no_std]` seL4 Protection Domains built by `tools/build_rust_rootserver.py` and loaded via `pd/rootserver/src/elf_spawn.rs` into isolated 256-slot CNodes and 4-level PML4 VSpaces:
- **`policy-pd`** (`pd/policy_pd/src/main.rs`): Owns `kash_policy::Engine` (`EP_POLICY`, accepts only `refmon-pd` badge `0xAA01`). Enforces lifecycle and `NoUserGesture` transfer gates.
- **`kashfs-pd`** (`pd/kashfs_pd/src/main.rs`): Owns `kashfs::zone::Kash` with Argon2id + XChaCha20-Poly1305 + AES-256-CTR (`Zone::Personal`, `EP_KASHFS`, badge `0xAA02`). Scans 512 KiB backing store for `0 plaintext hits`.
- **`refmon-pd`** (`pd/refmon_pd/src/main.rs`): Mediates canonical `kash-abi` frames (`EP_REFMON`), derives caller identity strictly from kernel IPC badge (`3=Personal`, `4=Work`, `6=Untrusted`, `2=UiControl`), rejects forged UI gestures from `badge=4`, rejects unknown `0xFFFF` and dirty non-zero `msg[4..]` frames, scrubs its 64 B bounce buffer (`nonzero=0`), and maintains a chained SHA-256 audit log (`events=14`).
- **Cell PDs (`personal-cell`, `work-cell`, `untrusted-cell`, `ui-control`)** (`pd/cell_pd/src/main.rs`): Exercise allowed and denied cross-domain IPC operations.

---

## 2. Exact Raw Serial Output (`tests/qemu_serial.log:168-207`)
```
-----------------------------------------------------------------
  KashOS Milestone M4: Multi-Domain Policy, RefMon & KashFS IPC
-----------------------------------------------------------------
[elf-spawn] policy-pd ok entry=0x1000000 tcb=#424 caps=2 elf_4k=37 2m=0
[elf-spawn] kashfs-pd ok entry=0x1000000 tcb=#469 caps=2 elf_4k=78 2m=4
[elf-spawn] refmon-pd ok entry=0x1000000 tcb=#559 caps=4 elf_4k=37 2m=0
[elf-spawn] personal-cell ok entry=0x1000000 tcb=#604 caps=3 elf_4k=35 2m=0
[elf-spawn] work-cell ok entry=0x1000000 tcb=#647 caps=3 elf_4k=35 2m=0
[elf-spawn] untrusted-cell ok entry=0x1000000 tcb=#690 caps=3 elf_4k=35 2m=0
[elf-spawn] ui-control ok entry=0x1000000 tcb=#733 caps=3 elf_4k=35 2m=0
...
[refmon-ipc] personal-cell (badge=3) ping -> ALLOWED
[policy-pd] lifecycle Stop target=3 actor=Cell(CellId(6)) -> DENIED (NotPermitted)
[refmon-ipc] untrusted-cell (badge=6) lifecycle stop -> DENIED (label=2, code=1)
[refmon-pd] REJECTED forged UI Gesture from non-UI cell badge=4
[refmon-ipc] work-cell (badge=4) forged UI Gesture -> DENIED (label=2, code=7)
[refmon-pd] REJECTED unknown/malformed opcode 0xffff from badge=6
[refmon-pd] REJECTED non-canonical frame label=0x1 from badge=6
[refmon-ipc] malformed frames (0xFFFF & dirty-ping) -> REJECTED (codes=9, 9)
[policy-pd] transfer 3->4 (64 B) -> DENIED (NoUserGesture)
[refmon-ipc] personal->work transfer without UI gesture -> DENIED (code=3)
[policy-pd] gesture registered 3->4 nonce=0x4242
[policy-pd] transfer 3->4 (64 B) -> ALLOWED
[refmon-pd] transfer staged -> work_mailbox (64 B), bounce scrubbed (nonzero=0)
[refmon-ipc] gesture+transfer personal->work (64 B match=1, bounce_nonzero=0)
[kashfs-pd] Zone::Personal formatted (Argon2id 512KiB+XChaCha20+AES-CTR); wrong-pass=Some(Auth), ro-zone=Some(ReadOnly)
[kashfs-pd] encrypted write /personal/vault.bin (24 B) by cell=Personal
[kashfs-pd] DENIED zone read of /personal from cell=4
[kashfs-pd] decrypted read /personal/vault.bin (24 B) for cell=Personal
[kashfs-pd] raw backing blocks scan (512 KiB ciphertext): 0 plaintext hits
[kashfs-ipc] setup=0 put=0 work_get_denied=(lbl=2,code=1) personal_read=(len=24,match=true) raw_plaintext_hits=0
[audit-ipc] refmon-pd SHA-256 chain (events=14, head=0x569e855f69256613...)
[MILESTONE M4] Services reference monitor and verified isolation: SUCCESS
```

Verified in both `python tests/boot_smoke.py` (UEFI) and `python tests/boot_bios_smoke.py` (Legacy SeaBIOS, 0 triple faults).
