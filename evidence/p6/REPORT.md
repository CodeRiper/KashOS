# Phase P6 (Milestone M10) Report — Measured Hardware Protections, Kernel NX/XD, W^X & Fault Probes

- **Date:** 2026-11-12
- **Kernel:** `seL4 17.0.0 + local patches` (`0001`, `0002`, `0003`; debug build, `KernelVerificationBuild=OFF`, `KernelIOMMU=OFF`, `KernelPrinting=ON`, NOT upstream verified)
- **Status:** PASS

## 1. What Changed
1. **Kernel CR0/CR4/EFER Reporting & Hardware `NXE`/`XD` Support (`seL4-patches/0002-print-cpu-protections.patch`, `seL4-patches/0003-x86-nxe-and-pte-xd.patch`):**
   - Upstream `seL4 17.0.0` `x86_64` left `IA32_EFER.NXE` unset and hardcoded `0` (`xd`) inside `makeUserPTE` and `makeUserPDELargePage`.
   - `0002-print-cpu-protections.patch` enables `IA32_EFER.NXE` when `CPUID 0x80000001 EDX[20]` is present, emits `CPU_PROT: cr0=... cr4=... efer=... nx=... smep=... smap=... umip=... pcid=... fsgsbase=...` during `init_cpu`, and passes `(cr0, cr4, efer)` to Ring 3 via `SEL4_BOOTINFO_HEADER_X86_CPU_PROT = 7`.
   - `0003-x86-nxe-and-pte-xd.patch` defines `x86ExecuteNever` (bit 3 = `0x08`) in `vm_attributes` and sets hardware PTE/PDE `xd = 1` when `IA32_EFER.NXE` is active.
2. **Strict ELF W^X + NX Mappings & ACPI Security Table Scan (`pd/rootserver/src/elf_spawn.rs`):**
   - `spawn_elf_domain` maps `PF_X` code segments `RIGHTS_READ_RECV` (`attr = 0`), non-executable `.rodata`/`.data`/`.bss` segments `SEL4_X86_EXECUTE_NEVER` (`ELF_WX_VIOLATIONS == 0` across all spawned PDs), and maps all stacks, heaps, IPC buffers, DMA pages, shared frames, and MMIO/FB apertures non-executable (`XD = 1`).
   - Added `probe_acpi_tables` mapping `RSDT`/`XSDT` strictly Read-Only + NX at `ROOT_ACPI_VADDR`, scanning `DMAR`/`IVRS`/`TPM2`/`TCPA`, then unmapping and deleting temporary frame caps (`leaked_dev=0`).
3. **Live M10 Fault Probes & UI Hardware Panel Attestation (`pd/rootserver/src/protections.rs`, `pd/cell_pd/src/main.rs`, `pd/ui_pd/src/main.rs`):**
   - Spawned 4 isolated `cell_pd` fault probe domains catching real hardware faults on `ep_probe` (`fault_badge`):
     1. `probe_nx` (`CMD_PROBE_NX`): branches to `0xC3` on NX stack -> `VMFault` (`label=5, prefetch=1`).
     2. `probe_guard` (`CMD_PROBE_GUARD`): writes to unmapped guard page `0x1fdf800` below child stack -> `VMFault` (`label=5, addr=0x1fdf800, prefetch=0`).
     3. `probe_wx` (`CMD_PROBE_WX`): writes to Read-Only `.text` (`0x1000000`) -> `VMFault` (`label=5, addr=0x1000000, prefetch=0`).
     4. `probe_canary` (`CMD_PROBE_CANARY`): corrupts entropy-derived stack guard and executes `ud2` -> `UserException` (`label=3`).
   - Sends measured bitmasks over badged IPC (`BADGE_ROOT_TO_UI = 6`, `UI_CMD_SET_HW_STATUS`) to populate `kash-ui-core::HwStatus`.

## 2. Exact Verification Commands & Observed Results
- `python tools/no_fake_check.py` -> PASS (`Scanned 206 source/test files (56574 lines)`)
- `cargo test --manifest-path "kash-os-v0.3/kash-os/Cargo.toml" --offline` -> PASS (`243 passed`, `0 failed`)
- `cargo test --manifest-path "kash-ui/kash-ui/Cargo.toml" --offline` -> PASS (`149 passed`, `0 failed`)
- `python tests/p6_protections_test.py` -> PASS (`evidence/p6/qemu64_serial.log`, `evidence/p6/haswell_serial.log`, `evidence/p6/protections.json`):
  - **`-cpu qemu64`:** `cr0=0x80010033 cr4=0x668 efer=0xd01 nx=1 smep=0 smap=0 umip=0 pcid=0 fsgsbase=0`; `smep_cr4=false (cpuid=false)`, `smap_cr4=false (cpuid=false)`, `acpi_mapped=true tables=5 dmar=false ivrs=false tpm2=false tcpa=false iommu_enforcing=false elf_wx_violations=0`; `probe_nx ok=true lbl=5 ip=0x1fffeb8 addr=0x1fffeb8 prefetch=1`, `probe_guard ok=true lbl=5 ip=0x10004ae addr=0x1fdf800 expect_page=0x1fdf000 prefetch=0`, `probe_wx ok=true lbl=5 ip=0x10009ba addr=0x1000000 prefetch=0`, `probe_canary ok=true lbl=3 ip=0x1000b14 vec=0x1fffeb0`.
  - **`-cpu Haswell,+smap`:** `cr0=0x80010033 cr4=0x100668 efer=0xd01 nx=1 smep=1 smap=0 umip=0 pcid=0 fsgsbase=0`; `smep_cr4=true (cpuid=true)`, `smap_cr4=false (cpuid=true — disabled in debug kernel when KernelPrinting=ON)`, `fsgsbase_cr4=false (cpuid=true — KernelFSGSBase=msr)`; all 4 fault probes `ok=true`.

## 3. PASS / FAIL Regression Table

| Suite | Result | Raw Proof Path |
|---|---|---|
| `kash-os` host unit tests | PASS (`243` passed) | — |
| `kash-ui-core` host unit tests | PASS (`149` passed) | — |
| `python tools/no_fake_check.py` | PASS (`206` files) | — |
| `python tests/p6_protections_test.py` | PASS (`qemu64` vs `Haswell,+smap`) | `evidence/p6/protections.json`, `evidence/p6/qemu64_serial.log`, `evidence/p6/haswell_serial.log` |
| `python tests/p4_desktop_test.py` | PASS (`316800 px` changed) | `evidence/p4/qemu_serial.log`, `evidence/p4/desktop_before.png`, `evidence/p4/desktop_1280x800.png` |
| `python tests/p3_cells_test.py` | PASS | `evidence/p3/qemu_serial.log`, `evidence/p3/cells_desktop.png` |
| `python tests/p5_network_test.py` | PASS | `evidence/p5/qemu_serial.log`, `evidence/p5/wg_peer.log`, `evidence/p5/egress.pcap` |
| `python tests/m7_network_test.py` | PASS | `evidence/m7/qemu_serial.log`, `evidence/m7/egress.pcap`, `evidence/m7/wg_peer.log` |
| `python tests/mac_change.py` | PASS | `evidence/m7/boot1_serial.log`, `evidence/m7/boot2_serial.log` |
| `python tests/killswitch.py` | PASS (`e1000 TPT=0`) | `evidence/m7/killswitch_serial.log`, `evidence/m7/killswitch_egress.pcap` |
| `python tests/p2_boot_flow_test.py` | PASS (`5/5`) | `evidence/p2/install_serial.log`, `evidence/p2/unlock_serial.log`, `evidence/p2/desktop.png` |
| `python tests/install_boot_test.py` | PASS | `evidence/m5/qemu_serial.log`, `evidence/m5/reboot_serial.log` |
| `python tests/p1_privilege_test.py` | PASS | `evidence/p1/qemu_serial.log` |
| `python tests/m6_ui_input_test.py` | PASS | `evidence/m6/before.png`, `evidence/m6/after.png`, `evidence/m6/qemu_serial.log` |
| `python tests/driver_crash_recovery.py` | PASS | `evidence/m9/qemu_serial.log` |
| `python tests/boot_smoke.py` | PASS | `evidence/phase-1/qemu_serial.log` |
| `python tests/boot_bios_smoke.py` | PASS | `evidence/m4/qemu_bios_serial.log` |

## 4. Known Gaps (Scoped to Subsequent Phases P7–P12)
- Kernel is debug build (`KernelPrinting=ON`, `KernelIOMMU=OFF`), so `CR4.SMAP` remains `0` on `Haswell,+smap` and IOMMU DMA remapping is `Off`/`Absent` until Phase P10 (`release + IOMMU` variant).
- Kernel ASLR (`kaslr=Off`), CET shadow stacks (`cet=Absent`), and `KernelSupportPCID`/`KernelFSGSBase=fsgsbase` remain unconfigured.
- ACPI `TPM2`/`TCPA` measured boot and UEFI Secure Boot are `Absent`/`Off` in default QEMU test VM.
