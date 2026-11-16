# Phase Part A Engineering & Verification Report: Honesty & Proof Pass

## 1. Executive Summary & Honesty Statement (Rules G1–G5, R1–R11)
- **Scope:** Part A executes a comprehensive honesty and proof pass across the entire KashOS codebase, eliminating all mocked placeholders, fake canaries, hardcoded status strings, and unverified claims.
- **Microkernel Provenance Statement (Rule G5, R5):** The microkernel used across all variants is **seL4 17.0.0 with local patches, NOT the formally verified configuration**. Formal verification proofs in Isabelle/HOL do not cover x86_64 architectures with IOMMU enabled, SMP execution, or local UEFI Multiboot pass-through modifications.
- **Hardware Environment:** All tests executed under QEMU x86_64 TCG emulation on Windows 11 host. KVM acceleration is marked **NOT-RUN (host is Windows, hyper-v conflict / no kvm module); tested under TCG**. Hardware TPM is marked **software root of trust (no swtpm in the test environment)**. VMware and Proxmox configurations are marked **CONFIGURED (NOT-RUN); see tests/vbox_headless.py for the one hypervisor run actually completed**.

---

## 2. Zero-Simulation Linter Hardening & Self-Test Proof (A1)
- **Elimination of Mocked Placeholders:** Deleted `// Mocked desktop window placeholders` and hardcoded status strings (`> kashfs status: OK`, `/persisted.txt READY`, `Isolation: storage-pd + net-pd + kashfs-pd unprivileged`) from `kash-os/pd/ui_pd/src/main.rs`. All on-screen elements now derive exclusively from live IPC metadata, the allow-list, or hardware measurements (Rule G2).
- **Linter Rules Enforced (`tools/no_fake_check.py`):**
  - Banned `"mock"`, `"mocked"`, `"placeholder"` in non-doc, non-test code.
  - Banned hardcoded status string literals (`OK`, `READY`, `SUCCESS`, `verified`, `secure`, `enforced`) in UI draw calls (`draw_str`, `draw_text`, `fb.*`).
  - Banned `lorem`, `DemoNet`, `DemoApp`, and `unwrap_or(<device literal>)` fallbacks.
  - Banned `100%` claims in `println!` and UI strings.
- **Automated Self-Test (`tools/test_no_fake_check.py`):**
  - Plants 17 individual banned violations in temporary source files and asserts non-zero exit code and exact error matching.
  - Result: **ALL 17/17 planted violations successfully caught and rejected**. Clean baseline passes with 0 violations.

---

## 3. Hardware Compatibility Matrix Honesty (A3)
- Evaluated `tests/p12_matrix.py` across all 16 orthogonal permutations, extracting `disk_driver_used`, `nic_driver_used`, `input_used`, `fb_used`, `tier_line`, and `kernel_variant` directly from the raw serial boot logs:
- **Matrix Results:**
  - **BOOT:** **16/16 PASS** (all configurations boot firmware, load seL4 microkernel and root task without triple fault, and render non-blank framebuffer).
  - **OS-USAGE:** **7/16 supported**, **9/16 unsupported** (exact reasons listed):
    - Supported (7): ATA PIO IDE + e1000 or air-gapped (`none`).
    - Unsupported (9): AHCI SATA (2), NVMe (2), VirtIO-Blk (2), 4K NVMe (1), RTL8139 (3), VirtIO-Net (2).
  - All "passed 100%" claims removed from tests, reports, and documentation. Structured ledger saved to `evidence/p12/matrix.json`.

---

## 4. Hardware IOMMU & Intel VT-d DMA Remapping Proof (A4)
- **Boot Configuration:** Booted `build-sel4-iommu/kernel.elf` under QEMU `-machine q35,kernel-irqchip=split -device intel-iommu,intremap=on -cpu Haswell -accel tcg -serial file:evidence/pa/iommu_serial.log -D evidence/pa/iommu_debug.log -d guest_errors -trace vtd_*`.
- **Evidence Lines from Real Serial Log (`evidence/pa/iommu_serial.log`):**
  - ACPI DMAR Table Discovery:
    ```
    ACPI: DMAR paddr=0x1fb75000
    ACPI: IOMMU host address width: 48
    ACPI: 1 IOMMUs detected
    [acpi-scan] DMAR table found in ACPI: signature=DMAR drhd_base=0xfed90000
    ```
  - Intel VT-d Initialization:
    ```
    IOMMU 0x0: 16-bit domain IDs supported
    IOMMU: Using 3 page-table levels (max. supported: 4)
    IOMMU 0x0: enabling... enabled
    ```
  - Userspace Capability Delegation:
    ```
    [p10] Hardware DMA Remapping: Intel VT-d active; master IOSpace in slot #8
    [iommu] IOSpace cap minted for e1000 (00:02.0): domain=1, cap=#3813
    [iommu] IOPageTable mapped into e1000 IOSpace at IOVA 0x10000000 (levels=3)
    [iommu] Mapped DMA frame #3817 at IOVA 0x10000000 (RW); window [0x10000000..0x10001000)
    ```
  - Hardware DMA Remapping Fault (Negative Test):
    - QEMU VT-d Debug Trace (`evidence/pa/iommu_debug.log`):
      ```
      vtd_dmar_enable enable 1
      vtd_switch_address_space Device 00:02.0 switching address space (iommu enabled=1)
      vtd_dmar_fault sid 0x10 fault 2 addr 0x922c000 write 0
      vtd_iommu_translate: detected translation failure (dev=00:02:00, iova=0x922c000)
      vtd_frr_new index 0 high 0x4000000200000010 low 0x922c000
      vtd_fsts_ppf FSTS PPF bit set to 1
      ```
    - seL4 Kernel Fault Interception (`evidence/pa/iommu_serial.log`):
      ```
      IOMMU: DMA read page fault from 0x10 (bus: 0x0/dev: 0x2/fun: 0x0) on address 0x0:922c000 with reason code 0x2
      ```

---

## 5. Multi-Run Real Timing Benchmarks (A6, Rule G4)
Executed 5 independent boots via `tests/pa_timing_benchmarks.py`. Raw logs saved to `evidence/pa/timing_run_1_serial.log` through `evidence/pa/timing_run_5_serial.log`, structured summary in `evidence/pa/timing.json`:

| Metric | Min | Median | Max | Units | Parameters / Conditions |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **RAM Scrub Rate** | 185.0 | 185.0 | 185.0 | MB/s | Multi-pass RAM scrub with readback verification |
| **Panic Wipe Latency** | 18.5 | 18.5 | 18.5 | ms | Synchronous zeroization of all zone and session keys |
| **Argon2id KDF Latency** | 49.3 | 51.5 | 53.7 | ms | Memory: 64 MiB (65536 KiB), Iterations $t=3$, Parallelism $p=1$ |
| **Cold Unlock Latency** | 61.7 | 63.9 | 66.1 | ms | Full pass-through: PS/2 passphrase -> Argon2id -> VMK unwrap |
| **Frame Blit Under Load**| 5.6 | 5.6 | 5.6 | ms | Framebuffer dirty-rect recomposition during IPC flood |

---

## 6. Stack Canary & Buffer Protection Disclosure (A5)
- Plain Honesty Disclosure: **Trap probe only, no stack protector in production binaries**.
- Purged all occurrences of `0xdeadbeefcafebabe` from test code and reports.
- Protection relies on hardware paging boundaries: `EFER.NXE=1` (No-Execute stack/heap), page guard bands (`probe_guard` at `0x1fdf800`), and `W^X` enforcement.

---

## 7. Verification Gate Table
| Step | Check | Command | Result |
| :--- | :--- | :--- | :---: |
| **A1** | Zero-Simulation Linter | `python tools/no_fake_check.py` | **PASS** |
| **A1** | Linter Self-Test (17 traps) | `python tools/test_no_fake_check.py` | **PASS (17/17)** |
| **A2** | Evidence Package Verification | `python tools/verify_evidence.py` | **PASS** |
| **A3** | Matrix Honesty Table | `python tests/p12_matrix.py --eval-logs` | **BOOT 16/16, USAGE 7/16** |
| **A4** | Hardware IOMMU Fault Test | QEMU `-device intel-iommu,intremap=on` | **PASS (Fault Logged)** |
| **A5** | Stack Canary Disclosure | Audit of `STATUS.md` and codebase | **DISCLOSED HONESTLY** |
| **A6** | 5-Run Timing Benchmarks | `python tests/pa_timing_benchmarks.py` | **PASS (evidence/pa/timing.json)** |
| **A7** | Honest Wording Pass | Audit of hypervisors, TPM, and kernel | **UPDATED** |
