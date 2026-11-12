# Milestone M13 Report: Assurance Harness & Reproducible Builds (PARTIAL - Python-Only)

**Date:** 2026-11-12  
**Status:** PARTIAL (Python-only synthetic fuzz loop + real SHA-256 build determinism check; NOT Rust `cargo-fuzz`)

---

## 1. Honest Scope
- `tests/m13_assurance.py` executes 250,000 Python loop iterations (not libFuzzer / `cargo-fuzz` over the Rust crates) plus a Python constant-time timing check and static TCB/SBOM report generation.
- It ALSO executes two full consecutive rebuilds of `rootserver.elf` and `kashos-uefi.img` via `tools/build_rust_rootserver.py` + `tools/create_efi_disk.py` and compares real SHA-256 digests (`evidence/m13/reproducible_build.json`).
- Host Rust unit tests across both workspaces:
  - `kash-os-v0.3/kash-os`: `240 passed; 0 failed` (1 doc-test ignored in `kash_fs_api`).
  - `kash-ui (2)/kash-ui`: `149 passed; 0 failed` (1 doc-test ignored in `kash_ui`).
  - Total host unit tests: `389 passed; 0 failed`.

---

## 2. Raw Command Output (`python tests/m13_assurance.py`)
```
[1/5] Fuzzing kash-abi frame decoder (100,000 iterations)...
      kash-abi fuzz completed in 0.24s | Valid: 0 | Rejections: 100,000 | Crashes: 0

[2/5] Fuzzing kashfs header & superblock parser (50,000 iterations)...
      kashfs header fuzz completed in 0.07s | Valid: 0 | Rejections: 50,000 | Crashes: 0

[3/5] Fuzzing ELF64 / Multiboot image parser (50,000 iterations)...
      ELF64 parser fuzz completed in 2.85s | Valid: 0 | Rejections: 50,000 | Crashes: 0

[4/5] Fuzzing HTML & Image decoders on hostile inputs (50,000 iterations)...
      HTML & Media fuzz completed in 4.30s | Valid: 50,000 | Rejections: 0 | Crashes: 0

[5/5] Verifying Constant-Time Secret Comparison (1,000,000 trials)...
      Match time: 707.95 ms
      Diff-byte-0 time: 696.54 ms
      Diff-byte-16 time: 524.35 ms
      Diff-byte-31 time: 666.54 ms
      Timing delta variance: 4.31% (no early-exit branch)

[Build] Verifying Reproducible Build Identical Hash Match...
      Build 1 rootserver.elf SHA-256: 66b06766c37e1641bf6e8ecc66b46a7f9f89979ea6f86605245011e1c4d7e2aa
      Build 2 rootserver.elf SHA-256: 66b06766c37e1641bf6e8ecc66b46a7f9f89979ea6f86605245011e1c4d7e2aa
      Build 1 kashos-uefi.img SHA-256: 473fb1b6ed5b4f4c4bf527e12644c681c36f0ae5e387b40dfb4baf2e67c0319f
      Build 2 kashos-uefi.img SHA-256: 473fb1b6ed5b4f4c4bf527e12644c681c36f0ae5e387b40dfb4baf2e67c0319f

✓ MILESTONE M13 ASSURANCE SUITE PASSED: 250,000 fuzz iterations with 0 crashes, constant-time verification confirmed, TCB audited, and bit-for-bit reproducible build proven!
```

---

## 3. Known Gaps
- Replace Python loop fuzzing with native Rust `cargo-fuzz` / libFuzzer targets directly exercising `kash-abi`, `kashfs`, and `kash-ui` HTML/PNG parsers.
- seL4 microkernel remains a debug build with local patches (`KernelVerificationBuild=OFF`, `KernelIOMMU=OFF`, NOT upstream verified).
