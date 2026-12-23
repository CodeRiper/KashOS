# 32-Bit x86 (`IA-32`) Evaluation (`R18-2`)

**Decision:** **UNSUPPORTED**

- Although upstream seL4 supports IA-32, KashOS builds all PDs, `kashfs_pd`, `app_host`, and `kash-os-uefi` strictly for `x86_64-unknown-none` with 4-level paging, hardware NX/XD (`IA32_EFER.NXE`), and SMEP/SMAP where present.
- Pre-2006 32-bit-only CPUs (Pentium 4 / Core Duo without EM64T/x86_64) and CPUs lacking PAE, NX, or SSE2 are **`UNSUPPORTED`**.
- The lowest supported tier is **L0 Rescue** (`x86_64` with NX, `≥ 64 MiB` target RAM, CLI `/dev/tty3` + KashFS + wipe/handover tool).
