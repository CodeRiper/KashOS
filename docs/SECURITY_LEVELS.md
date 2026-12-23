# KashOS Security Levels (`D1`)

Every badge level displayed in **Settings → Privacy & Security** is computed strictly from live hardware probes and verified gates. A level whose proof is missing is **never** displayed.

| Level | Name | Required Conditions (all must be live-measured) | Current Status |
|---|---|---|---|
| **L1** | Baseline Isolation | seL4 microkernel boot, NX/WP enabled, isolated PDs, per-app `.kapp` sandboxing, signed bundles | Achievable (debug/release) |
| **L2** | Hardened Daily | L1 + KashFS XChaCha20-Poly1305 AEAD + Merkle + rollback counter + lock-wipe verified + zero-unsolicited-traffic + no debug printing (`Standard` / `Hardened` release kernel) | Target for Release kernel |
| **L3** | DMA-Protected | L2 + ACPI DMAR present + VT-d active + `KernelIOMMU=ON` (`DMA-Protected` kernel profile) + TPM2 measured boot / NV counter | Hardware-dependent (`NOT-RUN` on i5-3210M — no VT-d/TPM) |
| **L4** | Formally Verified Base | L3 + **unpatched** upstream seL4 verified-config build on an officially verified platform | **Not achieved** (x86_64 carries local patches `0001..0004`) |
| **L5** | Independently Audited | L4 + completed third-party cryptography, microkernel-patch, and penetration audit | **Not achieved** (`NOT-RUN` — no external audit yet) |

> **VM Notice:** When CPUID hypervisor bit (`ECX[31]`) is set, the badge appends: *"Host hypervisor can read your RAM, disk, and snapshots."*
> **Debug Notice:** When running a debug kernel, a persistent red `DEBUG KERNEL` notice is shown.
