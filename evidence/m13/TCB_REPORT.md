# KashOS Trusted Computing Base (TCB) Audit Report

**Date:** 2026-11-11  
**Target:** Milestone M13 High-Assurance Security Audit  

---

## 1. Protection Domain Footprint & Capability Manifest

| Domain | Ring / CPL | Language | Lines of Code (LOC) | Assigned Capabilities | Hardware Access |
|---|---|---|---|---|---|
| **seL4 Microkernel** | Ring 0 | C & x86_64 Asm | ~9,800 | All Microkernel Objects | CPU, MSRs, GDT, IDT, CR3/CR4 |
| **rootserver (Initial Thread)** | Ring 3 (CPL=3) | Rust (`no_std`) | ~1,850 | Untyped RAM, Root CNode, ASID Pool | ACPI RSDP, Multiboot MMap |
| **cellmgr (Reference Monitor)** | Ring 3 (CPL=3) | Rust (`no_std`) | ~1,240 | Cell Lifecycles, Audit Hash Chain | None (Memory Isolated) |
| **storage (Driver & KashFS)** | Ring 3 (CPL=3) | Rust (`no_std`) | ~2,400 | Port I/O (0x1F0..0x1F7, 0x3F6), Storage EP | PIO Disk Controller |
| **net (Gateway & WireGuard)** | Ring 3 (CPL=3) | Rust (`no_std`) | ~1,950 | PCI Config, E1000 MMIO, Gateway EP | Physical NIC (Bounce Buffers) |
| **ui (Compositor & Shell)** | Ring 3 (CPL=3) | Rust (`no_std`) | ~14,200 | Framebuffer Frames, Input EP, CellMgr EP | Framebuffer memory only |
| **cells (Personal, Work, etc.)** | Ring 3 (CPL=3) | Rust (`no_std`) | ~3,100 | Cell-private VSpace, Gateway EP | None (Default Deny) |

---

## 2. Capability Manifest Invariants

1. **Least Privilege Principle:** Application cells possess **ZERO** device I/O, storage, or physical network capabilities.
2. **Badge Authenticity:** All inter-domain IPC is authenticated via immutable seL4 kernel badges, never message payloads.
3. **Hardware Kill Switches:** Capability revocation at microkernel level (`seL4_CNode_Revoke`) physically cuts hardware access.
4. **Memory Hygiene:** Zero untyped memory reuse without multi-pass zeroing verified by readback.
