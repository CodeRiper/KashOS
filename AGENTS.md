# Kash OS & Systems Architecture Guidelines

This repository develops **Kash OS**, an operating system integrating UEFI bootloading, the seL4 formally-verified microkernel, system services, and user interfaces.

All development and modifications in this repository MUST comply with the following architectural standards, informed by the global `build-your-own-x` systems engineering suite:

## 1. Skill Reference & Core Tooling
When working on OS components, refer to the following installed skills:
- **`build-own-os-kernel`**: For bare-metal bootloading, GDT/IDT/TSS, memory management (PMM/VMM), APIC timer, scheduling, and seL4 capability integration.
- **`build-own-programming-language`**: For custom language runtimes, bytecode VMs, parsers, and compiler tools within Kash OS.
- **`build-own-systems-components`**: For memory allocators, user-space shell, device emulators, and network stack protocols.

## 2. Invariants for Kash OS Development
- **No Unsafe Libc Invocations**: Kernel and freestanding components must not link against standard C runtimes. Use internal implementations in `system/` or `kash-os-uefi/`.
- **16-Byte Stack Alignment**: Maintain 16-byte stack alignment (`RSP % 16 == 0` prior to `call`) across all assembly context switches, ISR handlers, and syscall trampolines.
- **seL4 Capability Protocol**: Always respect the capability space hierarchy (CNodes, CPtrs, Untyped Memory Retyping) and use synchronous endpoint IPC (`seL4_Call`) for cross-process communication.
- **Deterministic Testing**: Verify builds in QEMU with `-serial stdio -d int,cpu_reset,guest_errors` before deploying to physical hardware.
