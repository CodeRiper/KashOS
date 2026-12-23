# ADR: Minimizing Local seL4 17.0.0 Kernel Patches

**Upstream baseline:** `seL4` tag `17.0.0`, commit `62e345c240a15671484530b4e6e069ce266c28d7`
**Status:** Any local patch voids upstream seL4 C-level verification proofs. Fewer patches reduce upgrade friction and preserve a future path to verified-config ARM/RISC-V builds.

| Patch | Files Touched | Purpose | Can Upstream Replace It? | Recommendation |
|---|---|---|---|---|
| `0001-x86-boot_sys-Add-UEFI-ACPI-RSDP-pass-through-via-Mul.patch` | `src/arch/x86/kernel/boot_sys.c` | Pass UEFI ACPI RSDP physical address in Multiboot1 `config_table` when legacy EBDA is absent | Partially: migrating loader to Multiboot2 (`ACPI_OLD`/`ACPI_NEW` tags) lets upstream `try_boot_sys_mbi2` consume RSDP without patching `boot_sys.c` | Keep for MB1; schedule MB2 loader migration to drop patch `0001` |
| `0002-x86-boot-Export-measured-CR0-CR4-EFER-CPU-protection.patch` | `libsel4/include/sel4/bootinfo_types.h`, `src/arch/x86/kernel/boot.c` | Export `CR0`, `CR4`, `IA32_EFER`, and `CONFIG_PRINTING`/`CONFIG_DEBUG_BUILD` flags via BootInfo header id=7 for honest Ring 3 attestation (`D1`) | No upstream BootInfo header carries measured control registers | Keep minimal; guard serial `printf` strictly with `#ifdef CONFIG_PRINTING` (already done) |
| `0003-x86_64-Enable-IA32_EFER.NXE-and-honor-x86ExecuteNeve.patch` | `structures.bf`, `vspace.h`, `vspace.c`, `boot.c` | Enable `IA32_EFER.NXE` and honor `x86ExecuteNever` bit on user PTE/PDE | Upstream seL4 17.0.0 hardcodes `xd = 0` in `makeUserPTE` / `makeUserPDELargePage` | Keep until upstream exposes user NX/XD attribute on x86_64 |
| `0004-build-Support-native-Windows-CMake-Ninja-LLVM-host-b.patch` | `CMakeLists.txt`, `libsel4/CMakeLists.txt`, `tools/internal.cmake`, `tools/bitfield_gen.py`, `tools/cpp_gen.py` | Build seL4 natively on Windows (`rm`/`touch` → CMake `-E`, Windows drive colon parsing, `os.replace`, `-fuse-ld=lld`, Python `cpp_gen.py`) | Only needed when building on Windows; building inside WSL/Linux drops `0004` completely | Move kernel builds to WSL/Linux container to retire `0004` |
