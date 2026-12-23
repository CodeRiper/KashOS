# ADR: Linux `.deb` Runtime Route Decision (`Q5` / `Q6`)

Kernel notice: `seL4 17.0.0 + local patches, debug build, NOT the formally verified configuration`.
Status: **DECIDED (honest measurement) — Native CPL3 dynamic glibc (`libc.so.6` + `ld-linux-x86-64.so.2`) is `NOT-WORKING` today on `seL4 17.0.0` x86_64; full Linux `.deb` dynamic glibc apps (incl. `/bin/true`, NetSurf-gtk, Firefox ESR) REQUIRE the Linux VM cell route, which is `NOT-RUN(owner-hardware)` on this Windows Hyper-V/NEM host.**

## 1. Real Measurements (from `evidence/q5/native_probe.json`, run via `tools/q5_linux_native_probe.py`)

### 1.1 Virtualization Environment
- Host OS (`systeminfo`): `Virtualization-based security: Status: Running`; `A hypervisor has been detected.`
- VirtualBox `7.2.22` (`VBoxManage showvminfo` + `VBox.log`): `Nested VT-x/AMD-V: disabled`; NEM backend (`NEM: Destroying partition`). Nested hardware VT-x/EPT for a guest Linux VM cell is **unavailable** here.

### 1.2 Measured Binary & Syscall Requirements (WSL Debian x86_64)

| Binary | Size (B) | Real `syscall` insns (`objdump -d`) | Raw `0f 05` bytes | False-positive `0f 05` | `%fs:` TLS insns |
|---|---:|---:|---:|---:|---:|
| `/tmp/kash_q5/hello_static.elf` | 9,144 | 2 | 2 | 0 | 0 |
| `/bin/true` (dynamic PIE) | 43,464 | 0 | 0 | 0 | 47 |
| `/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2` | 230,200 | 55 | 55 | 0 | 62 |
| `/lib/x86_64-linux-gnu/libc.so.6` | 2,014,248 | 429 | 441 | **12** | **4,533** |

### 1.3 Verified seL4 x86_64 Register Collision
Directly verified in `kash-os-v0.3/kash-os/pd/pd_rt/src/syscall.rs:256`:
- `seL4` x86_64 `syscall` reads the kernel syscall ID from **`rdx`** (`inout("rdx") -1isize => _`).
- Linux x86_64 ABI puts the syscall number in **`rax`** and **arg3 in `rdx`**.
- Any un-rewritten native Linux `syscall` whose 3rd argument falls in seL4's negative `Sys*` ID range (`-1..-31`) enters the seL4 kernel syscall dispatcher instead of delivering `FAULT_UNKNOWN_SYSCALL` (`2`).

### 1.4 Why Naive Rewrite Fails & Prototype Outcome
- **Static freestanding `hello_static.elf`:** executes cleanly on Linux (`rc=0`), has only 2 `syscall` instructions and 0 `%fs:` accesses — tractable with a 2-byte `0f 05` → `cd 80` (`int 0x80` / `#GP` fault trap) rewrite for simple static binaries, **NOT** yet wired as a live native CPL3 `seL4` fault-EP runner in `rootserver`.
- **Dynamic glibc `/bin/true`:** contains 0 direct `syscall` instructions itself, but delegates to `ld-linux-x86-64.so.2` (`55` syscalls, `62` `%fs:` ops) + `libc.so.6` (`429` syscalls, **`12` false-positive `0f 05` bytes**, **`4,533` `%fs:` TLS instructions**).
  - Naive byte-scan replacement of `0f 05` **corrupts `libc.so.6`** (12 false positives).
  - Full dynamic glibc requires: (1) instruction-length-aware x86-64 decoder + trampoline, (2) `wrfsbase`/FS-base MSR context switching per thread, (3) `PT_INTERP` + `R_X86_64_*` dynamic loader, and (4) `mmap`/`brk`/`arch_prctl`/`futex`/`clone`/signals.

## 2. Honest Decision

- **Dynamic glibc `.deb` apps (incl. `/bin/true`, NetSurf, Firefox ESR):** **Linux VM cell route is required.** Because Hyper-V/VBS NEM blocks nested VT-x on this host, status is **`NOT-RUN(owner-hardware)`** (run `tools/linux_cell_hw_test.sh` on bare-metal VT-x/EPT Linux host).
- **Safe `.deb` ingestion, policy enforcement, and `.kapp` v2 packaging (`kash-deb`):** already built and `REAL-PROVEN` (`G-DEB-PARSE`, 16-case malicious corpus, 13 default-DENY permissions).
- **Never fake a running dynamic glibc binary or Firefox window.** Static toy interpreter tests in `kash-linux-abi` (`8/8` pass) remain explicitly labeled as static interpreter tests, NOT native CPL3 glibc execution.
