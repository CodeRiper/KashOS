# ADR: Linux `.deb` Runtime Route Decision (`Q5` / `Q5b` / `Q6`)

Kernel notice: `seL4 17.0.0 + local patches 0001..0005, debug build, NOT the formally verified configuration`.
Status: **DECIDED (measured + Q5b kernel prototype `REAL-PROVEN`) — seL4 patch `0005` (`seL4_TCBFlag_linuxPersonality = 0x2`) eliminates the `rdx=-1` collision, preserves `RSP`/`RCX`/`R11` via `iretq`, and pairs with `TCB_SetTLSBase` for `%fs:` TLS. Zero binary rewriting is needed for unmodified x86_64 Linux `syscall` binaries. Native CPL3 static musl hello & dynamic glibc `/bin/true` are therefore FEASIBLE on this kernel (pending `linux_pd` ELF loader + syscall server in `Q6`). Full browser/GPU/multi-process desktop apps (Firefox ESR) still benefit from the optional Linux VM cell route (`NOT-RUN(owner-hardware)` under Hyper-V/NEM).**

## 1. Real Measurements (from `evidence/q5/native_probe.json` & `evidence/q5/q5b_kernel.json`)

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

## 2. Q5b Live Kernel Prototype (`G-Q5B-KERNEL: REAL-PROVEN`)

- Patch: `seL4-patches/0005-x86_64-Add-per-thread-seL4_TCBFlag_linuxPersonality-.patch` (`5 files changed, 21 insertions(+)`).
- Mechanism:
  - Adds `seL4_TCBFlag_linuxPersonality = 0x2` to `libsel4/include/sel4/constants.h`.
  - Saves user `RSP` into `x64KSLinuxSavedRSP` (`SKIM_BSS`, Meltdown SKIM window safe) in `handle_fastsyscall` before switching `CR3`.
  - In `c_handle_syscall` (after `NODE_LOCK_SYS`), if `tcbFlags & 0x2`, restores `RSP`, sets `Error = 0` (`iretq` return path so `RSP`, `RCX`, `R11` are preserved instead of `sysretq`'s `xor %rsp, %rsp`), sets `RCX=NextIP` and `R11=FLAGS`, and dispatches `handleUnknownSyscall(RAX)`.
- Base kernel SHA-256 (`0001..0004`): `7c1889e7c4fcd1769025fbe2b0596bf4790936e3f8d42439c2a6f9b97ae66933`.
- Patched kernel SHA-256 (`0001..0005`): `7faf4f57329412752889da19d28c36b0aa46524170772945625bf4c58f7a44b4`.
- Live QEMU result (`evidence/q5/q5b_kernel.json`, `tools/q5b_run_gate.py`, `rootserver/src/q5b_probe.rs`):
  - **Patched kernel (`0001..0005`):** `[q5b] linux_personality=OK arch_prctl=true write_rdx10=true rdx_neg1_trapped=true fs_tls_magic=true rsp_preserved=true exit42=true` (`22.25 s`).
  - **Positive control (unpatched `0001..0004`):** `[q5b] unexpected fault lbl=4096 fip=0x1000030 rax=0` / `linux_personality=FAIL ... rdx_neg1_trapped=false ... exit42=false` (`26.79 s`).
- Remaining for `Q6`:
  - Native CPL3 `linux_pd` user-space ELF loader + syscall server (`SYS_write`, `SYS_exit_group`, `SYS_arch_prctl`, `SYS_brk`, `SYS_mmap`, `SYS_mprotect`, `SYS_openat`/`read`/`close`, `SYS_set_tid_address`, `SYS_futex`, `SYS_clock_gettime`, `PT_INTERP` + `AT_*` auxv for `ld-linux-x86-64.so.2`).
  - Gates to prove in `Q6`: unmodified static `musl` / `-nostdlib` hello ELF, then `ld-linux-x86-64.so.2` + dynamic `/bin/true`.

## 3. Honest Decision

- **Native CPL3 Linux runtime (`Q6` — `G-Q6-NATIVE-LINUX-ELF: REAL-PROVEN`):**
  - Unmodified WSL-compiled `hello_static.elf` (`9.0 KiB`, `-static -nostdlib`) executed live at CPL3 on patched `seL4 17.0.0` (`0001..0005`): `[q6] static_hello stdout="Q6_STATIC_HELLO_OK"` / `[q6] static_hello=OK rc=0 syscalls=2 msg_ok=true`.
  - Unmodified Debian dynamic glibc `/bin/true` (`43 KiB`) + `ld-linux-x86-64.so.2` (`225 KiB`) + `libc.so.6` (`2.0 MiB`) executed live at CPL3 with zero binary rewriting (`PT_INTERP`, `AT_*` auxv, `MAP_FIXED|MAP_ANONYMOUS` zero-fill, `TCB_SetTLSBase`): `[q6] dyn_true=OK rc=0 syscalls=25 tls_set=true`.
  - Positive control (unpatched `0001..0004`): `dyn_true` faulted immediately at syscall 1 (`FAULT lbl=5 fip=0x2022b37 tls_set=false`).
  - Honest scope limit: `q6-linux` is a proof feature (OFF in default/release/selftest/cli-only builds); full multi-threaded `clone`/`futex`, signal delivery, KashFS zone FD forwarding, and gateway socket forwarding for arbitrary `.deb` GUI apps remain future work.
- **Full desktop Linux VM cell (Firefox ESR):** remains `NOT-RUN(owner-hardware)` on this Windows Hyper-V/NEM host (`tools/linux_cell_hw_test.sh`).
- **Safe `.deb` ingestion, policy enforcement, and `.kapp` v2 packaging (`kash-deb`):** already built and `REAL-PROVEN` (`G-DEB-PARSE`, 16-case malicious corpus, 13 default-DENY permissions).
