# ADR: Linux `.deb` Runtime Route Decision (`Q5`)

Kernel notice: `seL4 17.0.0 + local patches, debug build, NOT the formally verified configuration`.
Status: **DECIDED — Native CPL3 Linux Syscall ABI route selected as primary; VM cell route marked `NOT-RUN(owner-hardware)` on Hyper-V/NEM hosts.**

## 1. Environment Measurements (Collected Live)

- Host OS virtualization check (`systeminfo`):
  - `Virtualization-based security: Status: Running`
  - `A hypervisor has been detected.`
- VirtualBox `7.2.22` VM `KashOS-v0.3` (`VBoxManage showvminfo` + `VBox.log`):
  - `Nested VT-x/AMD-V: disabled`
  - `NEM: Destroying partition ...` (runs under Windows Hyper-V NEM; nested hardware virtualization unavailable to guest VM)
- Target old hardware (owner's MacBook Pro mid-2012, i5-3210M):
  - No VT-d, no TPM, no TXT; HDD storage; low RAM (old PCs target 50–100 MiB).

## 2. Option Comparison

| Criterion | Option A: Native CPL3 Linux Syscall ABI (upgraded `kash-linux-abi`) | Option B: Debian Linux VM Cell (VT-x/EPT) |
|---|---|---|
| Works inside VirtualBox under Windows Hyper-V/NEM? | **Yes** (pure Ring 3 + fault-EP / syscall trapping on seL4) | **No** (no nested VT-x/EPT) |
| Works on 64–128 MiB low-RAM PCs? | **Yes** (no guest kernel + systemd overhead) | **No** (guest Linux needs ≥ 256–512 MiB alone) |
| Can run unmodified dynamic glibc `.deb` binaries (`ld-linux-x86-64.so.2`)? | Needs real CPL3 ELF loader + `mmap`/`brk`/`clone`/`futex`/`arch_prctl` + syscall rewrite or `FAULT_UNKNOWN_SYSCALL` handler | **Yes** (full Linux kernel ABI, incl. Firefox ESR) |
| Can expose `/dev/fb0` & `/dev/input/event*` safely via `ui_pd` surface? | **Yes** (ideal for `netsurf-fb` and CLI tools like `w3m`/`lynx`/`jq`/`tree`) | Via virtio-gpu / virtio-input bridge |
| Isolation boundary | seL4 PD + CSpace badge + zone-scoped `kashfs_pd` + `gateway_pd` host allowlist | Hardware VT-x/EPT VM + paravirt bridges |

## 3. Decision

1. **Primary route (`Q6`):** Implement the **Native CPL3 Linux ABI** path inside KashOS cells (building on `crates/kash-linux-abi`, which already runs static musl ELFs in tests).
   - **Critical x86_64 note:** `syscall` (`0x0F 0x05`) clobbers `rcx` and `r11` on hardware; on `seL4 17.0.0`, unknown syscalls arrive on the thread's fault endpoint (`FAULT_UNKNOWN_SYSCALL`). We must explicitly preserve/restore caller registers and document any ABI caveats.
2. **Secondary route (`Q8` Stage 3 — Firefox ESR):** Keep the **Debian VM cell** harness (`tools/linux_cell_hw_test.sh`) as `NOT-RUN(owner-hardware)` until tested on bare-metal VT-x/EPT hardware without Hyper-V blocking nested virt.
3. **Honesty rule:** Never fabricate a running Debian/Firefox window. Where dynamic glibc or VM cells have not executed inside QEMU/VirtualBox, report `NOT-RUN` or `REAL-UNPROVEN` with exact evidence.
