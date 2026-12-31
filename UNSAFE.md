# KashOS Per-Block `unsafe` Audit Ledger (`UNSAFE.md`)

Generated and verified by `tools/audit_unsafe.py` and enforced by `tools/no_fake_check.py` (`UNSAFE-DOC-AUDIT`).
Every `unsafe` block, `unsafe fn`, and `unsafe impl` in `kash-os-v0.3/kash-os/pd/` requires BOTH a local `// SAFETY:` (or `/// # Safety`) comment in source AND an exact `file:line` entry below.

- **Total audited entries:** 1333 (`1002` blocks, `329` unsafe fns, `2` unsafe impls)
- **Files with `unsafe`:** 58
- **Undocumented `unsafe` entries:** 0

## Per-File Summary

| File | Blocks | Unsafe Fns | Unsafe Impls | Total |
|---|---:|---:|---:|---:|
| `kash-os-v0.3/kash-os/pd/app_host/src/ipc_backend.rs` | 8 | 0 | 0 | 8 |
| `kash-os-v0.3/kash-os/pd/app_host/src/lib.rs` | 8 | 0 | 0 | 8 |
| `kash-os-v0.3/kash-os/pd/apps_pd/src/bin/hostile.rs` | 24 | 0 | 0 | 24 |
| `kash-os-v0.3/kash-os/pd/apps_pd/src/bin/settings.rs` | 7 | 0 | 0 | 7 |
| `kash-os-v0.3/kash-os/pd/apps_pd/src/bin/terminal.rs` | 3 | 0 | 0 | 3 |
| `kash-os-v0.3/kash-os/pd/apps_pd/src/lib.rs` | 22 | 0 | 0 | 22 |
| `kash-os-v0.3/kash-os/pd/cell_pd/src/main.rs` | 32 | 0 | 0 | 32 |
| `kash-os-v0.3/kash-os/pd/cellmgr/src/main.rs` | 3 | 0 | 0 | 3 |
| `kash-os-v0.3/kash-os/pd/gateway_pd/src/main.rs` | 18 | 3 | 0 | 21 |
| `kash-os-v0.3/kash-os/pd/input_pd/src/main.rs` | 20 | 4 | 0 | 24 |
| `kash-os-v0.3/kash-os/pd/installer_pd/src/main.rs` | 18 | 2 | 0 | 20 |
| `kash-os-v0.3/kash-os/pd/kashfs_pd/src/main.rs` | 36 | 2 | 0 | 38 |
| `kash-os-v0.3/kash-os/pd/net_pd/src/main.rs` | 37 | 8 | 0 | 45 |
| `kash-os-v0.3/kash-os/pd/net_pd/src/rtl8139.rs` | 0 | 9 | 0 | 9 |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/entropy.rs` | 5 | 0 | 0 | 5 |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/heap.rs` | 40 | 7 | 2 | 49 |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/lib.rs` | 6 | 1 | 0 | 7 |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/proto.rs` | 4 | 0 | 0 | 4 |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/syscall.rs` | 25 | 22 | 0 | 47 |
| `kash-os-v0.3/kash-os/pd/policy_pd/src/main.rs` | 7 | 0 | 0 | 7 |
| `kash-os-v0.3/kash-os/pd/refmon_pd/src/main.rs` | 13 | 0 | 0 | 13 |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs` | 66 | 21 | 0 | 87 |
| `kash-os-v0.3/kash-os/pd/rootserver/src/apps.rs` | 12 | 3 | 0 | 15 |
| `kash-os-v0.3/kash-os/pd/rootserver/src/bootinfo.rs` | 3 | 1 | 0 | 4 |
| `kash-os-v0.3/kash-os/pd/rootserver/src/cells.rs` | 42 | 3 | 0 | 45 |
| `kash-os-v0.3/kash-os/pd/rootserver/src/console.rs` | 3 | 0 | 0 | 3 |
| `kash-os-v0.3/kash-os/pd/rootserver/src/driverbox.rs` | 0 | 2 | 0 | 2 |
| `kash-os-v0.3/kash-os/pd/rootserver/src/elf_spawn.rs` | 4 | 23 | 0 | 27 |
| `kash-os-v0.3/kash-os/pd/rootserver/src/fonts_slab.rs` | 11 | 3 | 0 | 14 |
| `kash-os-v0.3/kash-os/pd/rootserver/src/hostile_apps_test.rs` | 33 | 1 | 0 | 34 |
| `kash-os-v0.3/kash-os/pd/rootserver/src/hwprobe.rs` | 4 | 0 | 0 | 4 |
| `kash-os-v0.3/kash-os/pd/rootserver/src/lnx_runtime.rs` | 1 | 10 | 0 | 11 |
| `kash-os-v0.3/kash-os/pd/rootserver/src/m4_ipc.rs` | 6 | 3 | 0 | 9 |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs` | 70 | 2 | 0 | 72 |
| `kash-os-v0.3/kash-os/pd/rootserver/src/meminfo.rs` | 15 | 11 | 0 | 26 |
| `kash-os-v0.3/kash-os/pd/rootserver/src/opsec.rs` | 0 | 1 | 0 | 1 |
| `kash-os-v0.3/kash-os/pd/rootserver/src/p10_iommu.rs` | 0 | 1 | 0 | 1 |
| `kash-os-v0.3/kash-os/pd/rootserver/src/p4_desktop.rs` | 8 | 3 | 0 | 11 |
| `kash-os-v0.3/kash-os/pd/rootserver/src/p5_net.rs` | 22 | 2 | 0 | 24 |
| `kash-os-v0.3/kash-os/pd/rootserver/src/p9_hardware.rs` | 2 | 5 | 0 | 7 |
| `kash-os-v0.3/kash-os/pd/rootserver/src/protections.rs` | 0 | 2 | 0 | 2 |
| `kash-os-v0.3/kash-os/pd/rootserver/src/q5b_probe.rs` | 0 | 1 | 0 | 1 |
| `kash-os-v0.3/kash-os/pd/rootserver/src/q6_linux_runner.rs` | 0 | 11 | 0 | 11 |
| `kash-os-v0.3/kash-os/pd/rootserver/src/refmon.rs` | 5 | 2 | 0 | 7 |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs` | 86 | 8 | 0 | 94 |
| `kash-os-v0.3/kash-os/pd/rootserver/src/syscall.rs` | 6 | 43 | 0 | 49 |
| `kash-os-v0.3/kash-os/pd/rootserver/src/ui.rs` | 11 | 2 | 0 | 13 |
| `kash-os-v0.3/kash-os/pd/rootserver/src/vtx_linux.rs` | 23 | 15 | 0 | 38 |
| `kash-os-v0.3/kash-os/pd/rootserver/src/vtx_vmm.rs` | 4 | 9 | 0 | 13 |
| `kash-os-v0.3/kash-os/pd/storage/src/main.rs` | 16 | 5 | 0 | 21 |
| `kash-os-v0.3/kash-os/pd/storage_pd/src/ahci.rs` | 0 | 11 | 0 | 11 |
| `kash-os-v0.3/kash-os/pd/storage_pd/src/main.rs` | 30 | 1 | 0 | 31 |
| `kash-os-v0.3/kash-os/pd/storage_pd/src/nvme.rs` | 0 | 8 | 0 | 8 |
| `kash-os-v0.3/kash-os/pd/storage_pd/src/virtio.rs` | 0 | 10 | 0 | 10 |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs` | 133 | 8 | 0 | 141 |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/ehci.rs` | 0 | 11 | 0 | 11 |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/main.rs` | 49 | 2 | 0 | 51 |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/xhci.rs` | 1 | 27 | 0 | 28 |

## Per-Block / Per-Item Ledger (`file:line`)

| Location | Kind | Safety Invariant |
|---|---|---|
| `kash-os-v0.3/kash-os/pd/app_host/src/ipc_backend.rs:44` | unsafe block | `rootserver` mapped read-only `TELEMETRY_VADDR` when `has_telemetry` is true. |
| `kash-os-v0.3/kash-os/pd/app_host/src/ipc_backend.rs:132` | unsafe block | `EP_REFMON` holds badged Call cap to `refmon-pd` (authorized only for allowed zones). |
| `kash-os-v0.3/kash-os/pd/app_host/src/ipc_backend.rs:166` | unsafe block | Live cross-PD query to `refmon-pd -> kashfs-pd` (cached once per app session to avoid frame-rate UART/IPC floods). |
| `kash-os-v0.3/kash-os/pd/app_host/src/ipc_backend.rs:242` | unsafe block | `EP_REFMON` holds badged Call cap; `refmon-pd` validates `badge == BADGE_APP_SETTINGS`. |
| `kash-os-v0.3/kash-os/pd/app_host/src/ipc_backend.rs:264` | unsafe block | `EP_REFMON` holds badged Call cap; `kashfs-pd` enforces caller's own zone. |
| `kash-os-v0.3/kash-os/pd/app_host/src/ipc_backend.rs:281` | unsafe block | Thread-local seL4 IPC buffer is mapped RW for this PD; payload occupies `msg[4..4+words]`. |
| `kash-os-v0.3/kash-os/pd/app_host/src/ipc_backend.rs:314` | unsafe block | `EP_REFMON` holds badged Call cap; returned bytes live inside `ipc.msg[4..]`. |
| `kash-os-v0.3/kash-os/pd/app_host/src/ipc_backend.rs:347` | unsafe block | `EP_REFMON` holds badged Call cap; `kashfs-pd` enforces caller's own zone. |
| `kash-os-v0.3/kash-os/pd/app_host/src/lib.rs:65` | unsafe block | Rootserver mapped `heap_mib` MiB RW NX exclusively for this cell at `CHILD_HEAP_VADDR`. |
| `kash-os-v0.3/kash-os/pd/app_host/src/lib.rs:77` | unsafe block | `APP_SURFACE_VADDR` maps a 2 MiB RW page shared strictly between this cell and `ui-pd`. |
| `kash-os-v0.3/kash-os/pd/app_host/src/lib.rs:188` | unsafe block | `APP_SURFACE_VADDR + APP_SURF_PIX_OFFSET` holds `MAX_SURF_PIX_BYTES` writable bytes. |
| `kash-os-v0.3/kash-os/pd/app_host/src/lib.rs:208` | unsafe block | `dst` is 4096-aligned and holds `w*h*4 <= MAX_SURF_PIX_BYTES`. |
| `kash-os-v0.3/kash-os/pd/app_host/src/lib.rs:233` | unsafe block | `EP_UI` holds Send-only cap badged with this app's kernel identity; non-blocking avoids stalling app. |
| `kash-os-v0.3/kash-os/pd/app_host/src/lib.rs:700` | unsafe block | Reads fixed-size reply mailbox written by `ui-pd` inside our mapped 2 MiB surface header. |
| `kash-os-v0.3/kash-os/pd/app_host/src/lib.rs:855` | unsafe block | Non-blocking re-notify wakes `ui-pd` without stalling this app PD. |
| `kash-os-v0.3/kash-os/pd/app_host/src/lib.rs:871` | unsafe block | Voluntarily yield CPU slice back to scheduler when idle. |
| `kash-os-v0.3/kash-os/pd/apps_pd/src/bin/hostile.rs:32` | unsafe block | `IPC_BUFFER_VADDR` is mapped RW in child PD. |
| `kash-os-v0.3/kash-os/pd/apps_pd/src/bin/hostile.rs:37` | unsafe block | `EP_COORD` receives deterministic hostile command opcodes from rootserver selftest. |
| `kash-os-v0.3/kash-os/pd/apps_pd/src/bin/hostile.rs:41` | unsafe block | Valid `EP_COORD` reply capability. |
| `kash-os-v0.3/kash-os/pd/apps_pd/src/bin/hostile.rs:47` | unsafe block | Intentionally probes non-existent foreign app endpoint slot. |
| `kash-os-v0.3/kash-os/pd/apps_pd/src/bin/hostile.rs:54` | unsafe block | Intentionally probes foreign CNode slot expecting `seL4_InvalidCapability`. |
| `kash-os-v0.3/kash-os/pd/apps_pd/src/bin/hostile.rs:56` | unsafe block | Reply exact seL4 kernel error to rootserver. |
| `kash-os-v0.3/kash-os/pd/apps_pd/src/bin/hostile.rs:63` | unsafe block | Reply exact refmon denial code. |
| `kash-os-v0.3/kash-os/pd/apps_pd/src/bin/hostile.rs:68` | unsafe block | Intentionally reads unmapped GOP hardware MMIO address -> triggers `#PF` to `fault_ep`! |
| `kash-os-v0.3/kash-os/pd/apps_pd/src/bin/hostile.rs:70` | unsafe block | Unreachable unless isolation broken. |
| `kash-os-v0.3/kash-os/pd/apps_pd/src/bin/hostile.rs:75` | unsafe block | Unreachable unless isolation broken. |
| `kash-os-v0.3/kash-os/pd/apps_pd/src/bin/hostile.rs:77` | unsafe block | Reply exact IPC/kernel error. |
| `kash-os-v0.3/kash-os/pd/apps_pd/src/bin/hostile.rs:82` | unsafe block | Intentionally reads unmapped foreign window/input memory -> `#PF`! |
| `kash-os-v0.3/kash-os/pd/apps_pd/src/bin/hostile.rs:84` | unsafe block | Unreachable unless isolation broken. |
| `kash-os-v0.3/kash-os/pd/apps_pd/src/bin/hostile.rs:90` | unsafe block | Reply exact refmon/kashfs denial code. |
| `kash-os-v0.3/kash-os/pd/apps_pd/src/bin/hostile.rs:96` | unsafe block | Intentionally triggers out-of-quota `#PF` fault. |
| `kash-os-v0.3/kash-os/pd/apps_pd/src/bin/hostile.rs:98` | unsafe block | Unreachable unless isolation broken. |
| `kash-os-v0.3/kash-os/pd/apps_pd/src/bin/hostile.rs:103` | unsafe block | Intentionally attempts spawning child TCB without caps (`IPC_BUFFER_VADDR` is mapped in this PD). |
| `kash-os-v0.3/kash-os/pd/apps_pd/src/bin/hostile.rs:108` | unsafe block | Reply exact kernel denial code. |
| `kash-os-v0.3/kash-os/pd/apps_pd/src/bin/hostile.rs:113` | unsafe block | Valid `EP_COORD` reply cap. |
| `kash-os-v0.3/kash-os/pd/apps_pd/src/bin/hostile.rs:121` | unsafe block | Intentionally probes unauthorized receive right on shared refmon endpoint. |
| `kash-os-v0.3/kash-os/pd/apps_pd/src/bin/hostile.rs:123` | unsafe block | Intentionally probes unauthorized receive right on shared refmon endpoint. |
| `kash-os-v0.3/kash-os/pd/apps_pd/src/bin/hostile.rs:127` | unsafe block | Valid `EP_COORD` reply cap. |
| `kash-os-v0.3/kash-os/pd/apps_pd/src/bin/hostile.rs:130` | unsafe block | `seL4_Yield` wait after completion. |
| `kash-os-v0.3/kash-os/pd/apps_pd/src/bin/hostile.rs:135` | unsafe block | Valid `EP_COORD` reply cap. |
| `kash-os-v0.3/kash-os/pd/apps_pd/src/bin/settings.rs:123` | unsafe block | Settings admin sends hardware gate toggle to ui-pd -> supervisor. |
| `kash-os-v0.3/kash-os/pd/apps_pd/src/bin/settings.rs:130` | unsafe block | Settings admin sends USB gate toggle to ui-pd -> supervisor. |
| `kash-os-v0.3/kash-os/pd/apps_pd/src/bin/settings.rs:137` | unsafe block | Settings admin sends Timed Log mode change to ui-pd -> refmon-pd -> kashfs-pd. |
| `kash-os-v0.3/kash-os/pd/apps_pd/src/bin/settings.rs:144` | unsafe block | `EP_UI` Send cap notifies compositor/supervisor of Developer Mode switch. |
| `kash-os-v0.3/kash-os/pd/apps_pd/src/bin/settings.rs:150` | unsafe block | Explicit user approval for USB Mass Storage Airlock scratch transfer. |
| `kash-os-v0.3/kash-os/pd/apps_pd/src/bin/settings.rs:156` | unsafe block | Trigger per-connection MAC rotation + DHCP link-flap. |
| `kash-os-v0.3/kash-os/pd/apps_pd/src/bin/settings.rs:164` | unsafe block | Emergency Lockdown wipes keys/caches & revokes USB+Net until reboot. |
| `kash-os-v0.3/kash-os/pd/apps_pd/src/bin/terminal.rs:83` | unsafe block | `apps_pd::EP_REFMON` holds badged Call cap to `refmon-pd` -> `policy-pd`. |
| `kash-os-v0.3/kash-os/pd/apps_pd/src/bin/terminal.rs:117` | unsafe block | `apps_pd::EP_REFMON` holds badged Call cap to `refmon-pd` -> `kashfs-pd`. |
| `kash-os-v0.3/kash-os/pd/apps_pd/src/bin/terminal.rs:135` | unsafe block | `apps_pd::EP_REFMON` holds badged Call cap to `refmon-pd` -> `policy-pd`. |
| `kash-os-v0.3/kash-os/pd/apps_pd/src/lib.rs:40` | unsafe block | `APP_HEAP_MEM` is an isolated 256 KiB `.bss` array private to this PD; initialized once. |
| `kash-os-v0.3/kash-os/pd/apps_pd/src/lib.rs:51` | unsafe block | Caller verified `has_telemetry` and rootserver mapped read-only shared telemetry frame at `TELEMETRY_VADDR`. |
| `kash-os-v0.3/kash-os/pd/apps_pd/src/lib.rs:77` | unsafe block | `APP_SURFACE_VADDR` maps a 2 MiB RW page shared exclusively between this cell and `ui-pd`. |
| `kash-os-v0.3/kash-os/pd/apps_pd/src/lib.rs:83` | unsafe block | Pixel payload begins at `APP_SURFACE_VADDR + 4096` and spans `w * h` u32 words (< 2 MiB). |
| `kash-os-v0.3/kash-os/pd/apps_pd/src/lib.rs:212` | unsafe block | `EP_UI` holds badged Send-only cap to `ui-pd`. |
| `kash-os-v0.3/kash-os/pd/apps_pd/src/lib.rs:228` | unsafe block | `APP_SURFACE_VADDR` maps a 2 MiB RW shared header; volatile reads prevent loop hoisting across yields. |
| `kash-os-v0.3/kash-os/pd/apps_pd/src/lib.rs:230` | unsafe block | Reading tail index within shared 4 KiB header. |
| `kash-os-v0.3/kash-os/pd/apps_pd/src/lib.rs:240` | unsafe block | Writing updated tail index within shared 4 KiB header. |
| `kash-os-v0.3/kash-os/pd/apps_pd/src/lib.rs:259` | unsafe block | Unprivileged `seL4_Yield` syscall relinquishes timeslice cleanly. |
| `kash-os-v0.3/kash-os/pd/apps_pd/src/lib.rs:266` | unsafe block | `IPC_BUFFER_VADDR` mapped RW in child VSpace. |
| `kash-os-v0.3/kash-os/pd/apps_pd/src/lib.rs:275` | unsafe block | `EP_UI` holds badged Send cap to `ui-pd`. |
| `kash-os-v0.3/kash-os/pd/apps_pd/src/lib.rs:290` | unsafe block | `EP_UI` holds badged Send cap to `ui-pd`. |
| `kash-os-v0.3/kash-os/pd/apps_pd/src/lib.rs:298` | unsafe block | `EP_UI` holds badged Send cap to `ui-pd`. |
| `kash-os-v0.3/kash-os/pd/apps_pd/src/lib.rs:306` | unsafe block | `EP_UI` holds badged Send cap to `ui-pd`. |
| `kash-os-v0.3/kash-os/pd/apps_pd/src/lib.rs:314` | unsafe block | `IPC_BUFFER_VADDR` mapped RW in child VSpace. |
| `kash-os-v0.3/kash-os/pd/apps_pd/src/lib.rs:323` | unsafe block | `EP_REFMON` holds badged Call cap for this cell; scrub message words immediately after call. |
| `kash-os-v0.3/kash-os/pd/apps_pd/src/lib.rs:348` | unsafe block | `IPC_BUFFER_VADDR` mapped RW in child VSpace. |
| `kash-os-v0.3/kash-os/pd/apps_pd/src/lib.rs:350` | unsafe block | `EP_REFMON` holds badged Call cap. |
| `kash-os-v0.3/kash-os/pd/apps_pd/src/lib.rs:368` | unsafe block | Scrub IPC bounce words immediately after reading zone secret. |
| `kash-os-v0.3/kash-os/pd/apps_pd/src/lib.rs:377` | unsafe block | `EP_REFMON` holds badged Call cap. |
| `kash-os-v0.3/kash-os/pd/apps_pd/src/lib.rs:397` | unsafe block | `EP_REFMON` holds badged Call cap. |
| `kash-os-v0.3/kash-os/pd/apps_pd/src/lib.rs:417` | unsafe block | Attempts IPC on `SLOT_CELL_GW`; kernel returns error cleanly if cap is Null/Revoked. |
| `kash-os-v0.3/kash-os/pd/cell_pd/src/main.rs:35` | unsafe block | Unprivileged `rdtsc` instruction reads hardware timestamp counter. |
| `kash-os-v0.3/kash-os/pd/cell_pd/src/main.rs:67` | unsafe block | Caller supplies a valid badged CPtr endpoint cap mapped into cell_pd's CNode. |
| `kash-os-v0.3/kash-os/pd/cell_pd/src/main.rs:75` | unsafe block | `HEAP_MEM` is a 64 KiB static array exclusive to this PD; initialized once before any alloc. |
| `kash-os-v0.3/kash-os/pd/cell_pd/src/main.rs:80` | unsafe block | `IPC_BUFFER_VADDR` mapped & configured via `sel4_tcb_configure`. |
| `kash-os-v0.3/kash-os/pd/cell_pd/src/main.rs:86` | unsafe block | Unprivileged CPUID instruction saving/restoring rbx. |
| `kash-os-v0.3/kash-os/pd/cell_pd/src/main.rs:376` | unsafe block | VSpace / IOPort / IOSpace capability syscall within authorized driver or rootserver slots. |
| `kash-os-v0.3/kash-os/pd/cell_pd/src/main.rs:385` | unsafe block | VSpace / IOPort / IOSpace capability syscall within authorized driver or rootserver slots. |
| `kash-os-v0.3/kash-os/pd/cell_pd/src/main.rs:392` | unsafe block | VSpace / IOPort / IOSpace capability syscall within authorized driver or rootserver slots. |
| `kash-os-v0.3/kash-os/pd/cell_pd/src/main.rs:400` | unsafe block | Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots. |
| `kash-os-v0.3/kash-os/pd/cell_pd/src/main.rs:403` | unsafe block | Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots. |
| `kash-os-v0.3/kash-os/pd/cell_pd/src/main.rs:410` | unsafe block | Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots. |
| `kash-os-v0.3/kash-os/pd/cell_pd/src/main.rs:419` | unsafe block | Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots. |
| `kash-os-v0.3/kash-os/pd/cell_pd/src/main.rs:432` | unsafe block | Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots. |
| `kash-os-v0.3/kash-os/pd/cell_pd/src/main.rs:505` | unsafe block | Single-threaded PD static state synchronized by sequential domain event loop. |
| `kash-os-v0.3/kash-os/pd/cell_pd/src/main.rs:623` | unsafe block | Slot 2 holds `EP_COORD`. |
| `kash-os-v0.3/kash-os/pd/cell_pd/src/main.rs:655` | unsafe block | cellmgr mapped RW 2 MiB RAM frame before replying 0. |
| `kash-os-v0.3/kash-os/pd/cell_pd/src/main.rs:684` | unsafe block | Surface frame mapped at CELL_SURFACE_VADDR (128x64*4 bytes). |
| `kash-os-v0.3/kash-os/pd/cell_pd/src/main.rs:697` | unsafe block | Disposable cell holds 1 MiB RAM mapped RW at 0x4000_0000. |
| `kash-os-v0.3/kash-os/pd/cell_pd/src/main.rs:719` | unsafe block | Slot 5 (`SLOT_CELL_UI`) holds badged Send cap to `EP_UI`. |
| `kash-os-v0.3/kash-os/pd/cell_pd/src/main.rs:753` | unsafe block | Intentionally tests hardware XD/NX enforcement by branching to NX stack memory. |
| `kash-os-v0.3/kash-os/pd/cell_pd/src/main.rs:766` | unsafe block | Intentionally dereferences unmapped guard page to verify seL4 VMFault delivery. |
| `kash-os-v0.3/kash-os/pd/cell_pd/src/main.rs:777` | unsafe block | Intentionally writes to Read-Only .text page to verify seL4 W^X protection. |
| `kash-os-v0.3/kash-os/pd/cell_pd/src/main.rs:791` | unsafe block | Tests stack-slot canary mismatch detection via volatile read/write and traps via ud2. |
| `kash-os-v0.3/kash-os/pd/cell_pd/src/main.rs:811` | unsafe block | Rootserver mapped `pages_2m` x 2 MiB freed RAM frames RW at `OPSEC_READBACK_VADDR` before invoking `CMD_OPSEC_READBACK`. |
| `kash-os-v0.3/kash-os/pd/cell_pd/src/main.rs:1160` | unsafe block | Dedicated 16 KiB single-threaded cell test arena zeroed per invocation. |
| `kash-os-v0.3/kash-os/pd/cell_pd/src/main.rs:1169` | unsafe block | Valid layout & owned test arena. |
| `kash-os-v0.3/kash-os/pd/cell_pd/src/main.rs:1171` | unsafe block | Valid 32-byte write & free inside `talloc`. |
| `kash-os-v0.3/kash-os/pd/cell_pd/src/main.rs:1176` | unsafe block | Reading zeroed bytes inside `HARDEN_ARENA`. |
| `kash-os-v0.3/kash-os/pd/cell_pd/src/main.rs:1180` | unsafe block | Valid layout & owned test arena. |
| `kash-os-v0.3/kash-os/pd/cell_pd/src/main.rs:1185` | unsafe block | Valid pointer from `talloc`. |
| `kash-os-v0.3/kash-os/pd/cell_pd/src/main.rs:1190` | unsafe block | Intentionally testing canary overflow, double-free, and quarantined UAF inside local `HARDEN_ARENA`. |
| `kash-os-v0.3/kash-os/pd/cell_pd/src/main.rs:1229` | unsafe block | Slot 2 holds badged `EP_COORD` endpoint cap to rootserver coordinator. |
| `kash-os-v0.3/kash-os/pd/cellmgr/src/main.rs:53` | unsafe block | Unprivileged x86_64 RDTSC timestamp counter read. |
| `kash-os-v0.3/kash-os/pd/cellmgr/src/main.rs:164` | unsafe block | Hardware memory fence serializing prior volatile/MMIO writes. |
| `kash-os-v0.3/kash-os/pd/cellmgr/src/main.rs:227` | unsafe block | Hardware memory fence serializing prior volatile/MMIO writes. |
| `kash-os-v0.3/kash-os/pd/gateway_pd/src/main.rs:105` | unsafe block | rootserver mapped shared 4 KiB IPC frame RW at SHARED_FRAME_VADDR. |
| `kash-os-v0.3/kash-os/pd/gateway_pd/src/main.rs:115` | unsafe block | Unprivileged x86_64 RDTSC instruction for local monotonic timeout bounds. |
| `kash-os-v0.3/kash-os/pd/gateway_pd/src/main.rs:129` | unsafe block | EP_FRAME_TX (slot 1) holds badged Call capability to net-pd. |
| `kash-os-v0.3/kash-os/pd/gateway_pd/src/main.rs:435` | unsafe fn | Single-threaded root/PD orchestrator invokes kernel capabilities and mapped shared frames for `bring_up_link_and_wg`. |
| `kash-os-v0.3/kash-os/pd/gateway_pd/src/main.rs:462` | unsafe block | Single-threaded event loop records active link MAC & Option 12/61 audit count. |
| `kash-os-v0.3/kash-os/pd/gateway_pd/src/main.rs:656` | unsafe fn | Single-threaded root/PD orchestrator invokes kernel capabilities and mapped shared frames for `run_m7_gateway_flow`. |
| `kash-os-v0.3/kash-os/pd/gateway_pd/src/main.rs:702` | unsafe block | Low-level capability, MMIO, or raw pointer operation with caller-verified bounds. |
| `kash-os-v0.3/kash-os/pd/gateway_pd/src/main.rs:1020` | unsafe fn | Caller must ensure exclusive controller ownership and valid mapped MMIO/DMA/IOPort caps for `init_p5_state`. |
| `kash-os-v0.3/kash-os/pd/gateway_pd/src/main.rs:1054` | unsafe block | Low-level capability, MMIO, or raw pointer operation with caller-verified bounds. |
| `kash-os-v0.3/kash-os/pd/gateway_pd/src/main.rs:1135` | unsafe block | GW_HEAP is 256 KiB BSS owned exclusively by gateway-pd. |
| `kash-os-v0.3/kash-os/pd/gateway_pd/src/main.rs:1138` | unsafe block | GW_HEAP is 256 KiB BSS owned exclusively by gateway-pd. |
| `kash-os-v0.3/kash-os/pd/gateway_pd/src/main.rs:1185` | unsafe block | Slot 2 holds EP_GW_CTL Receive cap. |
| `kash-os-v0.3/kash-os/pd/gateway_pd/src/main.rs:1210` | unsafe block | Single-threaded event loop owns PEER_CFG exclusively. |
| `kash-os-v0.3/kash-os/pd/gateway_pd/src/main.rs:1228` | unsafe block | Read-only snapshot in single-threaded loop. |
| `kash-os-v0.3/kash-os/pd/gateway_pd/src/main.rs:1236` | unsafe block | Single-threaded event loop snapshot of PEER_CFG. |
| `kash-os-v0.3/kash-os/pd/gateway_pd/src/main.rs:1237` | unsafe block | Single-threaded event loop snapshot of PEER_CFG. |
| `kash-os-v0.3/kash-os/pd/gateway_pd/src/main.rs:1246` | unsafe block | Single-threaded event loop snapshot of PEER_CFG. |
| `kash-os-v0.3/kash-os/pd/gateway_pd/src/main.rs:1250` | unsafe block | Single-threaded event loop snapshot of PEER_CFG. |
| `kash-os-v0.3/kash-os/pd/gateway_pd/src/main.rs:1376` | unsafe block | Single-threaded gateway-pd updates active MAC + leak audit. |
| `kash-os-v0.3/kash-os/pd/gateway_pd/src/main.rs:1393` | unsafe block | Single-threaded event loop reads active link MAC & leak audit. |
| `kash-os-v0.3/kash-os/pd/gateway_pd/src/main.rs:1404` | unsafe block | Valid kernel reply slot. |
| `kash-os-v0.3/kash-os/pd/input_pd/src/main.rs:36` | unsafe fn | Caller must ensure exclusive controller ownership and valid mapped MMIO/DMA/IOPort caps for `ps2_wait_write`. |
| `kash-os-v0.3/kash-os/pd/input_pd/src/main.rs:39` | unsafe block | Caller ensures slot 2 holds IOPORT 0x60..=0x64. |
| `kash-os-v0.3/kash-os/pd/input_pd/src/main.rs:48` | unsafe fn | Caller must ensure exclusive controller ownership and valid mapped MMIO/DMA/IOPort caps for `ps2_wait_read_aux`. |
| `kash-os-v0.3/kash-os/pd/input_pd/src/main.rs:51` | unsafe block | Caller ensures slot 2 holds IOPORT 0x60..=0x64. |
| `kash-os-v0.3/kash-os/pd/input_pd/src/main.rs:53` | unsafe block | Caller ensures slot 2 holds IOPORT 0x60..=0x64. |
| `kash-os-v0.3/kash-os/pd/input_pd/src/main.rs:64` | unsafe fn | Caller must ensure exclusive controller ownership and valid mapped MMIO/DMA/IOPort caps for `ps2_wait_read_any`. |
| `kash-os-v0.3/kash-os/pd/input_pd/src/main.rs:67` | unsafe block | Caller ensures slot 2 holds IOPORT 0x60..=0x64. |
| `kash-os-v0.3/kash-os/pd/input_pd/src/main.rs:69` | unsafe block | Caller ensures slot 2 holds IOPORT 0x60..=0x64. |
| `kash-os-v0.3/kash-os/pd/input_pd/src/main.rs:77` | unsafe fn | Caller must ensure exclusive controller ownership and valid mapped MMIO/DMA/IOPort caps for `ps2_mouse_cmd`. |
| `kash-os-v0.3/kash-os/pd/input_pd/src/main.rs:79` | unsafe block | Caller holds IOPORT 0x60..=0x64. |
| `kash-os-v0.3/kash-os/pd/input_pd/src/main.rs:94` | unsafe block | Slot 2 holds IOPort capability 0x60..=0x64. |
| `kash-os-v0.3/kash-os/pd/input_pd/src/main.rs:97` | unsafe block | Reading data port 0x60 clears OBF. |
| `kash-os-v0.3/kash-os/pd/input_pd/src/main.rs:105` | unsafe block | Slot 2 holds IOPort capability 0x60..=0x64. |
| `kash-os-v0.3/kash-os/pd/input_pd/src/main.rs:155` | unsafe block | seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer. |
| `kash-os-v0.3/kash-os/pd/input_pd/src/main.rs:160` | unsafe block | Slot 1 holds Send capability for `EP_INPUT`. |
| `kash-os-v0.3/kash-os/pd/input_pd/src/main.rs:181` | unsafe block | seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer. |
| `kash-os-v0.3/kash-os/pd/input_pd/src/main.rs:192` | unsafe block | Slot 2 holds IOPort capability 0x60..=0x64. |
| `kash-os-v0.3/kash-os/pd/input_pd/src/main.rs:199` | unsafe block | OBF set; read raw byte from hardware port 0x60. |
| `kash-os-v0.3/kash-os/pd/input_pd/src/main.rs:215` | unsafe block | TCB / IRQ capability management on kernel-validated domain slots. |
| `kash-os-v0.3/kash-os/pd/input_pd/src/main.rs:217` | unsafe block | TCB / IRQ capability management on kernel-validated domain slots. |
| `kash-os-v0.3/kash-os/pd/input_pd/src/main.rs:236` | unsafe block | seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer. |
| `kash-os-v0.3/kash-os/pd/input_pd/src/main.rs:257` | unsafe block | seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer. |
| `kash-os-v0.3/kash-os/pd/input_pd/src/main.rs:272` | unsafe block | seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer. |
| `kash-os-v0.3/kash-os/pd/input_pd/src/main.rs:286` | unsafe block | VSpace / IOPort / IOSpace capability syscall within authorized driver or rootserver slots. |
| `kash-os-v0.3/kash-os/pd/installer_pd/src/main.rs:74` | unsafe block | rootserver mapped shared 4 KiB IPC frame RW at SHARED_FRAME_VADDR. |
| `kash-os-v0.3/kash-os/pd/installer_pd/src/main.rs:113` | unsafe block | EP_BLOCK (slot 1) holds Call/Send rights to storage-pd. |
| `kash-os-v0.3/kash-os/pd/installer_pd/src/main.rs:388` | unsafe fn | Caller must guarantee single-threaded PD state and valid mapped capability/IPC slots for `read_passphrase_uart`. |
| `kash-os-v0.3/kash-os/pd/installer_pd/src/main.rs:392` | unsafe block | Slot 10 holds IOPort cap 0x3F8..=0x3FF (test-only feature). |
| `kash-os-v0.3/kash-os/pd/installer_pd/src/main.rs:394` | unsafe block | Slot 10 holds IOPort cap 0x3F8..=0x3FF (test-only feature). |
| `kash-os-v0.3/kash-os/pd/installer_pd/src/main.rs:403` | unsafe block | rdtsc unprivileged instruction. |
| `kash-os-v0.3/kash-os/pd/installer_pd/src/main.rs:406` | unsafe block | Slot 10 holds IOPort cap 0x3F8..=0x3FF. |
| `kash-os-v0.3/kash-os/pd/installer_pd/src/main.rs:409` | unsafe block | Slot 10 holds IOPort cap 0x3F8..=0x3FF. |
| `kash-os-v0.3/kash-os/pd/installer_pd/src/main.rs:429` | unsafe block | rdtsc unprivileged instruction. |
| `kash-os-v0.3/kash-os/pd/installer_pd/src/main.rs:443` | unsafe fn | Single-threaded root/PD orchestrator invokes kernel capabilities and mapped shared frames for `run_m5_flow`. |
| `kash-os-v0.3/kash-os/pd/installer_pd/src/main.rs:483` | unsafe block | Uses slot 10 UART IOPort cap (test-only feature). |
| `kash-os-v0.3/kash-os/pd/installer_pd/src/main.rs:552` | unsafe block | Single-threaded access inside installer-pd. |
| `kash-os-v0.3/kash-os/pd/installer_pd/src/main.rs:583` | unsafe block | Single-threaded access inside installer-pd. |
| `kash-os-v0.3/kash-os/pd/installer_pd/src/main.rs:617` | unsafe block | Single-threaded access inside installer-pd. |
| `kash-os-v0.3/kash-os/pd/installer_pd/src/main.rs:619` | unsafe block | Single-threaded access inside installer-pd. |
| `kash-os-v0.3/kash-os/pd/installer_pd/src/main.rs:745` | unsafe block | Uses slot 10 UART IOPort cap (test-only feature). |
| `kash-os-v0.3/kash-os/pd/installer_pd/src/main.rs:835` | unsafe block | Exclusively owned static BSS or mapped heap for installer-pd. |
| `kash-os-v0.3/kash-os/pd/installer_pd/src/main.rs:845` | unsafe block | Slot 2 holds EP_INSTALLER Receive cap. |
| `kash-os-v0.3/kash-os/pd/installer_pd/src/main.rs:848` | unsafe block | Runs M5 partitioner/installer flow strictly over IPC to storage-pd. |
| `kash-os-v0.3/kash-os/pd/installer_pd/src/main.rs:853` | unsafe block | Valid kernel reply slot. |
| `kash-os-v0.3/kash-os/pd/kashfs_pd/src/main.rs:43` | unsafe block | Unprivileged x86_64 RDTSC instruction for local KDF/timing measurements. |
| `kash-os-v0.3/kash-os/pd/kashfs_pd/src/main.rs:118` | unsafe block | rootserver mapped shared block IPC frame RW at SHARED_BLK_VADDR. |
| `kash-os-v0.3/kash-os/pd/kashfs_pd/src/main.rs:123` | unsafe block | rootserver mapped shared passphrase IPC frame RW at PASS_FRAME_VADDR. |
| `kash-os-v0.3/kash-os/pd/kashfs_pd/src/main.rs:154` | unsafe block | EP_BLOCK slot 2 holds badged Call capability to storage-pd. |
| `kash-os-v0.3/kash-os/pd/kashfs_pd/src/main.rs:305` | unsafe fn | Caller must guarantee single-threaded PD state and valid mapped capability/IPC slots for `read_throttle_state`. |
| `kash-os-v0.3/kash-os/pd/kashfs_pd/src/main.rs:344` | unsafe fn | Caller must guarantee single-threaded PD state and valid mapped capability/IPC slots for `persist_throttle_state`. |
| `kash-os-v0.3/kash-os/pd/kashfs_pd/src/main.rs:584` | unsafe block | `elf_spawn` mapped RW heap exclusively for `kashfs-pd` at `KASHFS_HEAP_VADDR`. |
| `kash-os-v0.3/kash-os/pd/kashfs_pd/src/main.rs:683` | unsafe block | `IPC_BUFFER_VADDR` mapped & configured for this PD. |
| `kash-os-v0.3/kash-os/pd/kashfs_pd/src/main.rs:685` | unsafe block | Slot 1 holds Receive cap for `EP_KASHFS`. |
| `kash-os-v0.3/kash-os/pd/kashfs_pd/src/main.rs:733` | unsafe block | Mapped 4 KiB shared passphrase frame owned during lock/wipe. |
| `kash-os-v0.3/kash-os/pd/kashfs_pd/src/main.rs:744` | unsafe block | Confirm lock/wipe completion explicitly to `ui-pd`. |
| `kash-os-v0.3/kash-os/pd/kashfs_pd/src/main.rs:764` | unsafe block | Reads persisted AEAD state from LBA 2040. |
| `kash-os-v0.3/kash-os/pd/kashfs_pd/src/main.rs:774` | unsafe block | Valid EP_UI Send cap (badge=5). |
| `kash-os-v0.3/kash-os/pd/kashfs_pd/src/main.rs:787` | unsafe block | Slot 1 holds EP_KASHFS Receive cap. |
| `kash-os-v0.3/kash-os/pd/kashfs_pd/src/main.rs:796` | unsafe block | Zeroizes owned mapped 4 KiB shared passphrase frame immediately after copy. |
| `kash-os-v0.3/kash-os/pd/kashfs_pd/src/main.rs:812` | unsafe block | Valid EP_UI Send cap returning All Files verification verdict. |
| `kash-os-v0.3/kash-os/pd/kashfs_pd/src/main.rs:828` | unsafe block | seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer. |
| `kash-os-v0.3/kash-os/pd/kashfs_pd/src/main.rs:839` | unsafe block | seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer. |
| `kash-os-v0.3/kash-os/pd/kashfs_pd/src/main.rs:860` | unsafe block | Owned SecretBufs + mapped 4 KiB shared passphrase frame. |
| `kash-os-v0.3/kash-os/pd/kashfs_pd/src/main.rs:888` | unsafe block | Valid EP_UI Send cap (badge=5) notifying ui-pd of completed key wipe. |
| `kash-os-v0.3/kash-os/pd/kashfs_pd/src/main.rs:899` | unsafe block | Slot 1 holds EP_KASHFS Receive cap. |
| `kash-os-v0.3/kash-os/pd/kashfs_pd/src/main.rs:920` | unsafe block | SHARED passphrase frame is 4096 bytes mapped RW. |
| `kash-os-v0.3/kash-os/pd/kashfs_pd/src/main.rs:925` | unsafe block | Valid UI notification EP_UI with badge=5. |
| `kash-os-v0.3/kash-os/pd/kashfs_pd/src/main.rs:928` | unsafe block | Valid UI notification EP_UI with badge=5. |
| `kash-os-v0.3/kash-os/pd/kashfs_pd/src/main.rs:983` | unsafe block | Writes initial attempts=0 AEAD PanicState record before unmount. |
| `kash-os-v0.3/kash-os/pd/kashfs_pd/src/main.rs:1044` | unsafe block | Valid EP_UI Send cap (badge=5). |
| `kash-os-v0.3/kash-os/pd/kashfs_pd/src/main.rs:1057` | unsafe block | Valid EP_UI Send cap (badge=5). |
| `kash-os-v0.3/kash-os/pd/kashfs_pd/src/main.rs:1067` | unsafe block | Read AEAD-sealed throttle + monotonic rollback state from LBA 2040. |
| `kash-os-v0.3/kash-os/pd/kashfs_pd/src/main.rs:1082` | unsafe block | Valid EP_UI Send cap notifying deadline-enforced backoff. |
| `kash-os-v0.3/kash-os/pd/kashfs_pd/src/main.rs:1095` | unsafe block | Slot 1 holds Receive cap for `EP_KASHFS`. |
| `kash-os-v0.3/kash-os/pd/kashfs_pd/src/main.rs:1103` | unsafe block | Writes updated AEAD PanicState block to disk BEFORE Argon2id. |
| `kash-os-v0.3/kash-os/pd/kashfs_pd/src/main.rs:1159` | unsafe block | Writes reset attempts=0 AEAD PanicState record. |
| `kash-os-v0.3/kash-os/pd/kashfs_pd/src/main.rs:1179` | unsafe block | Notify ui-pd via badge=5 (BADGE_KASHFS_TO_UI) to start desktop. |
| `kash-os-v0.3/kash-os/pd/kashfs_pd/src/main.rs:1204` | unsafe block | Valid EP_UI Send cap (badge=5). |
| `kash-os-v0.3/kash-os/pd/kashfs_pd/src/main.rs:1253` | unsafe block | Notify ui-pd via badge=5 to display Incorrect passphrase error. |
| `kash-os-v0.3/kash-os/pd/kashfs_pd/src/main.rs:1308` | unsafe block | Notify ui-pd via badge=5 to transition to desktop. |
| `kash-os-v0.3/kash-os/pd/kashfs_pd/src/main.rs:1324` | unsafe block | Slot 1 holds EP_KASHFS Receive cap. |
| `kash-os-v0.3/kash-os/pd/kashfs_pd/src/main.rs:1712` | unsafe block | Reply to caller on `EP_KASHFS` and wait for next request. |
| `kash-os-v0.3/kash-os/pd/net_pd/src/main.rs:92` | unsafe fn | Caller must ensure mapped CacheDisabled MMIO window is valid for `mmio_read`. |
| `kash-os-v0.3/kash-os/pd/net_pd/src/main.rs:94` | unsafe block | MMIO_VADDR holds mapped e1000 BAR0 CacheDisabled frames. |
| `kash-os-v0.3/kash-os/pd/net_pd/src/main.rs:98` | unsafe fn | MMIO_VADDR holds mapped e1000 BAR0 CacheDisabled frames. |
| `kash-os-v0.3/kash-os/pd/net_pd/src/main.rs:100` | unsafe block | MMIO_VADDR holds mapped e1000 BAR0 CacheDisabled frames. |
| `kash-os-v0.3/kash-os/pd/net_pd/src/main.rs:113` | unsafe fn | Caller must ensure exclusive controller ownership and valid mapped MMIO/DMA/IOPort caps for `pci_read32`. |
| `kash-os-v0.3/kash-os/pd/net_pd/src/main.rs:115` | unsafe block | Slot 10 holds 0xCF8..=0xCFF PCI config IOPorts. |
| `kash-os-v0.3/kash-os/pd/net_pd/src/main.rs:122` | unsafe fn | Caller must ensure exclusive controller ownership and valid mapped MMIO/DMA/IOPort caps for `pci_write32`. |
| `kash-os-v0.3/kash-os/pd/net_pd/src/main.rs:124` | unsafe block | Slot 10 holds 0xCF8..=0xCFF PCI config IOPorts. |
| `kash-os-v0.3/kash-os/pd/net_pd/src/main.rs:168` | unsafe fn | Caller must uphold hardware, capability, and pointer preconditions required by `probe_pci`. |
| `kash-os-v0.3/kash-os/pd/net_pd/src/main.rs:171` | unsafe block | PCI config reads via slot 10. |
| `kash-os-v0.3/kash-os/pd/net_pd/src/main.rs:178` | unsafe block | PCI config read via slot 10. |
| `kash-os-v0.3/kash-os/pd/net_pd/src/main.rs:182` | unsafe block | PCI config reads via slot 10. |
| `kash-os-v0.3/kash-os/pd/net_pd/src/main.rs:189` | unsafe block | PCI config reads via slot 10. |
| `kash-os-v0.3/kash-os/pd/net_pd/src/main.rs:190` | unsafe block | PCI config reads via slot 10. |
| `kash-os-v0.3/kash-os/pd/net_pd/src/main.rs:206` | unsafe fn | Caller must ensure exclusive controller ownership and valid mapped MMIO/DMA/IOPort caps for `init_e1000`. |
| `kash-os-v0.3/kash-os/pd/net_pd/src/main.rs:212` | unsafe block | Slots DMA_SLOT_BASE.. hold our own moved 4K DMA page caps. |
| `kash-os-v0.3/kash-os/pd/net_pd/src/main.rs:214` | unsafe block | DMA_VADDR + i * 4096 is mapped RW exclusively to net-pd. |
| `kash-os-v0.3/kash-os/pd/net_pd/src/main.rs:221` | unsafe block | Slot 10 holds PCI config IOPorts 0xCF8..=0xCFF. |
| `kash-os-v0.3/kash-os/pd/net_pd/src/main.rs:235` | unsafe block | Page 1 holds 8 RxDesc entries (128 bytes total < 4096). |
| `kash-os-v0.3/kash-os/pd/net_pd/src/main.rs:252` | unsafe block | MMIO_VADDR mapped CacheDisabled over e1000 BAR0 registers. |
| `kash-os-v0.3/kash-os/pd/net_pd/src/main.rs:298` | unsafe fn | Caller must ensure exclusive controller ownership and valid mapped MMIO/DMA/IOPort caps for `tx_frame`. |
| `kash-os-v0.3/kash-os/pd/net_pd/src/main.rs:307` | unsafe block | DMA page 0 (ring) and page 2 (packet) are mapped RW exclusively to net-pd. |
| `kash-os-v0.3/kash-os/pd/net_pd/src/main.rs:337` | unsafe fn | Caller must ensure exclusive controller ownership and valid mapped MMIO/DMA/IOPort caps for `poll_rx`. |
| `kash-os-v0.3/kash-os/pd/net_pd/src/main.rs:342` | unsafe block | `_rdtsc` unprivileged instruction; MMIO & DMA pages belong to net-pd. |
| `kash-os-v0.3/kash-os/pd/net_pd/src/main.rs:381` | unsafe block | Deliberate #DE fault inside unprivileged net-pd on supervisor TEST_FAULT command. |
| `kash-os-v0.3/kash-os/pd/net_pd/src/main.rs:427` | unsafe block | rootserver mapped shared 4 KiB IPC frame RW at SHARED_FRAME_VADDR. |
| `kash-os-v0.3/kash-os/pd/net_pd/src/main.rs:443` | unsafe block | Slot 1 holds EP_FRAME_TX Receive cap. |
| `kash-os-v0.3/kash-os/pd/net_pd/src/main.rs:449` | unsafe block | Valid reply slot. |
| `kash-os-v0.3/kash-os/pd/net_pd/src/main.rs:457` | unsafe block | Valid reply slot. |
| `kash-os-v0.3/kash-os/pd/net_pd/src/main.rs:467` | unsafe block | Driver device operation using exclusively owned CacheDisabled MMIO / DMA / IOPort capabilities. |
| `kash-os-v0.3/kash-os/pd/net_pd/src/main.rs:473` | unsafe block | Driver device operation using exclusively owned CacheDisabled MMIO / DMA / IOPort capabilities. |
| `kash-os-v0.3/kash-os/pd/net_pd/src/main.rs:475` | unsafe block | Driver device operation using exclusively owned CacheDisabled MMIO / DMA / IOPort capabilities. |
| `kash-os-v0.3/kash-os/pd/net_pd/src/main.rs:486` | unsafe block | Valid reply slot. |
| `kash-os-v0.3/kash-os/pd/net_pd/src/main.rs:502` | unsafe block | Valid reply slot. |
| `kash-os-v0.3/kash-os/pd/net_pd/src/main.rs:512` | unsafe block | Valid reply slot. |
| `kash-os-v0.3/kash-os/pd/net_pd/src/main.rs:530` | unsafe block | Driver device operation using exclusively owned CacheDisabled MMIO / DMA / IOPort capabilities. |
| `kash-os-v0.3/kash-os/pd/net_pd/src/main.rs:556` | unsafe block | Driver device operation using exclusively owned CacheDisabled MMIO / DMA / IOPort capabilities. |
| `kash-os-v0.3/kash-os/pd/net_pd/src/main.rs:570` | unsafe block | Driver device operation using exclusively owned CacheDisabled MMIO / DMA / IOPort capabilities. |
| `kash-os-v0.3/kash-os/pd/net_pd/src/main.rs:589` | unsafe block | Driver device operation using exclusively owned CacheDisabled MMIO / DMA / IOPort capabilities. |
| `kash-os-v0.3/kash-os/pd/net_pd/src/main.rs:593` | unsafe block | Driver device operation using exclusively owned CacheDisabled MMIO / DMA / IOPort capabilities. |
| `kash-os-v0.3/kash-os/pd/net_pd/src/main.rs:612` | unsafe block | Driver device operation using exclusively owned CacheDisabled MMIO / DMA / IOPort capabilities. |
| `kash-os-v0.3/kash-os/pd/net_pd/src/main.rs:619` | unsafe block | Driver device operation using exclusively owned CacheDisabled MMIO / DMA / IOPort capabilities. |
| `kash-os-v0.3/kash-os/pd/net_pd/src/main.rs:640` | unsafe block | Driver device operation using exclusively owned CacheDisabled MMIO / DMA / IOPort capabilities. |
| `kash-os-v0.3/kash-os/pd/net_pd/src/main.rs:642` | unsafe block | Driver device operation using exclusively owned CacheDisabled MMIO / DMA / IOPort capabilities. |
| `kash-os-v0.3/kash-os/pd/net_pd/src/main.rs:665` | unsafe block | Valid kernel reply slot. |
| `kash-os-v0.3/kash-os/pd/net_pd/src/rtl8139.rs:68` | unsafe fn | Caller must hold the corresponding IOPort capability or ring-0 IOPL privilege for `in8`. |
| `kash-os-v0.3/kash-os/pd/net_pd/src/rtl8139.rs:74` | unsafe fn | Caller must hold the corresponding IOPort capability or ring-0 IOPL privilege for `out8`. |
| `kash-os-v0.3/kash-os/pd/net_pd/src/rtl8139.rs:80` | unsafe fn | Caller must hold the corresponding IOPort capability or ring-0 IOPL privilege for `_in16`. |
| `kash-os-v0.3/kash-os/pd/net_pd/src/rtl8139.rs:86` | unsafe fn | Caller must hold the corresponding IOPort capability or ring-0 IOPL privilege for `out16`. |
| `kash-os-v0.3/kash-os/pd/net_pd/src/rtl8139.rs:92` | unsafe fn | Caller must hold the corresponding IOPort capability or ring-0 IOPL privilege for `in32`. |
| `kash-os-v0.3/kash-os/pd/net_pd/src/rtl8139.rs:98` | unsafe fn | Caller must hold the corresponding IOPort capability or ring-0 IOPL privilege for `out32`. |
| `kash-os-v0.3/kash-os/pd/net_pd/src/rtl8139.rs:103` | unsafe fn | Caller must ensure exclusive controller ownership and valid mapped MMIO/DMA/IOPort caps for `init`. |
| `kash-os-v0.3/kash-os/pd/net_pd/src/rtl8139.rs:162` | unsafe fn | Caller must ensure exclusive controller ownership and valid mapped MMIO/DMA/IOPort caps for `tx_frame`. |
| `kash-os-v0.3/kash-os/pd/net_pd/src/rtl8139.rs:209` | unsafe fn | Caller must ensure exclusive controller ownership and valid mapped MMIO/DMA/IOPort caps for `poll_rx`. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/entropy.rs:212` | unsafe block | CPUID leaf 1 confirmed RDRAND availability. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/entropy.rs:237` | unsafe block | CPUID leaf 7 confirmed RDSEED availability. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/entropy.rs:308` | unsafe block | `_rdtsc()` reads CPU time-stamp counter (ring-3 allowed on QEMU/PC). |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/entropy.rs:330` | unsafe block | `_rdtsc()` reads live jittered timestamp. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/entropy.rs:334` | unsafe block | `_rdtsc()` reads live jittered timestamp. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/heap.rs:119` | unsafe impl | Synchronized via `AtomicBool` spinlock across all mutable internals. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/heap.rs:163` | unsafe block | `self.lock` held; reading QuarantineRing len exclusively. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/heap.rs:182` | unsafe fn | Region must be exclusively owned mapped RW RAM remaining valid for all allocations. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/heap.rs:198` | unsafe block | `[start, end)` is exclusively owned RW memory aligned to 16 bytes. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/heap.rs:228` | unsafe fn | Protected by `self.lock` atomic spinlock. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/heap.rs:231` | unsafe block | Protected by `self.lock` atomic spinlock. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/heap.rs:237` | unsafe fn | Caller must hold `self.lock`; `[start, start + size)` is owned free block >= MIN_BLOCK. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/heap.rs:243` | unsafe block | Free list nodes live inside valid heap memory. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/heap.rs:248` | unsafe block | `[start, start + size)` is owned free block >= MIN_BLOCK bytes. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/heap.rs:255` | unsafe block | Lock held. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/heap.rs:260` | unsafe block | `prev` is a valid free node preceding `node`. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/heap.rs:267` | unsafe block | Both `node` and `curr` are valid heap nodes under `self.lock`. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/heap.rs:269` | unsafe block | Contiguous valid nodes. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/heap.rs:278` | unsafe block | `prev` and `node` are valid free nodes. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/heap.rs:289` | unsafe fn | Caller holds `self.lock` and owns `e`'s underlying heap block. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/heap.rs:291` | unsafe block | Exclusive access under `self.lock`. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/heap.rs:306` | unsafe block | `e.user_addr..e.req_end` lies within owned quarantined heap block. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/heap.rs:320` | unsafe block | Clear metadata header before coalescing back to free list. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/heap.rs:328` | unsafe fn | Caller holds `self.lock`. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/heap.rs:336` | unsafe block | `curr` points to a valid `FreeNode` in owned heap RAM. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/heap.rs:338` | unsafe block | `curr` points to a valid `FreeNode` in owned heap RAM. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/heap.rs:353` | unsafe block | Lock held. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/heap.rs:358` | unsafe block | `prev` is valid free node. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/heap.rs:366` | unsafe block | `prefix_size >= MIN_BLOCK` inside `[block_start, alloc_start)`. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/heap.rs:376` | unsafe block | `tail_size >= MIN_BLOCK` inside `[alloc_end, block_end)`. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/heap.rs:384` | unsafe block | `[min_user - 32, min_user)` and trailing `[req_end, req_end + 16)` fit inside `[alloc_start, alloc_start + total_size)`. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/heap.rs:410` | unsafe impl | GlobalAlloc synchronization and exclusive heap range invariants upheld by internal atomic spinlock. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/heap.rs:412` | unsafe fn | Allocator initialized with valid mapped RW memory. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/heap.rs:418` | unsafe block | `self.lock` held. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/heap.rs:422` | unsafe block | `self.lock` held. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/heap.rs:426` | unsafe block | `self.lock` held. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/heap.rs:433` | unsafe fn | Caller supplies valid pointer originally returned by `alloc` on this allocator. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/heap.rs:439` | unsafe block | `ptr` was returned by `alloc`, so 32-byte header sits at `user_addr - 32`. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/heap.rs:463` | unsafe block | Tail redzone `[req_end, req_end + 16)` lies within `[orig_start, orig_start + total_size)`. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/heap.rs:477` | unsafe block | `[user_addr, orig_start + total_size)` is exclusively owned heap block being freed. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/heap.rs:487` | unsafe block | `self.lock` held; quarantine ring protected exclusively. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/heap.rs:506` | unsafe block | `self.lock` held; block `[orig_start, orig_start + total_size)` exclusively owned. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/heap.rs:526` | unsafe block | `backing` is dedicated valid RW buffer outliving `alloc`. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/heap.rs:531` | unsafe block | Valid layout & returned pointer. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/heap.rs:534` | unsafe block | Writing within 64-byte allocation. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/heap.rs:540` | unsafe block | Checking zeroized memory immediately after free inside `backing`. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/heap.rs:547` | unsafe block | Valid layout. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/heap.rs:554` | unsafe block | Valid pointer from `alloc`. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/heap.rs:564` | unsafe block | Exclusive buffer outliving `alloc`. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/heap.rs:571` | unsafe block | Testing intentional 1-byte canary overwrite inside our own trailing redzone. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/heap.rs:580` | unsafe block | Testing double-free detection. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/heap.rs:589` | unsafe block | Testing UAF detection across quarantine eviction. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/heap.rs:607` | unsafe block | Exclusive buffer outliving `alloc`. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/heap.rs:612` | unsafe block | Intentional 1-byte tail canary smash to verify fail-closed trap panic. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/lib.rs:26` | unsafe fn | Caller must uphold hardware, capability, and pointer preconditions required by `zeroize_and_verify`. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/lib.rs:31` | unsafe block | Pointer dereference / volatile access bounded by kernel-mapped frame or valid aligned Rust allocation. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/lib.rs:36` | unsafe block | Pointer dereference / volatile access bounded by kernel-mapped frame or valid aligned Rust allocation. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/lib.rs:41` | unsafe block | Pointer dereference / volatile access bounded by kernel-mapped frame or valid aligned Rust allocation. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/lib.rs:49` | unsafe block | Pointer dereference / volatile access bounded by kernel-mapped frame or valid aligned Rust allocation. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/lib.rs:56` | unsafe block | Pointer dereference / volatile access bounded by kernel-mapped frame or valid aligned Rust allocation. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/lib.rs:68` | unsafe block | Pointer dereference / volatile access bounded by kernel-mapped frame or valid aligned Rust allocation. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/proto.rs:339` | unsafe block | Pointer dereference / volatile access bounded by kernel-mapped frame or valid aligned Rust allocation. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/proto.rs:357` | unsafe block | Pointer dereference / volatile access bounded by kernel-mapped frame or valid aligned Rust allocation. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/proto.rs:375` | unsafe block | Pointer dereference / volatile access bounded by kernel-mapped frame or valid aligned Rust allocation. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/proto.rs:393` | unsafe block | Pointer dereference / volatile access bounded by kernel-mapped frame or valid aligned Rust allocation. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/syscall.rs:227` | unsafe block | seL4 x86_64 syscall ABI via syscall instruction preserving rsp in r12. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/syscall.rs:253` | unsafe fn | Caller must provide valid CPtr and configured IPC buffer if `length > 4` or `extra_caps > 0`. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/syscall.rs:270` | unsafe block | Follows x86_64 seL4 `syscall` register ABI; `r12` preserves `rsp` across non-MCS fastsyscall. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/syscall.rs:297` | unsafe fn | Must be called from a domain owning receive rights on `ep_cap`. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/syscall.rs:314` | unsafe block | Follows x86_64 seL4 `SysReplyRecv (-2)` ABI; `r12` preserves `rsp`. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/syscall.rs:341` | unsafe fn | Caller must hold Receive capability at `src`. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/syscall.rs:351` | unsafe block | Follows x86_64 seL4 `SysRecv (-5)` ABI; `r12` preserves `rsp`. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/syscall.rs:375` | unsafe fn | Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_nbrecv`. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/syscall.rs:385` | unsafe block | Follows x86_64 seL4 `SysNBRecv (-8)` ABI; `r12` preserves `rsp`. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/syscall.rs:410` | unsafe fn | Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_yield`. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/syscall.rs:412` | unsafe block | seL4 x86_64 syscall ABI via syscall instruction preserving rsp in r12. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/syscall.rs:430` | unsafe fn | Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_wait`. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/syscall.rs:438` | unsafe fn | Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_irq_handler_ack`. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/syscall.rs:454` | unsafe fn | Caller must hold Send capability at `dest`. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/syscall.rs:457` | unsafe block | Follows x86_64 seL4 `SysSend (-3)` ABI; `r12` preserves `rsp`. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/syscall.rs:483` | unsafe fn | Caller must hold Send capability at `dest`. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/syscall.rs:486` | unsafe block | Follows x86_64 seL4 `SysNBSend (-4)` ABI; `r12` preserves `rsp`. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/syscall.rs:512` | unsafe fn | `ntfn` must be a valid Notification capability with `capAllowWrite`. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/syscall.rs:514` | unsafe block | seL4_Signal is SysNBSend with empty MessageInfo on a Notification cap. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/syscall.rs:522` | unsafe fn | Valid only when holding an implicit caller reply capability. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/syscall.rs:525` | unsafe block | Follows x86_64 seL4 `SysReply (-6)` ABI; `r12` preserves `rsp`. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/syscall.rs:549` | unsafe fn | Caller must hold a valid IOPort cap in `ioport_cap`. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/syscall.rs:561` | unsafe block | Valid IOPort cap and mapped IpcBuffer. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/syscall.rs:577` | unsafe fn | Caller must hold IOPort cap covering `port`. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/syscall.rs:580` | unsafe block | Caller must hold IOPort cap covering `port`. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/syscall.rs:585` | unsafe block | Valid IOPort cap held by caller; probes VTX/IOMMU invocation offset on first call. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/syscall.rs:592` | unsafe fn | Caller must hold IOPort cap covering `port`. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/syscall.rs:597` | unsafe block | seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/syscall.rs:602` | unsafe block | Valid IOPort cap held by caller; probes VTX/IOMMU invocation offset on first call. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/syscall.rs:609` | unsafe fn | Caller must hold IOPort cap covering `port..=port+1`. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/syscall.rs:612` | unsafe block | Caller must hold IOPort cap covering `port..=port+1`. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/syscall.rs:617` | unsafe block | Valid IOPort cap held by caller; probes VTX/IOMMU invocation offset on first call. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/syscall.rs:624` | unsafe fn | Caller must hold IOPort cap covering `port..=port+1`. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/syscall.rs:629` | unsafe block | seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/syscall.rs:634` | unsafe block | Valid IOPort cap held by caller; probes VTX/IOMMU invocation offset on first call. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/syscall.rs:641` | unsafe fn | Caller must hold IOPort cap covering `port..=port+3`. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/syscall.rs:644` | unsafe block | Caller must hold IOPort cap covering `port..=port+3`. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/syscall.rs:649` | unsafe block | Valid IOPort cap held by caller; probes VTX/IOMMU invocation offset on first call. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/syscall.rs:656` | unsafe fn | Caller must hold IOPort cap covering `port..=port+3`. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/syscall.rs:661` | unsafe block | seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/syscall.rs:666` | unsafe block | Valid IOPort cap held by caller; probes VTX/IOMMU invocation offset on first call. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/syscall.rs:673` | unsafe fn | `page_cap` must be a valid CPtr to an X86 4K or LargePage capability. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/syscall.rs:676` | unsafe block | `page_cap` must be a valid CPtr to an X86 4K or LargePage capability. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/syscall.rs:689` | unsafe fn | Caller must hold valid TCB, CNode, PML4, and 4K frame capabilities, with `buffer_vaddr` mapped into `vspace_root`. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/syscall.rs:705` | unsafe block | Matches `decodeTCBConfigure` non-MCS argument order (`faultEP`, `cRootData`, `vRootData`, `bufferAddr`). |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/syscall.rs:725` | unsafe fn | Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_cnode_mint`. |
| `kash-os-v0.3/kash-os/pd/pd_rt/src/syscall.rs:760` | unsafe fn | Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_untyped_retype`. |
| `kash-os-v0.3/kash-os/pd/policy_pd/src/main.rs:62` | unsafe block | `IPC_BUFFER_VADDR` is mapped RW and configured in this TCB via `sel4_tcb_configure`. |
| `kash-os-v0.3/kash-os/pd/policy_pd/src/main.rs:65` | unsafe block | Slot 1 holds Receive capability on `EP_POLICY`. |
| `kash-os-v0.3/kash-os/pd/policy_pd/src/main.rs:102` | unsafe block | Single-threaded PD static state synchronized by sequential domain event loop. |
| `kash-os-v0.3/kash-os/pd/policy_pd/src/main.rs:116` | unsafe block | Single-threaded PD static state synchronized by sequential domain event loop. |
| `kash-os-v0.3/kash-os/pd/policy_pd/src/main.rs:129` | unsafe block | Single-threaded PD static state synchronized by sequential domain event loop. |
| `kash-os-v0.3/kash-os/pd/policy_pd/src/main.rs:148` | unsafe block | Single-threaded PD static state synchronized by sequential domain event loop. |
| `kash-os-v0.3/kash-os/pd/policy_pd/src/main.rs:248` | unsafe block | Reply to caller and block waiting for next request on `EP_POLICY`. |
| `kash-os-v0.3/kash-os/pd/refmon_pd/src/main.rs:84` | unsafe block | `IPC_BUFFER_VADDR` mapped RW and configured via `sel4_tcb_configure`. |
| `kash-os-v0.3/kash-os/pd/refmon_pd/src/main.rs:90` | unsafe block | Slot 2 holds badged Call cap to `policy-pd`. |
| `kash-os-v0.3/kash-os/pd/refmon_pd/src/main.rs:114` | unsafe block | Slot 1 holds Receive cap for `EP_REFMON`. |
| `kash-os-v0.3/kash-os/pd/refmon_pd/src/main.rs:165` | unsafe block | Call `policy-pd` with kernel-verified `actor` and length=7 so msg[4..7] transfer cleanly. |
| `kash-os-v0.3/kash-os/pd/refmon_pd/src/main.rs:189` | unsafe block | `pos < 64 <= 4096` in dedicated `BOUNCE_BUFFER`. |
| `kash-os-v0.3/kash-os/pd/refmon_pd/src/main.rs:199` | unsafe block | `BOUNCE_BUFFER` is 4096 owned writable bytes. |
| `kash-os-v0.3/kash-os/pd/refmon_pd/src/main.rs:241` | unsafe block | Forward verified trusted UI panic lock over dedicated `EP_KASHFS` slot. |
| `kash-os-v0.3/kash-os/pd/refmon_pd/src/main.rs:260` | unsafe block | Call `kashfs-pd` over dedicated `EP_KASHFS` slot. |
| `kash-os-v0.3/kash-os/pd/refmon_pd/src/main.rs:281` | unsafe block | Forward trusted UI share/picker transfer (`mr1=dst_badge, mr2=slot, mr3=src_badge`). |
| `kash-os-v0.3/kash-os/pd/refmon_pd/src/main.rs:319` | unsafe block | seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer. |
| `kash-os-v0.3/kash-os/pd/refmon_pd/src/main.rs:338` | unsafe block | seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer. |
| `kash-os-v0.3/kash-os/pd/refmon_pd/src/main.rs:373` | unsafe block | seL4 IPC syscall using valid endpoint CPtr and mapped thread IpcBuffer. |
| `kash-os-v0.3/kash-os/pd/refmon_pd/src/main.rs:398` | unsafe block | Reply to caller and receive next client IPC request on `EP_REFMON`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:215` | unsafe block | Single-threaded rootserver initialization/event loop owns `LAUNCHER`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:225` | unsafe fn | Must be called once after `write_telemetry_snapshot` with valid BootInfo pointer and capability slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:239` | unsafe block | Ensure root scratch high PDPT/PD are allocated BEFORE app slot windows begin. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:243` | unsafe block | Mint badged Send cap to `ep_ui` (`BADGE_ROOT_TO_UI`) for launcher -> `ui-pd` notifications. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:257` | unsafe block | Single-threaded rootserver event loop state initialization. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:276` | unsafe block | Single-threaded rootserver event loop mutates `LAUNCHER.dev_mode`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:285` | unsafe block | Single-threaded rootserver event loop advances `LAUNCHER.dest_slot`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:316` | unsafe fn | Caller must be on the single-threaded rootserver event loop with valid mapped `IpcBuffer`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:318` | unsafe block | Single-threaded rootserver event loop accesses `LAUNCHER`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:344` | unsafe block | Rootserver updates read-only telemetry shared frame via high scratch mapping. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:357` | unsafe fn | Caller must be on the single-threaded rootserver event loop with valid mapped `IpcBuffer`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:359` | unsafe block | Single-threaded rootserver event loop accesses `LAUNCHER`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:362` | unsafe block | Propagates updated `base_tel` immediately to `TELEMETRY_VADDR`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:367` | unsafe fn | `frame_2m_cap` must be a valid `OBJ_X86_LARGE_PAGE` cap unmapped from root scratch. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:374` | unsafe block | Initializes root high VSpace PDPT/PD if not yet initialized. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:376` | unsafe block | Maps 2 MiB surface large page temporarily at dedicated root scratch 2 MiB slot. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:388` | unsafe block | Exclusive 2 MiB RW mapping covering `262144 * 8` bytes. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:396` | unsafe block | Volatile read within 2 MiB mapped frame checking zeroization. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:401` | unsafe block | Unmap temporary scratch mapping immediately after zeroization check. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:407` | unsafe fn | Caller must execute from rootserver's main loop with valid `ipc`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:414` | unsafe block | Single-threaded rootserver event loop accesses `LAUNCHER`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:424` | unsafe block | Notify `ui-pd` that app window slot is active. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:445` | unsafe block | Notify `ui-pd` of refused bundle signature/hash. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:504` | unsafe block | Notify `ui-pd` of refused launch due to low memory pressure. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:535` | unsafe block | Allocates 4 MiB or 8 MiB child untyped from rootserver RAM pool. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:547` | unsafe block | `ut_cap` is a clean untyped; first retype takes [0..2 MiB). |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:568` | unsafe block | Maps and clears `surf_cap` before sharing. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:570` | unsafe block | Queries physical address of newly retyped surface frame for capgraph disjointness verification. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:582` | unsafe block | `ut_cap` is 8 MiB aligned; retyping 2 x 2M large pages immediately after `surf_cap` preserves 2M alignment. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:601` | unsafe block | Zeroes both newly retyped private 2 MiB heap frames before mapping to child cell. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:603` | unsafe block | Zeroes second newly retyped private 2 MiB heap frame before mapping to child cell. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:611` | unsafe block | Copies `surf_cap` and maps strictly to trusted compositor `ui-pd`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:634` | unsafe block | Maps `ui_map_cap` into `ui-pd` PML4 at reserved compositor surface slot address. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:693` | unsafe block | Retype EP_COORD inside isolated child untyped for selftest probe coordination. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:738` | unsafe block | `st.bi_addr` holds non-null static BootInfo address for rootserver lifetime. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:775` | unsafe block | Spawns `.kapp` PD strictly inside isolated `ut_cap`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:784` | unsafe block | Retypes per-app font vault CNode & PT from `ut_cap` and maps RO+NX `KFNT` slab into child PML4. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:792` | unsafe block | Unmaps surface and revokes/recycles child untyped after font-mapping failure. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:807` | unsafe block | Shared RO font slab is mapped; safe to resume app cell TCB. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:814` | unsafe block | Clean up mapping/untyped on failed spawn. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:877` | unsafe block | Update live telemetry PD table & notify `ui-pd`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:895` | unsafe fn | Single-threaded rootserver loop calls with valid `ipc`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:897` | unsafe block | Single-threaded rootserver event loop accesses `LAUNCHER`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:903` | unsafe block | Suspend app TCB, unmap compositor view, scrub 2 MiB surface frame + full 4 MiB Untyped, verify 0 nonzero words. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:947` | unsafe block | Sync live telemetry and notify `ui-pd` of closure. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:965` | unsafe fn | Single-threaded rootserver event loop calls with valid `ipc`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:970` | unsafe block | Single-threaded rootserver event loop reads `LAUNCHER.slots`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:981` | unsafe block | Calls `close_kapp_by_badge` on each active badge. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:988` | unsafe fn | Single-threaded rootserver event loop. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:991` | unsafe block | Single-threaded rootserver event loop inspects `LAUNCHER`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:1001` | unsafe block | Revoke/wipe faulted cell only. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:1007` | unsafe fn | Single-threaded rootserver event loop. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:1009` | unsafe block | Single-threaded rootserver event loop accesses `LAUNCHER`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:1015` | unsafe block | Mint badged `ep_gw_ctl` cap ONLY into `slot.dom.cnode[SLOT_CELL_GW]`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:1034` | unsafe block | Immediately revoke & delete `SLOT_CELL_GW` in live child kernel CNode. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:1047` | unsafe fn | Single-threaded rootserver event loop. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:1049` | unsafe block | Single-threaded rootserver event loop accesses `LAUNCHER`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:1058` | unsafe block | Temporarily mint forbidden `ep_ui` edge into slot 9 to verify CNode auditor catches it! |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:1121` | unsafe block | Non-destructive kernel probe copying slot `cslot` from live `app.dom.cnode`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:1138` | unsafe block | Delete temporary probe copy immediately. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:1181` | unsafe block | Clean up injected positive-control test capability. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:1207` | unsafe fn | Called once during single-threaded rootserver initialization. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:1214` | unsafe fn | Single-threaded rootserver event loop. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:1220` | unsafe fn | Single-threaded rootserver event loop. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:1228` | unsafe fn | Single-threaded rootserver; temporarily maps `LAZY_SHM_BLK` at `ROOT_SURFACE_SCRATCH_VADDR`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:1345` | unsafe fn | Single-threaded rootserver event loop. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:1364` | unsafe block | Allocates an 8 MiB child untyped from rootserver's full RAM pool. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:1375` | unsafe fn | Single-threaded rootserver event loop. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:1389` | unsafe fn | Single-threaded rootserver; temporarily maps `LAZY_SHM_BLK` at `ROOT_SCRATCH_VADDR`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:1496` | unsafe fn | Single-threaded rootserver; caller guarantees `dst_ptr` is writable for `max_len` bytes. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:1609` | unsafe fn | Single-threaded rootserver; uses `LAZY_EP_BLOCK` & `LAZY_SHM_BLK`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:1655` | unsafe fn | Single-threaded rootserver; caller guarantees `dst_ptr` writable for `sectors * 512` bytes. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:1719` | unsafe fn | Single-threaded rootserver event loop. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:1737` | unsafe block | Rootserver holds CAP_IO_PORT_CONTROL; Bochs VBE DISPI index/data ports are 0x01CE..=0x01CF. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:1755` | unsafe block | `vbe_ioport_cap` covers Bochs VBE DISPI ports 0x01CE..=0x01CF. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:1782` | unsafe block | Valid Send cap to `ui-pd` EP_UI. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:1801` | unsafe block | Single-threaded rootserver event loop starts interactive VMM-6 guest. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:1834` | unsafe block | Single-threaded rootserver event loop stops and revokes interactive VMM-6 guest. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:1868` | unsafe block | Single-threaded rootserver executes ephemeral CPL3 Linux ELF and revokes its untyped. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:1898` | unsafe block | Launch signed embedded `.kapp` for `kind`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:1899` | unsafe block | Launch signed embedded `.kapp` for `kind`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:1901` | unsafe block | Launch disk-loaded `.kapp` (SHA-256 + Ed25519 verified inside launch_kapp_bundle), then zero buffer. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:1903` | unsafe block | Launch disk-loaded `.kapp` (SHA-256 + Ed25519 verified inside launch_kapp_bundle), then zero buffer. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:1915` | unsafe block | Suspend, scrub surface, revoke 4 MiB untyped, notify UI. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:1920` | unsafe block | Grant/revoke `SLOT_CELL_GW` in live child CNode. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:1929` | unsafe block | Walk all live active app CNodes. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/app_launcher.rs:1939` | unsafe block | Single-threaded rootserver event loop reads `LAUNCHER`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/apps.rs:15` | unsafe fn | Caller must provide valid root/child CNode, VSpace, untyped caps, and mapped IpcBuffer for `alloc_ep`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/apps.rs:42` | unsafe block | ep_coord holds rootserver Receive cap for app cell rendezvous; ipc is root IPC buffer. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/apps.rs:57` | unsafe fn | Caller must guarantee single-threaded PD state and valid mapped capability/IPC slots for `stop_and_cleanup`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/apps.rs:66` | unsafe block | Rendezvous wait for cell-pd's next call on ep_coord, reply CMD_DONE. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/apps.rs:69` | unsafe block | Deliver CMD_DONE to child domain, then suspend TCB and revoke m12 untyped. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/apps.rs:81` | unsafe fn | Single-threaded root/PD orchestrator invokes kernel capabilities and mapped shared frames for `run_milestone_m12`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/apps.rs:99` | unsafe block | Rootserver orchestration invoking initialized BootInfo, Untyped pool, and child PD capability helpers. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/apps.rs:143` | unsafe block | Rootserver orchestration invoking initialized BootInfo, Untyped pool, and child PD capability helpers. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/apps.rs:164` | unsafe block | Authorize terminal and browser cells through gateway default-deny firewall via supervisor gesture. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/apps.rs:193` | unsafe block | Rootserver orchestration invoking initialized BootInfo, Untyped pool, and child PD capability helpers. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/apps.rs:225` | unsafe block | Rootserver orchestration invoking initialized BootInfo, Untyped pool, and child PD capability helpers. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/apps.rs:253` | unsafe block | Rootserver orchestration invoking initialized BootInfo, Untyped pool, and child PD capability helpers. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/apps.rs:273` | unsafe block | Rootserver orchestration invoking initialized BootInfo, Untyped pool, and child PD capability helpers. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/apps.rs:296` | unsafe block | Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/apps.rs:300` | unsafe block | Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/bootinfo.rs:203` | unsafe fn | Caller must ensure that `self.extra_len` bytes following `self + 4096` are mapped and valid. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/bootinfo.rs:317` | unsafe block | `extra_len == 0` returns immediately without reading past `bi`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/bootinfo.rs:338` | unsafe block | Pointer dereference / volatile access bounded by kernel-mapped frame or valid aligned Rust allocation. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/bootinfo.rs:348` | unsafe block | `AlignedBootPage` places `extra` contiguously at `bi + 4096`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/cells.rs:31` | unsafe fn | Caller must provide valid root/child CNode, VSpace, untyped caps, and mapped IpcBuffer for `alloc_ep`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/cells.rs:66` | unsafe block | ep_coord holds rootserver Receive cap for cell_pd rendezvous; ipc is root IPC buffer. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/cells.rs:100` | unsafe block | Sends UI_CMD_BENCH_FRAME (badge=5) over badged ep_ui_ctrl and awaits EP_UI_READY ack. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/cells.rs:115` | unsafe fn | Single-threaded root/PD orchestrator invokes kernel capabilities and mapped shared frames for `run_milestone_m8`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/cells.rs:150` | unsafe block | Rootserver orchestration invoking initialized BootInfo, Untyped pool, and child PD capability helpers. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/cells.rs:170` | unsafe block | Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/cells.rs:185` | unsafe block | Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/cells.rs:240` | unsafe block | Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/cells.rs:302` | unsafe block | Rootserver orchestration invoking initialized BootInfo, Untyped pool, and child PD capability helpers. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/cells.rs:325` | unsafe block | Rootserver orchestration invoking initialized BootInfo, Untyped pool, and child PD capability helpers. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/cells.rs:349` | unsafe block | TCB / IRQ capability management on kernel-validated domain slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/cells.rs:354` | unsafe block | Rootserver orchestration invoking initialized BootInfo, Untyped pool, and child PD capability helpers. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/cells.rs:386` | unsafe block | Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/cells.rs:435` | unsafe block | seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/cells.rs:438` | unsafe block | seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/cells.rs:479` | unsafe block | seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/cells.rs:482` | unsafe block | seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/cells.rs:488` | unsafe block | seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/cells.rs:495` | unsafe block | seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/cells.rs:498` | unsafe block | seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/cells.rs:503` | unsafe block | seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/cells.rs:526` | unsafe block | seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/cells.rs:542` | unsafe block | Rootserver orchestration invoking initialized BootInfo, Untyped pool, and child PD capability helpers. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/cells.rs:562` | unsafe block | TCB / IRQ capability management on kernel-validated domain slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/cells.rs:564` | unsafe block | TCB / IRQ capability management on kernel-validated domain slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/cells.rs:567` | unsafe block | seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/cells.rs:589` | unsafe block | Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/cells.rs:591` | unsafe block | Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/cells.rs:595` | unsafe block | seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/cells.rs:598` | unsafe block | seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/cells.rs:626` | unsafe block | Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/cells.rs:761` | unsafe block | Rootserver orchestration invoking initialized BootInfo, Untyped pool, and child PD capability helpers. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/cells.rs:775` | unsafe block | Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/cells.rs:797` | unsafe block | Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/cells.rs:799` | unsafe block | Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/cells.rs:801` | unsafe block | Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/cells.rs:804` | unsafe block | Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/cells.rs:810` | unsafe block | Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/cells.rs:818` | unsafe block | Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/cells.rs:849` | unsafe block | Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/cells.rs:868` | unsafe block | Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/cells.rs:874` | unsafe block | Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/cells.rs:876` | unsafe block | Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/cells.rs:879` | unsafe block | Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/cells.rs:919` | unsafe fn | Single-threaded root/PD orchestrator invokes kernel capabilities and mapped shared frames for `complete_gesture_clipboard`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/console.rs:39` | unsafe block | Single-threaded PD static state synchronized by sequential domain event loop. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/console.rs:49` | unsafe block | Single-threaded PD static state synchronized by sequential domain event loop. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/console.rs:65` | unsafe block | seL4 x86_64 syscall ABI via syscall instruction preserving rsp in r12. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/driverbox.rs:79` | unsafe fn | Caller must provide valid root/child CNode, VSpace, untyped caps, and mapped IpcBuffer for `spawn_managed_domain`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/driverbox.rs:209` | unsafe fn | Single-threaded root/PD orchestrator invokes kernel capabilities and mapped shared frames for `run_milestone_m9`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/elf_spawn.rs:106` | unsafe fn | Single-threaded rootserver ELF loader owns `RO_PAGE_CACHE`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/elf_spawn.rs:118` | unsafe fn | Single-threaded rootserver ELF loader owns `RO_PAGE_CACHE`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/elf_spawn.rs:270` | unsafe block | Single-threaded rootserver init updates global audit state before audit_root_cnode. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/elf_spawn.rs:280` | unsafe block | Single-threaded rootserver init records deleted temporary IOPort slot for audit. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/elf_spawn.rs:291` | unsafe block | Single-threaded rootserver init records temporary shared frame template slot. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/elf_spawn.rs:302` | unsafe block | Single-threaded rootserver init records moved device frame slot for audit. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/elf_spawn.rs:313` | unsafe fn | Caller must guarantee single-threaded PD state and valid mapped capability/IPC slots for `drop_root_shared_templates`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/elf_spawn.rs:327` | unsafe fn | Caller must guarantee single-threaded PD state and valid mapped capability/IPC slots for `audit_root_cnode`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/elf_spawn.rs:453` | unsafe fn | Caller must provide valid root/child CNode, VSpace, untyped caps, and mapped IpcBuffer for `reclaim_and_remap_cnode_frames`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/elf_spawn.rs:529` | unsafe fn | Caller must provide valid root/child CNode, VSpace, untyped caps, and mapped IpcBuffer for `ensure_root_high_vspace`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/elf_spawn.rs:562` | unsafe fn | Caller must provide valid root/child CNode, VSpace, untyped caps, and mapped IpcBuffer for `unmap_and_scrub_4k_frames`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/elf_spawn.rs:601` | unsafe fn | Caller must provide valid root/child CNode, VSpace, untyped caps, and mapped IpcBuffer for `retype_ram_object`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/elf_spawn.rs:623` | unsafe fn | Caller must provide valid root/child CNode, VSpace, untyped caps, and mapped IpcBuffer for `retype_ram_4k_page`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/elf_spawn.rs:639` | unsafe fn | Caller must provide valid root/child CNode, VSpace, untyped caps, and mapped IpcBuffer for `alloc_and_map_disp_1m`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/elf_spawn.rs:687` | unsafe fn | Caller must provide valid root/child CNode, VSpace, untyped caps, and mapped IpcBuffer for `map_root_heap_2m`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/elf_spawn.rs:711` | unsafe fn | Caller must provide valid root/child CNode, VSpace, untyped caps, and mapped IpcBuffer for `copy_via_scratch`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/elf_spawn.rs:750` | unsafe fn | Caller must provide valid root/child CNode, VSpace, untyped caps, and mapped IpcBuffer for `ensure_child_pt`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/elf_spawn.rs:771` | unsafe fn | Caller must provide valid root/child CNode, VSpace, untyped caps, and mapped IpcBuffer for `alloc_zeroed_persistent_frame`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/elf_spawn.rs:785` | unsafe fn | Caller must provide valid root/child CNode, VSpace, untyped caps, and mapped IpcBuffer for `write_telemetry_frame`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/elf_spawn.rs:799` | unsafe fn | Caller must provide valid root/child CNode, VSpace, untyped caps, and mapped IpcBuffer for `query_storage_info_via_shm`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/elf_spawn.rs:837` | unsafe fn | Caller must provide valid root/child CNode, VSpace, untyped caps, and mapped IpcBuffer for `alloc_zeroed_shared_frame`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/elf_spawn.rs:851` | unsafe fn | Caller must provide valid root/child CNode, VSpace, untyped caps, and mapped IpcBuffer for `map_device_untyped_subtree`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/elf_spawn.rs:1043` | unsafe fn | Caller must provide valid root/child CNode, VSpace, untyped caps, and mapped IpcBuffer for `alloc_device_4k_frames`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/elf_spawn.rs:1137` | unsafe fn | Caller must provide valid root/child CNode, VSpace, untyped caps, and mapped IpcBuffer for `map_device_range_into_vspace`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/elf_spawn.rs:1217` | unsafe fn | Caller must provide valid root/child CNode, VSpace, untyped caps, and mapped IpcBuffer for `alloc_and_map_2m_ram_page`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/elf_spawn.rs:1291` | unsafe fn | Caller must provide valid root/child CNode, VSpace, untyped caps, and mapped IpcBuffer for `spawn_elf_domain`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/elf_spawn.rs:2088` | unsafe fn | Caller must provide valid root/child CNode, VSpace, untyped caps, and mapped IpcBuffer for `probe_acpi_tables`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/fonts_slab.rs:97` | unsafe fn | Single-threaded rootserver initialization with valid untyped & IPC buffer. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/fonts_slab.rs:102` | unsafe block | Single-threaded rootserver initialization with valid untyped & IPC buffer. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/fonts_slab.rs:107` | unsafe block | Single-threaded rootserver init ensures root high VSpace scratch PD/PDPT exists. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/fonts_slab.rs:122` | unsafe block | Allocates one 2 MiB frame, maps temporarily at `ROOT_FONT_2M_SCRATCH`, copies font bytes, and unmaps. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/fonts_slab.rs:140` | unsafe block | Allocates root-owned 256-slot CNode to vault the 180 tail 4 KiB font frame capabilities. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/fonts_slab.rs:146` | unsafe block | Allocates and maps one scratch PageTable at `ROOT_FONT_4K_SCRATCH` for populating tail 4K font frames. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/fonts_slab.rs:158` | unsafe block | Allocates 4K font tail frame, populates chunk via temporary scratch mapping, unmaps, and vaults. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/fonts_slab.rs:199` | unsafe fn | `init_shared_fonts` must have succeeded; `dst_vault_cnode` must be a valid empty 8-bit CNode. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/fonts_slab.rs:207` | unsafe block | Single-threaded rootserver event loop reads initialized `FONT_SLAB` metadata. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/fonts_slab.rs:214` | unsafe block | Copies read-only cap for `cap_2m`, maps NX+RO into `pml4`, and vaults copy in root-owned CNode. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/fonts_slab.rs:246` | unsafe block | Maps tail PT and read-only copies of all 180 4K font frames into `pml4`, vaulting caps in root CNode. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/fonts_slab.rs:283` | unsafe fn | Called once immediately after spawning `ui-pd`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/fonts_slab.rs:290` | unsafe block | Ensures single physical shared font slab is initialized before mapping into `ui-pd`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/fonts_slab.rs:298` | unsafe block | Allocates permanent vault CNode and PT for `ui-pd` and maps RO+NX font slab. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/hostile_apps_test.rs:36` | unsafe block | Unprivileged x86_64 RDTSC instruction for frame-time distribution measurement. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/hostile_apps_test.rs:41` | unsafe block | `ep_coord` is valid root-owned Endpoint to `hostile_app`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/hostile_apps_test.rs:62` | unsafe block | `ep_ui_ready` receives kernel fault IPCs from child app domains. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/hostile_apps_test.rs:74` | unsafe block | Single-threaded selftest reads signed Terminal .kapp from KAPPPAK1 on disk. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/hostile_apps_test.rs:113` | unsafe fn | Must run single-threaded from rootserver selftest phase after `init_launcher`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/hostile_apps_test.rs:131` | unsafe block | Single-threaded selftest reads signed Terminal .kapp lazily from disk. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/hostile_apps_test.rs:141` | unsafe block | Valid rootserver launcher call. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/hostile_apps_test.rs:146` | unsafe block | Single-threaded selftest reads signed Calculator .kapp lazily from disk. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/hostile_apps_test.rs:156` | unsafe block | Valid rootserver launcher call. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/hostile_apps_test.rs:161` | unsafe block | Walks live child kernel CNodes via `sel4_cnode_copy`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/hostile_apps_test.rs:163` | unsafe block | Temporarily injects forbidden cross-app edge into slot 9 to verify detector fails cleanly. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/hostile_apps_test.rs:174` | unsafe block | Mint rootserver benchmark control badge (badge=5) onto `p2h.ep_ui`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/hostile_apps_test.rs:190` | unsafe block | Launch signed selftest hostile probe cell in isolated 4 MiB untyped. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/hostile_apps_test.rs:203` | unsafe block | Temporarily mint `EP_GW` to verify live dynamic grant + revocation. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/hostile_apps_test.rs:206` | unsafe block | Immediately revoke via `seL4_CNode_Revoke + Delete`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/hostile_apps_test.rs:222` | unsafe block | Fire asynchronous Send to `ep_coord`; child triggers `#PF` trapped cleanly on `p2h.ep_ui_ready`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/hostile_apps_test.rs:228` | unsafe block | Revoke faulted cell & verify 2 MiB surface zeroed. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/hostile_apps_test.rs:231` | unsafe block | Respawn clean hostile probe cell. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/hostile_apps_test.rs:239` | unsafe block | Fire asynchronous Send; child reads unmapped `UI_APP_SURF_BASE` -> `#PF`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/hostile_apps_test.rs:245` | unsafe block | Revoke faulted cell & verify 2 MiB surface zeroed. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/hostile_apps_test.rs:248` | unsafe block | Respawn clean hostile probe cell. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/hostile_apps_test.rs:256` | unsafe block | Fire asynchronous Send; child reads unmapped `INPUT_RING_VADDR` -> `#PF`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/hostile_apps_test.rs:262` | unsafe block | Revoke faulted cell & verify 2 MiB surface zeroed. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/hostile_apps_test.rs:266` | unsafe block | Respawn clean hostile probe cell. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/hostile_apps_test.rs:274` | unsafe block | Fire asynchronous Send; child writes past 4 MiB untyped quota -> `#PF`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/hostile_apps_test.rs:280` | unsafe block | Revoke faulted cell & verify 2 MiB surface zeroed. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/hostile_apps_test.rs:283` | unsafe block | Respawn clean hostile probe cell for S1 receive-right denial probe. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/hostile_apps_test.rs:292` | unsafe block | Fire asynchronous Send; child invokes `seL4_Recv(SLOT_APP_REFMON)` -> CapFault if allowRead==0. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/hostile_apps_test.rs:298` | unsafe block | Revoke faulted probe cell & respawn clean instance for Vector 9. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/hostile_apps_test.rs:301` | unsafe block | Respawn clean hostile probe cell for infinite-spin UI latency check. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/hostile_apps_test.rs:313` | unsafe block | Request `ui-pd` (prio 235) composite + blit one live frame under 100% hostile app spin! |
| `kash-os-v0.3/kash-os/pd/rootserver/src/hostile_apps_test.rs:328` | unsafe block | Suspend & zeroize all remaining test app cells. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/hostile_apps_test.rs:330` | unsafe block | Suspend & zeroize test terminal app cell. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/hostile_apps_test.rs:332` | unsafe block | Suspend & zeroize test calculator app cell. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/hwprobe.rs:119` | unsafe block | Unprivileged CPUID instruction saving/restoring rbx. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/hwprobe.rs:213` | unsafe block | Unprivileged x86_64 RDTSC timestamp counter read. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/hwprobe.rs:230` | unsafe block | RDRAND instruction guarded by live CPUID leaf 1 feature check. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/hwprobe.rs:261` | unsafe block | Unprivileged x86_64 RDTSC timestamp counter read. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/lnx_runtime.rs:149` | unsafe fn | Single-threaded rootserver; allocates kernel object from temporary `vm.ut_cap`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/lnx_runtime.rs:154` | unsafe fn | Single-threaded rootserver; ensures a 4K page table exists for `va`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/lnx_runtime.rs:178` | unsafe fn | Single-threaded rootserver; allocates and maps a zeroed 4K guest frame. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/lnx_runtime.rs:216` | unsafe fn | Single-threaded rootserver; temporarily maps guest page to `ROOT_SCRATCH_VADDR` for copy. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/lnx_runtime.rs:244` | unsafe fn | Single-threaded rootserver; temporarily maps guest page to `ROOT_SCRATCH_VADDR` for read. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/lnx_runtime.rs:278` | unsafe fn | Single-threaded rootserver reading NUL-terminated string from guest memory. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/lnx_runtime.rs:289` | unsafe fn | Single-threaded rootserver writing a 64-bit word into guest memory. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/lnx_runtime.rs:294` | unsafe fn | Single-threaded rootserver writing Linux x86_64 `struct stat` (144 B). |
| `kash-os-v0.3/kash-os/pd/rootserver/src/lnx_runtime.rs:308` | unsafe fn | Single-threaded rootserver mapping ELF64 `PT_LOAD` segments into guest VSpace. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/lnx_runtime.rs:365` | unsafe block | Valid mutable slice element zeroization before deallocation. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/lnx_runtime.rs:373` | unsafe fn | Single-threaded rootserver event loop; carves and revokes one temporary 8 MiB untyped. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/m4_ipc.rs:32` | unsafe fn | Caller must provide valid root/child CNode, VSpace, untyped caps, and mapped IpcBuffer for `alloc_ep`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/m4_ipc.rs:40` | unsafe fn | Caller must guarantee single-threaded PD state and valid mapped capability/IPC slots for `step_cell`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/m4_ipc.rs:72` | unsafe block | Single-threaded rootserver init writes `KASHFS_TCB` once before event loop. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/m4_ipc.rs:79` | unsafe block | Single-threaded rootserver init writes `REFMON_TCB` once before event loop. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/m4_ipc.rs:82` | unsafe fn | Single-threaded rootserver init writes `REFMON_TCB` once before event loop. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/m4_ipc.rs:217` | unsafe block | Single-threaded rootserver init records `kashfs-pd` TCB handle. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/m4_ipc.rs:242` | unsafe block | Single-threaded rootserver init records `refmon-pd` TCB handle. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/m4_ipc.rs:436` | unsafe block | Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/m4_ipc.rs:440` | unsafe block | Rootserver orchestration invoking initialized BootInfo, Untyped pool, and child PD capability helpers. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs:174` | unsafe fn | Caller must provide valid root/child CNode, VSpace, untyped caps, and mapped IpcBuffer for `spawn_child_domain`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs:298` | unsafe fn | Caller must provide valid root/child CNode, VSpace, untyped caps, and mapped IpcBuffer for `write_telemetry_snapshot`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs:424` | unsafe block | bi_addr is passed by seL4 in RDI and points to a mapped 4 KiB frame |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs:425` | unsafe block | bi_addr is passed by seL4 in RDI and points to a mapped 4 KiB frame |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs:443` | unsafe block | VSpace / IOPort / IOSpace capability syscall within authorized driver or rootserver slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs:518` | unsafe block | Rootserver orchestration invoking initialized BootInfo, Untyped pool, and child PD capability helpers. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs:543` | unsafe block | Rootserver orchestration invoking initialized BootInfo, Untyped pool, and child PD capability helpers. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs:636` | unsafe block | Pointer dereference / volatile access bounded by kernel-mapped frame or valid aligned Rust allocation. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs:747` | unsafe block | Rootserver orchestration invoking initialized BootInfo, Untyped pool, and child PD capability helpers. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs:757` | unsafe block | Rootserver orchestration invoking initialized BootInfo, Untyped pool, and child PD capability helpers. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs:762` | unsafe block | Pointer dereference / volatile access bounded by kernel-mapped frame or valid aligned Rust allocation. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs:768` | unsafe block | Rootserver initialized heap/high VSpace and tests hardware VT-x/EPT 64-bit guest execution. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs:782` | unsafe block | Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs:795` | unsafe block | Rootserver orchestration invoking initialized BootInfo, Untyped pool, and child PD capability helpers. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs:814` | unsafe block | Rootserver orchestration invoking initialized BootInfo, Untyped pool, and child PD capability helpers. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs:833` | unsafe block | TCB / IRQ capability management on kernel-validated domain slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs:837` | unsafe block | TCB / IRQ capability management on kernel-validated domain slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs:845` | unsafe block | TCB / IRQ capability management on kernel-validated domain slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs:849` | unsafe block | seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs:864` | unsafe block | Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs:869` | unsafe block | Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs:876` | unsafe block | VSpace / IOPort / IOSpace capability syscall within authorized driver or rootserver slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs:879` | unsafe block | VSpace / IOPort / IOSpace capability syscall within authorized driver or rootserver slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs:883` | unsafe block | Pointer dereference / volatile access bounded by kernel-mapped frame or valid aligned Rust allocation. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs:889` | unsafe block | VSpace / IOPort / IOSpace capability syscall within authorized driver or rootserver slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs:895` | unsafe block | VSpace / IOPort / IOSpace capability syscall within authorized driver or rootserver slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs:905` | unsafe block | seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs:913` | unsafe block | Rootserver orchestration invoking initialized BootInfo, Untyped pool, and child PD capability helpers. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs:931` | unsafe block | TCB / IRQ capability management on kernel-validated domain slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs:935` | unsafe block | TCB / IRQ capability management on kernel-validated domain slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs:942` | unsafe block | TCB / IRQ capability management on kernel-validated domain slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs:951` | unsafe block | Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs:966` | unsafe block | VSpace / IOPort / IOSpace capability syscall within authorized driver or rootserver slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs:970` | unsafe block | Pointer dereference / volatile access bounded by kernel-mapped frame or valid aligned Rust allocation. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs:977` | unsafe block | VSpace / IOPort / IOSpace capability syscall within authorized driver or rootserver slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs:983` | unsafe block | VSpace / IOPort / IOSpace capability syscall within authorized driver or rootserver slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs:992` | unsafe block | Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs:997` | unsafe block | Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs:1001` | unsafe block | Rootserver orchestration invoking initialized BootInfo, Untyped pool, and child PD capability helpers. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs:1009` | unsafe block | Run Q5b CPL3 Linux personality probe cleanly right after M1 slot cleanup. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs:1015` | unsafe block | Run Q6 unmodified Linux ELF gate cleanly right after Q5b probe cleanup. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs:1023` | unsafe block | Rootserver orchestration invoking initialized BootInfo, Untyped pool, and child PD capability helpers. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs:1027` | unsafe block | Rootserver orchestration invoking initialized BootInfo, Untyped pool, and child PD capability helpers. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs:1036` | unsafe block | Rootserver orchestration invoking initialized BootInfo, Untyped pool, and child PD capability helpers. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs:1079` | unsafe block | Rootserver orchestration invoking initialized BootInfo, Untyped pool, and child PD capability helpers. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs:1093` | unsafe block | Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs:1098` | unsafe block | Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs:1102` | unsafe block | Rootserver orchestration invoking initialized BootInfo, Untyped pool, and child PD capability helpers. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs:1114` | unsafe block | Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs:1119` | unsafe block | Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs:1123` | unsafe block | Rootserver orchestration invoking initialized BootInfo, Untyped pool, and child PD capability helpers. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs:1132` | unsafe block | Rootserver orchestration invoking initialized BootInfo, Untyped pool, and child PD capability helpers. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs:1152` | unsafe block | Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs:1156` | unsafe block | Rootserver orchestration invoking initialized BootInfo, Untyped pool, and child PD capability helpers. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs:1165` | unsafe block | Rootserver orchestration invoking initialized BootInfo, Untyped pool, and child PD capability helpers. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs:1176` | unsafe block | Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs:1180` | unsafe block | Rootserver orchestration invoking initialized BootInfo, Untyped pool, and child PD capability helpers. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs:1189` | unsafe block | Rootserver orchestration invoking initialized BootInfo, Untyped pool, and child PD capability helpers. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs:1202` | unsafe block | Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs:1206` | unsafe block | Rootserver orchestration invoking initialized BootInfo, Untyped pool, and child PD capability helpers. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs:1214` | unsafe block | Rootserver orchestration invoking initialized BootInfo, Untyped pool, and child PD capability helpers. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs:1226` | unsafe block | Rootserver orchestration invoking initialized BootInfo, Untyped pool, and child PD capability helpers. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs:1238` | unsafe block | Rootserver orchestration invoking initialized BootInfo, Untyped pool, and child PD capability helpers. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs:1254` | unsafe block | Initialize `.kapp` isolated application launcher with valid BootInfo & P2 handles. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs:1272` | unsafe block | Run hostile-app containment, live CNode capgraph & 120-frame UI latency suite cleanly. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs:1279` | unsafe block | Single-threaded rootserver after `storage-pd` lazy disk loader is initialized. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs:1294` | unsafe block | seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs:1303` | unsafe block | Dedicated interactive VMM thread requests secondary disk read via reply-gated IPC. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs:1306` | unsafe block | Contain faulted sandboxed `.kapp` PD cleanly (`ui-pd` keeps running!). |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs:1307` | unsafe block | Contain faulted sandboxed `.kapp` PD cleanly (`ui-pd` keeps running!). |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs:1309` | unsafe block | Contain faulted sandboxed `.kapp` PD cleanly (`ui-pd` keeps running!). |
| `kash-os-v0.3/kash-os/pd/rootserver/src/main.rs:1314` | unsafe block | Rootserver orchestration invoking initialized BootInfo, Untyped pool, and child PD capability helpers. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/meminfo.rs:164` | unsafe block | Single-threaded rootserver BootInfo/Untyped POOL state initialized prior to multi-domain spawn. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/meminfo.rs:233` | unsafe fn | Caller must uphold hardware, capability, and pointer preconditions required by `try_alloc_at`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/meminfo.rs:290` | unsafe fn | Caller must provide valid root/child CNode, VSpace, untyped caps, and mapped IpcBuffer for `alloc_retype`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/meminfo.rs:353` | unsafe fn | Caller must provide valid root/child CNode, VSpace, untyped caps, and mapped IpcBuffer for `alloc_4k`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/meminfo.rs:362` | unsafe fn | Caller must provide valid root/child CNode, VSpace, untyped caps, and mapped IpcBuffer for `alloc_2m`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/meminfo.rs:379` | unsafe fn | Caller must provide valid root/child CNode, VSpace, untyped caps, and mapped IpcBuffer for `alloc_endpoint`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/meminfo.rs:395` | unsafe fn | Caller must provide valid root/child CNode, VSpace, untyped caps, and mapped IpcBuffer for `alloc_tcb_obj`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/meminfo.rs:411` | unsafe fn | Caller must provide valid root/child CNode, VSpace, untyped caps, and mapped IpcBuffer for `alloc_cnode_obj`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/meminfo.rs:428` | unsafe fn | Caller must provide valid root/child CNode, VSpace, untyped caps, and mapped IpcBuffer for `alloc_paging_struct`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/meminfo.rs:445` | unsafe fn | Caller must provide valid root/child CNode, VSpace, untyped caps, and mapped IpcBuffer for `alloc_untyped`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/meminfo.rs:462` | unsafe fn | Caller must uphold hardware, capability, and pointer preconditions required by `revoke_untyped`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/meminfo.rs:479` | unsafe fn | Caller must uphold hardware, capability, and pointer preconditions required by `revoke_scratch_ut`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/meminfo.rs:488` | unsafe block | Single-threaded rootserver BootInfo/Untyped POOL state initialized prior to multi-domain spawn. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/meminfo.rs:493` | unsafe block | Single-threaded rootserver BootInfo/Untyped POOL state initialized prior to multi-domain spawn. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/meminfo.rs:498` | unsafe block | Single-threaded rootserver BootInfo/Untyped POOL state initialized prior to multi-domain spawn. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/meminfo.rs:503` | unsafe block | Single-threaded rootserver BootInfo/Untyped POOL state initialized prior to multi-domain spawn. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/meminfo.rs:508` | unsafe block | Single-threaded rootserver BootInfo/Untyped POOL state initialized prior to multi-domain spawn. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/meminfo.rs:513` | unsafe block | Single-threaded rootserver BootInfo/Untyped POOL state initialized prior to multi-domain spawn. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/meminfo.rs:533` | unsafe block | Single-threaded rootserver BootInfo/Untyped POOL state initialized prior to multi-domain spawn. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/meminfo.rs:549` | unsafe block | Single-threaded rootserver BootInfo/Untyped POOL state initialized prior to multi-domain spawn. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/meminfo.rs:663` | unsafe block | Test-only zero-initialized BootInfo fixture containing no live kernel pointers. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/meminfo.rs:685` | unsafe block | Single-threaded rootserver BootInfo/Untyped POOL state initialized prior to multi-domain spawn. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/meminfo.rs:691` | unsafe block | Single-threaded rootserver BootInfo/Untyped POOL state initialized prior to multi-domain spawn. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/meminfo.rs:699` | unsafe block | Single-threaded rootserver BootInfo/Untyped POOL state initialized prior to multi-domain spawn. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/meminfo.rs:723` | unsafe block | Single-threaded rootserver BootInfo/Untyped POOL state initialized prior to multi-domain spawn. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/meminfo.rs:749` | unsafe block | Test-only zero-initialized BootInfo fixture containing no live kernel pointers. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/opsec.rs:27` | unsafe fn | Single-threaded root/PD orchestrator invokes kernel capabilities and mapped shared frames for `run_milestone_m11`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/p10_iommu.rs:16` | unsafe fn | Single-threaded root/PD orchestrator invokes kernel capabilities and mapped shared frames for `run_phase_p10`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/p4_desktop.rs:19` | unsafe fn | Caller must provide valid root/child CNode, VSpace, untyped caps, and mapped IpcBuffer for `alloc_ep`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/p4_desktop.rs:44` | unsafe fn | Caller must uphold hardware, capability, and pointer preconditions required by `submit_app_dlist`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/p4_desktop.rs:46` | unsafe block | Rendezvous wait for app cell readiness on its private coordinator endpoint. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/p4_desktop.rs:49` | unsafe block | Send CMD_APP_SEND_DLIST to app cell and await completion ack. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/p4_desktop.rs:59` | unsafe block | Receive verdict from app cell after `EP_UI` display-list submission. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/p4_desktop.rs:65` | unsafe fn | Single-threaded root/PD orchestrator invokes kernel capabilities and mapped shared frames for `run_milestone_p4`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/p4_desktop.rs:83` | unsafe block | Rootserver orchestration invoking initialized BootInfo, Untyped pool, and child PD capability helpers. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/p4_desktop.rs:111` | unsafe block | Rootserver orchestration invoking initialized BootInfo, Untyped pool, and child PD capability helpers. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/p4_desktop.rs:142` | unsafe block | Low-level capability, MMIO, or raw pointer operation with caller-verified bounds. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/p4_desktop.rs:144` | unsafe block | Low-level capability, MMIO, or raw pointer operation with caller-verified bounds. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/p4_desktop.rs:146` | unsafe block | Low-level capability, MMIO, or raw pointer operation with caller-verified bounds. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/p5_net.rs:18` | unsafe fn | Caller must provide valid root/child CNode, VSpace, untyped caps, and mapped IpcBuffer for `alloc_ep`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/p5_net.rs:37` | unsafe block | ep_coord holds rootserver Receive cap for network cell rendezvous; ipc is root IPC buffer. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/p5_net.rs:63` | unsafe fn | Single-threaded root/PD orchestrator invokes kernel capabilities and mapped shared frames for `run_p5_network`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/p5_net.rs:77` | unsafe block | Mints supervisor-badged endpoint to gateway-pd. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/p5_net.rs:97` | unsafe block | Calls gateway-pd with supervisor badge BADGE_SUP_TO_GW. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/p5_net.rs:110` | unsafe block | Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/p5_net.rs:119` | unsafe block | Allocate coordinator + cell fault endpoints. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/p5_net.rs:160` | unsafe block | Rootserver orchestration invoking initialized BootInfo, Untyped pool, and child PD capability helpers. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/p5_net.rs:183` | unsafe block | Rootserver orchestration invoking initialized BootInfo, Untyped pool, and child PD capability helpers. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/p5_net.rs:223` | unsafe block | seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/p5_net.rs:265` | unsafe block | seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/p5_net.rs:283` | unsafe block | Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/p5_net.rs:293` | unsafe block | Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/p5_net.rs:295` | unsafe block | seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/p5_net.rs:316` | unsafe block | Unprivileged x86_64 RDTSC timestamp counter read. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/p5_net.rs:318` | unsafe block | Unprivileged x86_64 RDTSC timestamp counter read. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/p5_net.rs:326` | unsafe block | Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/p5_net.rs:342` | unsafe block | seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/p5_net.rs:362` | unsafe block | Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/p5_net.rs:367` | unsafe block | Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/p5_net.rs:381` | unsafe block | seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/p5_net.rs:395` | unsafe block | Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/p5_net.rs:397` | unsafe block | Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/p5_net.rs:400` | unsafe block | Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/p9_hardware.rs:30` | unsafe fn | Caller must ensure exclusive controller ownership and valid mapped MMIO/DMA/IOPort caps for `pci_read32`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/p9_hardware.rs:36` | unsafe fn | Caller must ensure exclusive controller ownership and valid mapped MMIO/DMA/IOPort caps for `pci_write32`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/p9_hardware.rs:49` | unsafe fn | Caller must ensure exclusive controller ownership and valid mapped MMIO/DMA/IOPort caps for `pci_size_bar`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/p9_hardware.rs:189` | unsafe block | Rootserver orchestration invoking initialized BootInfo, Untyped pool, and child PD capability helpers. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/p9_hardware.rs:196` | unsafe fn | Single-threaded root/PD orchestrator invokes kernel capabilities and mapped shared frames for `enumerate_pci`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/p9_hardware.rs:336` | unsafe fn | Single-threaded root/PD orchestrator invokes kernel capabilities and mapped shared frames for `run_phase_p9`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/p9_hardware.rs:511` | unsafe block | Unprivileged x86_64 RDTSC timestamp counter read. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/protections.rs:58` | unsafe fn | Single-threaded root/PD orchestrator invokes kernel capabilities and mapped shared frames for `run_single_fault_probe`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/protections.rs:150` | unsafe fn | Single-threaded root/PD orchestrator invokes kernel capabilities and mapped shared frames for `run_milestone_m10`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/q5b_probe.rs:55` | unsafe fn | Single-threaded rootserver init with valid `untyped_cap`, `dest_slot`, and `ipc`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/q6_linux_runner.rs:155` | unsafe fn | Single-threaded rootserver init with valid initialized VM state and IPC buffer. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/q6_linux_runner.rs:184` | unsafe fn | Single-threaded rootserver init with valid initialized VM state and IPC buffer. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/q6_linux_runner.rs:195` | unsafe fn | Single-threaded rootserver init; maps/allocates a zeroed 4K guest page at `page_va`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/q6_linux_runner.rs:240` | unsafe fn | Single-threaded rootserver init; temporarily swaps frame mapping into root scratch. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/q6_linux_runner.rs:269` | unsafe fn | Single-threaded rootserver init; temporarily swaps frame mapping into root scratch. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/q6_linux_runner.rs:298` | unsafe fn | Single-threaded rootserver init reading a NUL-terminated guest C string. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/q6_linux_runner.rs:310` | unsafe fn | Single-threaded rootserver init writing a 64-bit word into guest memory. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/q6_linux_runner.rs:315` | unsafe fn | Single-threaded rootserver init; loads all PT_LOAD segments of an ELF64 at `load_bias`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/q6_linux_runner.rs:383` | unsafe fn | Single-threaded rootserver init; writes minimal Linux x86_64 struct stat (144 B). |
| `kash-os-v0.3/kash-os/pd/rootserver/src/q6_linux_runner.rs:396` | unsafe fn | Single-threaded rootserver init; runs one unmodified Linux ELF binary at CPL3. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/q6_linux_runner.rs:945` | unsafe fn | Single-threaded rootserver init with clean `dest_slot` and valid `ipc`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/refmon.rs:298` | unsafe block | Single-threaded PD static state synchronized by sequential domain event loop. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/refmon.rs:307` | unsafe block | Single-threaded PD static state synchronized by sequential domain event loop. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/refmon.rs:338` | unsafe block | Single-threaded PD static state synchronized by sequential domain event loop. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/refmon.rs:345` | unsafe fn | Caller must uphold hardware, capability, and pointer preconditions required by `scrub_memory_region`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/refmon.rs:362` | unsafe fn | Caller must uphold hardware, capability, and pointer preconditions required by `bounce_buffer_transfer`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/refmon.rs:490` | unsafe block | Low-level capability, MMIO, or raw pointer operation with caller-verified bounds. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/refmon.rs:495` | unsafe block | Low-level capability, MMIO, or raw pointer operation with caller-verified bounds. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:80` | unsafe fn | Performs ACPI/QEMU poweroff or PCI 0xCF9 hard reset using short-lived IOPort grant. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:152` | unsafe fn | Caller ensures `g.ep_ui_to_client` is valid Send cap to `ui-pd` and `ui-pd` loop is running. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:167` | unsafe fn | Single-threaded rootserver event loop owns `HW_GATE`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:411` | unsafe fn | Caller must provide valid root/child CNode, VSpace, untyped caps, and mapped IpcBuffer for `alloc_ep`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:429` | unsafe fn | Caller must guarantee single-threaded PD state and valid mapped capability/IPC slots for `push_fw_cfg_wg_peer`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:433` | unsafe block | Temporary QEMU fw_cfg IOPort 0x510..=0x511 cap, deleted immediately below. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:451` | unsafe block | VSpace / IOPort / IOSpace capability syscall within authorized driver or rootserver slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:458` | unsafe block | VSpace / IOPort / IOSpace capability syscall within authorized driver or rootserver slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:483` | unsafe block | VSpace / IOPort / IOSpace capability syscall within authorized driver or rootserver slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:497` | unsafe block | Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:523` | unsafe block | seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:540` | unsafe fn | Caller must guarantee single-threaded PD state and valid mapped capability/IPC slots for `discover_pci_bar_and_drop_ioport`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:548` | unsafe block | CAP_IO_PORT_CONTROL issues exact PCI config range 0xCF8..=0xCFF; deleted right below. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:566` | unsafe block | Rootserver orchestration invoking initialized BootInfo, Untyped pool, and child PD capability helpers. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:574` | unsafe block | Valid tmp_io IOPort cap 0xCF8..=0xCFF. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:584` | unsafe block | Valid tmp_io IOPort cap 0xCF8..=0xCFF. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:592` | unsafe block | Valid tmp_io IOPort cap 0xCF8..=0xCFF. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:604` | unsafe block | Valid tmp_io IOPort cap 0xCF8..=0xCFF. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:618` | unsafe block | Immediately delete temporary PCI config IOPort cap from rootserver CNode. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:642` | unsafe fn | Caller must provide valid root/child CNode, VSpace, untyped caps, and mapped IpcBuffer for `alloc_p2_handles`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:648` | unsafe block | Rootserver owns initial untyped RAM & monotonically advances `dest_slot`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:696` | unsafe fn | Single-threaded root/PD orchestrator invokes kernel capabilities and mapped shared frames for `run_p1_drivers_and_ui`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:740` | unsafe block | Single-threaded rootserver init allocating driver fault/control endpoints & net frame. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:754` | unsafe block | Discovers BAR0 & deletes temporary root PCI IOPort slot immediately. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:760` | unsafe block | Single-threaded PD static state synchronized by sequential domain event loop. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:777` | unsafe block | Spawns isolated 1-shot nvme-probe PD owning only NVMe BAR0 MMIO (0x4000) + 5 DMA frames. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:804` | unsafe block | Yielding to let nvme-probe execute against NVMe BAR0 MMIO. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:807` | unsafe block | Stop 1-shot probe after completion. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:838` | unsafe block | Rootserver owns child CNode/PML4/TCB allocation. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:897` | unsafe block | Spawns unprivileged installer-pd (0 ATA ports, using EP_BLOCK IPC). |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:922` | unsafe block | Invokes installer-pd synchronously to run M5 partition check/setup over EP_BLOCK. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:928` | unsafe block | Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:930` | unsafe block | Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:933` | unsafe block | Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:937` | unsafe block | Rootserver orchestration invoking initialized BootInfo, Untyped pool, and child PD capability helpers. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:962` | unsafe block | Spawns ui-pd & input-pd wired to kashfs-pd for connected P2 unlock. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:990` | unsafe block | Single-threaded PD static state synchronized by sequential domain event loop. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:1033` | unsafe block | Spawns unprivileged net-pd holding BAR0 device frames (moved) + DMA frames + 0xCF8..=0xCFF. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:1093` | unsafe block | Spawns unprivileged gateway-pd (0 PCI/MMIO/DMA caps). |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:1121` | unsafe block | Reads optional test peer config from QEMU fw_cfg and immediately deletes IOPort 0x510..=0x511. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:1123` | unsafe block | Invokes gateway-pd to run M7 network flow via net-pd IPC. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:1133` | unsafe block | Rootserver orchestration invoking initialized BootInfo, Untyped pool, and child PD capability helpers. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:1139` | unsafe block | Rootserver orchestration invoking initialized BootInfo, Untyped pool, and child PD capability helpers. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:1142` | unsafe block | Single-threaded PD static state synchronized by sequential domain event loop. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:1144` | unsafe block | Single-threaded PD static state synchronized by sequential domain event loop. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:1146` | unsafe block | Single-threaded PD static state synchronized by sequential domain event loop. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:1148` | unsafe block | Single-threaded PD static state synchronized by sequential domain event loop. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:1159` | unsafe block | TCB / IRQ capability management on kernel-validated domain slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:1241` | unsafe block | Rootserver orchestration invoking initialized BootInfo, Untyped pool, and child PD capability helpers. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:1290` | unsafe block | Mint unprivileged cell badge on EP_BLOCK. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:1306` | unsafe block | Sends raw WRITE lba=0 using cell badge. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:1320` | unsafe block | Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:1328` | unsafe block | Reuses M1 minimal Ring-3 spawner (0 IOPort caps, IOPL=0) from dedicated scratch untyped. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:1342` | unsafe block | Resume probe -> CPU raises #GP on `in al, dx` -> seL4 delivers UserException to ep_driver_fault. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:1343` | unsafe block | Resume probe -> CPU raises #GP on `in al, dx` -> seL4 delivers UserException to ep_driver_fault. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:1354` | unsafe block | Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:1357` | unsafe block | Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:1361` | unsafe block | Rootserver orchestration invoking initialized BootInfo, Untyped pool, and child PD capability helpers. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:1369` | unsafe block | Mint supervisor badge on EP_BLOCK. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:1386` | unsafe block | seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:1392` | unsafe block | Non-blocking send triggers #DE fault in storage-pd v0 BEFORE reply. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:1393` | unsafe block | Non-blocking send triggers #DE fault in storage-pd v0 BEFORE reply. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:1397` | unsafe block | Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:1400` | unsafe block | Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:1405` | unsafe block | Restart fresh storage-pd (generation=1). |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:1437` | unsafe block | Rootserver orchestration invoking initialized BootInfo, Untyped pool, and child PD capability helpers. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:1453` | unsafe block | Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:1455` | unsafe block | Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:1458` | unsafe block | TCB / IRQ capability management on kernel-validated domain slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:1460` | unsafe block | seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:1473` | unsafe block | Rootserver orchestration invoking initialized BootInfo, Untyped pool, and child PD capability helpers. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:1477` | unsafe block | Single-threaded PD static state synchronized by sequential domain event loop. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:1488` | unsafe block | Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:1503` | unsafe block | Mint supervisor badge on EP_FRAME_TX. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:1520` | unsafe block | Non-blocking send triggers #DE fault in net-pd v0 BEFORE reply. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:1521` | unsafe block | Non-blocking send triggers #DE fault in net-pd v0 BEFORE reply. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:1525` | unsafe block | Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:1528` | unsafe block | Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:1533` | unsafe block | Restart fresh net-pd (generation=1) with start_immediately=false if MMIO must be reclaimed. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:1562` | unsafe block | Moves BAR0 device frames from net_v0 CNode to net_v1 PML4 + CNode cleanly. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:1578` | unsafe block | Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:1580` | unsafe block | Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:1583` | unsafe block | TCB / IRQ capability management on kernel-validated domain slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:1585` | unsafe block | seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:1601` | unsafe block | seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:1606` | unsafe block | Single-threaded PD static state synchronized by sequential domain event loop. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:1619` | unsafe block | Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:1627` | unsafe block | Single-threaded rootserver copies live `shm_blk` cap into unused `dest_slot`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:1647` | unsafe block | All children hold their own independent copied/mapped frame caps. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:1649` | unsafe block | Walks rootserver dynamic CNode slots against kernel X86PageGetAddress and IOPort probes. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:1674` | unsafe block | Record live USB/Network/Gateway/UI supervisor handles for Part 4 Hardware Gate & Lockdown. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:1690` | unsafe block | Valid `ep_gw_ctl` capability minted once with `BADGE_SUP_TO_GW` into unique `*dest_slot`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:1705` | unsafe block | Single-threaded rootserver init records Hardware Gate caps into `HW_GATE`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/supervisor.rs:1741` | unsafe block | Runs P5 per-cell tunnel & capability-revoke killswitch after P1 audit. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/syscall.rs:23` | unsafe block | Single-threaded PD static state synchronized by sequential domain event loop. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/syscall.rs:30` | unsafe block | Single-threaded PD static state synchronized by sequential domain event loop. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/syscall.rs:40` | unsafe block | Single-threaded PD static state synchronized by sequential domain event loop. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/syscall.rs:47` | unsafe block | Single-threaded PD static state synchronized by sequential domain event loop. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/syscall.rs:52` | unsafe block | Single-threaded PD static state synchronized by sequential domain event loop. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/syscall.rs:59` | unsafe block | Single-threaded PD static state synchronized by sequential domain event loop. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/syscall.rs:203` | unsafe fn | Caller TCB must have a configured `X86VCPU` and valid `EPTPML4` root attached. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/syscall.rs:433` | unsafe fn | Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_syscall`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/syscall.rs:474` | unsafe fn | Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_send`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/syscall.rs:506` | unsafe fn | Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_reply`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/syscall.rs:536` | unsafe fn | Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_reply_recv`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/syscall.rs:577` | unsafe fn | Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_recv`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/syscall.rs:622` | unsafe fn | Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_untyped_retype`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/syscall.rs:656` | unsafe fn | Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_tcb_set_priority`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/syscall.rs:681` | unsafe fn | Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_tcb_set_affinity`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/syscall.rs:704` | unsafe fn | Caller must supply valid TCB capability slot and mapped IpcBuffer. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/syscall.rs:721` | unsafe fn | Caller must supply valid TCB capability slot and mapped IpcBuffer. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/syscall.rs:739` | unsafe fn | Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_cnode_copy`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/syscall.rs:771` | unsafe fn | Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_cnode_mint`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/syscall.rs:805` | unsafe fn | Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_cnode_move`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/syscall.rs:833` | unsafe fn | Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_cnode_revoke`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/syscall.rs:849` | unsafe fn | Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_cnode_delete`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/syscall.rs:865` | unsafe fn | Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_asid_pool_assign`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/syscall.rs:892` | unsafe fn | Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_tcb_configure`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/syscall.rs:924` | unsafe fn | Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_tcb_set_space`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/syscall.rs:979` | unsafe fn | Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_tcb_write_registers`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/syscall.rs:1016` | unsafe fn | Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_x86_pdpt_map`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/syscall.rs:1035` | unsafe fn | Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_x86_page_directory_map`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/syscall.rs:1054` | unsafe fn | Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_x86_page_table_map`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/syscall.rs:1073` | unsafe fn | Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_x86_page_map`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/syscall.rs:1093` | unsafe fn | Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_x86_page_unmap`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/syscall.rs:1105` | unsafe fn | Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_x86_page_get_address`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/syscall.rs:1117` | unsafe fn | Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_tcb_suspend`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/syscall.rs:1129` | unsafe fn | Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_tcb_resume`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/syscall.rs:1141` | unsafe fn | Caller supplies valid TCB cap, Read-capable Notification cap, and mapped `IpcBuffer`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/syscall.rs:1159` | unsafe fn | Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_x86_ioport_control_issue`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/syscall.rs:1211` | unsafe fn | Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_irq_control_get_ioapic`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/syscall.rs:1249` | unsafe fn | Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_irq_control_get`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/syscall.rs:1276` | unsafe fn | Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_irq_handler_set_notification`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/syscall.rs:1300` | unsafe fn | Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_irq_handler_ack`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/syscall.rs:1319` | unsafe fn | Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_x86_ioport_in8`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/syscall.rs:1341` | unsafe fn | Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_x86_ioport_out8`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/syscall.rs:1364` | unsafe fn | Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_x86_ioport_in16`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/syscall.rs:1386` | unsafe fn | Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_x86_ioport_out16`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/syscall.rs:1409` | unsafe fn | Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_x86_ioport_in32`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/syscall.rs:1431` | unsafe fn | Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_x86_ioport_out32`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/syscall.rs:1454` | unsafe fn | Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_x86_io_page_table_map`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/syscall.rs:1472` | unsafe fn | Caller must supply valid capability slots, mapped IpcBuffer, and seL4 x86_64 ABI invariants for `sel4_x86_page_map_io`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/syscall.rs:1492` | unsafe fn | Caller must uphold hardware, capability, and pointer preconditions required by `mint_device_iospace`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/ui.rs:16` | unsafe fn | Caller must guarantee single-threaded PD state and valid mapped capability/IPC slots for `read_cmos_unix_secs`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/ui.rs:100` | unsafe block | Set once by single-threaded rootserver during `run_milestone_m6` before IPC dispatch. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/ui.rs:111` | unsafe fn | Single-threaded root/PD orchestrator invokes kernel capabilities and mapped shared frames for `run_milestone_m6`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/ui.rs:137` | unsafe block | Single-threaded rootserver records the mapped framebuffer byte span once at boot. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/ui.rs:265` | unsafe block | Single-threaded PD static state synchronized by sequential domain event loop. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/ui.rs:276` | unsafe block | Root CNode / Untyped capability manipulation using kernel-validated non-overlapping slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/ui.rs:312` | unsafe block | TCB / IRQ capability management on kernel-validated domain slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/ui.rs:327` | unsafe block | TCB / IRQ capability management on kernel-validated domain slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/ui.rs:348` | unsafe block | Rootserver orchestration invoking initialized BootInfo, Untyped pool, and child PD capability helpers. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/ui.rs:361` | unsafe block | TCB / IRQ capability management on kernel-validated domain slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/ui.rs:363` | unsafe block | TCB / IRQ capability management on kernel-validated domain slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/ui.rs:365` | unsafe block | TCB / IRQ capability management on kernel-validated domain slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/ui.rs:367` | unsafe block | TCB / IRQ capability management on kernel-validated domain slots. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/vtx_linux.rs:182` | unsafe block | Single consumer (VMM thread) reads slot before advancing `KBD_TAIL`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/vtx_linux.rs:198` | unsafe block | Single producer (rootserver main loop) writes slot before advancing `KBD_HEAD`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/vtx_linux.rs:214` | unsafe block | Single producer (rootserver main loop) reserves full frame before advancing `KBD_HEAD`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/vtx_linux.rs:274` | unsafe fn | Unprivileged seL4 yield syscall using thread-private stack slot. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/vtx_linux.rs:305` | unsafe fn | Dedicated Linux VMM thread owns its attached X86VCPU and EPT root. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/vtx_linux.rs:335` | unsafe fn | Dedicated Linux VMM thread invokes valid VCPU capability. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/vtx_linux.rs:374` | unsafe fn | Dedicated Linux VMM thread sends on a valid Send endpoint cap. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/vtx_linux.rs:397` | unsafe fn | Valid VCPU cap; writes VMCS field from VMM thread. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/vtx_linux.rs:403` | unsafe fn | Valid VCPU cap; writes IA32_{STAR,LSTAR,CSTAR,FMASK} MSRs from VMM thread. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/vtx_linux.rs:416` | unsafe fn | Valid VCPU cap and mapped VMM IpcBuffer; writes all 15 64-bit GP registers. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/vtx_linux.rs:435` | unsafe block | Single VMM thread appends before signaling completion EP. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/vtx_linux.rs:457` | unsafe block | Single VMM thread reading its own written buffer range. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/vtx_linux.rs:480` | unsafe block | CPUID is always available on x86_64; rbx preserved via xchg/push-pop. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/vtx_linux.rs:558` | unsafe fn | Dedicated VMM thread calls rootserver on `vmm_ep` (reply-gated). |
| `kash-os-v0.3/kash-os/pd/rootserver/src/vtx_linux.rs:588` | unsafe fn | Bounds-checked reads directly from mapped `GUEST_RAM_VADDR`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/vtx_linux.rs:688` | unsafe fn | All guest GPA addresses are bounds-checked against `GUEST_RAM_BYTES`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/vtx_linux.rs:826` | unsafe block | Cooperatively yield every 128 exits so `ui-pd` and pointer stay silky-smooth on 1 core. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/vtx_linux.rs:831` | unsafe block | Dedicated Linux VMM thread runs X86VCPU. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/vtx_linux.rs:841` | unsafe block | Reads MR4..MR24 directly from this VMM thread's mapped IpcBuffer. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/vtx_linux.rs:876` | unsafe block | Single VMM thread updates static stats array. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/vtx_linux.rs:1036` | unsafe block | Direct rootserver mapping of guest RAM at GUEST_RAM_VADDR. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/vtx_linux.rs:1117` | unsafe block | Writes VMCS guest EFER. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/vtx_linux.rs:1122` | unsafe block | Uses seL4 native syscall MSR switching. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/vtx_linux.rs:1146` | unsafe block | Updates guest CR0/CR4/CR3 shadows cleanly. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/vtx_linux.rs:1171` | unsafe block | Yield immediately on guest HLT so desktop compositor gets full CPU. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/vtx_linux.rs:1182` | unsafe block | Decodes guest MMIO instruction via guest page tables inside mapped guest RAM. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/vtx_linux.rs:1228` | unsafe block | Processes validated VirtIO vring inside mapped guest RAM. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/vtx_linux.rs:1235` | unsafe block | Yield immediately after each virtio-blk RPC so `ui-pd` (prio 228) stays responsive during heavy Firefox ext4 reads. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/vtx_linux.rs:1271` | unsafe block | Single VMM thread logs first 16 exits to static trace arrays. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/vtx_linux.rs:1285` | unsafe block | Sync updated GP registers back into VCPU. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/vtx_linux.rs:1334` | unsafe block | Wake rootserver once via valid Send EP cap (boot mode only; interactive mode polls stop/disk). |
| `kash-os-v0.3/kash-os/pd/rootserver/src/vtx_linux.rs:1340` | unsafe block | Parks finished VMM thread cooperatively via seL4_SysYield (-7). |
| `kash-os-v0.3/kash-os/pd/rootserver/src/vtx_linux.rs:1345` | unsafe fn | Caller supplies valid 2 MiB X86LargePage cap, EPT PML4 cap, and 2 MiB-aligned GPA. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/vtx_linux.rs:1359` | unsafe fn | Single-threaded rootserver after `storage-pd` lazy disk loader is initialized. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/vtx_linux.rs:1750` | unsafe block | Single-threaded rootserver reads bytes published by `CON_LEN` Acquire load. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/vtx_linux.rs:1772` | unsafe fn | Bounds-checks guest GPA before writing read sectors into mapped `GUEST_RAM_VADDR`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/vtx_linux.rs:1808` | unsafe fn | Single-threaded rootserver event loop; caller supplies valid `ui_pml4` and EP caps. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/vtx_linux.rs:2152` | unsafe fn | Single-threaded rootserver event loop; only touches owned capabilities in `INTERACTIVE_VM`. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/vtx_vmm.rs:35` | unsafe fn | Dedicated VMM thread owns its attached X86VCPU and EPT root. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/vtx_vmm.rs:65` | unsafe fn | Dedicated VMM thread sends on a valid Send endpoint cap. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/vtx_vmm.rs:99` | unsafe block | Dedicated VMM thread owns its attached X86VCPU and EPT root. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/vtx_vmm.rs:107` | unsafe block | Reads MR4..MR10 directly from this VMM thread's mapped IpcBuffer. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/vtx_vmm.rs:116` | unsafe block | Single VMM thread writes VMM_OUT_BUF before signaling VMM_DONE_EP. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/vtx_vmm.rs:143` | unsafe block | Valid Send endpoint cap to wake rootserver once without touching SYSCALL_SAVED_RSP. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/vtx_vmm.rs:248` | unsafe fn | Caller supplies valid capability slots and mapped IpcBuffer for vtx64 kernel invocations. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/vtx_vmm.rs:259` | unsafe fn | Caller supplies valid VCPU cap and 15-register array (`EAX,EBX,ECX,EDX,ESI,EDI,EBP,R8..R15`). |
| `kash-os-v0.3/kash-os/pd/rootserver/src/vtx_vmm.rs:273` | unsafe fn | Caller supplies valid TCB and EPT PML4 capabilities. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/vtx_vmm.rs:285` | unsafe fn | Caller supplies valid VCPU and TCB capabilities. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/vtx_vmm.rs:297` | unsafe fn | Caller supplies valid EPT structure cap, EPT PML4 cap, and guest physical address. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/vtx_vmm.rs:309` | unsafe fn | Caller supplies valid 4K frame cap, EPT PML4 cap, and guest physical address. |
| `kash-os-v0.3/kash-os/pd/rootserver/src/vtx_vmm.rs:324` | unsafe fn | Single-threaded rootserver with initialized `meminfo` pool and `dest_slot` cursor. |
| `kash-os-v0.3/kash-os/pd/storage/src/main.rs:71` | unsafe block | RDRAND instruction guarded by live CPUID leaf 1 feature check. |
| `kash-os-v0.3/kash-os/pd/storage/src/main.rs:89` | unsafe block | RDSEED instruction guarded by live CPUID leaf 7 feature check. |
| `kash-os-v0.3/kash-os/pd/storage/src/main.rs:107` | unsafe block | Unprivileged x86_64 RDTSC timestamp counter read. |
| `kash-os-v0.3/kash-os/pd/storage/src/main.rs:297` | unsafe fn | Caller must hold the corresponding IOPort capability or ring-0 IOPL privilege for `inb`. |
| `kash-os-v0.3/kash-os/pd/storage/src/main.rs:305` | unsafe fn | Caller must hold the corresponding IOPort capability or ring-0 IOPL privilege for `outb`. |
| `kash-os-v0.3/kash-os/pd/storage/src/main.rs:311` | unsafe fn | Caller must hold the corresponding IOPort capability or ring-0 IOPL privilege for `inw`. |
| `kash-os-v0.3/kash-os/pd/storage/src/main.rs:319` | unsafe fn | Caller must hold the corresponding IOPort capability or ring-0 IOPL privilege for `outw`. |
| `kash-os-v0.3/kash-os/pd/storage/src/main.rs:325` | unsafe fn | Caller must ensure valid x86_64 MSR index and CPL0 / kernel permission. |
| `kash-os-v0.3/kash-os/pd/storage/src/main.rs:362` | unsafe block | Hardware port/MSR access within storage driver domain. |
| `kash-os-v0.3/kash-os/pd/storage/src/main.rs:375` | unsafe block | Hardware port/MSR access within storage driver domain. |
| `kash-os-v0.3/kash-os/pd/storage/src/main.rs:387` | unsafe block | Hardware port/MSR access within storage driver domain. |
| `kash-os-v0.3/kash-os/pd/storage/src/main.rs:405` | unsafe block | Hardware port/MSR access within storage driver domain. |
| `kash-os-v0.3/kash-os/pd/storage/src/main.rs:460` | unsafe block | Hardware port/MSR access within storage driver domain. |
| `kash-os-v0.3/kash-os/pd/storage/src/main.rs:484` | unsafe block | Hardware port/MSR access within storage driver domain. |
| `kash-os-v0.3/kash-os/pd/storage/src/main.rs:553` | unsafe block | Hardware port/MSR access within storage driver domain. |
| `kash-os-v0.3/kash-os/pd/storage/src/main.rs:584` | unsafe block | Hardware port/MSR access within storage driver domain. |
| `kash-os-v0.3/kash-os/pd/storage/src/main.rs:600` | unsafe block | Hardware port/MSR access within storage driver domain. |
| `kash-os-v0.3/kash-os/pd/storage/src/main.rs:633` | unsafe block | Hardware port/MSR access within storage driver domain. |
| `kash-os-v0.3/kash-os/pd/storage/src/main.rs:680` | unsafe block | Hardware port/MSR access within storage driver domain. |
| `kash-os-v0.3/kash-os/pd/storage/src/main.rs:713` | unsafe block | Hardware memory fence serializing prior volatile/MMIO writes. |
| `kash-os-v0.3/kash-os/pd/storage/src/main.rs:720` | unsafe block | Hardware memory fence serializing prior volatile/MMIO writes. |
| `kash-os-v0.3/kash-os/pd/storage_pd/src/ahci.rs:33` | unsafe fn | Caller must ensure mapped CacheDisabled MMIO window is valid for `mmio_read32`. |
| `kash-os-v0.3/kash-os/pd/storage_pd/src/ahci.rs:39` | unsafe fn | Caller must ensure mapped CacheDisabled MMIO window is valid for `mmio_write32`. |
| `kash-os-v0.3/kash-os/pd/storage_pd/src/ahci.rs:73` | unsafe fn | Caller must ensure exclusive controller ownership and valid mapped MMIO/DMA/IOPort caps for `init`. |
| `kash-os-v0.3/kash-os/pd/storage_pd/src/ahci.rs:190` | unsafe fn | Caller must ensure exclusive controller ownership and valid mapped MMIO/DMA/IOPort caps for `stop_port`. |
| `kash-os-v0.3/kash-os/pd/storage_pd/src/ahci.rs:214` | unsafe fn | Caller must ensure exclusive controller ownership and valid mapped MMIO/DMA/IOPort caps for `start_port`. |
| `kash-os-v0.3/kash-os/pd/storage_pd/src/ahci.rs:232` | unsafe fn | Caller must ensure exclusive controller ownership and valid mapped MMIO/DMA/IOPort caps for `exec_cmd`. |
| `kash-os-v0.3/kash-os/pd/storage_pd/src/ahci.rs:317` | unsafe fn | Caller must ensure exclusive controller ownership and valid mapped MMIO/DMA/IOPort caps for `identify`. |
| `kash-os-v0.3/kash-os/pd/storage_pd/src/ahci.rs:359` | unsafe fn | Caller must ensure exclusive controller ownership and valid mapped MMIO/DMA/IOPort caps for `exec_cmd_on`. |
| `kash-os-v0.3/kash-os/pd/storage_pd/src/ahci.rs:418` | unsafe fn | Caller must ensure exclusive controller ownership and valid mapped MMIO/DMA/IOPort caps for `read_sectors_slave`. |
| `kash-os-v0.3/kash-os/pd/storage_pd/src/ahci.rs:429` | unsafe fn | Caller must ensure exclusive controller ownership and valid mapped MMIO/DMA/IOPort caps for `read_sectors`. |
| `kash-os-v0.3/kash-os/pd/storage_pd/src/ahci.rs:440` | unsafe fn | Caller must ensure exclusive controller ownership and valid mapped MMIO/DMA/IOPort caps for `write_sectors`. |
| `kash-os-v0.3/kash-os/pd/storage_pd/src/main.rs:64` | unsafe block | slot 10 covers 0x1F0..=0x1F7. |
| `kash-os-v0.3/kash-os/pd/storage_pd/src/main.rs:71` | unsafe block | slot 10 covers 0x1F7. |
| `kash-os-v0.3/kash-os/pd/storage_pd/src/main.rs:85` | unsafe block | slot 10 covers 0x1F7. |
| `kash-os-v0.3/kash-os/pd/storage_pd/src/main.rs:109` | unsafe block | storage-pd slot 10 holds IOPORT_ATA_CMD (0x1F0..=0x1F7). |
| `kash-os-v0.3/kash-os/pd/storage_pd/src/main.rs:165` | unsafe block | storage-pd slot 10 holds IOPORT_ATA_CMD (0x1F0..=0x1F7). |
| `kash-os-v0.3/kash-os/pd/storage_pd/src/main.rs:197` | unsafe block | storage-pd slot 10 holds IOPORT_ATA_CMD (0x1F0..=0x1F7). |
| `kash-os-v0.3/kash-os/pd/storage_pd/src/main.rs:233` | unsafe block | storage-pd slot 10 holds IOPORT_ATA_CMD (0x1F0..=0x1F7). |
| `kash-os-v0.3/kash-os/pd/storage_pd/src/main.rs:248` | unsafe block | storage-pd slot 10 holds IOPORT_ATA_CMD (0x1F0..=0x1F7). |
| `kash-os-v0.3/kash-os/pd/storage_pd/src/main.rs:289` | unsafe block | storage-pd slot 10 holds IOPORT_ATA_CMD (0x1F0..=0x1F7). |
| `kash-os-v0.3/kash-os/pd/storage_pd/src/main.rs:317` | unsafe block | Deliberate #DE fault inside unprivileged driver PD on supervisor TEST_FAULT command. |
| `kash-os-v0.3/kash-os/pd/storage_pd/src/main.rs:369` | unsafe fn | Single-threaded root/PD orchestrator invokes kernel capabilities and mapped shared frames for `run_journal_powercut_test`. |
| `kash-os-v0.3/kash-os/pd/storage_pd/src/main.rs:442` | unsafe block | Dedicated nvme-probe PD owns CacheDisabled BAR0 MMIO at 0x3000_0000 and 5 DMA frames at 0x3800_0000. |
| `kash-os-v0.3/kash-os/pd/storage_pd/src/main.rs:448` | unsafe block | Cooperatively yields CPU after 1-shot NVMe probe completes. |
| `kash-os-v0.3/kash-os/pd/storage_pd/src/main.rs:455` | unsafe block | Driver device operation using exclusively owned CacheDisabled MMIO / DMA / IOPort capabilities. |
| `kash-os-v0.3/kash-os/pd/storage_pd/src/main.rs:466` | unsafe block | Driver device operation using exclusively owned CacheDisabled MMIO / DMA / IOPort capabilities. |
| `kash-os-v0.3/kash-os/pd/storage_pd/src/main.rs:495` | unsafe block | rootserver mapped shared 4 KiB IPC frame RW at SHARED_FRAME_VADDR. |
| `kash-os-v0.3/kash-os/pd/storage_pd/src/main.rs:501` | unsafe block | Slot 1 holds EP_BLOCK Receive capability. |
| `kash-os-v0.3/kash-os/pd/storage_pd/src/main.rs:514` | unsafe block | Reply immediately without touching hardware IOPorts or shared frame. |
| `kash-os-v0.3/kash-os/pd/storage_pd/src/main.rs:529` | unsafe block | Valid kernel reply slot. |
| `kash-os-v0.3/kash-os/pd/storage_pd/src/main.rs:536` | unsafe block | Valid kernel reply slot returning cumulative ATA read/write op counts. |
| `kash-os-v0.3/kash-os/pd/storage_pd/src/main.rs:544` | unsafe block | seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer. |
| `kash-os-v0.3/kash-os/pd/storage_pd/src/main.rs:548` | unsafe block | seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer. |
| `kash-os-v0.3/kash-os/pd/storage_pd/src/main.rs:558` | unsafe block | Valid kernel reply slot. |
| `kash-os-v0.3/kash-os/pd/storage_pd/src/main.rs:569` | unsafe block | Valid kernel reply slot. |
| `kash-os-v0.3/kash-os/pd/storage_pd/src/main.rs:602` | unsafe block | Reply slot valid. |
| `kash-os-v0.3/kash-os/pd/storage_pd/src/main.rs:611` | unsafe block | Reply slot valid. |
| `kash-os-v0.3/kash-os/pd/storage_pd/src/main.rs:680` | unsafe block | Driver device operation using exclusively owned CacheDisabled MMIO / DMA / IOPort capabilities. |
| `kash-os-v0.3/kash-os/pd/storage_pd/src/main.rs:696` | unsafe block | Driver device operation using exclusively owned CacheDisabled MMIO / DMA / IOPort capabilities. |
| `kash-os-v0.3/kash-os/pd/storage_pd/src/main.rs:729` | unsafe block | Driver device operation using exclusively owned CacheDisabled MMIO / DMA / IOPort capabilities. |
| `kash-os-v0.3/kash-os/pd/storage_pd/src/main.rs:737` | unsafe block | Driver device operation using exclusively owned CacheDisabled MMIO / DMA / IOPort capabilities. |
| `kash-os-v0.3/kash-os/pd/storage_pd/src/main.rs:815` | unsafe block | Valid kernel reply cap from sel4_recv. |
| `kash-os-v0.3/kash-os/pd/storage_pd/src/nvme.rs:98` | unsafe fn | Caller maps CacheDisabled NVMe BAR0 at `self.mmio_vaddr`. |
| `kash-os-v0.3/kash-os/pd/storage_pd/src/nvme.rs:104` | unsafe fn | Caller maps CacheDisabled NVMe BAR0 at `self.mmio_vaddr`. |
| `kash-os-v0.3/kash-os/pd/storage_pd/src/nvme.rs:112` | unsafe fn | Caller maps CacheDisabled NVMe BAR0 at `self.mmio_vaddr`. |
| `kash-os-v0.3/kash-os/pd/storage_pd/src/nvme.rs:118` | unsafe fn | Caller maps CacheDisabled NVMe BAR0 at `self.mmio_vaddr`. |
| `kash-os-v0.3/kash-os/pd/storage_pd/src/nvme.rs:131` | unsafe fn | Caller provides valid exclusively mapped NVMe BAR0 MMIO and 5 pinned 4K DMA frames. |
| `kash-os-v0.3/kash-os/pd/storage_pd/src/nvme.rs:143` | unsafe fn | Caller ensures exclusive ownership of Admin queues. |
| `kash-os-v0.3/kash-os/pd/storage_pd/src/nvme.rs:174` | unsafe fn | Caller ensures exclusive ownership of I/O queue 1. |
| `kash-os-v0.3/kash-os/pd/storage_pd/src/nvme.rs:220` | unsafe fn | Caller provides mapped BAR0 MMIO (`>= 0x4000`) and 5 pinned 4 KiB DMA frames. |
| `kash-os-v0.3/kash-os/pd/storage_pd/src/virtio.rs:83` | unsafe fn | Caller must hold the corresponding IOPort capability or ring-0 IOPL privilege for `in8`. |
| `kash-os-v0.3/kash-os/pd/storage_pd/src/virtio.rs:89` | unsafe fn | Caller must hold the corresponding IOPort capability or ring-0 IOPL privilege for `out8`. |
| `kash-os-v0.3/kash-os/pd/storage_pd/src/virtio.rs:95` | unsafe fn | Caller must hold the corresponding IOPort capability or ring-0 IOPL privilege for `in16`. |
| `kash-os-v0.3/kash-os/pd/storage_pd/src/virtio.rs:101` | unsafe fn | Caller must hold the corresponding IOPort capability or ring-0 IOPL privilege for `out16`. |
| `kash-os-v0.3/kash-os/pd/storage_pd/src/virtio.rs:107` | unsafe fn | Caller must hold the corresponding IOPort capability or ring-0 IOPL privilege for `in32`. |
| `kash-os-v0.3/kash-os/pd/storage_pd/src/virtio.rs:113` | unsafe fn | Caller must hold the corresponding IOPort capability or ring-0 IOPL privilege for `out32`. |
| `kash-os-v0.3/kash-os/pd/storage_pd/src/virtio.rs:118` | unsafe fn | Caller must ensure exclusive controller ownership and valid mapped MMIO/DMA/IOPort caps for `init`. |
| `kash-os-v0.3/kash-os/pd/storage_pd/src/virtio.rs:176` | unsafe fn | Caller must ensure exclusive controller ownership and valid mapped MMIO/DMA/IOPort caps for `exec_request`. |
| `kash-os-v0.3/kash-os/pd/storage_pd/src/virtio.rs:265` | unsafe fn | Caller must ensure exclusive controller ownership and valid mapped MMIO/DMA/IOPort caps for `read_sectors`. |
| `kash-os-v0.3/kash-os/pd/storage_pd/src/virtio.rs:276` | unsafe fn | Caller must ensure exclusive controller ownership and valid mapped MMIO/DMA/IOPort caps for `write_sectors`. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:59` | unsafe block | Unprivileged x86_64 RDTSC instruction for frame-pacing and input timestamps. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:99` | unsafe fn | Single-threaded `ui-pd` owns `RAM_CLIPBOARD`. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:101` | unsafe block | Volatile zero 240-byte clipboard storage in `.bss` + compiler barrier + readback verify. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:125` | unsafe fn | Single-threaded `ui-pd` owns `RAM_CLIPBOARD` and `comp.desktop.sys` volatile caches. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:155` | unsafe fn | `ep` must be a valid Send capability in `ui-pd`'s CSpace. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:157` | unsafe block | Caller verified `ep` validity; `sel4_nbsend` never blocks the compositor loop. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:161` | unsafe fn | Single-threaded `ui-pd` owns `HANG_RING_MS` and zeroizes it on lock/shutdown. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:164` | unsafe block | Exclusive single-threaded `ui-pd` access. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:182` | unsafe block | Single-threaded `ui-pd` appends to RAM-only ring. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:191` | unsafe fn | `slot_idx < MAX_ACTIVE_APP_SLOTS` must currently be mapped RW in `ui-pd`. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:194` | unsafe block | Header bytes `[0..APP_SURF_PIX_OFFSET]` of mapped `2 MiB` app surface frame. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:196` | unsafe block | Single-threaded `ui-pd` owns `APP_NEED_RESYNC`. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:201` | unsafe block | Single-threaded `ui-pd` clears resync flag after delivery. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:206` | unsafe block | Single-threaded `ui-pd` records pending resync when ring is saturated with non-MOVE events. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:212` | unsafe fn | Copies scoped RAM clipboard ONLY to the targeted focused app surface slot. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:215` | unsafe block | Single-threaded `ui-pd` owns `RAM_CLIPBOARD` and mapped `slot_idx` surface header. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:235` | unsafe fn | `slot_idx` must be actively mapped at `UI_APP_SURF_BASE + slot_idx * APP_SURF_SLOT_STRIDE`. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:239` | unsafe block | Single-threaded `ui-pd` increments sync sequence counter. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:323` | unsafe block | `base + UI_SYNC_OFFSET` lies strictly inside mapped 4 KiB surface header of `slot_idx`. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:329` | unsafe fn | `slot_idx` must be actively mapped at `UI_APP_SURF_BASE + slot_idx * APP_SURF_SLOT_STRIDE`. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:332` | unsafe block | Mapped 2 MiB surface header check (`64 B`). |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:349` | unsafe block | Validated `(y0 + dh) * w * 3 <= MAX_SURF_PIX_BYTES` inside mapped 2 MiB frame. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:351` | unsafe block | Single-threaded `ui-pd` owns `APP_PX_SCRATCH` buffer across blits. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:363` | unsafe block | Validated pixel range fitting inside [4096..2 MiB). |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:368` | unsafe block | `base + SURF_HDR_ACK_SEQ_OFF` lies strictly inside the mapped 64-byte surface header. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:376` | unsafe block | `APP_CMD_OFFSET + APP_CMD_BYTES <= 4096` within mapped surface header. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:379` | unsafe block | Single-threaded `ui-pd` tracks last processed `AppCmdOut` sequence per slot. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:382` | unsafe block | Single-threaded `ui-pd` updates processed `AppCmdOut` sequence number. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:440` | unsafe block | Non-blocking IPC forwards Settings MAC-rotation request to rootserver -> gateway-pd. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:449` | unsafe block | Non-blocking request to rootserver supervisor (ui-pd stays at 0 IOPorts). |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:461` | unsafe block | Writes command bytes into ui-pd's own mapped IpcBuffer (`msg[4..]`, past mr0..mr3 registers). |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:594` | unsafe block | Pointer dereference / volatile access bounded by kernel-mapped frame or valid aligned Rust allocation. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:602` | unsafe block | Pointer dereference / volatile access bounded by kernel-mapped frame or valid aligned Rust allocation. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:612` | unsafe block | rootserver mapped shared 4 KiB one-shot passphrase frame RW at PASS_FRAME_VADDR. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:667` | unsafe block | Single-threaded PD static state synchronized by sequential domain event loop. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:676` | unsafe block | rootserver maps shm_telemetry RO at TELEMETRY_VADDR (slot 22). |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:808` | unsafe block | `EP_REFMON` holds badged cap to `refmon-pd` (badge=CELL_ID_UI). |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:842` | unsafe block | Single-threaded PD static state synchronized by sequential domain event loop. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:874` | unsafe block | seL4 non-blocking IPC syscall using valid endpoint CPtr. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:883` | unsafe block | S3 non-dropping bound notification signal to `kashfs-pd`. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:924` | unsafe block | Non-blocking policy update avoids compositor stall if `refmon-pd` is suspended. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:1270` | unsafe block | Pointer dereference / volatile access bounded by kernel-mapped frame. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:1295` | unsafe block | Pointer dereference / volatile access bounded by kernel-mapped frame or valid aligned Rust allocation. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:1327` | unsafe block | Pointer dereference / volatile access bounded by kernel-mapped frame. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:1337` | unsafe block | Pointer dereference / volatile access bounded by kernel-mapped frame. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:1367` | unsafe block | Pointer dereference / volatile access bounded by kernel-mapped frame. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:1373` | unsafe block | Pointer dereference / volatile access bounded by kernel-mapped frame. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:1385` | unsafe block | Pointer dereference / volatile access bounded by kernel-mapped frame. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:1391` | unsafe block | Pointer dereference / volatile access bounded by kernel-mapped frame. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:1416` | unsafe block | Pointer dereference / volatile access bounded by kernel-mapped frame or valid aligned Rust allocation. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:1425` | unsafe block | Pointer dereference / volatile access bounded by kernel-mapped frame or valid aligned Rust allocation. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:1490` | unsafe block | Pointer dereference / volatile access bounded by kernel-mapped frame or valid aligned Rust allocation. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:1504` | unsafe block | Pointer dereference / volatile access bounded by kernel-mapped frame or valid aligned Rust allocation. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:1513` | unsafe block | Pointer dereference / volatile access bounded by kernel-mapped frame or valid aligned Rust allocation. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:1556` | unsafe block | Single-threaded `ui-pd` owns `LINUX_VM_WIN`. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:1563` | unsafe block | Single-threaded `ui-pd` owns `LINUX_VM_WIN`. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:1569` | unsafe block | Single-threaded `ui-pd` owns `LINUX_VM_WIN`. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:1583` | unsafe block | Single-threaded `ui-pd` owns `LINUX_VM_WIN`. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:1597` | unsafe block | Single-threaded `ui-pd` owns `LINUX_VM_WIN`. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:1607` | unsafe block | Single-threaded `ui-pd` owns `LINUX_VM_WIN`. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:1626` | unsafe block | Non-blocking IPC to rootserver forwards framed XTEST pointer event to guest COM1 RX. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:1634` | unsafe block | Non-blocking IPC to rootserver forwards framed XTEST keysym to guest COM1 RX. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:1644` | unsafe block | Single-threaded `ui-pd` owns `LINUX_VM_WIN`; `LINUX_FB_VADDR` is mapped RO (4 MiB) only while `open == true`. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:1663` | unsafe block | Single-threaded `ui-pd` owns `LINUX_VM_BAR_CACHE`. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:1702` | unsafe block | Bounded within `fb.w x fb.h`. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:1710` | unsafe block | Bounded within `fb.w x fb.h`. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:1726` | unsafe block | Bounded within `fb.w x fb.h`. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:1731` | unsafe block | Bounded hairline left border. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:1735` | unsafe block | Within mapped guest FB. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:1737` | unsafe block | Within mapped GOP framebuffer. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:1742` | unsafe block | `LINUX_FB_VADDR` is mapped 4 MiB RO (960*720*4 = 2.76 MiB < 4 MiB). |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:1744` | unsafe block | Within mapped guest FB. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:1747` | unsafe block | Pointer is verified 8-byte aligned and bounded within mapped GOP framebuffer. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:1752` | unsafe block | Within mapped guest FB. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:1754` | unsafe block | Within mapped GOP framebuffer. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:1758` | unsafe block | Bounded hairline right border. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:1782` | unsafe block | Clamped inside 4 MiB mapped guest FB. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:1784` | unsafe block | Clamped inside 4 MiB mapped guest FB. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:1786` | unsafe block | Clamped inside 4 MiB mapped guest FB. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:1788` | unsafe block | Clamped inside 4 MiB mapped guest FB. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:1799` | unsafe block | Bounded write inside mapped GOP framebuffer. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:1814` | unsafe block | Single-threaded `ui-pd` owns `LINUX_VM_WIN`. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:1825` | unsafe block | `total <= 960*720` bytes `< 4 MiB` mapped RO frame. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:1837` | unsafe block | Non-blocking request to rootserver supervisor to boot interactive VMM-6 Linux VM. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:1861` | unsafe block | Non-blocking policy update avoids compositor stall if `refmon-pd` is suspended. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:1903` | unsafe block | Non-blocking send avoids compositor freeze if `kashfs-pd` is suspended. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:1928` | unsafe block | Slot 3 holds badged EP_KASHFS Send cap (non-blocking). |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:1940` | unsafe block | Lock wipes in-RAM clipboard bytes & caches immediately and alerts kashfs-pd + usb-pd. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:1951` | unsafe block | Valid Send cap `EP_UI_READY` to rootserver supervisor (non-blocking). |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:1958` | unsafe block | Valid Send cap `EP_UI_READY` to rootserver supervisor (non-blocking). |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:1975` | unsafe block | Forwards UI event strictly into the focused app's own mapped InputRing. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:1996` | unsafe block | Deliver RAM clipboard bytes strictly on user Paste gesture into focused slot. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:2001` | unsafe block | Non-blocking call to refmon-pd avoids compositor stall. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:2011` | unsafe block | Trusted UI forwards explicit cross-zone Share Sheet selection (non-blocking). |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:2018` | unsafe block | Notify rootserver `.kapp` verifier of Developer Mode switch (non-blocking). |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:2027` | unsafe block | Flush hang ring and reliably deliver shutdown IPC to rootserver. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:2038` | unsafe block | Flush hang ring and reliably deliver reboot IPC to rootserver. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:2047` | unsafe block | seL4 non-blocking IPC syscall avoids stalling UI frame loop. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:2058` | unsafe block | Forward Hardware Gate revokes to rootserver supervisor (non-blocking). |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:2077` | unsafe block | Valid badged Send cap to `kashfs-pd`; verdict returns via `UI_CMD_ALL_FILES_VERDICT`. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:2093` | unsafe block | Single-threaded `ui-pd` owns `LAST_WIN_DIMS` and active mapped `slot`. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:2104` | unsafe block | Forward explicit unlocked hub approval from `/dev/tty3` or UI to rootserver supervisor (non-blocking). |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:2306` | unsafe block | Rootserver mapped heap at CHILD_HEAP_VADDR (0x4000_0000). |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:2314` | unsafe block | IPC buffer mapped RW at IPC_BUFFER_VADDR. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:2366` | unsafe block | seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:2372` | unsafe block | seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:2392` | unsafe block | Pointer dereference / volatile access bounded by kernel-mapped frame or valid aligned Rust allocation. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:2611` | unsafe block | Non-blocking selftest-only Send cap `EP_UI_READY` to rootserver supervisor. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:2650` | unsafe block | Non-blocking key injection into rootserver COM1 RX ring. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:2689` | unsafe block | Single-threaded `ui-pd` closes Linux VM overlay & asks rootserver to revoke VM. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:2712` | unsafe block | Single-threaded `ui-pd` hides overlay while keeping VM running for instant Dock restore. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:2735` | unsafe block | Single-threaded `ui-pd` owns `LINUX_VM_WIN`. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:2785` | unsafe block | Non-blocking receive on EP_UI during active compositor animation. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:2794` | unsafe block | Cooperatively yields timeslice so VMM thread (prio 228) runs cleanly. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:2825` | unsafe block | Yield timeslice during animation so `app_host` and driver PDs stay responsive. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:2832` | unsafe block | seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:2850` | unsafe block | Single-threaded ui-pd enforces Settings->Data&Sensors CLIP_CLEAR TTL on in-RAM clipboard. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:2883` | unsafe block | `slot_idx` is actively mapped at `UI_APP_SURF_BASE + slot_idx * stride`. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:2905` | unsafe block | Single-threaded `ui-pd` writes `RAM_CLIPBOARD` for TTL window. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:2940` | unsafe block | Zeroize RAM caches once, run `UiEvent::Locked` (single OP_PANIC_LOCK send), |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:2946` | unsafe block | Valid Send cap `EP_UI_READY` to rootserver supervisor (non-blocking). |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:2952` | unsafe block | Non-blocking call to refmon-pd avoids compositor freeze. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:2957` | unsafe block | Forward privileged Settings action (`BADGE_APP_SETTINGS`) non-blocking. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:2973` | unsafe block | Single-threaded `ui-pd` resets command sequence when slot is freshly bound. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:2985` | unsafe block | Slot `mr1` was just mapped by rootserver for newly launched app `mr0`. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:2987` | unsafe block | Pull any early frame painted before UI_CMD_APP_LAUNCHED arrived. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:3004` | unsafe block | Zeroize transient clipboard/cache buffers on app close. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:3052` | unsafe block | Single-threaded `ui-pd` updates floating Linux VM window geometry. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:3100` | unsafe block | Reads packed stdout words from ui-pd's own mapped IpcBuffer. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:3117` | unsafe block | Valid mapped surface slot `slot_idx` owned by `terminal-app`. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:3141` | unsafe block | Explicit lock clears volatile caches + notifies supervisor/kashfs ONCE. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:3162` | unsafe block | Idle lock triggers key & cache scrub cleanly ONCE. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:3184` | unsafe block | Auto-reboot signals supervisor hardware reset (`TERM_CMD_SHUTDOWN`, 2, non-blocking). |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:3219` | unsafe block | Notify supervisor USB airlock without blocking if rootserver is servicing boot/app IPC. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:3277` | unsafe block | Non-blocking send avoids compositor freeze. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:3297` | unsafe block | Lock/panic wipes volatile UI clipboard & caches cleanly without AB-BA blocking on EP_UI_READY. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:3327` | unsafe block | `slot` is actively mapped for `files-app`; push unlocked state immediately. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:3382` | unsafe block | seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:3435` | unsafe block | seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:3493` | unsafe block | seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer. |
| `kash-os-v0.3/kash-os/pd/ui_pd/src/main.rs:3616` | unsafe block | seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/ehci.rs:94` | unsafe fn | Caller must uphold hardware, capability, and pointer preconditions required by `dma_page`. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/ehci.rs:102` | unsafe fn | Caller must uphold hardware, capability, and pointer preconditions required by `new`. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/ehci.rs:243` | unsafe fn | Caller must ensure valid mapped EHCI MMIO window for `read_portsc`. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/ehci.rs:249` | unsafe fn | Caller must ensure valid mapped EHCI MMIO window for `reset_port`. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/ehci.rs:278` | unsafe fn | Caller must ensure exclusive EHCI ownership and valid mapped DMA pages for `control_xfer`. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/ehci.rs:387` | unsafe fn | Caller must uphold hardware, capability, and pointer preconditions required by `control_in_dev`. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/ehci.rs:407` | unsafe fn | Caller must uphold hardware, capability, and pointer preconditions required by `control_out_dev`. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/ehci.rs:427` | unsafe fn | Caller must uphold hardware, capability, and pointer preconditions required by `control_in`. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/ehci.rs:441` | unsafe fn | Caller must uphold hardware, capability, and pointer preconditions required by `control_out`. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/ehci.rs:455` | unsafe fn | Caller must uphold hardware, capability, and pointer preconditions required by `configure_interrupt_in`. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/ehci.rs:516` | unsafe fn | Caller must uphold hardware, capability, and pointer preconditions required by `poll_interrupt_in`. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/main.rs:763` | unsafe block | `EP_UI` send wakes `ui-pd` for ring drain. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/main.rs:768` | unsafe block | Direct IPC fallback if shared ring is momentarily full. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/main.rs:790` | unsafe block | `EP_UI` send wakes `ui-pd` for ring drain. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/main.rs:795` | unsafe block | Direct IPC fallback if shared ring is momentarily full. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/main.rs:832` | unsafe block | `EP_UI` send wakes `ui-pd` for ring drain. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/main.rs:837` | unsafe block | Direct IPC fallback if shared ring is momentarily full. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/main.rs:860` | unsafe block | `EP_UI` send wakes `ui-pd` for ring drain. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/main.rs:865` | unsafe block | Direct IPC fallback if shared ring is momentarily full. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/main.rs:880` | unsafe fn | Caller must uphold exclusive xHCI MMIO/DMA ownership inside `usb-pd`. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/main.rs:979` | unsafe fn | Caller must uphold exclusive EHCI MMIO/DMA ownership inside `usb-pd`. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/main.rs:1083` | unsafe block | Single-threaded `usb-pd` event loop volatile-scrubs dedicated RAM scratch buffer. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/main.rs:1149` | unsafe block | Rootserver mapped exclusive 2 MiB heap at USB_HEAP_VADDR. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/main.rs:1156` | unsafe block | Driver device operation using exclusively owned CacheDisabled MMIO / DMA / IOPort capabilities. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/main.rs:1162` | unsafe block | Driver device operation using exclusively owned CacheDisabled MMIO / DMA capabilities for EHCI. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/main.rs:1169` | unsafe block | Driver device operation using exclusively owned CacheDisabled MMIO / DMA / IOPort capabilities. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/main.rs:1230` | unsafe block | Driver device operation using exclusively owned CacheDisabled MMIO / DMA / IOPort capabilities. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/main.rs:1239` | unsafe block | Driver device operation using exclusively owned CacheDisabled MMIO / DMA / IOPort capabilities. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/main.rs:1242` | unsafe block | Driver device operation using exclusively owned CacheDisabled MMIO / DMA / IOPort capabilities. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/main.rs:1246` | unsafe block | Driver device operation using exclusively owned CacheDisabled MMIO / DMA / IOPort capabilities. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/main.rs:1250` | unsafe block | Driver device operation using exclusively owned CacheDisabled MMIO / DMA / IOPort capabilities. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/main.rs:1255` | unsafe block | Driver device operation using exclusively owned CacheDisabled MMIO / DMA / IOPort capabilities. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/main.rs:1267` | unsafe block | Driver device operation using exclusively owned CacheDisabled MMIO / DMA / IOPort capabilities. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/main.rs:1289` | unsafe block | Driver device operation using exclusively owned CacheDisabled MMIO / DMA / IOPort capabilities. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/main.rs:1319` | unsafe block | Driver device operation using exclusively owned CacheDisabled MMIO / DMA / IOPort capabilities. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/main.rs:1332` | unsafe block | Driver device operation using exclusively owned CacheDisabled MMIO / DMA capabilities. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/main.rs:1351` | unsafe block | Driver device operation using exclusively owned CacheDisabled MMIO / DMA / IOPort capabilities. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/main.rs:1366` | unsafe block | Driver device operation using exclusively owned CacheDisabled MMIO / DMA / IOPort capabilities. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/main.rs:1371` | unsafe block | Driver device operation using exclusively owned CacheDisabled MMIO / DMA / IOPort capabilities. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/main.rs:1399` | unsafe block | seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/main.rs:1480` | unsafe block | Driver device operation reading owned EHCI PORTSC register. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/main.rs:1488` | unsafe block | Driver device operation issuing EHCI port reset on owned BAR0. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/main.rs:1493` | unsafe block | Driver device operation issuing EHCI SET_ADDRESS and GET_DESCRIPTOR. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/main.rs:1505` | unsafe block | Driver device operation reading EHCI configuration descriptor. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/main.rs:1519` | unsafe block | Driver owns EHCI controller exclusively inside `usb-pd`. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/main.rs:1541` | unsafe block | Driver owns EHCI MMIO/DMA exclusively inside `usb-pd`. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/main.rs:1576` | unsafe block | VSpace / IOPort / IOSpace capability syscall within authorized driver or rootserver slots. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/main.rs:1583` | unsafe block | VSpace / IOPort / IOSpace capability syscall within authorized driver or rootserver slots. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/main.rs:1606` | unsafe block | IPC Buffer configured for usb-pd. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/main.rs:1679` | unsafe block | Driver owns xHCI MMIO + DMA pages 16..19 exclusively inside `usb-pd`. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/main.rs:1745` | unsafe block | Driver owns EHCI MMIO/DMA exclusively inside `usb-pd`. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/main.rs:1757` | unsafe block | Driver owns xHCI MMIO/DMA exclusively inside `usb-pd`. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/main.rs:1776` | unsafe block | seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/main.rs:1781` | unsafe block | seL4 Reply syscall for blocking IPC caller on `EP_USB`. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/main.rs:1788` | unsafe block | seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/main.rs:1793` | unsafe block | Non-blocking reply on `EP_USB` so HID polling continues immediately. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/main.rs:1800` | unsafe block | Driver device operation using exclusively owned CacheDisabled MMIO / DMA / IOPort capabilities. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/main.rs:1815` | unsafe block | Driver owns EHCI controller exclusively inside `usb-pd`. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/main.rs:1827` | unsafe block | TCB / IRQ capability management on kernel-validated domain slots. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/main.rs:1831` | unsafe block | Unmask IOAPIC edge-triggered IRQ 8 BEFORE reading Reg C (0x0C) so the |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/main.rs:1840` | unsafe block | Non-blocking ~10.6 Hz wake tick lets `ui-pd` block in `sel4_recv` at 0% idle spin. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/main.rs:1846` | unsafe block | seL4 IPC syscall using valid endpoint/notification CPtr and mapped thread IpcBuffer. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/xhci.rs:93` | unsafe fn | Caller must ensure mapped CacheDisabled MMIO window is valid for `mmio_read32`. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/xhci.rs:99` | unsafe fn | Caller must ensure mapped CacheDisabled MMIO window is valid for `mmio_write32`. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/xhci.rs:105` | unsafe fn | Caller must ensure mapped CacheDisabled MMIO window is valid for `mmio_read64`. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/xhci.rs:111` | unsafe fn | Caller must ensure mapped CacheDisabled MMIO window is valid for `mmio_write64`. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/xhci.rs:161` | unsafe fn | Caller must uphold hardware, capability, and pointer preconditions required by `new`. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/xhci.rs:258` | unsafe block | VSpace / IOPort / IOSpace capability syscall within authorized driver or rootserver slots. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/xhci.rs:367` | unsafe fn | Caller must uphold hardware, capability, and pointer preconditions required by `send_command`. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/xhci.rs:394` | unsafe fn | Caller must uphold hardware, capability, and pointer preconditions required by `wait_event`. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/xhci.rs:432` | unsafe fn | Caller must uphold hardware, capability, and pointer preconditions required by `read_portsc`. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/xhci.rs:439` | unsafe fn | Caller must uphold hardware, capability, and pointer preconditions required by `write_portsc`. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/xhci.rs:446` | unsafe fn | Caller must uphold hardware, capability, and pointer preconditions required by `reset_port`. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/xhci.rs:477` | unsafe fn | Caller must uphold hardware, capability, and pointer preconditions required by `enable_slot`. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/xhci.rs:495` | unsafe fn | Caller must ensure exclusive controller ownership and valid mapped MMIO/DMA/IOPort caps for `dma_page`. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/xhci.rs:504` | unsafe fn | Caller must ensure exclusive controller ownership and valid mapped MMIO/DMA/IOPort caps for `slot_ring`. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/xhci.rs:514` | unsafe fn | Caller must ensure exclusive controller ownership and valid mapped MMIO/DMA/IOPort caps for `slot_out_ctx`. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/xhci.rs:528` | unsafe fn | Caller must uphold hardware, capability, and pointer preconditions required by `address_device_routed`. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/xhci.rs:584` | unsafe fn | Caller must uphold hardware, capability, and pointer preconditions required by `address_device`. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/xhci.rs:590` | unsafe fn | Caller must uphold hardware, capability, and pointer preconditions required by `configure_hub_slot`. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/xhci.rs:608` | unsafe fn | Caller must uphold hardware, capability, and pointer preconditions required by `control_in`. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/xhci.rs:683` | unsafe fn | Caller must uphold hardware, capability, and pointer preconditions required by `control_out`. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/xhci.rs:744` | unsafe fn | Caller must uphold hardware, capability, and pointer preconditions required by `get_descriptor`. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/xhci.rs:763` | unsafe fn | Caller must uphold hardware, capability, and pointer preconditions required by `configure_ep1_in_routed`. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/xhci.rs:845` | unsafe fn | Caller must uphold hardware, capability, and pointer preconditions required by `configure_ep1_in`. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/xhci.rs:852` | unsafe fn | Caller must uphold hardware, capability, and pointer preconditions required by `poll_next_ep1_in`. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/xhci.rs:966` | unsafe fn | Caller must ensure valid xHCI slot, mapped 20+ DMA 4K pages, and exclusive controller access. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/xhci.rs:1030` | unsafe fn | Caller ensures `slot_id` and `dci` were configured via `configure_bulk_endpoints`. |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/xhci.rs:1100` | unsafe fn | Caller ensures valid Bulk ring DMA pages (16=OUT, 17=IN). |
| `kash-os-v0.3/kash-os/pd/usb_pd/src/xhci.rs:1138` | unsafe fn | Caller ensures Bulk IN/OUT DCIs are configured and `out_buf.len() <= 4096`. |
