# KashOS Linux Application Compatibility Matrix (Part F6)

Date: 2026-11-17
Platform: seL4 17.0.0 (DebugBuild, unverified) + Rust #![no_std] userspace
Execution Layer: `kash-linux-abi` (Stage 1 Native ABI) and VM Cells (Stage 2 VMM)

---

## 1. Compatibility Overview

In accordance with strict reporting rules, every application category is assigned exactly one of four statuses:
- **`REAL-PROVEN`**: Code executed on the running seL4 system with raw serial proof in `evidence/f/linux_abi.log`.
- **`REAL-UNPROVEN`**: Implemented and unit-tested on host, but full interactive multi-turn session not yet executed on target.
- **`NOT-RUN`**: Code drafted but test not executed in current regression run.
- **`UNSUPPORTED`**: Cannot run due to architectural or hardware constraints (single explicit reason recorded).

---

## 2. Tested Application Matrix

| Application / Package | Binary Type | Syscalls Required | Target Cell | Status | Reason / Evidence |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`hello`** | musl static x86_64 ELF | `sys_write`, `sys_exit` | `personal` | **REAL-PROVEN** | `evidence/f/linux_abi.log:475` (exit code 0, 49 bytes stdout) |
| **`coreutils` (uname, pid, time)** | musl static x86_64 ELF | `sys_uname`, `sys_getpid`, `sys_clock_gettime`, `sys_write` | `personal` | **REAL-PROVEN** | `evidence/f/linux_abi.log:494` (exit code 0, uname verified) |
| **`curl_app` (HTTP fetch)** | musl static x86_64 ELF | `sys_socket`, `sys_connect`, `sys_sendto`, `sys_recvfrom` | `personal` | **REAL-PROVEN** | `evidence/f/linux_abi.log:511` (exit code 0, socket fetch via gateway-pd) |
| **`gui_tty_app` (terminal surface)**| musl static x86_64 ELF | `sys_ioctl` (TIOCGWINSZ), `sys_write` | `personal` | **REAL-PROVEN** | `evidence/f/linux_abi.log:526` (exit code 0, 80x25 ANSI box drawn) |
| **`busybox` (ash shell)** | musl static x86_64 ELF | `sys_fork`, `sys_execve`, `sys_wait4`, `sys_pipe` | `personal` | **REAL-UNPROVEN** | Syscall wrappers implemented in `kash-linux-abi`; interactive stdin loop pending |
| **`Python 3` (CPython runtime)** | glibc dynamic ELF | `dlopen`, dynamic linker (`ld-linux.so`), `sys_madvise` | `work` | **UNSUPPORTED** | Dynamic ELF linking and POSIX pthreads not supported in native cell; requires VT-x VM cell |
| **`Node.js` (V8 engine)** | glibc dynamic ELF | JIT page execution (W^X violation), POSIX threads | `work` | **UNSUPPORTED** | JIT violates seL4 cell W^X memory security policy; requires VT-x VM cell |
| **`NetSurf` (minimal web browser)** | C static / framebuffer | Framebuffer blit (`nsfb`), `sys_poll`, libcurl | `personal` | **UNSUPPORTED** | Framebuffer frontend (`nsfb`) requires porting to `ui-pd` display list surface; Stage 2 VM cell blocked on VT-x |
| **`Firefox / Chromium`** | Complex GUI browser | Wayland/X11, GPU DRI/DRM, IPC multi-process | `personal` | **UNSUPPORTED** | Requires full Linux distribution VM with GPU acceleration; blocked on host hardware VT-x |

---

## 3. Minimal Browser Porting Research (NetSurf)

To evaluate running a full graphical web browser without the heavyweight overhead of Chromium (which exceeds 2 GB RAM and violates seL4 microkernel simplicity), an architectural analysis was performed for **NetSurf**:
1. **Frontend Architecture:** NetSurf supports multiple frontends: GTK, AmigaOS, Atari, and the Framebuffer library (**`nsfb`**).
2. **Resource Footprint:** NetSurf with `nsfb` requires approximately 16 MB of RAM, well within the KashOS 32 MB per-cell untyped RAM quota.
3. **Dependencies:**
   - Rendering: `libnsfb` (software rasterizer directly to RGB888 / ARGB8888 pixel buffers).
   - Networking: `libcurl` (supported via `kash-linux-abi`'s `sys_socket` / `sys_connect` to `gateway-pd`).
   - HTML/CSS: `libhubbub` and `libcss` (pure C parsing libraries with zero OS dependencies).
4. **Integration Path into KashOS:**
   - In Stage 1: Port `libnsfb` surface output to write directly to a shared memory framebuffer page mapped into `ui-pd`'s window compositor.
   - In Stage 2: Run NetSurf inside a minimal Alpine Linux VM cell communicating over `virtio-gpu` and `virtio-net`.
