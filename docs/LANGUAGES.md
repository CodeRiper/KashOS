# KashOS Programming Languages & Development Environment

This document defines the supported programming languages and execution tiers on KashOS (`seL4 17.0.0 + local patches, not the formally verified configuration; DebugBuild`).

---

## 1. Native Execution Tier (No Virtual Machine)

Native applications run directly as unprivileged seL4 Protection Domains or as CPL=3 processes inside compartmentalized cells.

### 1.1 Rust (`#![no_std]` + `alloc`)
- **Status:** `REAL-PROVEN`
- **Toolchain:** `rustc` / `cargo` with target `x86_64-unknown-none`.
- **Runtime:** `pd_rt` (minimal CRT0, atomic spinlocks, bump/free-list heap allocator) and `kash-sdk`.
- **Capabilities:** Full direct access to badged seL4 IPC endpoints, memory paging, notifications, and `kash-ui` windowing protocols.
- **Example:** All shipped Protection Domains (`rootserver`, `kashfs_pd`, `storage_pd`, `net_pd`, `usb_pd`, `ui_pd`, `cell_pd`, `refmon_pd`, `policy_pd`) are implemented natively in Rust.

### 1.2 Static C (musl-libc)
- **Status:** `REAL-PROVEN`
- **Toolchain:** `x86_64-linux-musl-gcc` (or `clang -target x86_64-unknown-linux-musl -static`).
- **Runtime:** Executed inside `cell_pd` via the `kash-linux-abi` personality server. System calls (`syscall` opcode `0f 05`) trap to the cell supervisor, which validates arguments and routes requests to seL4 services.
- **Syscall Coverage:** 45 core Linux syscalls implemented (I/O, process management, memory allocation, sockets, clock).
- **Evidence:** `evidence/f/linux_abi.log` and `evidence/f/syscall_table.txt`.

### 1.3 Assembly (x86_64)
- **Status:** `REAL-PROVEN`
- **Toolchain:** NASM or GNU Assembler (`as`).
- **Runtime:** Static ELF binaries invoking native Linux ABI syscalls or seL4 invocation stubs.

---

## 2. Isolated Debian VM Cell Tier (Full Distribution)

On hardware with Intel VT-x or AMD SVM enabled, KashOS runs a minimal Debian GNU/Linux guest VM inside an isolated hardware container. Developers can install general-purpose programming languages and dynamic runtimes via standard APT packages through `gateway-pd`:

| Language / Tool | Package Name | Command Verification | Status on VT-x Platform |
| :--- | :--- | :--- | :--- |
| **Python 3** | `python3`, `python3-pip` | `python3 -c "print(2+2)"` | Supported in Debian VM Cell |
| **Node.js** | `nodejs`, `npm` | `node -e "console.log(2+2)"` | Supported in Debian VM Cell |
| **Go** | `golang-go` | `go version` | Supported in Debian VM Cell |
| **Java** | `default-jdk` | `java -version` | Supported in Debian VM Cell |
| **C / C++** | `gcc`, `g++`, `clang` | `gcc --version` | Supported in Debian VM Cell |
| **Rust** | `rustc`, `cargo` | `cargo --version` | Supported in Debian VM Cell |
| **Ruby** | `ruby` | `ruby -e "puts 2+2"` | Supported in Debian VM Cell |
| **PHP** | `php-cli` | `php -r "echo 2+2;"` | Supported in Debian VM Cell |
| **Perl** | `perl` | `perl -e "print 2+2"` | Supported in Debian VM Cell |
| **Lua** | `lua5.4` | `lua5.4 -e "print(2+2)"` | Supported in Debian VM Cell |

*Note: In environments lacking hardware virtualization (such as QEMU TCG under Windows), VM cell languages are marked `NOT-RUN (VT-x hardware virtualization absent)`.*

---

## 3. Developer Controls in Settings

In **Settings > Developer**:
- **Debian Cell Dev Tools:** Toggle enabling/disabling guest developer toolchain.
- **Language Installation Checklist:** Selectable packages for offline caching or gateway download.
- **Terminal Integration:** The Terminal application provides a dedicated tab labeled "Debian Cell Shell" connected via `virtio-console`.

---

## 4. Unsupported Runtimes (Documented Limitations)

Per Rule R7, runtimes that are technically infeasible or architecturally incompatible are documented in `docs/WHAT_IS_NOT_DONE.md`:
1. **Microsoft .NET GUI (WPF / WinForms / .NET MAUI):** Requires Windows display manager subsystems and unconfined JIT execution.
2. **Android Runtime (ART) & Android Framework:** Requires Linux Binder driver, SurfaceFlinger graphics compositor, ashmem shared memory, and multi-gigabyte framework overhead inappropriate for a high-assurance microkernel.
