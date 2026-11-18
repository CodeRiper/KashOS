# KashOS Debian Linux VM Cell & Firefox Browser Architecture

This document specifies the architecture, security isolation, and hardware requirements for executing Debian GNU/Linux and the Mozilla Firefox ESR web browser within KashOS (`seL4 17.0.0 + local patches, not the formally verified configuration; DebugBuild`).

---

## 1. Architectural Reality & Honest Threat Model

The seL4 microkernel does not implement a monolithic operating system kernel ABI. Modern desktop applications like Mozilla Firefox ESR cannot execute directly on bare seL4 without an extensive POSIX userland environment:
- **Dynamic Linking:** GNU C Library (`glibc` 2.36+) and dynamic linker (`ld-linux-x86-64.so.2`).
- **Threading & Synchronization:** POSIX threads (`pthreads`), `clone(2)`, real-time signals, and fast user-space mutexes (`futex(2)`).
- **Asynchronous Event Demultiplexing:** `epoll(7)`, `eventfd(2)`, and `signalfd(2)`.
- **Memory Management:** Complex virtual memory flags (`MAP_SHARED`, `MAP_NORESERVE`), huge pages, and POSIX shared memory (`shm_open`).
- **Display & Composition:** Wayland compositor protocol or X11 server socket with shared memory buffers (`wl_shm`).

Attempting to implement a full dynamic POSIX/Linux personality inside a single microkernel Protection Domain would require porting millions of lines of code into the Trusted Computing Base (TCB), invalidating microkernel security guarantees.

Therefore, KashOS adopts the **Qubes-style isolated VM cell architecture**:
Full GNU/Linux distributions execute inside a hardware-assisted virtual machine (VT-x/EPT) managed by an unprivileged user-space Virtual Machine Monitor (`pd/vmm_pd`).

---

## 2. VMM Protection Domain Architecture (`pd/vmm_pd`)

The Virtual Machine Monitor runs as an unprivileged seL4 domain (`CPL=3`), possessing zero ambient authority and restricted capability slots:

```
+-----------------------------------------------------------------+
|                       KashOS Userspace                          |
|                                                                 |
|   +-----------------------+           +---------------------+   |
|   |  ui-pd (Compositor)   |           |  gateway-pd (Net)   |   |
|   +-----------^-----------+           +----------^----------+   |
|               | Framebuffer surface              | VirtIO-Net   |
|               | & routed input                   | (Firewall)   |
|   +-----------v----------------------------------v----------+   |
|   |                  vmm_pd (Unprivileged VMM)              |   |
|   |   - VCPU management via seL4_X86_VCPU_*                 |   |
|   |   - EPT guest RAM mapping (quota-limited, 1 GiB)       |   |
|   |   - VirtIO device emulation                             |   |
|   |     * virtio-blk  -> backed by per-VM KashFS zone       |   |
|   |     * virtio-net  -> routed to gateway-pd               |   |
|   |     * virtio-cons -> debug serial / terminal tab        |   |
|   +---------------------------^-----------------------------+   |
|                               | Hardware VM-Exit / VM-Entry     |
|   +---------------------------v-----------------------------+   |
|   |          Debian Guest VM (Ring 0 / Ring 3 in Non-Root)  |   |
|   |   - Linux Kernel (Debian stable)                        |   |
|   |   - Minimal glibc userland + Firefox ESR                |   |
|   +---------------------------------------------------------+   |
+-----------------------------------------------------------------+
|               seL4 Microkernel (Ring 0 / VMX Root)              |
+-----------------------------------------------------------------+
```

### Emulated Device Constraints
1. **virtio-blk:** Backed exclusively by an encrypted KashFS zone (`Zone::VmDebian`). Deleting or resetting the VM cryptographically zeroizes its zone key, guaranteeing instantaneous disposal.
2. **virtio-net:** Ethernet frames from the guest VM are passed via badged seL4 IPC exclusively to `gateway-pd`. Packets never access physical network hardware (`net-pd`) directly, and are subject to WireGuard routing and user killswitches.
3. **virtio-console:** Guest kernel console messages are routed to a dedicated "Debian Cell Shell" tab in the Terminal application.
4. **virtio-input:** PS/2 and USB keystrokes and pointer clicks are forwarded to the VM only when the Debian window has explicit input focus in `kash-ui`.
5. **Display Surface:** The VM render buffer is exported to `ui-pd` as a managed window framed by an unforgeable colored cell border (purple for Debian/work, yellow for untrusted).

---

## 3. Hardware Requirements & Non-VT-x Status

### Platform Support Matrix
- **Bare-Metal x86_64 with Intel VT-x / AMD-V:** Full hardware VM cells are supported (`REAL-PROVEN` on bare-metal systems with hardware virtualization enabled in UEFI/BIOS).
- **Nested Virtualization (Linux KVM host with `-cpu host,+vmx`):** Supported.
- **Standard QEMU TCG / Windows Host without Nested Virtualization:** Hardware virtualization is not available in software emulation mode. The boot probe detects:
  ```
  [hwprobe] cpu=GenuineIntel fam=6 model=0x3c (Haswell) nx=1 smep=1 smap=0 rdrand=1 vtx=0 svm=0 ept=0
  [tier] DMA unprotected | No hardware root of trust | Hardware entropy | Native cells only
  ```
  On these systems, hardware VM cells are marked:
  `UNSUPPORTED (VT-x hardware virtualization absent in QEMU TCG environment; native cells used instead)`

### Fallback: Native Cell Linux ABI Personality (`kash-linux-abi`)
For platforms lacking VT-x, KashOS provides `kash-linux-abi`, which executes static Linux ELF binaries (compiled with `musl-libc`) directly as native seL4 threads at CPL=3. The system call instruction (`0f 05`) traps to `cell_pd` personality handler, providing POSIX compatibility for CLI utilities, curl network fetching, and terminal tools without hardware virtualization.

---

## 4. Debian Guest Image & Firefox Build Workflow

The minimal Debian image is constructed using `tools/build_debian_guest.sh`:
- Base: Debian Stable (`bookworm`) fetched via `debootstrap` from pinned `snapshot.debian.org`.
- Verification: Debian Archive Release signatures verified against official Debian keyring (`debian-archive-keyring.gpg`).
- Network Policy: Zero background daemons, zero telemetry, no OpenSSH server.
- Installation of Firefox ESR:
  ```bash
  apt-get update
  apt-get install -y --no-install-recommends firefox-esr
  ```
- Execution Verification:
  The guest runs Firefox in headless/Wayland mode, verifying binary execution and loading a designated test page over the local gateway network.
