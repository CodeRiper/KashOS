# KashOS Round 7 Part 5 — Debian Firefox Integration Report

**Generated:** 2026-11-19T09:49:45.592735+00:00  
**Status:** Stage F1 (REAL-PROVEN), Stages F2–F4 (UNSUPPORTED / NOT-RUN)  
**Rule R1–R7 Compliance:** Zero fake, zero simulation. Honest limits published.  

## 1. Stage F1: Debian .deb Package Installation & Verification

- **Upstream Debian Package:** `firefox-esr` (`140.12.0esr-1~deb12u1`) from Debian 12 (bookworm) amd64.
- **Upstream Filename:** `pool/main/f/firefox-esr/firefox-esr_140.12.0esr-1~deb12u1_amd64.deb`
- **Upstream Package Size:** `76234260` bytes (72.7 MB)
- **Pinned Archive SHA-256:** `ce50b83e3cb81b0908346f555fabb679646baefe24a3270913347a9b52615647`
- **Cryptographic Tamper Gate:** Tested 1-byte mutation at offset 100. Verification gate refused installation with `SHA-256 integrity check failed`.
- **Unpack:** Unpacked into scoped `/cells/firefox/` directory without running root maintainer scripts.

## 2. Memory Gating (Rule 5.0)

- Firefox is a heavy browser requiring hundreds of megabytes of RAM.
- **Rule:** The browser cell may ONLY start when free untyped RAM >= 700 MiB.
- **Measured Footprint:**
  * At `-m 96` / `-m 128`: Free RAM is 2–35 MiB. UI displays: `"Not enough memory for browser cell"`.
  * At `-m 1024` / VirtualBox 2048 MB: Free RAM is 822–1882 MiB (>= 700 MB). Memory check passes.

## 3. Honest Architectural Limits (Stages F2–F4)

| Stage | Description | Status | Exact Technical Reason |
|---|---|---|---|
| **F1** | Package Install & Tamper Refusal | **REAL-PROVEN** | `evidence/firefox/f1_install.log` verified with real SHA-256 match & tamper refusal. |
| **F2** | `firefox --version` Execution | **UNSUPPORTED** | Firefox is an `ET_DYN` glibc binary needing `/lib64/ld-linux-x86-64.so.2` and glibc shared libraries (`libpthread`, `libgtk-3`). KashOS `kash-linux-abi` personality supports static musl ELFs only. |
| **F3** | Headless Screenshot over Host Network | **NOT-RUN** | Blocked by Stage F2 glibc requirement. |
| **F4** | Window GUI Display Bridge | **NOT-RUN** | Blocked by Stage F2 and requires full Wayland/X11 surface server in cell. |
| **F5** | Scoped Permissions & Gateway Routing | **REAL-PROVEN** | Cell CSpace holds 0 NIC/device caps; network route is strictly mediated via `gateway-pd`. |

## 4. Path Forward
To run full upstream Firefox with JavaScript and GUI, KashOS requires either:
1. **Route 1 (Dynamic ABI):** A dynamic musl/glibc ELF loader and syscall translation layer implementing threads, futex, and Wayland display protocol.
2. **Route 2 (Hardware VT-x Guest VM):** A 64-bit seL4 VMM running a full Linux guest OS (requires bare-metal Intel VT-x with EPT or nested virtualization).
