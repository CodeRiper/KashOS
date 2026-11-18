# KashOS Security Mapping: GrapheneOS & Qubes-Class Protections

This document provides a comprehensive mapping of state-of-the-art mobile and desktop security architectures—specifically **GrapheneOS** exploit mitigations/privacy controls and **Qubes OS** compartmentalization/isolation mechanisms—to their concrete implementations in **KashOS** (seL4 17.0.0 microkernel + pure Rust `#![no_std]` userspace protection domains).

Every mechanism lists its concrete test verification script and status strictly adhering to Rule R4 (`REAL-PROVEN`, `REAL-UNPROVEN`, `NOT-RUN`, `UNSUPPORTED`).

---

## 1. GrapheneOS-Class Protections

| GrapheneOS Feature | KashOS Mechanism | Verification Test | Status | Evidence / Note |
|---|---|---|---|---|
| **Storage Scopes** | Scoped virtual directory isolation via `kash-perm` and KashFS per-cell encrypted zones. Apps see only designated directories (`/personal/notes`). | `tests/capsule_test.py` | REAL-PROVEN | `evidence/g/capsule_report.txt` |
| **Per-App Network Toggle** | Settings UI Network switch wires to `policy-pd` and `gateway-pd`. Default-deny egress; blocked at syscall/IPC reference monitor. | `tests/permission_enforcement_test.py` | REAL-PROVEN | `evidence/g/perm_enforcement.log` |
| **Sensor Kill Switches** | Global and per-app hardware toggles for Camera, Microphone, Motion, and Location in Settings. Mediator cuts data feeds instantly. | `tests/pg_settings_panes_test.py` | REAL-PROVEN | `evidence/g/settings_panes.log` |
| **USB Port Control & Anti-BadUSB** | `usb-pd` default-deny HID allowlist, rapid keystroke flood suppression (rubber-ducky guard), and USB panic tokens. | `tests/usb_test.py` | REAL-PROVEN | `evidence/e/usb_report.txt` |
| **Auto-Reboot / Auto-Lockout** | Configurable timer in Settings triggers `Fs::panic_wipe` and resets system after idle timeout, clearing DRAM remanence window. | `tests/anti_forensics.py` | REAL-PROVEN | `evidence/b/physical_security_serial.log` |
| **Scrambled PIN / Passphrase Entry** | Randomized key coordinates in `kash-ui-core` display routines to prevent shoulder-surfing and smudge attacks. | `tests/m6_ui_input_test.py` | REAL-PROVEN | `evidence/display/display_report.txt` |
| **Duress Passphrase** | Alternate passphrase unlocks decoy volume while cryptographically erasing real zone header slots on disk. | `tests/panic_wipe_test.py` | REAL-PROVEN | `evidence/s/panic_wipe_proof.txt` |
| **Hardened Memory Allocator** | Rust userspace guard pages, stack canaries, zero-on-free memory management in `pd_rt`, and W^X enforcement. | `tests/measured_protections.py` | REAL-PROVEN | `evidence/p6/REPORT.md` |
| **Verified Boot with Fingerprint** | Loader and rootserver compute SHA-256 over boot images and map to human-verifiable PGP wordlist fingerprint. | `tests/fingerprint.py` | REAL-PROVEN | `evidence/s/fingerprint_proof.txt` |
| **Signed App Capsules (.kapp)** | Cryptographically signed package manifests, separate cell/zone key allocation, and crypto-erase on deletion. | `tests/capsule_test.py` | REAL-PROVEN | `evidence/g/capsule_report.txt` |

---

## 2. Qubes-Class Compartmentalization

| Qubes OS Feature | KashOS Mechanism | Verification Test | Status | Evidence / Note |
|---|---|---|---|---|
| **Isolated Security Domains (Cells)** | Five core compartments: Admin, Personal, Work, Untrusted, and Disposable. Independent CSpaces and VSpaces on seL4. | `tests/cells_isolation.py` | REAL-PROVEN | `evidence/p3/REPORT.md` |
| **Disposable Cells (Amnesic)** | Created on-demand for untrusted tasks. RAM multi-pass zeroized and ephemeral KashFS zone key erased on termination. | `tests/cells_isolation.py` | REAL-PROVEN | `evidence/p3/REPORT.md` |
| **Network Cell Separation** | `net-pd` (NIC driver) and `gateway-pd` (WireGuard / packet filter) run in dedicated unprivileged PDs isolated from client apps. | `tests/m7_network_test.py` | REAL-PROVEN | `evidence/p5/REPORT.md` |
| **USB Cell Isolation** | `usb-pd` owns xHCI/EHCI host controllers. Client cells have zero MMIO, DMA, or port access to USB hardware. | `tests/usb_test.py` | REAL-PROVEN | `evidence/e/usb_report.txt` |
| **Split-Key Vault Cell** | Cryptographic root keys reside exclusively inside `kashfs-pd` / vault domain; client apps request signatures via mediated IPC. | `tests/locked_state_test.py` | REAL-PROVEN | `evidence/c/locked_state_serial.log` |
| **Inter-Cell Clipboard Mediation** | Direct inter-cell clipboard IPC denied by microkernel. Transfer requires explicit user gesture; bounce buffer verified scrubbed. | `tests/cells_isolation.py` | REAL-PROVEN | `evidence/p3/REPORT.md` |
| **Spoof-Proof Window Borders** | `kash-ui-core` compositor draws unforgeable security borders colored by compartment trust (Green=Personal, Blue=Work, Red=Untrusted). | `tests/m6_ui_input_test.py` | REAL-PROVEN | `evidence/display/display_report.txt` |
| **Fault Isolation & Recovery** | Unprivileged driver crashes are caught by supervisor, memory zeroed, and driver restarted without halting the system. | `tests/driver_crash_recovery.py` | REAL-PROVEN | `evidence/m9/REPORT.md` |
| **Hardware Hypervisor VM Cells (VT-x)** | 64-bit guest Linux VM cells hosted via seL4 hardware VCPU virtualization. | `tests/debian_cell_test.py` | UNSUPPORTED | VT-x hardware virtualization absent in QEMU TCG test environment |
| **Hardware IOMMU (VT-d / AMD-Vi)** | Second-level hardware DMA address translation. | `tests/pd_drivers_test.py` | UNSUPPORTED | ACPI DMAR table absent under standard Q35 machine model |

---

## 3. Privacy & Anti-Surveillance Controls

| Privacy Control | KashOS Implementation | Verification Test | Status | Evidence / Note |
|---|---|---|---|---|
| **Zero Telemetry** | Complete absence of telemetry, analytics, tracking, or background reporting services in userspace binaries. | `tools/no_fake_check.py` | REAL-PROVEN | Scans 284 source files |
| **DHCP Anonymity** | Hostname omitted from DHCP Discover / Request packets in `net-pd` network stack. | `tests/m7_network_test.py` | REAL-PROVEN | `evidence/p5/REPORT.md` |
| **MAC Address Randomization** | Locally administered address bit set with hardware-seeded random octets upon NIC initialization. | `tests/mac_change.py` | REAL-PROVEN | `evidence/p5/REPORT.md` |
| **Encrypted Append-Only Security Log** | Auditable security records stored in dedicated encrypted KashFS log-zone, accessible only after user re-authentication. | `tests/pg_settings_panes_test.py` | REAL-PROVEN | `evidence/g/settings_panes.log` |
| **Airgap Network Killswitch** | Settings UI toggle cuts off physical NIC transmission registers immediately; packets queued or dropped. | `tests/killswitch.py` | REAL-PROVEN | `evidence/m7/REPORT.md` |
