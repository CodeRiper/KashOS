# KashOS Round 14 — Milestone R14-3 Report (Part A.4 Controls Inside Existing Panes)

> **Kernel & Assurance Notice:** `seL4 17.0.0 + local patches, debug build, NOT the formally verified configuration`. Status: **research-grade, unaudited**.

## Summary

Placed the Round 14 Part A.4 security/hardening controls inside the **existing 33 Settings panes** and **Files** sidebar (zero new top-level panes, zero UI redesign):
- **Settings > General:** Developer Mode toggle (`Allow unsigned .kapp bundles`), honest kernel notice (`seL4 17.0.0 + local patches (debug, NOT verified)`), and `research-grade, unaudited` assurance label.
- **Settings > Storage:** KashFS Health & Anti-Forensics section (`XChaCha20-Poly1305 per 4 KiB chunk · BLAKE3 Merkle + RS parity`, monotonic rollback epoch note, SSD TRIM/sanitize caveat, `Snapshots: Off (ret=0)`).
- **Settings > Hardware & Ports:** Replaced hardcoded `"QEMU USB Flash"` label with backend-derived USB Airlock status, added `Hardware gate · Network` (`Off (capability revoked)` / `Off (kill-switch)` / `Active`), and `Approve USB Scratch` button.
- **Settings > Network Privacy:** Added `Rotate MAC` action button on the randomized MAC row.
- **Settings > Privacy & Security:** Added `Lockdown & Wipe Keys` button, `Timed Encrypted Log` segmented selector (`Off` / `5 h TTL` / `RAM only`, default `Off`), and corrected `/log` cipher label to `XChaCha20-Poly1305`.
- **Files sidebar:** Conditional `USB Scratch (RAM)` entry shown only when USB airlock scratch approval is active.

## Gate Table

| Gate | Requirement | Status | Evidence |
|---|---|---|---|
| `G-UI-FREEZE` | Zero pane count/order change (33 panes), 0.0000% pixel diff on static regions | `REAL-PROVEN` | `evidence/r14/G-UI-FREEZE/result.json` |
| `DD-4..DD-14` | Desktop/Settings/Files/Notes/Terminal/Browser/Photos/Network/USB/Power live Dock launch & isolation | `REAL-PROVEN` (launch/close/zeroize); `REAL-UNPROVEN` (full interactive HTTP/PNG/USB manual flows) | `evidence/apps/click_dock_result.json` (`9/9` PASS); manual VBox checklist pending in `tools/vbox_manual_session.ps1` |
| `DD-17` | Minimum bootable RAM measured live in QEMU | `REAL-PROVEN` (`80 MiB` min; `64 MiB` `NOT-WORKING` cleanly refused) | `evidence/r14/DD-17-min-ram/result.json` |

## What I Still Cannot Prove
- Physical USB mass-storage airlock, real Wi-Fi/Bluetooth/camera hardware toggles, and real battery/sleep ACPI behavior on bare metal.
- HTTPS TLS browsing inside `browser_app` (remains `NOT-WORKING`).
- Owner manual VirtualBox walkthrough (`tools/vbox_manual_session.ps1` is `NOT-RUN`).
