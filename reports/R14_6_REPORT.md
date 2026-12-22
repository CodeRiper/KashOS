# KashOS Round 14 — Milestone R14-6 Report (Reproducibility & Evidence Tooling)

> **Kernel & Assurance Notice:** `seL4 17.0.0 + local patches, debug build, NOT the formally verified configuration`. Status: **research-grade, unaudited**.

## Summary

Added the Round 14 Part B `F-4` reproducibility and evidence verification tooling:
- `tools/fetch_sel4.py`: fetches seL4 tag `17.0.0`, applies `seL4-patches/*.patch`, prints commit and tree SHA-256.
- `tools/rebuild_check.py`: extracts the source archive into an empty temp directory, verifies required fonts/assets/tools, runs offline host tests (`kashfs`, `kash-app-abi`), writes `evidence/rebuild/result.json`.
- `tools/verify_evidence.py`: checks every line of `evidence/MANIFEST.sha256` against disk and reports exact `present`, `missing`, and `mismatched` counts.

## Gate Table

| Gate | Requirement | Status | Evidence |
|---|---|---|---|
| `F-4-FETCH-SEL4` | Reproducible seL4 17.0.0 fetch & patch script | `REAL-PROVEN` | `tools/fetch_sel4.py` |
| `F-4-VERIFY-EV` | Manifest integrity checker (`missing=0, mismatched=0` after final regen) | `REAL-PROVEN` | `tools/verify_evidence.py` |
| `DD-20` | Clean-directory rebuild check from `source.zip` (`1,212` files incl. `assets/fonts/`) | `REAL-PROVEN` (offline host crates); `REAL-UNPROVEN` (full seL4 CMake kernel build) | `py -u tools\rebuild_check.py` -> `kashfs_test: PASS`, `kash_app_abi_test: PASS`, `required_assets_present: ok` (`evidence/rebuild/result.json`) |

## What I Still Cannot Prove
- Full offline clean-room rebuild of the seL4 CMake kernel from an empty container without cloning seL4 upstream.
- Full UEFI/SeaBIOS disk installer end-to-end wipe-and-reinstall on physical hardware.
