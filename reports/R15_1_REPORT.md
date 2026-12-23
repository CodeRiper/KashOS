# R15-1 Report — Truth & Reproducibility Fixes

**Kernel notice:** `seL4 17.0.0 + local patches, debug build, NOT the formally verified configuration`
**Label:** `research-grade, unaudited`

## What Changed
- `.gitattributes`: strict `text eol=lf` for `*.patch`, `*.sh`, `*.rs`, `*.py`, `*.toml`, `*.md`.
- `seL4-patches/0001..0004`: regenerated as clean UTF-8 LF `git format-patch` series from upstream `seL4` tag `17.0.0` (`62e345c240a15671484530b4e6e069ce266c28d7`).
- `tools/fetch_sel4.py`: strict patch check (`--check -R` or `--check`, else exit 1), UTF-8/LF guard, Windows symlink materializer (`materialized_symlinks=25`), deterministic `tree_digest` excluding `.git`/`__pycache__`, writes `evidence/rebuild/kernel_tree.json`.
- `tools/kernel_repro_gate.py`: clean-dir `G-KERNEL-REPRO` gate + corrupted-hunk positive control + honest `NOT-RUN` detection when `clang-23` is missing.
- `tools/verify_claims.py` & `claims.json`: dynamic `{val}` title interpolation + mismatch rejection for hardcoded `<num> MB/s` / `<num> corpus cases` (`C-21` updated to `{val}`, `C-09` to `{val}`).
- `tests/qemu_full_session.py`: `G-SESSION-STRICT` requires all applicable checks to pass before marking a profile `REAL-PROVEN`, records exact skip/fail reasons, and adds `missing_m12_downgrade` positive control.
- `tools/create_source_zip.py`: excludes partial `seL4-17.0.0/` from both normal and `--full` archives.
- `tools/verify_evidence.py`: added `--root` flag for verifying extracted `evidence.zip`.
- Prior live-VM bug fixes included in this build (`kash-ui-core/src/shell/style.rs`, `desktop.rs`, `pd/usb_pd/src/main.rs`, `pd/ui_pd/src/main.rs`, `pd/app_host/src/lib.rs`).

## Gate Table
| Gate | Requirement | Status | Command | Positive control | Evidence |
|---|---|---|---|---|---|
| `G-KERNEL-REPRO` | Clean clone + strict patch apply + 3-variant rebuild | `NOT-RUN` (patch_apply=`REAL-PROVEN`, build=`NOT-RUN`) | `py tools/kernel_repro_gate.py` | `corrupted hunk in 0001-x86-boot_sys-Add-UEFI-ACPI-RSDP-pass-through-via-Mul.patch` -> `FAIL (rc=1)` | `evidence/r15_1/G-KERNEL-REPRO/result.json` |
| `G-CLAIMS-TRUTH` | All 51 claims verified; mismatched title number rejected | `REAL-PROVEN` | `py tools/verify_claims.py` | Planted `C-21` title `253 MB/s` vs `222` -> exit `1` | `CLAIMS.md` / `claims.json` |
| `G-SESSION-STRICT` | Per-profile `REAL-PROVEN` only on 8/8 checks | `REAL-PROVEN` | `py tests/qemu_full_session.py` | `uefi_64m` refusal=`FAIL`; `missing_m12`=`REAL-UNPROVEN` | `evidence/r14/session/result.json` |
| `G-UI-FREEZE` | 33 Settings panes, 9 Dock apps, <=2% pixel diff | `REAL-PROVEN` | `py tests/g_ui_freeze_test.py` | 32-pane & 8-icon controls rejected | `evidence/r14/G-UI-FREEZE/result.json` |
| `G-NO-FAKE` | Zero-simulation & provenance linter | `REAL-PROVEN` | `py tools/no_fake_check.py` | `tests/test_no_fake_check.py` (10/10 OK) | `evidence/PROVENANCE.json` |

## Session Profile Breakdown (`evidence/r14/session/result.json`)
| Profile | Mode | RAM | Status | Checks | Time | Reason |
|---|---|---|---|---|---|---|
| `uefi_64m` | `uefi` | `64 MiB` | `NOT-WORKING` | `0/8` | `4.88s` | all checks passed |
| `uefi_80m` | `uefi` | `80 MiB` | `REAL-UNPROVEN` | `1/8` | `9.06s` | low-RAM mode skipped full selftest suite (M7/M9/M10/M12/disposable/hostile) |
| `uefi_128m` | `uefi` | `128 MiB` | `REAL-UNPROVEN` | `2/8` | `11.48s` | low-RAM mode skipped full selftest suite (M7/M9/M10/M12/disposable/hostile) |
| `uefi_512m` | `uefi` | `512 MiB` | `REAL-PROVEN` | `8/8` | `23.58s` | all checks passed |
| `uefi_1024m` | `uefi` | `1024 MiB` | `REAL-PROVEN` | `8/8` | `20.22s` | all checks passed |
| `seabios_256m` | `bios` | `256 MiB` | `REAL-UNPROVEN` | `6/8` | `13.92s` | no GOP/VBE framebuffer in BootInfo (BIOS mode); [hostile-suite] FATAL: failed launching hostile_app |

## Raw Numbers (from JSON)
- `kernel_tree.json` `upstream_commit`: `62e345c240a15671484530b4e6e069ce266c28d7`
- `kernel_tree.json` `tree_sha256`: `7e9e33b209d1d965f17b6684c79697d9ea8735d019bd4c386ac27981bf89620a`
- `kernel_tree.json` `materialized_symlinks`: `25`
- `G-KERNEL-REPRO` `esp_matches_build_sel4_debug`: `True`
- `G-KERNEL-REPRO` `toolchain_error`: `clang.exe unusable: C:\Users\Akash.J\llvm-mingw\llvm-mingw-20260908-ucrt-x86_64\bin\clang-23: No such file or directory`
- Extracted `evidence.zip` check: `[verify_evidence] present=1409 missing=0 mismatched=0`

## What I Still Cannot Prove
- Rebuilding `kernel.elf` variants (`debug`/`release`/`iommu`) from scratch is `NOT-RUN` on this Windows host because `llvm-mingw-20260908-ucrt-x86_64/bin/clang.exe` invokes `clang-23` which is missing, and WSL lacks `cmake`/`ninja`/`ld.lld`.
- `uefi_80m` (1/8) and `uefi_128m` (2/8) intentionally enter `[selftest] low-RAM mode`; `seabios_256m` (6/8) lacks UEFI GOP framebuffer and fails `hostile_app` launch.
- Bare-metal MacBook / modern laptop / old PC checks remain `NOT-RUN`.

## Owner Action Needed
- Review R15-1 report and confirm restoring `clang-23` (or installing `cmake`, `ninja`, `lld` in WSL) so `G-KERNEL-REPRO` kernel compilation can move from `NOT-RUN` to `REAL-PROVEN`.
- Confirm to proceed to **R15-2** (full scrolling overhaul across USB tablets, relative mice, HID descriptor parser, full-ring coalescing, touchpad Stage A, and `G-SCROLL-ALL` gate).

## Package
- `source_full.zip`: `d196f834227b0725794903575b1753062fdac77b70ce0f7b4b847afb1882a4f1` (`400132131 B`, `0` partial `seL4-17.0.0/` entries, `4` UTF-8 LF patches)
- `evidence.zip`: `f6436d95585474c1770d4bad01e6c66d8fc9b1d24ce23a88496bdb1f57482879` (`86353537 B`, `1410` files)
- `verify_evidence.py` on extracted `evidence.zip`: `[verify_evidence] present=1409 missing=0 mismatched=0`
