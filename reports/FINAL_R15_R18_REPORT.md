# KashOS Final Status Report — Rounds 15 → 18

**Generated UTC:** `2026-12-23T05:11:35.842661+00:00`
**Kernel notice:** `seL4 17.0.0 + local patches, debug build, NOT the formally verified configuration`
**Label:** `research-grade, unaudited`

## Allowed Claim
*Resists the specific attacks in `tests/attack_lab/` and `tests/hostile_apps/`, listed with results; known limits listed in `docs/WHAT_THIS_CANNOT_PROTECT.md`.*

## Verified Gates (from real `result.json` outputs)
| Gate | Status | Key Measured Result | Positive Control | Evidence |
|---|---|---|---|---|
| `G-KERNEL-REPRO` | `NOT-RUN` (`patch_apply=REAL-PROVEN`, `build=NOT-RUN`) | `tree_sha256=7e9e33b209d1d965…` (deterministic) | corrupted hunk in `0001` → `FAIL (rc=1)` | `evidence/r15_1/G-KERNEL-REPRO/result.json` |
| `G-CLAIMS-TRUTH` | `REAL-PROVEN` | `51/51` claims verified (`C-21` renders `222 MB/s`) | planted `253 MB/s` vs `222` → exit `1` | `CLAIMS.md` |
| `G-SESSION-STRICT` | `REAL-PROVEN` | `512M`/`1024M` = `8/8` `REAL-PROVEN` | `uefi_64m` refusal=`FAIL`, `missing_m12`=`REAL-UNPROVEN` | `evidence/r14/session/result.json` |
| `G-SCROLL-ALL` | `REAL-PROVEN` | `usb_tablet`: down=`6.8449%`, pgdn=`4.9202%`, static=`0.0%` | `no-ring-fullcheck` → `FAIL (rc=101)` | `evidence/r15_2/G-SCROLL-ALL/result.json` |
| `G-NO-FREEZE` | `REAL-PROVEN` | `374` events, `p95=4.997ms`, `max=6.612ms`, `hid_log_lines=8` | QMP stop → `1508.2ms` detected | `evidence/r15_3/G-NO-FREEZE/result.json` |
| `G-SOAK-SMOKE` | `REAL-PROVEN` | `223` seeded actions, `panic=False` | N/A (full 4h/72h runs `NOT-RUN`) | `evidence/r15_3/soak/result.json` |
| `G-UI-FREEZE` | `REAL-PROVEN` | `33` Settings panes, `9` Dock apps, `max diff=0.0000%` | 32-pane & 8-icon rejected | `evidence/r14/G-UI-FREEZE/result.json` |
| `G-HOSTILE-APPS` | `REAL-PROVEN` | `c1..c9=true`, `capgraph=PASS`, `wipe_nz=0` | `capgraph_pos_ctrl_caught=True` | `evidence/apps/hostile_result.json` |
| `G-CRYPTO-AUDIT` | `REAL-PROVEN` | `zeroize=26`, `ct=23`, `rng=84`, `xor_obf=0`, `debug_secret=0` | N/A (static hygiene) | `evidence/r16/G-CRYPTO-AUDIT/result.json` |
| `G-USB` | `REAL-PROVEN` | Part E xHCI allowlist + tablet + keyboard | unplugged HID → 0 USB cursor events | `evidence/e/usb_report.txt` |
| `G-NO-FAKE` | `REAL-PROVEN` | `CI Gate: PASS` | `test_no_fake_check.py` `10/10 OK` | `evidence/PROVENANCE.json` |
| `G-UNSAFE-AUDIT` | `REAL-PROVEN` | `1126` entries, `0` undocumented | CI aborts on missing `SAFETY:` | `UNSAFE.md` |

## QEMU Multi-Profile Session (`evidence/r14/session/result.json`)
| Profile | Mode | RAM | Status | Checks | Time |
|---|---|---|---|---|---|
| `uefi_64m` | `uefi` | `64 MiB` | `NOT-WORKING` | `0/8` | `4.23s` |
| `uefi_80m` | `uefi` | `80 MiB` | `REAL-UNPROVEN` | `1/8` | `7.58s` |
| `uefi_128m` | `uefi` | `128 MiB` | `REAL-UNPROVEN` | `2/8` | `14.3s` |
| `uefi_512m` | `uefi` | `512 MiB` | `REAL-PROVEN` | `8/8` | `21.76s` |
| `uefi_1024m` | `uefi` | `1024 MiB` | `REAL-PROVEN` | `8/8` | `23.9s` |
| `seabios_256m` | `bios` | `256 MiB` | `REAL-UNPROVEN` | `6/8` | `13.62s` |

## Honest Open / `NOT-RUN` / `NOT-WORKING` / `UNSUPPORTED` Items
- **`G-KERNEL-REPRO` build:** `NOT-RUN` (missing `clang-23` inside `llvm-mingw/bin/`; WSL lacks `cmake`/`ninja`/`ld.lld`).
- **`G-SOAK-4H` / `G-SOAK-72H`:** `NOT-RUN` (runner ready at `tests/soak_test.py`; smoke run verified).
- **`G-SEL4-UPGRADE-DRYRUN`:** `NOT-RUN` (tool ready at `tools/sel4_upgrade.py`; GitHub TLS handshake reset during call).
- **`64 MiB` CLI restore (`R15-5`):** `NOT-WORKING` until the 9 `.kapp` bundles (~3 MiB) are moved out of the embedded rootserver ELF onto the boot volume / KashFS.
- **`R15-3` multi-thread `ui_pd` IPC service thread + supervisor watchdog:** architecture documented; `hid_log_count` UART flood & `is_animating` starvation fixed and verified.
- **`R17-1a` / `R17-2` native Linux CPL3 & VT-x Linux VM cell (GUI bridge / Firefox ESR):** `NOT-RUN` (no nested VT-x on this host; `tools/kash_deb_install.py` parses real `.deb` archives into default-DENY `.kapp` v2 manifests; `tools/linux_cell_hw_test.sh` ready for owner VT-x hardware).
- **`R17-4` Browser HTTPS / TLS 1.3 (`tls_pd` / `rustls`):** `NOT-WORKING` (not yet integrated).
- **Drivers & Hardware:** NVMe, Realtek `r8169`, Wi-Fi/BT, USB/HDA audio, camera/mic, suspend-to-RAM, IA-32 32-bit CPUs, Windows `.exe`, Android `.apk`, DRM, anti-cheat, NVIDIA/CUDA remain `UNSUPPORTED` or `NOT-RUN` (bare-metal MacBook mid-2012 & modern laptop await owner `HWREPORT.TXT` / `tools/capture_hid_reports.py`).
- **Independent crypto / seL4 patch review:** `NOT-RUN` (`docs/AUDIT_PACK.md` ready).

## Package Hashes & Extracted Verification
- `source_full.zip`: `799cd3c74f5a37a10a9a0b7054a63869f6216b35e8b3441e0b9a522bb9520126` (`404593968 B`, `2940` files, `0` partial `seL4-17.0.0/`, `4` UTF-8 LF patches)
- `evidence.zip`: `80903d95093f63a9926d03cb49f9df39a0f0d1a409ac93ab366efeae34da27be` (`90774584 B`, `1431` files)
- `verify_evidence.py` on extracted `evidence.zip`: `[verify_evidence] present=1430 missing=0 mismatched=0`
