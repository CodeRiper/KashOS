# Round 13 Milestone `R13-1` Completion Report

- **Date:** 2026-12-03
- **Status:** COMPLETE (`R13-1` all Part 1 items 1–6 verified with re-runnable tests & positive controls)
- **Kernel Notice:** `seL4 17.0.0 + local patches, debug build, NOT the formally verified configuration`.

---

## 1. Gate Table

| Gate | Requirement | Status | Positive Control | Evidence Artifact |
|---|---|---|---|---|
| `FIX-4` | Purge hardcoded endpoints (`wg.kashos.test`) & test payloads (`M5_PERSIST_PAYLOAD`, `/persisted.txt`) | `REAL-PROVEN` | Injected literal caught by `NO-HARDCODED-ENDPOINT` & `NO-TEST-PAYLOAD-IN-RELEASE` | `tools/no_fake_check.py` (`CI Gate: PASS`) |
| `FIX-6` | Zero COM1 serial bytes in clean release image (`klog!`) | `REAL-PROVEN` | `dist/kashos-selftest.iso` emits `23455 B` (`banned_hits = 0` on release) | `tests/release_silence_test.py`, `evidence/release_silence/` |
| `ROOT-TESTS` | `>= 40` unit tests in `kash-rootserver` | `REAL-PROVEN` | Deliberate assertion failure fails run | `cargo test -p kash-rootserver` (`54 passed; 0 failed`) |
| `UNSAFE-AUDIT` | Per-block `UNSAFE.md` justification & CI audit (`UNSAFE-DOC-AUDIT`) | `REAL-PROVEN` | Undocumented `unsafe` block fails linter | `tools/audit_unsafe.py --check`, `UNSAFE.md` |
| `DURESS-TIMING` | Wrong vs duress timing delta `<= ±5%` across 1000 pairs + VM check | `REAL-PROVEN` | `--features no-duress-equalize` (200 pairs) fails at `111.207%` mean / `129.370%` p95 | `evidence/p2/duress_timing.csv` (`0.315%` mean / `2.073%` p95; VM `0.812%`) |
| `CLOCK-EQUALITY` | Menubar clock == Desktop widget clock via WinRT OCR + `UI-NO-TZ-LITERAL` | `REAL-PROVEN` | Shifted `+5:30` rejected; literal `330` in `civil()` fails linter | `evidence/round12_leftovers/desktop_clock.png` (`7:07 == 7:07`) |
| `PS-EQUALITY` | GUI Terminal `ps` == `/dev/tty3` `ps` (live `SysFacts`) via WinRT OCR | `REAL-PROVEN` | Static `5` vs `11` PD mismatch rejected | `evidence/round12_leftovers/{gui_terminal_ps,tty3_ps}.png` (`11 == 11`, `7/7` core PDs) |
| `USB-EHCI-HUB` | xHCI + EHCI real host drivers, Hub default-deny, MassStorage default-deny | `REAL-PROVEN` | Unplugged HID emits `0` `usb_abs`; `46f4:0001` DENIED | `evidence/round12_leftovers/result.json`, `evidence/e/usb_report.txt` (`16/16`) |
| `MOUSE-7HV` | Closed-loop mouse motion & Dock click across 7 QEMU & VirtualBox configs | `REAL-PROVEN` (5/7) / `NOT-WORKING` (2/7) | Zero-input diff `= 0`; controller telemetry strictly checked | `qemu_ps2`, `qemu_usb_mouse`, `qemu_xhci_tablet`, `vbox_ps2`, `vbox_xhci` PASS; UHCI & OHCI `NOT-WORKING` |
| `MEM-MATRIX` | Accurate low-RAM matrix (`64–1024 MiB` QEMU & VirtualBox) | `REAL-PROVEN` | `qemu_64m` & `vbox_64m` fail OOM | `evidence/mem/SUMMARY.md` |
| `R13-1-UI-VIDEO` | Remove bottom `dlist IPC` strip; `60–120 s` VirtualBox video + pixel gate | `REAL-PROVEN` | Banned legacy palette triggers failure | `evidence/video/R13_1.mp4` (`73.8 s`, `1,062,824 B`), `tests/ui_pixel_gate.py` (`42/42`) |

---

## 2. Highlights

- Purged root stray prompts/screenshots (`prompt_*.txt`, `round*_prompt.txt`, `temp_crop.png`, `test_screen.png`, `vbox_*`) and rewrote `STATUS.md`, `CLAIMS.md`, `NOT_WORKING.md`, `AUDIT_REPORT.md`, and `docs/DECISIONS.md`.
- Verified `dlist IPC` footer removal visually (`evidence/round12_leftovers/gui_terminal_ps.png`) and pixel-wise (`tests/ui_pixel_gate.py` `42/42`).

---

## 3. What I Still Cannot Prove

- **Physical bare-metal execution:** All `R13-1` gates ran in QEMU 9.0 TCG and Oracle VirtualBox 7.2 (`NOT-RUN` on physical PCs).
- **USB 1.1 UHCI (`qemu_usb_tablet`) & OHCI (`vbox_usbtablet`):** `usb_pd` supports xHCI and EHCI only, so legacy UHCI/OHCI mouse/tablet configs remain `NOT-WORKING`.
- **Formal seL4 verification:** Uses `seL4 17.0.0 + local patches, debug build, NOT the formally verified configuration`.
