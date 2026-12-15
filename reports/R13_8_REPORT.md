# KashOS Round 13 Milestone `R13-8` Report (Part 9 Real Hardware Kit & Final Release Audit)

- **Baseline:** `seL4 17.0.0 + local patches, debug build, NOT the formally verified configuration`.
- **Date:** 2026-12-15
- **Status Summary:** `R13-8` hardware-kit tooling, unified Hybrid UEFI/SeaBIOS disk layout, USB Hub downstream HID path, and real VirtualBox `HWREPORT` parsing are `REAL-PROVEN` in QEMU 9.0 TCG (SeaBIOS + OVMF + xHCI Hub) and VirtualBox 7.2. Physical bare-metal booting (including Apple MacBook Pro mid-2012) remains `NOT-RUN` until a user submits real physical `HWREPORT.TXT` logs.

---

## 1. What Changed

1. **Unified Hybrid UEFI + SeaBIOS MBR Disk Layout (`boot/bios/{mbr.s,stage2.s}`, `tools/create_efi_disk.py`, `tools/create_bios_disk.py`):**
   - Updated `mbr.s` to load Stage 2 from `LBA 34..96` (inside the GPT alignment gap before Partition 1 `LBA 2048`) while keeping MBR bootstrap code strictly within `0..446` bytes (`446..512` preserves Protective+Hybrid MBR entries and `0x55AA`).
   - Updated `stage2.s` and `create_efi_disk.py` to extract 64-bit `seL4` `PT_LOAD` segments from `esp/EFI/BOOT/kernel.elf` into `\EFI\BOOT\KSEG.BIN`, support `mods_count = 1` (`ROOTSRV.ELF` at `0x02000000`), and produce identical layout across `kashos-uefi.img` and `kashos-bios.img` (`160 MiB`, FAT32 ESP `LBA 2048`, KashFS Partition 2 `LBA 262144`).
   - Proved `kashos-uefi.img` boots natively under QEMU SeaBIOS (`-machine pc`, no OVMF) through Stage 2, seL4 kernel, and Rootserver (`evidence/r13_8/seabios_hybrid_serial.log`). Note: display on SeaBIOS CSM remains GOP-only (CLI/serial when no EFI GOP is provided; no custom i915/NVidia GPU KMS drivers).
2. **USB Keyboard / Mouse / Trackpad Behind a Hub (`system/usb_allowlist.toml`, `pd/usb_pd/src/{ehci.rs,xhci.rs,main.rs}`, `pd/rootserver/src/supervisor.rs`, `pd/ui_pd/src/main.rs`, `kash-ui-core/src/{ui.rs,apps/terminal.rs}`):**
   - Added Intel Panther Point integrated Rate Matching Hub `0x8087:0x0024` (`class = "Hub"`) to `usb_allowlist.toml` for MacBook Pro mid-2012 internal keyboard/trackpad bus while keeping external hubs (`0409:55aa` etc.) **default-DENIED at boot**.
   - Implemented `ehci.rs` split-transaction Periodic Interrupt IN QH/qTD (`configure_interrupt_in`, `poll_interrupt_in`) and `enumerate_ehci_hub`, plus `xhci.rs` `configure_hub_slot` (`TRB_EVALUATE_CTX`), `address_device_routed`, `configure_ep1_in_routed`, and `enumerate_xhci_hub`.
   - Wired `USB_CMD_HUB_APPROVE` (`0x0507`) / `SUP_CMD_HUB_APPROVE` (`112`) and `/dev/tty3` `usb allow <hub|vid:pid>` so unlocked administrators can approve a pending hub, enumerate downstream ports, attach single-interface HIDs behind the hub (`usb-mouse` + `usb-tablet`), receive real USB Interrupt IN packets through the hub, and still deny downstream `MassStorage` or nested hubs.
3. **`tools/parse_hwreport.py`, `HARDWARE_COMPAT.md`, `tools/make_usb.ps1`, `tools/make_usb.sh`:**
   - Added `tools/parse_hwreport.py`, which updates the verified reports matrix in `HARDWARE_COMPAT.md` **solely from real `HWREPORT.TXT` captures** and rejects empty/malformed reports with non-zero exit codes.
   - Hardened `tools/make_usb.ps1` and `tools/make_usb.sh` to refuse OS/system/non-USB drives (`DiskNumber 0`, `IsSystem`/`IsBoot`, or `/`, `/boot`, `/mnt/c` backing devices), require exact disk-name/model confirmation instead of bare `YES`, and perform full SHA-256 read-back verification.

---

## 2. Gate Table

| Gate | Requirement | Status | Positive Control | Evidence Artifact |
|---|---|---|---|---|
| `G-HW-BIOS-SAMELAYOUT` | Hybrid UEFI + SeaBIOS MBR boots **same disk layout** (`GPT + ESP LBA 2048 + KashFS LBA 262144`) | `REAL-PROVEN` | Corrupt MBR `0x55AA` rejected | `evidence/r13_8/seabios_hybrid_serial.log`, `kashos-uefi.img == kashos-bios.img` |
| `G-HW-USB-HUB-HID` | xHCI + EHCI Hub enumeration; HID behind hub functional after unlock; hubs default-deny at boot | `REAL-PROVEN` | External `0409:55aa` hub DENIED at boot before unlock | `evidence/r13_8/qemu_ehci_hub_serial.log` (`attached_hid=2`, live Interrupt IN) |
| `G-HW-HWREPORT-ONLY` | `tools/parse_hwreport.py` populates `HARDWARE_COMPAT.md` solely from real reports | `REAL-PROVEN` | Malformed report exits `1` | `HARDWARE_COMPAT.md`, `evidence/r13_8/vbox_hwreport.txt` |
| `G-HW-MAKEUSB-SAFETY` | `make_usb.ps1` / `make_usb.sh` system-disk lockout, exact disk-name confirm, SHA-256 readback | `REAL-PROVEN` | `make_usb.ps1 -DiskNumber 0` & `/dev/null` exit `1`; `bash -n` passes | `tools/make_usb.ps1`, `tools/make_usb.sh`, `evidence/r13_8/result.json` |
| `G-HW-BAREMETAL` | Physical hardware & Apple MacBook Pro mid-2012 bare-metal boot | `NOT-RUN` | Requires user physical boot + `HWREPORT.TXT` | `NOT_WORKING.md`, `HARDWARE_TEST_CHECKLIST.md` |
| `G-R13-8-VIDEO` | Live `1024 MiB` VirtualBox walkthrough (boot, unlock, Dock sweep, Terminal, 9 apps, `F12`) | `REAL-PROVEN` | Keyframes `r13_8_kf1..3.png` inspected via `read_file` | `evidence/video/R13_8.mp4` (`78.33 s`, `1,245,592 B`) |

---

## 3. What I Still Cannot Prove
1. **Bare-Metal MacBook Pro mid-2012 / Physical PC Boot:** No physical target hardware exists in this hypervisor environment (`NOT-RUN`); only user-executed runs with returned `HWREPORT.TXT` logs can prove real hardware compatibility.
2. **Physical USB Flash Media End-to-End Write:** `make_usb.ps1` / `make_usb.sh` safety lockouts and bash syntax were verified, while flashing a physical removable USB drive requires user hardware.
3. **Apple MacBook 2012 Trackpad Multi-Touch Protocol (`05ac:0253`):** Boot-protocol HID keyboard/mouse behind a hub is proven in QEMU (`0627:0001`), while proprietary Apple trackpad packets on physical hardware are unverified (`NOT-RUN`).
4. **Formal Verification:** `seL4 17.0.0 + local patches, debug build, NOT the formally verified configuration`.

---

## 4. Key Artifacts & SHA-256

| Artifact | SHA-256 |
|---|---|
| `evidence/r13_8/seabios_hybrid_serial.log` | `19d526536ea32b2890fe12ef51426fb0f6114a243f16aaf8acf4d3112232f56a` |
| `evidence/r13_8/qemu_ehci_hub_serial.log` | `c3d36f95f75518174666e5cd0ee7e949b392fd84f25fc653a0fcc437d31a8f82` |
| `evidence/r13_8/vbox_hwreport.txt` | `03a9677f2360680e37c06b5157bac6263a7d59e61974320ce2a84bd1e510f031` |
| `tools/parse_hwreport.py` | `8d6cc1e0654943e6e60f437121247c3fd045429e8223a13b1a3df7968b38a375` |
| `tools/make_usb.ps1` | `cffac0192f1a8d4fbd9516921b028c09b3ffe57df15d4a907d324c0ac0171272` |
| `tools/make_usb.sh` | `c58c9157e226eb43e916c56fc65bdbdfa25a074ddaa6ba3e26c3ad46fc53f952` |
| `evidence/video/R13_8.mp4` | `91b55d13f5c9057f7ae3ff6af8af3f30c67b419f2000c5f0da1a23b1a25825d0` |
| `evidence/video/r13_8_kf1.png` | `9d3645aae91765347f035f6e722113c5bbd80d74f715f08fae3e4691018450f9` |
| `evidence/video/r13_8_kf2.png` | `cbe61df2c8f2b3b7cdc246c79d80878f3a49c5903647e034005f69902d93caca` |
| `evidence/video/r13_8_kf3.png` | `8fd1853d3dad12823703fb90c90e70485fb2cb819c587e2e5e3afcde09905a97` |

---

## 5. Reproduction Commands (Windows / WSL)

```powershell
python -u tools\build_rust_rootserver.py
python -u tools\create_bios_disk.py
python -u tests\r13_8_hwkit_test.py
python -u tools\parse_hwreport.py
python -u tools\record_r13_8_video.py
```
