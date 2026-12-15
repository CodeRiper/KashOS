# Round 13 Milestone `R13-4` Report — USB Airlock, Hardware Gate, No-Trace & Network Privacy

- **Date:** 2026-12-09
- **Kernel / Build Baseline:** `seL4 17.0.0 + local patches, debug build, NOT the formally verified configuration`
- **Master Verification Suite:** `tests/r13_4_security_test.py` (`evidence/r13_4/result.json`, `status: REAL-PROVEN`)
- **Live VirtualBox 7.2 GUI Video:** `tools/record_r13_4_video.py` -> `evidence/video/R13_4.mp4` (`62.53 s`, `911,449` bytes)

## 1. Key Engineering Changes

1. **USB Airlock & RAM-Only Scratch Sanitizer (`pd/usb_pd/`, `pd/rootserver/src/supervisor.rs`):**
   - `usb-pd` remains strictly capability-confined (`2 MiB` heap, zero `kashfs` / app caps). At boot (`USB_SESSION_LOCKED`), USB hubs (`hub detected -> DENIED`), composite devices, and `MassStorage` (`class=MassStorage: DENIED`) are blocked and `storage data path: NOT-RUN` is enforced.
   - Only after explicit Settings approval (`SUP_CMD_USB_APPROVE`) does `usb-pd` read SCSI `INQUIRY` / `READ_CAPACITY` / `READ(10)` (`8192 B`) into a volatile RAM-only scratch buffer and apply content-type/header sanitization (admitting `2` clean `text/plain` and `image/png` objects while blocking `1` ELF executable `blocked_executable_elf`).
2. **Hardware Capability Gate, Emergency Lockdown & `0xCF9` Reset (`pd/rootserver/src/supervisor.rs`, `pd/rootserver/src/app_launcher.rs`, `pd/ui_pd/src/main.rs`):**
   - `Network` (`HW_GATE_NET`) revocation deletes `EP_FRAME_TX` from `gateway-pd` CNode slot 1, suspends `net-pd` and `gateway-pd` TCBs (`[hw-gate] dev=Network -> Off`), and updates UI telemetry cleanly; toggling On re-mints `EP_FRAME_TX` and resumes both TCBs.
   - `USB` (`HW_GATE_USB`) revocation sets `USB_SESSION_LOCKED`, suspends `usb-pd` TCB, and leaves PS/2 `i8042` (`input-pd`) operational (`dev=USB -> Off` / `On`).
   - Unimplemented devices (`Camera`, `Mic`, `Bluetooth`, `Wi-Fi`, `NFC`) remain permanently `Off (no hw / cap revoked)`.
   - `SUP_CMD_LOCKDOWN` revokes & suspends both USB and Network until reboot, scrubs all open `.kapp` PDs (`mem_wiped=4194304 nonzero=0`), zeroizes `kashfs-pd` keys (`PANIC LOCK`), and scrubs `ui-pd` volatile caches & `RAM_CLIPBOARD` (`nz=0`).
   - Fixed `net-pd` slot-10 (`0xCF8..=0xCFF`) IOPort conflict during `hardware_reboot_or_shutdown(true)` and `UiEvent::RestartRequested` IPC word layout (`TERM_CMD_SHUTDOWN, 2`) so lock-screen `Restart` executes real PCI `0xCF9` hardware reset back to UEFI.
3. **No-Trace RAM Caches, Timed Encrypted Log & Network Privacy (`pd/kashfs_pd/`, `pd/apps_pd/`, `pd/gateway_pd/`, `pd/net_pd/`):**
   - `apps_pd` input/clipboard bounce words (`ipc.msg[4..16]`) and `ui-pd` `RAM_CLIPBOARD` (`240 B`, `30s` TTL) scrub on copy/close/lock/lockdown (`pmemsave` proves `BEFORE=2` canary hits -> `AFTER=0` hits while `238` live `"KashOS"` markers confirm valid RAM dump).
   - Raw disk carve across the entire VM boot image finds `0` leaked clipboard, USB scratch, or new `sec-audit-event` strings.
   - `OP_TIMED_LOG_CTL` rejects forged callers (`mr0 != CELL_ID_UI`) and supports `Off` / `Timed5h` (AEAD TTL key destruction) / `RamOnly`.
   - Auto-probing PCI in generation-1 restarted `net-pd` enabled `GW_OP_LINK_FLAP` (`init_st=0`) to initialize `e1000` with fresh locally-administered random MACs (`26:87:96:02:3b:dd != a6:db:04:76:a7:15`) and emit `2` real DHCP Discover packets into QEMU PCAP with `0` Option 12 (Hostname) / Option 61 (Client-ID) leaks.
4. **Compositor Scheduling & Responsive `.kapp` Input (`pd/ui_pd/src/main.rs`):**
   - Paused `is_animating()` non-blocking `ui-pd` loop cleanly on active Settings clicks and Terminal/Notes input (`AWAITING_APP_PAINT_BADGE`) and lifted the slow-TCG `dt` frame cap from `0.067` to `0.25` so priority-224 `.kapp` cells are never starved during animations.

## 2. Gate Results & Positive Controls

| Gate ID | Status | Reproduction Command (Windows) | Direct Observed Result & Positive Control |
|---|---|---|---|
| `G-SEC-USB-AIRLOCK` | `REAL-PROVEN` | `python -u tests\r13_4_security_test.py` + `python tests\usb_test.py` | QEMU: Hub denied, MassStorage denied + `NOT-RUN` at boot; unlocked Approve scans SCSI BOT `8192 B` (`clean=2`, `blocked_exec=1`). VirtualBox 7.2 xHCI: `vbox_xhci=True hid=True msc_boot_deny=class=MassStorage: DENIED`. Host `kash-driver` PASS; pos ctrl `--features no-usb-sanitizer` FAILS. `usb_test.py` `16/16` PASS incl. unplugged HID negative control. |
| `G-SEC-HW-GATE` | `REAL-PROVEN` | `python -u tests\r13_4_security_test.py` | Network Off (`EP_FRAME_TX` deleted + net/gw suspended) -> On verified visually (`settings_hw_off.png`) & by log; PS/2 QEMU verified USB Off -> On -> Lockdown (`lockdown=1`, `notes-app`/`settings-app` `mem_wiped=4194304 nonzero=0`) -> Restart `0xCF9` hardware reset re-enters `BOOTX64.EFI`. |
| `G-SEC-NO-TRACE` | `REAL-PROVEN` | `python -u tests\r13_4_security_test.py` + `python tests\p7_opsec_test.py` | `pmemsave 0x100000 0x1f000000` canary hits `BEFORE=2` -> `AFTER=0` (`pmemsave_pos_ctrl_live_kashos_hits=238`); raw disk carve hits `0` (`clip=0 usb=0 new_log=0`); `Timed5h` AEAD log active; pos ctrl `--features no-log-key-destroy` FAILS; `p7_opsec_test.py` PASS (`0` disk writes stateless, F12 `359 us`, `2 MiB` RAM scrub `0` nonzero). |
| `G-SEC-MAC-DHCP-REBOOT` | `REAL-PROVEN` | `python -u tests\r13_4_security_test.py` + `python -u tests\mac_change.py` + `python tests\killswitch.py` | Link-flap rotated MACs on hardware `e1000` (`init_st=0`: `26:87:96:02:3b:dd != a6:db:04:76:a7:15`); `evidence/r13_4/link_flap.pcap` captured `2` DHCP packets with `opt12_61_leaks=0`; `mac_change.py` & `killswitch.py` (`TPT=0`) PASS; lock-screen Restart verified via real `0xCF9` reset. |
| `G-SEC-DOCK-REGRESSION` | `REAL-PROVEN` | `python -u tests\click_every_dock_app_test.py` | `9/9` Dock `.kapp` apps clicked, verified launched, pixel-diffed (`Terminal` `ls`/`ps` live), closed, and zeroized (`wipe_nz=0`). |
| `G-SEC-VIDEO` | `REAL-PROVEN` | `python -u tools\record_r13_4_video.py` | VirtualBox 7.2 `1024x768` GUI walkthrough `evidence/video/R13_4.mp4` (`62.53 s`, `911,449 B`): boot -> lock empty reject -> unlock -> Terminal `ls`/`ps` -> Notes typing/Copy -> Settings Rotate MAC / Timed Log / Net Off->On / LOCKDOWN (`Network off`). |

## 3. Evidence Artifacts & SHA-256 Checksums

- `evidence/r13_4/result.json`: `359e014a367fe7b687c055119409593a8c3a40eb3403de2f28a7e15f62269561`
- `evidence/r13_4/notes_open.png`: `0834192dd4b52e8603257ceb7f679d65bc7796187fa46dee9aa15795aaeaf3e2`
- `evidence/r13_4/settings_open.png`: `18be65cca8c41005b3e9cde2fbb666e92ccf1a681af248c42d40444aceb8a32a`
- `evidence/r13_4/settings_hw_off.png`: `c4da05d26fa6f045a806da237c0a819c3afa291ecb9ea8e427b489905e2db11a`
- `evidence/r13_4/locked_after.png`: `2dd340aabc2c769932a8ab3bec68e84a017ce821c20263089ebf99384f8c2507`
- `evidence/r13_4/link_flap.pcap`: `6289eb118d69a790059d45b14dc05c4cc8e1fee1b5c6b3ecc5edd3e1d62f0413`
- `evidence/r13_4/qemu_r13_4_serial.log`: `ebb3844975306714d68bf9b17256620fd2226ef773b64972ef067aff8d3f7526`
- `evidence/r13_4/qemu_r13_4_ps2_serial.log`: `14422cdb8dd418d92590a5397ff9c19eb96a39023d715036ab41cc59cb74183f`
- `evidence/r13_4/vbox_usb_serial.log`: `e34e1d239f0f8b0e79d872cfbb030d9fd61c763c1f86ea53dc7cb10817fc801a`
- `evidence/video/R13_4.mp4`: `5d6c812e2d42745d9c2982a14bd329963afd30fb7745335e1fe7027ea64cacb2`
- `evidence/video/r13_4_kf1.png`: `ac20dc42e500c4f18653c2e952ca9e07c71a560625536cc6ada9109e05746157`
- `evidence/video/r13_4_kf2.png`: `795cda3600e846b680ff8434c03a6bf1d17bab5a9b1103ee4e447d897a1bf43f`
- `evidence/video/r13_4_kf3.png`: `b06b3d2eecf058247be935e939031181331a1a61da6b4ef8394985280c03d39a`

## 4. What I Still Cannot Prove

- **Physical bare-metal hardware behavior:** All tests ran under QEMU 9.0.0 TCG and Oracle VirtualBox 7.2.22; real physical USB controllers, Intel PCH/EC power gates (`Camera`/`Mic`/`Wi-Fi` physical disconnect switches), and cold-boot DRAM retention on physical hardware cannot be proven without bare-metal runs (`R13-8`).
- **USB 1.1 UHCI/OHCI & EHCI MassStorage transfer:** `usb-pd` supports xHCI and EHCI controllers cleanly, while UHCI/OHCI controllers remain `NOT-WORKING`, and full MassStorage Airlock SCSI BOT reads over EHCI (`--usb-ehci`) or physical external hubs remain `NOT-RUN`.
- **Writable FAT/exFAT filesystem export back to USB flash drives:** `USB-AIRLOCK` proves read-only SCSI BOT ingestion (`8192 B`) and sanitizer admission (`text/plain`, `image/png`, ELF reject) into volatile RAM scratch; writable host filesystem exports remain out of scope / `UNSUPPORTED`.
- **Formal microkernel verification:** Default and self-test builds remain `seL4 17.0.0 + local patches, debug build, NOT the formally verified configuration` with `KernelIOMMU=OFF` in the default image.
