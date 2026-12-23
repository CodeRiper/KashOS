# KashOS User Manual (Research-Grade Beta)

**Kernel notice:** `seL4 17.0.0 + local patches, debug build, NOT the formally verified configuration`
**Label:** `research-grade, unaudited`

## 1. Quick Start & Unlock
- Boot from UEFI (`kashos-uefi.img` / `kashos.iso`) or legacy BIOS/SeaBIOS hybrid MBR.
- First boot prompts you to create your administrator passphrase (no default author account).
- Lock immediately at any time with **`F12`** (wipes volatile RAM caches/keys and switches to lock screen).
- Switch to `/dev/tty3` console with **`Ctrl+Alt+F3`**; return to desktop with **`Ctrl+Alt+F1`**.

## 2. Scrolling & Input Tips
- **USB mouse / USB tablet / PS/2 IntelliMouse wheel:** scroll directly inside Settings (33 panes), Files, Terminal, Notes, Browser, and Photos.
- **Keyboard paging:** `PageUp` / `PageDown` / `Ctrl+Home` / `Ctrl+End` scroll any focused view.
- **Scrollbar dragging:** grab the overlay scrollbar thumb on the right edge of any overflowing list/pane.
- **Caps Lock & Num Lock:** toggle uppercase letters (`Caps Lock`) and numpad digits vs navigation (`Num Lock`).
- **Open files & folders:** double-click items in Files (or select and press `Enter`).
- **Window controls:** restored classic glowing `– □ ✕` radial halo buttons at top-right of every window.

## 3. Privacy & Security Controls
- **Settings → Privacy & Security:** per-app capability permissions (default DENY), timed encrypted log (Off / 5 h / In-RAM only), Lockdown button.
- **Settings → Hardware & Ports:** revoke Network/USB capabilities, USB Airlock scratch approval.
- **Settings → Storage:** KashFS cipher (`XChaCha20-Poly1305`), parity repair & Merkle status, 4-word storage epoch fingerprint, TRIM/sanitize honest status.
- **Settings → Users & Groups:** manage accounts, `sudo` re-auth, duress passphrase (with one-time legal notice).
- **Private Vault (Files sidebar):** separate passphrase, 120 s idle auto-lock, RAM-only preview, no thumbnails/recents.

## 4. Installing Linux `.deb` Apps (Capsule Flow)
- Use `py tools/kash_deb_install.py <package.deb>` on the host to inspect a real `.deb` archive and generate a default-DENY `.kapp` v2 `linux-vm` capsule manifest approving permissions one by one (`kashfs:own_zone`, `net:host`, `clipboard:gesture`, `usb:mass_storage`, `audio`).
- Native execution of full desktop Linux apps (Firefox ESR, LibreOffice) requires the **R17-2** VT-x/EPT Linux VM cell (`NOT-RUN` until tested on a real VT-x host with `tools/linux_cell_hw_test.sh`).

## 5. Hardware Reporting & Diagnostics
- Collect raw hardware facts with `HWREPORT.TXT` (`tools/parse_hwreport.py` updates `HARDWARE_COMPAT.md` only from real reports).
- Capture raw USB HID packets from a serial log for trackpad support with `py tools/capture_hid_reports.py <serial.log> --out hid_capture.json`.
- Read [WHAT_THIS_CANNOT_PROTECT.md](WHAT_THIS_CANNOT_PROTECT.md) before relying on KashOS for high-risk use.
