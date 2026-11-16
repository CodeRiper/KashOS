# Phase Part B Engineering & Verification Report: Real Desktop Environment & Microkernel UI Integration

## 1. Executive Summary & Honesty Statement (Rules G1–G5, R1–R11)
- **Scope:** Part B transitions KashOS from a raw text console to a real, interactive microkernel desktop environment driven by `kash-ui-core` running inside `ui-pd`.
- **Microkernel Provenance Statement (Rule G5, R5):** The microkernel used across all variants is **seL4 17.0.0 with local patches, NOT the formally verified configuration**.
- **Zero-Simulation & Provenance Guarantee (Rules G1–G2):** No simulated, placeholder, or mock UI strings exist. Every string rendered on the display is tracked via runtime provenance counters (`allowlist`, `ipc`, `measured`, `untracked`). The runtime verified **zero untracked strings (`untracked=0`)**.

---

## 2. Display List & Strict Bounds Verification (B1)
- **Display List Format (`kash-abi/src/dlist.rs`):**
  - Implemented compact binary display list encoding `DList` with fixed bounds:
    - Maximum buffer size: 256 KiB (`MAX_DLIST_BYTES = 262144`).
    - Maximum draw commands per frame: 4,096 (`MAX_COMMANDS = 4096`).
    - Maximum string length per draw text command: 256 bytes (`MAX_TEXT_LEN = 256`).
  - Strict validation: rejects coordinates outside `[0, 1280) x [0, 800)`, rejects bounding box overflows, rejects corrupt string UTF-8 sequences.
- **Allowlist & String Provenance (`system/ui_labels.toml`):**
  - Allowlist config file defines static UI captions and titles.
  - `ui-pd` enforces provenance classification for every string drawn:
    - `PROV.allowlist`: Loaded from allowlist table.
    - `PROV.ipc`: Dynamic text received over seL4 IPC from peer PDs (`rootserver`, `kashfs-pd`, `storage-pd`, `net-pd`).
    - `PROV.measured`: Live hardware telemetry directly measured via CPU instructions (`rdtsc`, `CR0`, `CR4`, `EFER`, CPUID).
    - `PROV.untracked`: Hardcoded or arbitrary literals (strictly asserted to be 0).
  - Provenance log dump (`F7` hotkey and desktop boot):
    ```
    [provenance] allowlist=14 ipc=3 measured=8 untracked=0
    ```
  - Saved to `evidence/pb/provenance.json` and verified by `tests/pb_provenance_test.py`.

---

## 3. Real Microkernel Desktop & Applications (B2, B3)
- **Dock Configuration:**
  - Pinned applications: `Terminal`, `Files`, `Settings`, `Installer`, `Browser`, `About`.
  - Dynamic dock icon centers logged over serial:
    `Terminal=(333, 755) Files=(395, 755) Settings=(457, 755) Installer=(519, 755) Browser=(581, 755) About=(643, 755)`
- **VFS Integration:**
  - `kash-ui-core` VFS initialized with root device `Kash HD` backed by live KashFS ciphertext volume.
  - VFS visible nodes include `/persisted.txt` containing data persisted across boots.
- **Interactive Closed-Loop Input:**
  - PS/2 mouse cursor tracking moves pointer to dock icon `(333, 755)`.
  - Mouse left-click opens `Terminal` window.
  - Keyboard input types `caps\n` into terminal window, triggering seL4 IPC capability query and displaying active service endpoints.
- **Window Management & Direct Hotkeys:**
  - `F1`: Terminal window (`rect=(220,70,720,440)`)
  - `F2`: Files window (`rect=(150,70,920,620)`), showing live KashFS VFS tree.
  - `F3`: Settings window (`rect=(200,50,880,640)`), showing hardware security toggles, Wi-Fi/BT disabled.
  - `F4`: Installer window (`rect=(310,130,720,560)`), showing target ATA disk configuration and Argon2id parameters.
  - `F5`: Browser window (`rect=(230,50,940,640)`), displaying air-gapped status page.
  - `F8`: Full Liquid-Glass desktop view.
  - `F9`: 3-cell isolation compositor view.

---

## 4. Visual Evidence & Spoofing Protection (B4)
All screen dumps captured live from QEMU monitor via `tests/pb_desktop_apps.py`:

| Artifact | Path | Description |
| :--- | :--- | :--- |
| **Lock Screen** | `evidence/pb/lock_screen.png` | Pre-unlock passphrase entry prompt |
| **Desktop** | `evidence/pb/desktop.png` | Full 1280x800 Liquid-Glass desktop with dock and system status |
| **Terminal Window** | `evidence/pb/terminal_window.png` | Live terminal shell after mouse click on dock and `caps` command |
| **Files Window** | `evidence/pb/files_window.png` | VFS file manager displaying `/persisted.txt` |
| **Settings Window** | `evidence/pb/settings_window.png` | Security settings pane showing disabled Wi-Fi/BT and hardware toggles |
| **Installer Window** | `evidence/pb/installer_window.png` | Disk installation utility with ATA PIO / KDF parameters |
| **Browser Window** | `evidence/pb/browser_window.png` | Air-gapped browser window |
| **Spoof Border Test** | `evidence/pb/spoof_border_test.png` | Multi-cell isolation test: untrusted red border containment |

### Cell Compositor Spoof Rejection Proof
- The untrusted cell is allocated a read-only shared frame of dimensions 128x64.
- In `evidence/pb/spoof_border_test.png`, the untrusted cell attempted to write outside its boundary.
- The 6-pixel outer border at `(860, 390)` to `(1240, 650)` remains strictly solid red (`#FF453A`) drawn by `ui-pd`.
- The pixel test verified that every pixel along the outer border ring matches the trusted domain color, proving that child cells cannot spoof window borders or escape their clipped interior.

---

## 5. Verification Gate Summary
| Step | Check | Command | Result |
| :--- | :--- | :--- | :---: |
| **B1** | Display List Bounds Check | `cargo test --offline -p kash-abi` | **PASS (10/10 tests)** |
| **B1** | String Provenance Zero Untracked | `python tests/pb_provenance_test.py` | **PASS (untracked=0)** |
| **B2-B4** | Full Desktop & App Screen Dumps | `python tests/pb_desktop_apps.py` | **PASS (8/8 dumps verified)** |
| **B4** | Spoof Border Containment | `python tests/pb_desktop_apps.py` (Step 9) | **PASS** |
