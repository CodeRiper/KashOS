# KashOS Scroll & Pointing Device Matrix (Generated)

Kernel notice: `seL4 17.0.0 + local patches, debug build, NOT the formally verified configuration`.

## 1. QEMU Input Backends (`evidence/r15_2/G-SCROLL-ALL/result.json`)

| Backend | Status | Wheel Down Diff | Return Diff | PageDown Diff | Non-Scrollable Desktop | Notes |
|---|---|---:|---:|---:|---:|---|
| qemu/usb_tablet | `REAL-PROVEN` | 7.0755% | 6.095% | 4.9763% | 0.0% | - |

## 2. VirtualBox Pointing Modes (`evidence/hid/vbox_*/result.json`)

| Mode | Status | Wheel Down Diff | Return Diff | PageDown Diff | HID Lines | Notes |
|---|---|---:|---:|---:|---:|---|
| vbox/ps2 | `REAL-UNPROVEN` | 0.4552% | 0.4552% | 50.2821% | 1 | - |
| vbox/usb | `REAL-UNPROVEN` | 0.4522% | 0.4522% | 47.9676% | 2 | - |
| vbox/usbtablet | `REAL-PROVEN` | 4.1946% | 4.5379% | 0.0% | 24 | - |
| vbox/usbmultitouch | `REAL-PROVEN` | 4.1181% | 3.3355% | 0.0% | 25 | - |
| vbox/usbmtscreenpluspad | `REAL-PROVEN` | 4.149% | 4.0988% | 0.0% | 26 | - |

## 3. All 9 Dock Apps Matrix (`evidence/r15_2/G-SCROLL-ALL/full_9apps.json`)

| App | Status | Wheel Down Diff | Return Diff | Notes |
|---|---|---:|---:|---|
| Terminal | `REAL-PROVEN` | 1.3122% | 1.3297% | content scrolled under real wheel |
| Files | `REAL-UNPROVEN` | 0.2463% | 3.9146% | viewport did not overflow with default sample content (needs overflow fixture) |
| Settings | `REAL-PROVEN` | 5.6652% | 4.9669% | 33-pane sidebar overflows |
| Browser | `REAL-PROVEN` | 6.8592% | 14.4242% | content scrolled under real wheel |
| Notes | `REAL-UNPROVEN` | 0.0% | 0.0% | viewport did not overflow with default sample content (needs overflow fixture) |
| Calculator | `REAL-UNPROVEN` | 0.0% | 0.0% | viewport did not overflow with default sample content (needs overflow fixture) |
| Photos | `REAL-UNPROVEN` | 0.0% | 0.0% | viewport did not overflow with default sample content (needs overflow fixture) |
| ActivityMonitor | `REAL-UNPROVEN` | 0.0% | 0.0% | viewport did not overflow with default sample content (needs overflow fixture) |
| About | `REAL-UNPROVEN` | 0.0% | 0.0% | viewport did not overflow with default sample content (needs overflow fixture) |

### 3b. Overflow Fixture Tests (`evidence/r15_2/G-SCROLL-ALL/overflow_apps.json`)

| App | Status | Scrolled Down (`px`) | Returned (`px`) |
|---|---|---:|---:|
| Notes | `REAL-PROVEN` | 1301.0 | 0.0 |
| ActivityMonitor | `REAL-PROVEN` | 190.0 | 0.0 |
| Photos | `REAL-PROVEN` | 597.5 | 0.0 |
| Files | `REAL-PROVEN` | 1142.0 | 0.0 |

Fixed non-scrolling layouts: Calculator, About.

## 4. Overflowing Settings Panes

Individual pane scroll telemetry (`evidence/r15_2/G-SCROLL-ALL/settings_33panes.json`): **33/33 panes** checked (**25 overflowing panes** scrolled down and back to `0.00 px`, status `REAL-PROVEN`).

## 5. Stage A Touchpad Fallbacks (Implemented in `app_host` + `ui_pd`)

- **Right-edge scroll (right 12% of window):** vertical drag inside `x >= 0.88 * w` (outside scrollbar thumb) scrolls smoothly.
- **Alt+drag scroll:** holding `Alt` while dragging anywhere in a window scrolls horizontally/vertically (zero-race via `flags & 0x04`).
- **Middle-button-drag scroll:** holding middle button (`flags & 0x03 == 2`) while dragging scrolls.
- **Natural scrolling & scroll speed:** synced from Settings -> Mouse (`UiSyncState` bytes `73`, `144..148`).
- **Keyboard paging:** `PageUp`, `PageDown`, `Ctrl+Home`, `Ctrl+End` in `kash-ui-core::Scroll::keys`.

## 6. Physical Hardware / Real Trackpad

| Target | Status | Owner Action |
|---|---|---|
| MacBook Pro mid-2012 (trackpad Stage B) | `NOT-RUN(owner-hardware)` | Boot USB, capture `HWREPORT.TXT` + HID dump; use Stage A fallbacks meanwhile (see `OWNER_TODO.md`) |
